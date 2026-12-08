"""Tests for Phase 4 mutation operators in rebrew.matcher.mutator."""

import random

from rebrew.matcher.mutator import (
    ALL_MUTATIONS,
    mut_add_loop_break,
    mut_hoist_common_tail,
    mut_if_else_call_to_ternary_arg,
    mut_register_param,
    mut_remove_loop_break,
    mut_sink_common_tail,
    mut_ternary_arg_to_if_else_call,
    mut_unregister_param,
)

_RNG_SEED = 42


def _rng() -> random.Random:
    """Return a fresh RNG with a fixed seed for deterministic, order-independent tests."""
    return random.Random(_RNG_SEED)


# ---------------------------------------------------------------------------
# 1. Register param mutations
# ---------------------------------------------------------------------------


class TestRegisterParam:
    def test_add_register_to_param(self) -> None:
        src = "void f(int a, int b) {\n    a = 1;\n}"
        res = mut_register_param(src, _rng())
        assert res == "void f(register int a, int b) {\n    a = 1;\n}"

    def test_no_double_register(self) -> None:
        src = "void f(register int a) {\n    a = 1;\n}"
        res = mut_register_param(src, _rng())
        # Only param already has register.
        assert res is None

    def test_skip_variadic(self) -> None:
        src = "void f(int fmt, ...) {\n    fmt = 1;\n}"
        res = mut_register_param(src, _rng())
        assert res == "void f(register int fmt, ...) {\n    fmt = 1;\n}"

    def test_multiple_params_picks_non_register(self) -> None:
        src = "void f(register int a, int b) {\n    a = 1;\n}"
        res = mut_register_param(src, _rng())
        assert res == "void f(register int a, register int b) {\n    a = 1;\n}"


class TestUnregisterParam:
    def test_remove_register(self) -> None:
        src = "void f(register int a) {\n    a = 1;\n}"
        res = mut_unregister_param(src, _rng())
        assert res == "void f(int a) {\n    a = 1;\n}"

    def test_no_match(self) -> None:
        src = "void f(int a) {\n    a = 1;\n}"
        res = mut_unregister_param(src, _rng())
        assert res is None


# ---------------------------------------------------------------------------
# 2. Loop break mutations
# ---------------------------------------------------------------------------


class TestRemoveLoopBreak:
    def test_remove_break_from_while(self) -> None:
        src = "while (1) {\n    x = 1;\n    break;\n}"
        res = mut_remove_loop_break(src, _rng())
        assert res == "while (1) {\n    x = 1;\n    }"

    def test_remove_break_from_for(self) -> None:
        src = "for (i = 0; i < 10; i++) {\n    x = 1;\n    break;\n}"
        res = mut_remove_loop_break(src, _rng())
        assert res == "for (i = 0; i < 10; i++) {\n    x = 1;\n    }"

    def test_no_match(self) -> None:
        src = "while (1) {\n    x = 1;\n}"
        res = mut_remove_loop_break(src, _rng())
        assert res is None


class TestAddLoopBreak:
    def test_add_break_to_while(self) -> None:
        src = "while (1) {\n    x = 1;\n}"
        res = mut_add_loop_break(src, _rng())
        assert res == "while (1) {\n    x = 1;\n\n    break;\n}"

    def test_no_double_break(self) -> None:
        src = "while (1) {\n    break;\n}"
        res = mut_add_loop_break(src, _rng())
        assert res is None

    def test_add_break_to_for(self) -> None:
        src = "for (i = 0; i < 10; i++) {\n    x = 1;\n}"
        res = mut_add_loop_break(src, _rng())
        assert res == "for (i = 0; i < 10; i++) {\n    x = 1;\n\n    break;\n}"


# ---------------------------------------------------------------------------
# 3. If/else call to ternary arg
# ---------------------------------------------------------------------------


class TestIfElseCallToTernaryArg:
    def test_collapses_to_single_call_with_ternary_arg(self) -> None:
        src = "if (flag) {\n    SetText(hwnd, strA);\n} else {\n    SetText(hwnd, strB);\n}"
        res = mut_if_else_call_to_ternary_arg(src, _rng())
        # Exact output: substring/count checks alone pass with the arms
        # swapped (strB in the true arm), the condition dropped, or the
        # ternary rebuilt as ``flag ? strB : strA``.
        assert res == "SetText(hwnd, (flag) ? strA : strB);"

    def test_different_functions_no_match(self) -> None:
        src = "if (flag) {\n    FuncA(x);\n} else {\n    FuncB(x);\n}"
        res = mut_if_else_call_to_ternary_arg(src, _rng())
        assert res is None

    def test_multiple_args_differ_no_match(self) -> None:
        src = "if (flag) {\n    Fn(a, b);\n} else {\n    Fn(c, d);\n}"
        res = mut_if_else_call_to_ternary_arg(src, _rng())
        assert res is None

    def test_no_match_without_else(self) -> None:
        src = "if (flag) {\n    Fn(a);\n}"
        res = mut_if_else_call_to_ternary_arg(src, _rng())
        assert res is None


class TestTernaryArgToIfElseCall:
    def test_expands_ternary_arg_to_if_else_calls(self) -> None:
        src = "SetText(hwnd, flag ? strA : strB);"
        res = mut_ternary_arg_to_if_else_call(src, _rng())
        assert res == (
            "if (flag) {\n        SetText(hwnd, strA);\n    } else {\n"
            "        SetText(hwnd, strB);\n    }"
        )

    def test_no_match(self) -> None:
        src = "SetText(hwnd, str);"
        res = mut_ternary_arg_to_if_else_call(src, _rng())
        assert res is None


# ---------------------------------------------------------------------------
# 4. Hoist/sink common tail
# ---------------------------------------------------------------------------


class TestHoistCommonTail:
    def test_hoists_common_tail_call(self) -> None:
        src = "if (x) {\n    a = 1;\n    Cleanup();\n} else {\n    b = 2;\n    Cleanup();\n}"
        res = mut_hoist_common_tail(src, _rng())
        # Exact output: count==1 alone passes even if Cleanup() stays merged inside a branch.
        assert res == "if (x) {\n    a = 1;\n} else {\n    b = 2;\n}\n    Cleanup();"

    def test_no_common_tail(self) -> None:
        src = "if (x) {\n    a = 1;\n} else {\n    b = 2;\n}"
        res = mut_hoist_common_tail(src, _rng())
        assert res is None

    def test_empty_branches(self) -> None:
        src = "if (x) {\n} else {\n}"
        res = mut_hoist_common_tail(src, _rng())
        assert res is None


class TestSinkCommonTail:
    def test_sinks_following_call_into_branches(self) -> None:
        src = "void f() {\n    if (x) {\n        a = 1;\n    } else {\n        b = 2;\n    }\n    Cleanup();\n}"
        res = mut_sink_common_tail(src, _rng())
        # Exact output: count==2 alone passes if both copies land outside the branches.
        assert res == (
            "void f() {\n    if (x) {\n        a = 1;\n        Cleanup();\n"
            "    } else {\n        b = 2;\n        Cleanup();\n    }\n}"
        )

    def test_no_match_without_following_stmt(self) -> None:
        src = "void f() {\n    if (x) {\n        a = 1;\n    } else {\n        b = 2;\n    }\n}"
        res = mut_sink_common_tail(src, _rng())
        assert res is None


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------


class TestPhase4Registration:
    def test_new_mutators_registered(self) -> None:
        names = {m.__name__ for m in ALL_MUTATIONS}
        expected = {
            "mut_register_param",
            "mut_unregister_param",
            "mut_remove_loop_break",
            "mut_add_loop_break",
            "mut_if_else_call_to_ternary_arg",
            "mut_ternary_arg_to_if_else_call",
            "mut_hoist_common_tail",
            "mut_sink_common_tail",
        }
        assert expected.issubset(names), f"Missing: {expected - names}"
