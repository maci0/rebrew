"""Mutation operators keep the value of the code they rewrite.

``matcher/AGENTS.md`` "Keep precedence when splicing": each operator runs on a
compound operand, which splicing without grouping would re-associate.
"""

import random
import re

from rebrew.matcher.mutator import (
    mut_commute_mul_general,
    mut_compound_assign_toggle,
    mut_extract_condition_to_var,
    mut_extract_else_body,
    mut_guard_clause,
    mut_invert_loop_direction,
    mut_memcpy_to_loop,
    mut_reorder_elseif,
    mut_split_switch,
    mut_switch_to_if_chain,
    mut_ternary_lift_constant,
)


def _rng(seed: int = 0) -> random.Random:
    return random.Random(seed)


def test_compound_assign_groups_the_right_operand() -> None:
    assert mut_compound_assign_toggle("x *= a + b;", _rng()) == "x = x * (a + b);"


def test_ternary_lift_keeps_operand_order() -> None:
    out = mut_ternary_lift_constant("y = (c ? 4 : 4) - p;", _rng())
    assert out == "y = ((c) ? (4 - p) : (4 - p));"


def test_ternary_lift_groups_a_compound_arm() -> None:
    out = mut_ternary_lift_constant("y = p * (c ? a + 1 : a + 1);", _rng())
    assert out == "y = ((c) ? (p * (a + 1)) : (p * (a + 1)));"


def test_switch_to_if_chain_groups_condition_and_case_value() -> None:
    seed = "switch (m & 0xFF) {\ncase 1 | 2: y = 7; break;\ndefault: y = 0;\n}"
    out = mut_switch_to_if_chain(seed, _rng())
    assert out is not None
    assert "if ((m & 0xFF) == (1 | 2)) {" in out


_SPLIT_SEED = (
    "switch (m & 0xFF) {\ncase 1: y = 1; break;\ncase 3: y = 3; break;\n"
    "case 5: y = 5; break;\ndefault: y = 0; break;\n}"
)


def test_split_switch_groups_condition_and_keeps_default_in_both_halves() -> None:
    for seed in range(8):
        out = mut_split_switch(_SPLIT_SEED, _rng(seed))
        assert out is not None
        assert out.startswith("if ((m & 0xFF) <= ")
        assert "switch ((m & 0xFF))" not in out
        assert out.count("default: y = 0; break;") == 2


def test_split_switch_refuses_unsorted_case_values() -> None:
    seed = "switch (m) {\ncase 5: y = 5; break;\ncase 1: y = 1; break;\ncase 3: y = 3; break;\n}"
    for rng_seed in range(8):
        assert mut_split_switch(seed, _rng(rng_seed)) is None


def test_split_switch_refuses_to_split_a_fallthrough() -> None:
    seed = "switch (m) {\ncase 1: y += 1;\ncase 3: y += 3;\ncase 5: y += 5; break;\n}"
    for rng_seed in range(8):
        assert mut_split_switch(seed, _rng(rng_seed)) is None


def test_switch_rewrites_refuse_a_condition_with_side_effects() -> None:
    """``switch (x++)`` evaluates once; an if-chain or split would repeat it."""
    for cond in ("x++", "next()", "x = y", "(a, b)"):
        chain = f"switch ({cond}) {{\ncase 1: y = 7; break;\ncase 2: y = 8; break;\n}}"
        split = f"switch ({cond}) {{\ncase 1: y = 1; break;\ncase 3: y = 3; break;\ncase 5: y = 5; break;\n}}"
        for seed in range(8):
            assert mut_switch_to_if_chain(chain, _rng(seed)) is None, cond
            assert mut_split_switch(split, _rng(seed)) is None, cond


def test_memcpy_to_loop_casts_the_whole_pointer_expression() -> None:
    seed = "void f(int *buf, int *src, int i)\n{\n    memcpy(buf + i, src, 4);\n}\n"
    out = mut_memcpy_to_loop(seed, _rng())
    assert out is not None
    assert re.search(r"\(\(char\*\)\(buf \+ i\)\)\[_ci_\d+\] = \(\(char\*\)src\)\[_ci_\d+\];", out)


def test_extract_else_body_negates_the_whole_condition() -> None:
    seed = (
        "int f(int a, int b)\n{\n    if (!a && b) {\n        return 1;\n"
        "    } else {\n        return 2;\n    }\n}\n"
    )
    out = mut_extract_else_body(seed, _rng())
    assert out is not None
    assert "if (!(!a && b)) {" in out


def test_extract_else_body_braces_an_else_if_arm() -> None:
    seed = (
        "int f(int a, int b)\n{\n    if (a) return 0;\n    else if (b) {\n        a = 1;\n"
        "    } else {\n        return 2;\n    }\n    return a;\n}\n"
    )
    out = mut_extract_else_body(seed, _rng())
    assert out is not None
    assert re.search(r"else \{ if \(!\(b\)\) \{\s+return 2;\s+\}\s+a = 1;\s+\}", out)


def test_guard_clause_negates_the_whole_condition() -> None:
    seed = (
        "int f(int a, int b)\n{\n    if (!a && b) {\n        a = 1;\n        return a;\n"
        "    }\n    return 0;\n}\n"
    )
    out = mut_guard_clause(seed, _rng())
    assert out is not None
    assert "if (!(!a && b)) return 0;" in out


def test_reorder_elseif_keeps_the_second_condition_grouped() -> None:
    seed = "if (a) x = 1;\nelse if (b || c) x = 2;\nelse x = 3;"
    out = mut_reorder_elseif(seed, _rng())
    assert out == "if ((b || c) && !(a)) { x = 2; } else if (a) { x = 1; } else x = 3;"


def test_reorder_elseif_braces_an_inner_if() -> None:
    out = mut_reorder_elseif("if (a) x = 1;\nelse if (b) if (d) x = 2;", _rng())
    assert out == "if ((b) && !(a)) { if (d) x = 2; } else if (a) { x = 1; }"


def test_extract_condition_to_var_braces_an_else_if_arm() -> None:
    seed = (
        "int f(int a, int b, int p)\n{\n    int x = 0;\n    if (p) x = 1;\n"
        "    else if (a < b) x = 2;\n    return x;\n}\n"
    )
    out = mut_extract_condition_to_var(seed, _rng())
    assert out is not None
    assert re.search(r"else \{ _cond_\d+ = \(a < b\);\s+if \(_cond_\d+\) x = 2; \}", out)


def test_invert_loop_direction_groups_the_limit() -> None:
    out = mut_invert_loop_direction("for (i = 0; i < n >> 1; i++) { s += i; }", _rng())
    assert out == "for (i = (n >> 1) - 1; i >= 0; i--) { s += i; }"


def test_commute_mul_groups_a_left_division() -> None:
    assert mut_commute_mul_general("y = a / b * c;", _rng()) == "y = c * (a / b);"
