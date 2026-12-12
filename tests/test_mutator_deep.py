"""Additional deep tests for rebrew.matcher.mutator: mutate_code, loop conversions, ALL_MUTATIONS."""

import random

from rebrew.matcher.mutator import (
    ALL_MUTATIONS,
    crossover,
    mut_add_redundant_parens,
    mut_change_array_index_order,
    mut_dowhile_to_while,
    mut_duplicate_loop_body,
    mut_early_return_to_accum,
    mut_goto_to_return,
    mut_introduce_local_alias,
    mut_introduce_temp_for_call,
    mut_merge_declaration_init,
    mut_remove_temp_var,
    mut_reorder_elseif,
    mut_return_to_goto,
    mut_split_and_condition,
    mut_split_declaration_init,
    mut_struct_vs_ptr_access,
    mut_swap_adjacent_declarations,
    mut_swap_if_else,
    mut_unfold_constant_add,
    mut_while_to_dowhile,
    mutate_code,
    quick_validate,
    split_preamble_body,
)

FULL_SOURCE = """\
#include <windows.h>

extern int g_value;

int __cdecl my_func(int a, int b) {
    int result = 0;
    int i;
    int check;
    for (i = 0; i < a; i++) {
        result = result + b;
    }
    if (result == 0) {
        return 0;
    } else {
        g_value = result;
    }
    return result;
}
"""


# -------------------------------------------------------------------------
# mutate_code (top-level API)
# -------------------------------------------------------------------------


class TestMutateCode:
    def test_mutates_corpus(self) -> None:
        result = mutate_code(FULL_SOURCE, random.Random(42))
        assert isinstance(result, str)
        assert result != FULL_SOURCE  # seed 42 must actually mutate this corpus
        assert quick_validate(result)

    def test_with_tracking(self) -> None:
        result = mutate_code(FULL_SOURCE, random.Random(42), track_mutation=True)
        assert isinstance(result, tuple)
        assert len(result) == 2
        src, name = result
        assert isinstance(src, str)
        assert isinstance(name, str)
        assert name.startswith("mut_")
        assert src != FULL_SOURCE
        assert quick_validate(src)

    def test_idempotent_on_trivial(self) -> None:
        # Trivial source: most mutations can't apply
        trivial = "int f() {\n  return 0;\n}"
        result = mutate_code(trivial, random.Random(42))
        assert result == trivial
        assert quick_validate(result)

    def test_no_mutation_tracking(self) -> None:
        trivial = "int f() { return 0; }"
        result = mutate_code(trivial, random.Random(42), track_mutation=True)
        src, name = result
        assert src == trivial
        assert name == "none"

    def test_mutation_weights(self) -> None:
        """A partial weights dict still yields a valid mutation (unlisted weight 1.0).

        Seed 42 with ``mut_swap_if_else`` at 100.0 must draw that mutation:
        a weights-ignoring implementation draws ``mut_split_declaration_init``
        instead and would pass an isinstance/validate-only check, as would
        one that raised on the missing keys only for unlisted names.
        """
        result = mutate_code(
            FULL_SOURCE,
            random.Random(42),
            mutation_weights={"mut_swap_if_else": 100.0},
        )
        assert isinstance(result, str)
        assert quick_validate(result)
        assert result != FULL_SOURCE
        _src, name = mutate_code(
            FULL_SOURCE,
            random.Random(42),
            track_mutation=True,
            mutation_weights={"mut_swap_if_else": 100.0},
        )
        assert name == "mut_swap_if_else", name

    def test_mutation_weights_empty_dict(self) -> None:
        """Empty weights dict should behave like no weights (uniform)."""
        result = mutate_code(FULL_SOURCE, random.Random(42), mutation_weights={})
        assert isinstance(result, str)
        assert result != FULL_SOURCE
        assert quick_validate(result)

    def test_mutation_weights_with_tracking(self) -> None:
        """Only positively weighted mutations are drawn (unlisted default to 1.0)."""
        weights = {m.__name__: 0.0 for m in ALL_MUTATIONS}
        weights["mut_swap_if_else"] = 1.0
        for seed in range(10):
            src, name = mutate_code(
                FULL_SOURCE,
                random.Random(seed),
                track_mutation=True,
                mutation_weights=weights,
            )
            assert name == "mut_swap_if_else", seed
            assert src != FULL_SOURCE
            assert quick_validate(src)

    def test_mutation_weights_all_zero(self) -> None:
        """All-zero weights should fall back to uniform selection, not crash."""
        weights = {m.__name__: 0.0 for m in ALL_MUTATIONS}
        result = mutate_code(FULL_SOURCE, random.Random(42), mutation_weights=weights)
        assert isinstance(result, str)
        assert quick_validate(result)
        assert result != FULL_SOURCE  # uniform fallback still mutates this corpus

    def test_mutation_weights_nonfinite_read_as_zero(self) -> None:
        """NaN/inf weights must not reach ``rng.choices`` (it rejects them).

        A corrupt configured weight previously raised ``ValueError: Total
        of weights must be finite`` out of ``mutate_code`` on every call.
        Non-finite and negative weights read as 0.0 (never drawn).
        """
        weights = {m.__name__: 0.0 for m in ALL_MUTATIONS}
        weights["mut_swap_if_else"] = 1.0
        weights[ALL_MUTATIONS[0].__name__] = float("nan")
        weights[ALL_MUTATIONS[1].__name__] = float("inf")
        weights[ALL_MUTATIONS[2].__name__] = -3.0
        for seed in range(5):
            src, name = mutate_code(
                FULL_SOURCE,
                random.Random(seed),
                track_mutation=True,
                mutation_weights=weights,
            )
            assert name == "mut_swap_if_else", seed
            assert src != FULL_SOURCE
        # A lone non-finite weight still falls back to uniform sampling.
        result = mutate_code(
            FULL_SOURCE,
            random.Random(42),
            mutation_weights={ALL_MUTATIONS[0].__name__: float("nan")},
        )
        assert isinstance(result, str)
        assert result != FULL_SOURCE

    def test_mutation_weights_huge_finite_do_not_overflow(self) -> None:
        """Two 1e308 weights sum to inf, which ``rng.choices`` rejects.

        The cumulative walk is scaled by the max weight first, so finite
        weights near float max stay drawable instead of raising
        ``ValueError: Total of weights must be finite`` on every call.
        A huge int past float range reads as unusable (``math.isfinite``
        raises ``OverflowError`` on it) rather than crashing the call.
        """
        weights = {m.__name__: 0.0 for m in ALL_MUTATIONS}
        weights["mut_swap_if_else"] = 1e308
        weights[ALL_MUTATIONS[0].__name__] = 1e308
        for seed in range(3):
            result = mutate_code(FULL_SOURCE, random.Random(seed), mutation_weights=weights)
            assert isinstance(result, str)
            assert quick_validate(result)
        lone_huge = mutate_code(
            FULL_SOURCE,
            random.Random(42),
            mutation_weights={ALL_MUTATIONS[0].__name__: 10**400},
        )
        assert isinstance(lone_huge, str)
        assert lone_huge != FULL_SOURCE

    def test_mutation_weights_unknown_names(self) -> None:
        """Weights for unknown mutation names should be ignored gracefully."""
        result = mutate_code(
            FULL_SOURCE,
            random.Random(42),
            mutation_weights={"nonexistent_mutation": 100.0},
        )
        assert isinstance(result, str)
        assert quick_validate(result)
        assert result != FULL_SOURCE

    def test_weight_memo_alternating_dicts_and_mutation(self) -> None:
        """Two alternating weights dicts keep separate memo slots (no thrash),
        and an in-place dict mutation recomputes instead of serving stale
        cumulative weights."""
        from rebrew.matcher import mutator

        name0 = ALL_MUTATIONS[0].__name__
        weights_a = {name0: 100.0}
        weights_b = {name0: 1.0}
        mutator._clear_weight_memo()
        with mutator._MUTATIONS_LOCK:
            cum_a = mutator._cum_weights_locked(weights_a, mutator.ALL_MUTATIONS)
            cum_b = mutator._cum_weights_locked(weights_b, mutator.ALL_MUTATIONS)
            # Cumulative walks are scaled by the max weight (see
            # _mutation_weight_list), so compare shares, not raw totals:
            # weights_a gives mutation 0 a 100:1 edge over the unit
            # defaults, weights_b leaves it level with them.
            _n = len(ALL_MUTATIONS)
            assert abs(cum_a[0] / cum_a[-1] - 100.0 / (100.0 + _n - 1)) < 1e-12
            assert cum_b[0] == 1.0
            assert mutator._cum_weights_locked(weights_a, mutator.ALL_MUTATIONS) == cum_a
            assert mutator._cum_weights_locked(weights_b, mutator.ALL_MUTATIONS) == cum_b
            weights_a[name0] = 3.0
            mutated = mutator._cum_weights_locked(weights_a, mutator.ALL_MUTATIONS)
            assert mutated[0] == 1.0
            assert len(mutator._WEIGHT_MEMO) <= mutator._WEIGHT_MEMO_MAX
        mutator._clear_weight_memo()


# -------------------------------------------------------------------------
# ALL_MUTATIONS list
# -------------------------------------------------------------------------


class TestAllMutations:
    def test_list_is_populated(self) -> None:
        # Exact floor + uniqueness: duplicates double a mutation's GA weight;
        # a dropped entry shrank coverage while still passing >30.
        names = [m.__name__ for m in ALL_MUTATIONS]
        assert len(names) == 128
        assert len(set(names)) == len(names), "ALL_MUTATIONS has duplicate entries"
        assert all(n.startswith("mut_") for n in names)

    def test_all_return_str_or_none(self) -> None:
        """Run every mutation against a rich source and check return types.

        When a mutation returns a non-None string it must differ from the
        input — returning the input unchanged is a bug (the mutation should
        return None if it can't apply).
        """
        failures: list[str] = []
        applied: set[str] = set()
        # Non-vacuity: an empty ALL_MUTATIONS, or every mutation returning
        # None (broken dispatch), passed without exercising any rewrite.
        assert ALL_MUTATIONS, "ALL_MUTATIONS is empty"
        for m in ALL_MUTATIONS:
            try:
                result = m(FULL_SOURCE, random.Random(42))
                assert result is None or isinstance(result, str), (
                    f"{m.__name__} returned {type(result)}"
                )
                if result is not None:
                    applied.add(m.__name__)
                    assert result != FULL_SOURCE, (
                        f"{m.__name__} returned the input unchanged (should return None if it can't apply)"
                    )
            except Exception as exc:
                failures.append(f"{m.__name__}: {exc!r}")
        # Exact pin: ``applied >= 1`` passed with 127 of 128 mutations
        # broken. Seed 42 applies 42; each name must differ from input
        # (checked above). Re-pin when FULL_SOURCE or a mutation changes.
        assert applied == {
            "mut_add_auto_inline_pragma",
            "mut_add_cast",
            "mut_add_intrinsic_pragma",
            "mut_add_loop_break",
            "mut_add_optimize_pragma",
            "mut_add_redundant_parens",
            "mut_add_register_keyword",
            "mut_add_volatile_intermediate",
            "mut_change_param_order",
            "mut_change_return_type",
            "mut_commute_add_general",
            "mut_compound_assign_toggle",
            "mut_dummy_stack_vars",
            "mut_extract_condition_to_var",
            "mut_flip_eq_zero",
            "mut_flip_lt_ge",
            "mut_for_to_while",
            "mut_inject_block_register",
            "mut_inject_dummy_array",
            "mut_inject_dummy_registers",
            "mut_inject_dummy_var",
            "mut_insert_noop_block",
            "mut_int_to_pointer_param",
            "mut_introduce_local_alias",
            "mut_invert_if_else",
            "mut_invert_loop_direction",
            "mut_negate_condition",
            "mut_postpre_increment",
            "mut_register_param",
            "mut_reorder_declarations",
            "mut_return_to_goto",
            "mut_retype_local_equiv",
            "mut_sink_common_tail",
            "mut_split_declaration_init",
            "mut_swap_adjacent_declarations",
            "mut_swap_if_else",
            "mut_toggle_calling_convention",
            "mut_toggle_check_stack_pragma",
            "mut_toggle_signedness",
            "mut_toggle_volatile",
            "mut_tweak_integer_literal",
            "mut_widen_local_type",
        }
        assert not failures, "Mutations raised exceptions:\n" + "\n".join(failures)


# -------------------------------------------------------------------------
# Loop conversion mutations (deeper exercising)
# -------------------------------------------------------------------------


class TestWhileDoWhile:
    def test_while_to_dowhile(self) -> None:
        src = "while (i < 10) {\n    x = x + 1;\n}"
        result = mut_while_to_dowhile(src, random.Random(42))
        # The guard keeps zero-iteration semantics around the do-while body.
        assert result == "if (i < 10) {\n    do {\n    x = x + 1;\n} while (i < 10);\n    }"

    def test_dowhile_to_while(self) -> None:
        src = "do {\n    x = x + 1;\n} while (i < 10);"
        result = mut_dowhile_to_while(src, random.Random(42))
        assert result == "while (i < 10) {\n    x = x + 1;\n}"

    def test_no_while(self) -> None:
        assert mut_while_to_dowhile("return 0;", random.Random(42)) is None

    def test_no_dowhile(self) -> None:
        assert mut_dowhile_to_while("return 0;", random.Random(42)) is None


# -------------------------------------------------------------------------
# If/else swap with braces (deeper exercising)
# -------------------------------------------------------------------------


class TestSwapIfElseDeep:
    def test_with_full_source(self) -> None:
        src = "if (x > 0) {\n    a = 1;\n    b = 2;\n} else {\n    a = 3;\n    b = 4;\n}"
        result = mut_swap_if_else(src, random.Random(42))
        assert result is not None, "swap_if_else should succeed on valid if/else"
        # Condition negated, bodies swapped
        assert result == (
            "if (!(x > 0)) {\n    a = 3;\n    b = 4;\n} else {\n    a = 1;\n    b = 2;\n}"
        )

    def test_nested_if(self) -> None:
        src = "if (a) {\n  if (b) {\n    x = 1;\n  }\n} else {\n  x = 2;\n}"
        result = mut_swap_if_else(src, random.Random(42))
        assert result == "if (!(a)) {\n  x = 2;\n} else {\n  if (b) {\n    x = 1;\n  }\n}"


class TestReorderElseIfDeep:
    def test_three_branches(self) -> None:
        src = (
            "if (a == 1) {\n  x = 1;\n} else if (a == 2) {\n  x = 2;\n} "
            "else if (a == 3) {\n  x = 3;\n} else {\n  x = 0;\n}"
        )
        result = mut_reorder_elseif(src, random.Random(42))
        assert result is not None, "reorder_elseif should succeed on 3-branch else-if chain"
        # Every branch survives the reorder and the final else stays last
        for body in ("x = 1;", "x = 2;", "x = 3;"):
            assert result.count(body) == 1, body
        assert result.endswith("} else {\n  x = 0;\n}")
        assert result != src


# -------------------------------------------------------------------------
# Declaration reordering (deeper)
# -------------------------------------------------------------------------


class TestDeclarationMutationsDeep:
    def test_swap_adjacent_no_decls(self) -> None:
        assert mut_swap_adjacent_declarations("return 0;", random.Random(42)) is None

    def test_split_no_init(self) -> None:
        src = "int f() {\n  int x;\n  return x;\n}"
        result = mut_split_declaration_init(src, random.Random(42))
        assert result is None  # no initialized declaration

    def test_merge_separate_decl_and_assign(self) -> None:
        src = "int f() {\n  int x;\n  x = 5;\n  return x;\n}"
        result = mut_merge_declaration_init(src, random.Random(42))
        assert result is not None
        assert "int x = 5;" in result
        # Separate declaration + assignment must collapse to one statement.
        assert "int x;" not in result
        assert result.count("x = 5") == 1


# -------------------------------------------------------------------------
# Alias / goto mutations (deeper)
# -------------------------------------------------------------------------


class TestDeepAlias:
    def test_alias_with_multiple_uses(self) -> None:
        src = "int f(int param1) {\n  int x;\n  x = param1;\n  return x;\n}"
        result = mut_introduce_local_alias(src, random.Random(42))
        assert result == (
            "int f(int param1) {\n  int x;\n"
            "  int _alias_param1 = param1; x = _alias_param1;\n  return x;\n}"
        )

    def test_return_goto_full(self) -> None:
        src = "int f() {\n  if (err) return 0;\n  if (bad) return FALSE;\n  return 1;\n}"
        result = mut_return_to_goto(src, random.Random(42))
        # Only the 0 return is converted; the FALSE return must stay a return.
        assert result == (
            "int f() {\n  if (err) goto ret_false;\n  if (bad) return FALSE;\n"
            "  return 1;\nret_false:\n    return 0;\n}"
        )

    def test_goto_to_return_present(self) -> None:
        src = "int f() {\n  goto ret_false;\nret_false:\n  return FALSE;\n}"
        result = mut_goto_to_return(src, random.Random(42))
        assert result == "int f() {\n  return 0;\n  return FALSE;\n}"


# -------------------------------------------------------------------------
# Temp var mutations (deeper)
# -------------------------------------------------------------------------


class TestTempVarDeep:
    def test_introduce_with_call(self) -> None:
        src = "int f() {\n  result = FuncA(a, b);\n  return result;\n}"
        result = mut_introduce_temp_for_call(src, random.Random(42))
        assert result == (
            "int f() {\n    BOOL tmp;\n  tmp = FuncA(a, b);\n    result = tmp;\n  return result;\n}"
        )

    def test_remove_temp_present(self) -> None:
        src = "int f() {\n  tmp = GetValue();\n  var = tmp;\n}"
        result = mut_remove_temp_var(src, random.Random(42))
        assert result == "int f() {\n  var = GetValue();\n}"


# -------------------------------------------------------------------------
# Array / struct mutations (deeper)
# -------------------------------------------------------------------------


class TestArrayStructDeep:
    def test_multiple_array_accesses(self) -> None:
        src = "x = arr[i];\ny = arr[j];"
        result = mut_change_array_index_order(src, random.Random(42))
        assert result is not None
        # Exactly one subscript (seed 42: the first) is rewritten.
        assert "i[arr]" in result, result
        assert "arr[j];" in result, result
        assert result != src

    def test_ptr_access(self) -> None:
        src = "x = obj->field1;\ny = obj->field2;"
        result = mut_struct_vs_ptr_access(src, random.Random(42))
        assert result is not None
        # Seed 42 rewrites the first access; the second keeps -> form.
        assert "(*obj).field1" in result, result
        assert "obj->field2" in result, result
        assert result != src


# -------------------------------------------------------------------------
# Crossover section, deeper cases
# -------------------------------------------------------------------------


class TestCrossoverDeep:
    def test_different_lengths_keep_one_return(self) -> None:
        """Cuts align the parents: a line-count change never drops or
        repeats the ``return``."""
        p1 = "int f(int a)\n{\n  int x;\n  int y;\n  x = a;\n  y = x + 1;\n  return y;\n}"
        p2 = "int f(int a)\n{\n  int x;\n  x = a;\n  return x;\n}"
        children = {crossover(p1, p2, random.Random(seed)) for seed in range(30)}
        assert all(child.count("return") == 1 for child in children)
        # Not vacuous: a splice distinct from both parents occurs.
        assert any(child.strip() not in (p1, p2) for child in children)

    def test_identical_parents_return_parent(self) -> None:
        p = "int f(int a)\n{\n  a = 1;\n  return a;\n}"
        assert crossover(p, p, random.Random(0)) == p


# -------------------------------------------------------------------------
# Split preamble body (edge cases)
# -------------------------------------------------------------------------


class TestSplitPreambleBodyDeep:
    def test_multiple_functions(self) -> None:
        src = "#include <stdio.h>\nvoid f() {\n  return;\n}\nint g() {\n  return 0;\n}"
        pre, body = split_preamble_body(src)
        assert "#include" in pre
        assert "f()" in body

    def test_no_function(self) -> None:
        src = "#include <stdio.h>\n#define X 1\n"
        pre, body = split_preamble_body(src)
        assert "#include" in pre
        assert body == ""


# -------------------------------------------------------------------------
# Quick validate (edge cases)
# -------------------------------------------------------------------------


class TestQuickValidateDeep:
    def test_nested_balanced(self) -> None:
        assert quick_validate("int foo(void) { { { } } }") is True

    def test_mixed_balanced(self) -> None:
        assert quick_validate("int foo(void) { if (a) { while (b) { } } }") is True

    def test_empty(self) -> None:
        assert quick_validate("") is False

    def test_no_function(self) -> None:
        assert quick_validate("{ }") is False

    def test_duplicate_label(self) -> None:
        src = "int foo(void) {\n  ret_false:\n    return 0;\n  ret_false:\n    return 1;\n}"
        assert quick_validate(src) is False

    def test_single_label_ok(self) -> None:
        src = "int foo(void) {\n  ret_false:\n    return 0;\n}"
        assert quick_validate(src) is True

    def test_double_type_keyword(self) -> None:
        src = "int foo(void) {\n    int int x;\n}"
        assert quick_validate(src) is False

    def test_valid_unsigned_int(self) -> None:
        src = "int foo(void) {\n    unsigned int x;\n}"
        assert quick_validate(src) is True


# -------------------------------------------------------------------------
# While/do-while with nested parens (regression)
# -------------------------------------------------------------------------


class TestWhileNestedParens:
    def test_while_with_func_call_in_condition(self) -> None:
        src = "while (check(a, b)) {\n    x = x + 1;\n}"
        result = mut_while_to_dowhile(src, random.Random(42))
        assert (
            result == "if (check(a, b)) {\n    do {\n    x = x + 1;\n} while (check(a, b));\n    }"
        )

    def test_duplicate_body_with_func_call_condition(self) -> None:
        src = "while (check(a)) {\n    x = x + 1;\n}"
        result = mut_duplicate_loop_body(src, random.Random(42))
        assert result == "while (check(a)) {\n    x = x + 1;\n    x = x + 1;\n}"
        assert result.count("x + 1") == 2


# -------------------------------------------------------------------------
# mut_add_redundant_parens — C keywords excluded (regression)
# -------------------------------------------------------------------------


class TestRedundantParensKeywords:
    def test_does_not_wrap_keyword(self) -> None:
        """Ensure C keywords like 'if', 'return', 'while' are never wrapped."""
        src = "if (x) return 0;"
        applied = 0
        for seed in range(50):
            result = mut_add_redundant_parens(src, random.Random(seed))
            if result is not None:
                applied += 1
                assert "(if)" not in result
                assert "(return)" not in result
                # src already has (x); only the double wrap proves a paren
                # was added.
                assert "((x))" in result, result
        assert applied >= 1, "redundant-parens must apply at least once over 50 seeds"

    def test_wraps_identifier(self) -> None:
        src = "x = myvar + 1;"
        result = mut_add_redundant_parens(src, random.Random(42))
        assert result is not None
        # Seed 42 wraps the LHS identifier x, not myvar.
        assert result == "(x) = myvar + 1;", result
        assert result != src


# -------------------------------------------------------------------------
# mut_split_and_condition — balanced braces (regression)
# -------------------------------------------------------------------------


class TestSplitCmpChainBalanced:
    def test_two_conditions_balanced(self) -> None:
        src = "if (a && b) {\n  x = 1;\n}"
        result = mut_split_and_condition(src, random.Random(42))
        # Brace balance alone passes without a split (src is balanced).
        assert result == "if (a) {\n        if (b) {\n  x = 1;\n}\n    }"

    def test_three_conditions_balanced(self) -> None:
        src = "if (a && b && c) {\n  x = 1;\n}"
        result = mut_split_and_condition(src, random.Random(42))
        assert result == "if (a && b) {\n        if (c) {\n  x = 1;\n}\n    }"


# -------------------------------------------------------------------------
# mut_unfold_constant_add — capped at 16 to prevent exponential code bloat
# -------------------------------------------------------------------------


class TestUnfoldConstantAddCap:
    def test_large_constant_returns_none(self) -> None:
        src = "x = x + 256;"
        result = mut_unfold_constant_add(src, random.Random(42))
        assert result is None, "Should refuse to unroll constants > 16"

    def test_small_constant_unfolds(self) -> None:
        src = "x = x + 3;"
        result = mut_unfold_constant_add(src, random.Random(42))
        assert result is not None
        assert result.count("x = x + 1") == 3


# -------------------------------------------------------------------------
# mut_early_return_to_accum with nested function calls (regression)
# -------------------------------------------------------------------------


class TestEarlyReturnNestedCalls:
    def test_nested_func_call(self) -> None:
        src = "int f() {\n  int ret = 1;\n  if (!validate(get_val(x))) return 0;\n  return ret;\n}"
        result = mut_early_return_to_accum(src, random.Random(42))
        assert result is not None
        assert "ret &= validate(get_val(x));" in result
        assert "return 0;" not in result


#: Valid-C corpus for the whole-operator validity property; small so the
#: sweep stays well under a second.
_VALID_C_CORPUS = [
    "int f(int x) { return x + 1; }\n",
    "int f(int a, int b) {\n    if (a > b) {\n        return a;\n    } else {\n        return b;\n    }\n}\n",
    "void f(int n) {\n    int i;\n    for (i = 0; i < n; i++) {\n        g(i);\n    }\n}\n",
    "int f(int c) {\n    int r = 0;\n    switch (c) {\n    case 1:\n        r = 1;\n        break;\n    default:\n        r = 2;\n    }\n    return r;\n}\n",
    "int f(char *p) {\n    int n = 0;\n    while (*p) {\n        n++;\n        p++;\n    }\n    return n;\n}\n",
    "struct S { int a; int b; };\nint f(struct S *s) { return s->a + s->b; }\n",
    "int g[16];\nint f(int i) { return g[i] + g[i + 1]; }\n",
    "int f(int a) {\n    int t;\n    t = a * 2;\n    return t;\n}\n",
    "void f(void) {\n    if (cond) {\n        a = 1;\n    } else {\n        b = 2;\n    }\n}\n",
    "int f(int x) {\n    return x ? 1 : 0;\n}\n",
    # Lever shapes: equal-arm ternary, negated comparison, pointer walk into a
    # local copy, byte local with a dead parameter, and a plain call.
    "int f(char *p, char *c, void *arg, int x) {\n"
    "    unsigned char b = p[6];\n"
    "    char *cur = c + 0x14;\n"
    "    cur = cur + 0x14;\n"
    "    c = p + (*p == 0x16 ? 0x15 : 0x15);\n"
    "    if (-(x != 0xe)) { x = b; }\n"
    "    x = gm_QueryEntitySum(1, x);\n"
    "    return (int)cur + x;\n"
    "}\n",
]


class TestAllMutationsProduceValidC:
    """Every operator on a valid-C corpus must return None or code that passes
    ``quick_validate``.

    A mutator emitting broken C wastes GA generations on compile failures.
    This caught ``mut_toggle_calling_convention`` splicing over the whole
    function definition (body deleted) and ``mut_add_redundant_parens``
    parenthesizing the declared function name, which the validator's
    function-start gate rejects.
    """

    def test_every_mutation_validates(self) -> None:
        from rebrew.matcher.mutator import quick_validate

        bad: list[str] = []
        applied = 0
        for src in _VALID_C_CORPUS:
            for m in ALL_MUTATIONS:
                for seed in (1, 42):
                    out = m(src, random.Random(seed))
                    if out is None or out == src:
                        continue
                    applied += 1
                    if not quick_validate(out):
                        bad.append(f"{m.__name__} seed={seed} on {src[:20]!r} -> {out[:70]!r}")
        assert applied >= 1, "no mutation applied to the corpus; validation loop was vacuous"
        assert not bad, "mutations produced invalid C:\n" + "\n".join(bad)
