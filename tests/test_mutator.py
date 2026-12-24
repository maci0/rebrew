"""Tests for rebrew.matcher.mutator — mutation strategies for GA matching."""

import random

import pytest

from rebrew.matcher.mutator import (
    MutationLog,
    compute_population_diversity,
    crossover,
    mut_accum_to_early_return,
    mut_add_auto_inline_pragma,
    mut_add_cast,
    mut_add_intrinsic_pragma,
    mut_add_optimize_pragma,
    mut_add_redundant_parens,
    mut_add_register_keyword,
    mut_add_volatile_intermediate,
    mut_array_to_ptr_arith,
    mut_bitand_to_if_false,
    mut_cast_to_bitmask,
    mut_change_array_index_order,
    mut_change_return_type,
    mut_combine_ptr_arith,
    mut_commute_add_general,
    mut_commute_mul_general,
    mut_comparison_boundary,
    mut_compound_assign_toggle,
    mut_decouple_index_math,
    mut_demorgan,
    mut_duplicate_loop_body,
    mut_early_return_to_accum,
    mut_extract_complex_args,
    mut_extract_condition_to_var,
    mut_extract_else_body,
    mut_flip_eq_zero,
    mut_flip_lt_ge,
    mut_fold_constant_add,
    mut_for_to_while,
    mut_goto_to_return,
    mut_guard_clause,
    mut_hoist_repeated_deref,
    mut_hoist_return,
    mut_if_chain_to_switch,
    mut_if_false_to_bitand,
    mut_if_to_ternary,
    mut_inject_dummy_array,
    mut_inject_dummy_var,
    mut_insert_noop_block,
    mut_int_to_pointer_param,
    mut_introduce_local_alias,
    mut_introduce_temp_for_call,
    mut_invert_if_else,
    mut_invert_loop_direction,
    mut_loop_condition_extraction,
    mut_materialize_constant,
    mut_merge_declaration_init,
    mut_merge_nested_ifs,
    mut_move_switch_default,
    mut_negate_condition,
    mut_pointer_to_int_param,
    mut_postpre_increment,
    mut_preinit_byte_load,
    mut_ptr_arith_to_array,
    mut_reassociate_add,
    mut_remove_auto_inline_pragma,
    mut_remove_cast,
    mut_remove_intrinsic_pragma,
    mut_remove_optimize_pragma,
    mut_remove_register_keyword,
    mut_remove_temp_var,
    mut_reorder_declarations,
    mut_reorder_elseif,
    mut_reorder_register_vars,
    mut_reorder_switch_cases,
    mut_return_to_goto,
    mut_scope_variable,
    mut_sink_return,
    mut_split_and_condition,
    mut_split_declaration_init,
    mut_split_or_condition,
    mut_split_ptr_arith,
    mut_split_switch,
    mut_struct_vs_ptr_access,
    mut_swap_adjacent_declarations,
    mut_swap_adjacent_stmts,
    mut_swap_and_operands,
    mut_swap_eq_operands,
    mut_swap_if_else,
    mut_swap_ne_operands,
    mut_swap_or_operands,
    mut_swap_register_keywords,
    mut_switch_add_explicit_default,
    mut_switch_break_to_return,
    mut_switch_to_if_chain,
    mut_ternary_to_if,
    mut_toggle_bool_not,
    mut_toggle_calling_convention,
    mut_toggle_char_signedness,
    mut_toggle_check_stack_pragma,
    mut_toggle_signedness,
    mut_toggle_volatile,
    mut_unfold_constant_add,
    mut_volatile_access,
    mut_while_to_for,
    mut_while_to_goto_loop,
    mut_wrap_in_else,
    mut_xor_zero_toggle,
    mutate_chain,
    mutate_code,
    quick_validate,
    split_preamble_body,
)

_RNG_SEED = 42


def _rng() -> random.Random:
    """Return a fresh RNG with a fixed seed for deterministic, order-independent tests."""
    return random.Random(_RNG_SEED)


def test_documented_mutation_selection() -> None:
    from random import Random

    import rebrew.matcher as matcher
    from rebrew.matcher import mutate_code

    # ``from rebrew.matcher import mutate_code`` (GA_MUTATIONS quickstart) must
    # stay in __all__ for star-imports and API listings.
    assert "mutate_code" in matcher.__all__
    assert "ALL_MUTATIONS" in matcher.__all__

    source = "int choose(int x) { if (x) return 1; else return 2; }"
    rng = Random(0)
    weights = {"mut_swap_if_else": 3.0, "mut_for_to_while": 2.0}
    mutated, name = mutate_code(source, rng, track_mutation=True, mutation_weights=weights)

    assert isinstance(mutated, str)
    assert isinstance(name, str)
    assert quick_validate(mutated)
    assert mutated != source
    assert name.startswith("mut_")


class TestPragmaMutations:
    """#pragma optimize / intrinsic / check_stack — codegen levers that
    compiler flags cannot reach (researched MSVC6 pragma set)."""

    SRC = "int f(void){\n    int x = 1;\n    return x;\n}\n"

    def test_add_optimize_wraps_function(self) -> None:
        out = mut_add_optimize_pragma(self.SRC, _rng())
        assert out is not None
        lines = out.splitlines()
        assert lines[0].startswith('#pragma optimize("')
        assert lines[-1] == '#pragma optimize("", on)'  # reset to /O baseline
        assert "int f(void)" in out
        assert quick_validate(out)

    def test_add_optimize_letters_and_modes(self) -> None:
        """'' / 'y' / 'g' turn OFF; 's' / 't' / 'a' turn ON.

        Collect across seeds: a per-seed or-chain passes if the mutator
        always emits one alternative (e.g. always ``"", off``), leaving
        the other letters/modes unproven. Pin the reachable set exactly.
        """
        allowed = {
            '#pragma optimize("", off)',
            '#pragma optimize("y", off)',
            '#pragma optimize("g", off)',
            '#pragma optimize("s", on)',
            '#pragma optimize("t", on)',
            '#pragma optimize("a", on)',
        }
        seen: set[str] = set()
        for seed in range(50):
            out = mut_add_optimize_pragma(self.SRC, random.Random(seed))
            assert out is not None
            seen.add(out.splitlines()[0])
        assert seen == allowed, f"missing={allowed - seen} extra={seen - allowed}"

    def test_add_optimize_reaches_the_aliasing_letter(self) -> None:
        """``"a"`` (assume no aliasing) is the only lever for a transposed
        field read/write pair, so it must be in the sampled set — and a
        wrapper already using it must be recognized and strippable."""
        seen: set[str] = set()
        for seed in range(200):
            out = mut_add_optimize_pragma(self.SRC, random.Random(seed))
            assert out is not None
            seen.add(out.splitlines()[0])
        assert any(o.startswith('#pragma optimize("a", on)') for o in seen), sorted(seen)

        wrapped = f'#pragma optimize("a", on)\n{self.SRC}\n#pragma optimize("", on)\n'
        assert mut_add_optimize_pragma(wrapped, _rng()) is None
        stripped = mut_remove_optimize_pragma(wrapped, _rng())
        assert stripped is not None and "pragma" not in stripped

    def test_add_optimize_noop_when_present(self) -> None:
        wrapped = f'#pragma optimize("", off)\n{self.SRC}\n#pragma optimize("", on)\n'
        assert mut_add_optimize_pragma(wrapped, _rng()) is None

    def test_remove_optimize_roundtrip(self) -> None:
        added = mut_add_optimize_pragma(self.SRC, _rng())
        assert added is not None
        removed = mut_remove_optimize_pragma(added, _rng())
        assert removed is not None
        # pragma lines gone; the function body is intact (blank lines may remain)
        assert "pragma" not in removed
        assert "int f(void)" in removed
        assert mut_remove_optimize_pragma(self.SRC, _rng()) is None  # no-op when absent

    def test_add_intrinsic_roundtrip(self) -> None:
        added = mut_add_intrinsic_pragma(self.SRC, _rng())
        assert added is not None
        assert added.startswith("#pragma intrinsic(")
        assert "memcpy" in added and "memset" in added
        assert mut_add_intrinsic_pragma(added, _rng()) is None  # no-op when present
        removed = mut_remove_intrinsic_pragma(added, _rng())
        assert removed is not None and "pragma" not in removed
        assert mut_remove_intrinsic_pragma(self.SRC, _rng()) is None

    def test_toggle_check_stack(self) -> None:
        added = mut_toggle_check_stack_pragma(self.SRC, _rng())
        assert added == "#pragma check_stack(off)\n" + self.SRC + "\n"
        removed = mut_toggle_check_stack_pragma(added, _rng())
        assert removed == "\n" + self.SRC + "\n"

    def test_add_auto_inline_wraps_function(self) -> None:
        out = mut_add_auto_inline_pragma(self.SRC, _rng())
        assert out is not None
        lines = out.splitlines()
        assert lines[0] == "#pragma auto_inline(off)"
        assert lines[-1] == "#pragma auto_inline(on)"
        assert "int f(void)" in out
        assert quick_validate(out)

    def test_remove_auto_inline_roundtrip(self) -> None:
        added = mut_add_auto_inline_pragma(self.SRC, _rng())
        assert added is not None
        assert mut_add_auto_inline_pragma(added, _rng()) is None  # no-op when present
        removed = mut_remove_auto_inline_pragma(added, _rng())
        assert removed is not None
        assert "pragma" not in removed
        assert "int f(void)" in removed
        assert mut_remove_auto_inline_pragma(self.SRC, _rng()) is None  # no-op when absent

    def test_pragma_ops_recognize_crlf_wrappers(self) -> None:
        """MULTILINE ``$`` sits before ``\\n`` but after ``\\r``; without ``\\r?``
        every add/remove pragma op missed an existing CRLF wrapper."""
        body = "int f(void){\r\n    return 0;\r\n}\r\n"
        optimize = f'#pragma optimize("", off)\r\n{body}#pragma optimize("", on)\r\n'
        assert mut_add_optimize_pragma(optimize, _rng()) is None
        stripped = mut_remove_optimize_pragma(optimize, _rng())
        assert stripped is not None and "pragma" not in stripped

        intrinsic = f"#pragma intrinsic(memcpy)\r\n{body}"
        assert mut_add_intrinsic_pragma(intrinsic, _rng()) is None
        assert mut_remove_intrinsic_pragma(intrinsic, _rng()) is not None

        check = f"#pragma check_stack(off)\r\n{body}"
        toggled = mut_toggle_check_stack_pragma(check, _rng())
        assert toggled is not None and "pragma" not in toggled

        auto = f"#pragma auto_inline(off)\r\n{body}#pragma auto_inline(on)\r\n"
        assert mut_add_auto_inline_pragma(auto, _rng()) is None
        assert mut_remove_auto_inline_pragma(auto, _rng()) is not None

    def test_auto_inline_stays_with_body_across_split(self) -> None:
        src = (
            f"#include <windows.h>\n#pragma auto_inline(off)\n{self.SRC}\n#pragma auto_inline(on)\n"
        )
        p, b = split_preamble_body(src)
        assert "#include" in p
        assert "#pragma auto_inline" in b

    def test_pragma_stays_with_body_across_split(self) -> None:
        """Function-level pragmas must survive the preamble/body split in the
        BODY (so mutations can see and remove them), not the preamble."""
        src = f'#include <windows.h>\n#pragma optimize("", off)\n{self.SRC}\n#pragma optimize("", on)\n'
        p, b = split_preamble_body(src)
        assert "#include" in p
        assert "#pragma optimize" in b

    def test_mutate_code_places_pragma_between_preamble_and_function(self) -> None:
        src = "#include <windows.h>\n" + self.SRC
        for seed in range(400):
            out, name = mutate_code(src, random.Random(seed), track_mutation=True)
            if "pragma" in out:
                p, b = split_preamble_body(out)
                assert "#include" in p, name
                assert "pragma" in b, name
                assert quick_validate(out), name
                return
        pytest.fail("pragma mutation never selected in 400 runs")


class TestMutationLog:
    """Revertible-effect tracking for mutations (paper §3.1).

    Every applied mutation records its inverse (the pre-mutation source);
    inverses compose LIFO, so undo_all restores the original source
    byte-identically, and each inverse fires at most once.
    """

    def test_round_trip_restores_original(self) -> None:
        """mutate -> undo_all must restore the source byte-identically."""
        for seed in range(5):
            rng = random.Random(seed)
            mutated, log = mutate_chain(SAMPLE_SOURCE, rng, max_steps=5)
            assert log.depth > 0
            assert mutated != SAMPLE_SOURCE
            restored = log.undo_all()
            assert restored == SAMPLE_SOURCE  # str equality == byte-identical

    def test_lifo_undo_steps(self) -> None:
        """undo() reverts one step at a time, back to the original."""
        rng = random.Random(7)
        log = MutationLog()
        current = SAMPLE_SOURCE
        states = [current]
        for _ in range(3):
            current, _name = log.apply(current, rng)
            assert current != states[-1]
            states.append(current)
        assert log.depth == 3
        assert log.undo() == states[2]
        assert log.undo() == states[1]
        assert log.undo() == states[0]
        assert log.undo() is None  # nothing left to fire

    def test_undo_fires_at_most_once(self) -> None:
        """An inverse is consumed by undo — a second undo_all is a no-op."""
        rng = random.Random(3)
        _mutated, log = mutate_chain(SAMPLE_SOURCE, rng, max_steps=4)
        assert log.undo_all() == SAMPLE_SOURCE
        assert log.undo_all() is None  # stack already empty
        assert log.undo() is None

    def test_apply_after_undo_continues_from_restored(self) -> None:
        """Undoing mid-chain then applying again works from the restored state
        (a no-op apply records no inverse, so undo reverts the last recorded
        one regardless)."""
        rng = random.Random(11)
        log = MutationLog()
        current = SAMPLE_SOURCE
        current, _ = log.apply(current, rng)
        current, _ = log.apply(current, rng)
        restored = log.undo()
        assert restored is not None
        # From the restored state, the log still reverts LIFO to the original.
        _again, _name = log.apply(restored, rng)
        assert log.undo_all() == SAMPLE_SOURCE

    def test_guard_stops_at_step_boundary(self) -> None:
        """A guard that trips stops the chain; accumulated inverses remain."""
        calls = {"n": 0}

        def guard(_current: str) -> bool:
            calls["n"] += 1
            return calls["n"] <= 2

        rng = random.Random(5)
        mutated, log = mutate_chain(SAMPLE_SOURCE, rng, max_steps=10, guard=guard)
        assert calls["n"] == 3  # checked before step 3, trips there
        assert log.depth == 2
        assert mutated != SAMPLE_SOURCE
        assert log.undo_all() == SAMPLE_SOURCE

    def test_noop_mutation_records_no_inverse(self) -> None:
        """A mutation that leaves the source unchanged adds nothing to the log."""
        log = MutationLog()
        # No preamble/body: nothing matches, so it returns unchanged after
        # MUTATION_ATTEMPTS.
        log.apply("", random.Random(1))
        assert log.depth == 0
        assert log.undo() is None

    def test_chain_zero_steps_noop(self) -> None:
        """max_steps caps the chain: zero steps apply no mutation."""
        rng = random.Random(9)
        mutated, log = mutate_chain(SAMPLE_SOURCE, rng, max_steps=0)
        assert mutated == SAMPLE_SOURCE
        assert log.depth == 0
        assert log.undo_all() is None


SAMPLE_SOURCE = """\
#include <windows.h>

extern int g_value;

int __cdecl my_func(int a, int b) {
    int result = 0;
    int i;
    for (i = 0; i < a; i++) {
        result = result + b;
    }
    if (result == 0) {
        return 0;
    }
    return result;
}
"""


# -------------------------------------------------------------------------
# Utility functions
# -------------------------------------------------------------------------


class TestTargetRangeBodyCoordinates:
    """The GA's target range is full-source offsets, but mutations query the
    preamble-stripped body — mutate_code converts once at the boundary."""

    def test_full_source_range_scopes_body_query(self) -> None:
        import random

        from rebrew.matcher.mutations.runtime import set_target_range
        from rebrew.matcher.mutator import mutate_code

        src = (
            "#include <windows.h>\n"
            "\n"
            "int target_fn(int a) {\n"
            "    int result = 0;\n"
            "    int i;\n"
            "    for (i = 0; i < a; i++) {\n"
            "        result = result + a;\n"
            "    }\n"
            "    return result;\n"
            "}\n"
        )
        fn_start = src.index("int target_fn")
        fn_end = len(src)
        set_target_range(fn_start, fn_end)
        try:
            from rebrew.matcher.mutator import split_preamble_body

            preamble, body = split_preamble_body(src)
            body_offset = len(preamble) + 1 if preamble else 0
            expected = (
                max(0, fn_start - body_offset),
                max(0, fn_end - body_offset),
            )
            seen: list[tuple[int | None, int | None]] = []
            import importlib

            from rebrew.matcher.mutations import runtime as runtime_mod

            orig_cursor = runtime_mod.query_cursor

            def _spying_cursor(query: object) -> object:
                seen.append(getattr(runtime_mod._target_range, "range", None))
                return orig_cursor(query)  # type: ignore[arg-type]

            # Each operator module binds query_cursor at import, so patch every one.
            patched: list[tuple[object, object]] = []
            for name in ("basic", "structural", "logical", "codegen", "pragmas"):
                mod = importlib.import_module(f"rebrew.matcher.mutations.{name}")
                if hasattr(mod, "query_cursor"):
                    patched.append((mod, mod.query_cursor))
                    mod.query_cursor = _spying_cursor  # type: ignore[attr-defined]
            try:
                for seed in range(30):
                    mutate_code(src, random.Random(seed))
                    if seen:
                        break
            finally:
                for mod, original in patched:
                    mod.query_cursor = original  # type: ignore[attr-defined]
            assert seen, "no mutation query ran"
            assert seen[0] == expected
        finally:
            set_target_range(None, None)
        assert getattr(runtime_mod._target_range, "range", None) is None

    def test_leading_prototype_keeps_range_covering_function(self) -> None:
        """A prototype before the includes shifts the body offset. The converted
        range must still cover the definition."""
        import random

        from rebrew.matcher.mutations.runtime import set_target_range
        from rebrew.matcher.mutator import mutate_code, split_preamble_body

        src = (
            "int target_fn(int a);\n"
            "#include <windows.h>\n"
            "\n"
            "int target_fn(int a) {\n"
            "    int result = 0;\n"
            "    int i;\n"
            "    for (i = 0; i < a; i++) {\n"
            "        result = result + a;\n"
            "    }\n"
            "    return result;\n"
            "}\n"
        )
        preamble, body = split_preamble_body(src)
        assert "int target_fn(int a);" in preamble
        body_offset = len(preamble) + 1
        fn_start = src.index("int target_fn(int a) {")
        set_target_range(fn_start, len(src))
        try:
            converted = (fn_start - body_offset, len(src) - body_offset)
            assert 0 <= converted[0] < len(body)
            # Body coordinates index the body text; the converted end lands
            # inside it (modulo the split's trailing-newline rounding).
            assert converted[1] - len(body) <= 1
            for seed in range(30):
                out = mutate_code(src, random.Random(seed))
                assert out.startswith(preamble)
        finally:
            set_target_range(None, None)


class TestSplitPreambleBody:
    def test_splits_correctly(self) -> None:
        pre, body = split_preamble_body(SAMPLE_SOURCE)
        assert "#include" in pre
        assert "extern" in pre
        assert "my_func" in body

    def test_empty_source(self) -> None:
        pre, body = split_preamble_body("")
        assert pre == ""
        assert body == ""

    def test_prototype_stays_in_preamble(self) -> None:
        """A ;-terminated prototype is a declaration, not the body start:
        includes below it must stay in the preamble."""
        src = "int f(int x);\n#include <a.h>\ntypedef int T;\nint f(int x) { return x; }\n"
        pre, body = split_preamble_body(src)
        assert "int f(int x);" in pre
        assert "#include <a.h>" in pre
        assert "typedef int T;" in pre
        assert "int f(int x) { return x; }" in body

    def test_prototype_only_never_starts_body(self) -> None:
        pre, body = split_preamble_body("int f(int x);\n")
        assert "int f(int x);" in pre
        assert body == ""

    def test_one_line_definition_still_starts_body(self) -> None:
        """A one-line definition carries a ; too — the brace marks it."""
        pre, body = split_preamble_body("int f(int x) { return x; }\n")
        assert pre == ""
        assert "int f(int x)" in body

    def test_unicode_line_separators_in_literal_not_split(self) -> None:
        # VT/FF/NEL/LS/PS are legal in C string literals; str.splitlines breaks
        # there and the "\n" rejoin in mutate/crossover corrupts them.
        for sep in ("\x0b", "\x0c", "\x85", "\u2028", "\u2029"):
            src = f'char *s = "a{sep}b";\nint f(void) {{ return 1; }}\n'
            pre, body = split_preamble_body(src)
            assert f'"a{sep}b"' in pre
            assert "\n".join(x for x in (pre, body) if x) == src.rstrip("\n")


class TestVolatileAccess:
    """Per-access ``volatile`` on a pointer cast (MSVC6 keys the memory-operand
    fold and store ordering off the qualifier on the access, not the
    declaration)."""

    def test_adds_volatile_to_a_store_cast(self) -> None:
        src = "int f(char *p) {\n    *(int*)p = 1;\n    return 0;\n}\n"
        out = mut_volatile_access(src, _rng())
        assert out is not None
        assert "*(volatile int*)p" in out
        assert quick_validate(out)

    def test_removes_volatile_from_a_load_cast(self) -> None:
        src = "int f(char *p) {\n    return *(volatile int*)p;\n}\n"
        out = mut_volatile_access(src, _rng())
        assert out is not None
        assert "volatile" not in out
        assert quick_validate(out)

    def test_requalifies_an_offset_cast(self) -> None:
        src = "int f(char *p, int x) {\n    return *(char*)(p + x);\n}\n"
        out = mut_volatile_access(src, _rng())
        assert out is not None
        assert "*(volatile char*)(p + x)" in out

    def test_noop_without_a_pointer_cast(self) -> None:
        src = "int f(char *p) {\n    *p = 1;\n    return 0;\n}\n"
        assert mut_volatile_access(src, _rng()) is None


class TestMaterializeConstant:
    """A named local holding a literal materializes it into a register, which
    a bare immediate folds away."""

    def test_hoists_a_literal_before_the_statement(self) -> None:
        src = "int f(int x) {\n    return x + 0x1000;\n}\n"
        out = mut_materialize_constant(src, _rng())
        assert out is not None
        assert " _mk_" in out
        # C89: the declaration precedes the use.
        assert out.index("_mk_") < out.index("return x")
        assert "= 0x1000;" in out  # radix preserved
        assert quick_validate(out)

    def test_width_follows_the_literal(self) -> None:
        # Anchored declaration line: substring "int _mk_" also matches
        # "unsigned int _mk_", hiding width regressions. The _mk_ suffix is
        # rng-drawn; pin type, literal, and use together.
        import re

        small = mut_materialize_constant("int f(int x) {\n    return x & 0xff;\n}\n", _rng())
        assert small is not None
        assert re.search(r"(?m)^    unsigned char _mk_\d+ = 0xff;\n    return x & _mk_\d+;$", small)
        mid = mut_materialize_constant("int f(int x) {\n    return x & 0xffff;\n}\n", _rng())
        assert mid is not None
        assert re.search(
            r"(?m)^    unsigned short _mk_\d+ = 0xffff;\n    return x & _mk_\d+;$", mid
        )
        negative = mut_materialize_constant(
            "int f(int x) {\n    x = -2;\n    return x;\n}\n", _rng()
        )
        assert negative is not None
        assert "signed char _mk_" in negative and "unsigned" not in negative

        wide = mut_materialize_constant("int f(int x) {\n    return x & 0x10000;\n}\n", _rng())
        assert wide is not None
        assert re.search(r"(?m)^    int _mk_\d+ = 0x10000;\n    return x & _mk_\d+;$", wide)

    def test_skips_case_labels(self) -> None:
        src = "int f(int x) {\n    switch (x) { case 0x10: return 2; }\n    return 0;\n}\n"
        assert mut_materialize_constant(src, _rng()) is None

    def test_skips_static_initializers(self) -> None:
        src = "int f(void) {\n    static int s = 0x1000;\n    return s;\n}\n"
        assert mut_materialize_constant(src, _rng()) is None

    def test_skips_array_bounds(self) -> None:
        src = "int f(void) {\n    char buf[0x20];\n    return buf[0];\n}\n"
        assert mut_materialize_constant(src, _rng()) is None

    def test_noop_without_an_eligible_literal(self) -> None:
        assert mut_materialize_constant("int f(int x) {\n    return x;\n}\n", _rng()) is None


class TestQuickValidate:
    def test_balanced(self) -> None:
        assert quick_validate("int f() { return 0; }") is True

    def test_unbalanced_brace(self) -> None:
        assert quick_validate("int f() { return 0; ") is False

    def test_unbalanced_paren(self) -> None:
        assert quick_validate("int f( { return 0; }") is False

    def test_switch_case_not_duplicate_label(self) -> None:
        """switch/case labels should not be treated as goto labels."""
        code = """\
int f(int x) {
    switch (x) {
        case 0: return 1;
        case 1: return 2;
        default: return 0;
    }
}
"""
        assert quick_validate(code) is True

    def test_duplicate_goto_label_rejected(self) -> None:
        code = """\
int f(int x) {
    goto done;
done:
    x = 1;
done:
    return x;
}
"""
        assert quick_validate(code) is False

    def test_sibling_functions_may_reuse_labels(self) -> None:
        """Identical labels in sibling functions are legal C — the global
        duplicate check discarded every mutant of such files."""
        code = """\
int a(void) {
    goto done;
done:
    return 1;
}
int b(void) {
    goto done;
done:
    return 2;
}
"""
        assert quick_validate(code) is True

    def test_declaration_after_statement_rejected(self) -> None:
        """C89 puts block declarations before the first statement; MSVC6
        reports the violation as 'missing ; before type', so it must be
        rejected before a compile is spent on it."""
        code = """\
int f(int x) {
    x = 1;
    int y;
    return x + y;
}
"""
        assert quick_validate(code) is False

    def test_declaration_after_statement_in_nested_block_rejected(self) -> None:
        code = """\
int f(int x) {
    if (x) {
        x = 2;
        int y;
        x += y;
    }
    return x;
}
"""
        assert quick_validate(code) is False

    def test_declarations_before_statements_accepted(self) -> None:
        code = """\
int f(int x) {
    int y;
    typedef int myint;
    y = 1;
    return x + y;
}
"""
        assert quick_validate(code) is True

    def test_comment_does_not_start_the_statement_region(self) -> None:
        """A comment ahead of a block's declarations must not make them look
        like declarations after a statement."""
        code = """\
int f(int x) {
    /* leading note */
    int y;
    y = 1;
    return x + y;
}
"""
        assert quick_validate(code) is True

    def test_a_backslash_continues_a_line_comment(self) -> None:
        """Line splicing makes the ``{`` on the next line comment text, not a bracket."""
        code = "int f(int a) {\n    // note \\\n    {\n    return a;\n}\n"
        assert quick_validate(code) is True

    def test_duplicate_label_in_an_elifdef_branch_rejected(self) -> None:
        code = """\
int f(int a) {
#ifdef A
    a = 1;
#elifdef B
  out:
    a = 2;
  out:
    a = 3;
#endif
    return a;
}
"""
        assert quick_validate(code) is False


class TestPopulationDiversity:
    def test_empty(self) -> None:
        assert compute_population_diversity([]) == 0.0

    def test_single(self) -> None:
        assert compute_population_diversity(["a"]) == 0.0

    def test_all_same(self) -> None:
        assert compute_population_diversity(["a", "a", "a"]) == pytest.approx(1 / 3)

    def test_all_different(self) -> None:
        assert compute_population_diversity(["a", "b", "c"]) == pytest.approx(1.0)

    def test_just_below_full_floors_below_one(self) -> None:
        # 999 distinct of 1000: the float quotient 0.999 reads 1.00 at the
        # GA log's 2dp, claiming full diversity while a clone remains.
        pop = [str(i) for i in range(999)] + ["0"]
        assert compute_population_diversity(pop) == 999 / 1000
        assert compute_population_diversity(pop) < 1.0


class TestCrossover:
    def test_hybrid_from_shared_lines(self) -> None:
        # Shared middle lines allow an interior cut (head from p1, tail from
        # p2). Substring checks (`"int" in child`) pass on either parent;
        # membership in {p1, p2, hybrid} plus the hybrid occurring over fixed
        # seeds does not.
        p1 = "int f(int a) {\n  a = 1;\n  c1();\n  c2();\n  t = 1;\n  return a;\n}"
        p2 = "int f(int a) {\n  a = 2;\n  c1();\n  c2();\n  t = 2;\n  return a;\n}"
        hybrid = "int f(int a) {\n  a = 1;\n  c1();\n  c2();\n  t = 2;\n  return a;\n}"
        children = {crossover(p1, p2, random.Random(seed)) for seed in range(20)}
        assert children <= {p1, p2, hybrid}, children
        assert hybrid in children, children
        assert all(quick_validate(child) for child in children)

    def test_empty_parent(self) -> None:
        result = crossover("", "int f() { return 1; }", _rng())
        assert result == ""

    def test_single_line_body_returns_parent(self) -> None:
        """Crossover with single-line body should not crash (regression test)."""
        p1 = "int f() { return 0; }"
        p2 = "int f() { return 1; }"
        result = crossover(p1, p2, _rng())
        # 1-line body: returns parent1
        assert result == p1


# -------------------------------------------------------------------------
# Mutation tests — each tests for expected transformation or None
# -------------------------------------------------------------------------


class TestCommuteMutations:
    def test_commute_add(self) -> None:
        result = mut_commute_add_general("x = a + b;", _rng())
        assert result == "x = b + a;"

    def test_commute_mul(self) -> None:
        result = mut_commute_mul_general("x = a * b;", _rng())
        assert result == "x = b * a;"

    def test_no_match_add(self) -> None:
        assert mut_commute_add_general("x = a;", _rng()) is None

    def test_no_match_mul(self) -> None:
        assert mut_commute_mul_general("x = a;", _rng()) is None


class TestFlipMutations:
    def test_flip_eq_zero(self) -> None:
        result = mut_flip_eq_zero("if (x == 0)", _rng())
        assert result == "if (!x)"

    def test_flip_ne_zero(self) -> None:
        result = mut_flip_eq_zero("if (x != 0)", _rng())
        assert result == "if (!!x)"

    def test_flip_lt_ge(self) -> None:
        result = mut_flip_lt_ge("if (x < y)", _rng())
        assert result == "if (!(x >= y))"

    def test_no_match(self) -> None:
        assert mut_flip_eq_zero("nothing to flip", _rng()) is None


class TestParenAndReassociate:
    def test_add_parens(self) -> None:
        result = mut_add_redundant_parens("x = a + b;", _rng())
        assert result in {"(x) = a + b;", "x = (a) + b;", "x = a + (b);"}

    def test_reassociate(self) -> None:
        result = mut_reassociate_add("x = (a + b) + c;", _rng())
        assert result == "x = a + (b + c);"


class TestNoopBlock:
    def test_insert(self) -> None:
        src = "int f() {\n    int x = 0;\n    return x;\n}"
        result = mut_insert_noop_block(src, _rng())
        assert result == "int f() {\n    int x = 0;\n    if (0) {} return x;\n}"


class TestBoolToggle:
    def test_toggle(self) -> None:
        result = mut_toggle_bool_not("if (!!condition)", _rng())
        assert result == "if (condition)"


class TestSwapOperands:
    @pytest.mark.parametrize(
        ("mutate", "src", "expected"),
        [
            (mut_swap_eq_operands, "if (a == b)", "if (b == a)"),
            (mut_swap_ne_operands, "if (a != b)", "if (b != a)"),
        ],
    )
    def test_swap(self, mutate, src: str, expected: str) -> None:
        assert mutate(src, _rng()) == expected


class TestSwapLogical:
    @pytest.mark.parametrize(
        ("mutate", "src", "expected"),
        [
            (mut_swap_or_operands, "x = a || b;", "x = b || a;"),
            (mut_swap_and_operands, "x = a && b;", "x = b && a;"),
        ],
    )
    def test_swap(self, mutate, src: str, expected: str) -> None:
        assert mutate(src, _rng()) == expected

    @pytest.mark.parametrize("mutate", [mut_swap_or_operands, mut_swap_and_operands])
    def test_no_match(self, mutate) -> None:
        assert mutate("no logical ops", _rng()) is None


class TestReturnGoto:
    def test_return_to_goto(self) -> None:
        src = "int f() {\n  if (err) return 0;\n  return 1;\n}"
        result = mut_return_to_goto(src, _rng())
        assert result == (
            "int f() {\n  if (err) goto ret_false;\n  return 1;\nret_false:\n    return 0;\n}"
        )
        assert mut_return_to_goto(result, _rng()) is None

    @pytest.mark.parametrize(
        "src",
        [
            "int f() {\n  goto ret_false;\nret_false:\n  return FALSE;\n}",
            # CRLF: label+newline strip must match CRLF or the label line
            # is left behind.
            "int f() {\r\n  goto ret_false;\r\nret_false:\r\n  return FALSE;\r\n}",
        ],
    )
    def test_goto_to_return(self, src) -> None:
        result = mut_goto_to_return(src, _rng())
        assert result is not None
        assert "goto" not in result
        assert "ret_false:" not in result
        assert "return 0;" in result

    def test_nonzero_return_not_matched(self) -> None:
        """`return 0x100;` must not become `goto ret_false;` (whose tail is 0)."""
        src = "int f() {\n  if (err) return 0x100;\n  return 1;\n}"
        assert mut_return_to_goto(src, _rng()) is None

    def test_hex_zero_still_matched(self) -> None:
        """The narrowed predicate keeps every zero spelling (0x0 here)."""
        src = "int f() {\n  if (err) return 0x0;\n  return 1;\n}"
        result = mut_return_to_goto(src, _rng())
        assert result == (
            "int f() {\n  if (err) goto ret_false;\n  return 1;\nret_false:\n    return 0;\n}"
        )


class TestLocalAlias:
    def test_introduce(self) -> None:
        src = "int f(int param1) {\n  int x;\n  x = param1;\n  return x;\n}"
        result = mut_introduce_local_alias(src, _rng())
        assert result == (
            "int f(int param1) {\n  int x;\n"
            "  int _alias_param1 = param1; x = _alias_param1;\n  return x;\n}"
        )


class TestReorderDeclarations:
    def test_reorder(self) -> None:
        src = "int f() {\n  int a;\n  int b;\n  a = 1;\n  b = 2;\n  return a + b;\n}"
        result = mut_reorder_declarations(src, _rng())
        assert result == "int f() {\n  int b;\n  int a;\n  a = 1;\n  b = 2;\n  return a + b;\n}"


class TestSwapIfElse:
    def test_swaps_branches_and_negates_condition(self) -> None:
        src = "if (x > 0) {\n  a = 1;\n} else {\n  a = 2;\n}"
        result = mut_swap_if_else(src, _rng())
        assert result == "if (!(x > 0)) {\n  a = 2;\n} else {\n  a = 1;\n}"


class TestCastMutations:
    def test_add_cast(self) -> None:
        result = mut_add_cast("void f() { x = value; }", _rng())
        assert result == "void f() { x = (int)value; }"

    def test_remove_cast(self) -> None:
        result = mut_remove_cast("x = (int)y;", _rng())
        assert result == "x = y;"


class TestVolatileRegister:
    def test_toggle_volatile(self) -> None:
        result = mut_toggle_volatile("int f() {\n    int x = 0;\n    return x;\n}", _rng())
        assert result == "int f() {\n    volatile int x = 0;\n    return x;\n}"

    def test_add_register(self) -> None:
        result = mut_add_register_keyword("int f() {\n    int x = 0;\n    return x;\n}", _rng())
        assert result == "int f() {\n    register int x = 0;\n    return x;\n}"

    def test_remove_register(self) -> None:
        result = mut_remove_register_keyword("    register int x = 0;", _rng())
        assert result == "    int x = 0;"


class TestBitandIfFalse:
    def test_if_false_to_bitand(self) -> None:
        src = "void f() { if (!check()) { var = 0; } }"
        result = mut_if_false_to_bitand(src, _rng())
        assert result == "void f() { var &= check(); }"

    def test_bitand_to_if_false(self) -> None:
        src = "var &= check();"
        result = mut_bitand_to_if_false(src, _rng())
        assert result == "if (!(check()))\n            var = 0;"

    def test_nonzero_assignment_not_matched(self) -> None:
        """`0x100` is not false; the unanchored `^0` predicate matched it."""
        src = "void f() { if (!check()) { var = 0x100; } }"
        assert mut_if_false_to_bitand(src, _rng()) is None


class TestTempVar:
    def test_introduce_temp(self) -> None:
        src = "int f() {\n  result = FuncCall(a, b);\n  return result;\n}"
        result = mut_introduce_temp_for_call(src, _rng())
        assert result == (
            "int f() {\n    BOOL tmp;\n  tmp = FuncCall(a, b);\n    result = tmp;\n"
            "  return result;\n}"
        )

    def test_remove_temp(self) -> None:
        src = "int f() {\n  tmp = expr;\n  var = tmp;\n}"
        result = mut_remove_temp_var(src, _rng())
        # Exact: substring checks pass if `tmp` survives on its own line
        # (e.g. "var = tmp") once the "tmp" check is dropped.
        assert result == "int f() {\n  var = expr;\n}"


class TestSignedness:
    def test_toggle_remove(self) -> None:
        result = mut_toggle_signedness("unsigned int x;", _rng())
        assert result == "int x;"

    def test_no_match(self) -> None:
        assert mut_toggle_signedness("// nothing", _rng()) is None


class TestDeclarationSplit:
    def test_swap_adjacent(self) -> None:
        src = "int f() {\n  int a;\n  int b;\n  return a + b;\n}"
        result = mut_swap_adjacent_declarations(src, _rng())
        assert result == "int f() {\n  int b;\n  int a;\n  return a + b;\n}"

    def test_split(self) -> None:
        src = "int f() {\n  int a = 5;\n  return a;\n}"
        result = mut_split_declaration_init(src, _rng())
        assert result == "int f() {\n  int a;\n    a = 5;\n  return a;\n}"

    def test_merge(self) -> None:
        src = "int f() {\n  int a;\n  a = 5;\n  return a;\n}"
        result = mut_merge_declaration_init(src, _rng())
        assert result == "int f() {\n  int a = 5;\n  return a;\n}"


class TestLoopMutations:
    def test_duplicate_body(self) -> None:
        src = "while (i < n) {\n  x = x + 1;\n}"
        result = mut_duplicate_loop_body(src, _rng())
        assert result == "while (i < n) {\n    x = x + 1;\n    x = x + 1;\n}"


class TestConstantFolding:
    def test_fold(self) -> None:
        src = "void f() { x = x + 1;\nx = x + 1; }"
        result = mut_fold_constant_add(src, _rng())
        assert result == "void f() { x = x + 2; }"

    def test_fold_octal_keeps_the_c_value(self) -> None:
        # 010 is eight in C. Decimal int() folded the pair to 20.
        src = "void f() { x = x + 010;\nx = x + 010; }"
        result = mut_fold_constant_add(src, _rng())
        assert result == "void f() { x = x + 16; }"

    def test_unfold(self) -> None:
        src = "x = x + 4;"
        result = mut_unfold_constant_add(src, _rng())
        assert result == "x = x + 1; x = x + 1; x = x + 1; x = x + 1;"


class TestArrayAndStruct:
    def test_array_index_order(self) -> None:
        src = "x = array[i];"
        result = mut_change_array_index_order(src, _rng())
        assert result == "x = i[array];"

    def test_array_index_order_groups_compound_index(self) -> None:
        """``i + 1[array]`` parses as ``i + array[1]``."""
        result = mut_change_array_index_order("x = array[i + 1];", _rng())
        assert result == "x = (i + 1)[array];"

    def test_struct_vs_ptr(self) -> None:
        src = "x = ptr->field;"
        result = mut_struct_vs_ptr_access(src, _rng())
        assert result == "x = (*ptr).field;"


class TestCmpChain:
    def test_split(self) -> None:
        src = "if (foo && bar) {\n  x = 1;\n}"
        result = mut_split_and_condition(src, _rng())
        assert result == "if (foo) {\n        if (bar) {\n  x = 1;\n}\n    }"

    def test_split_three_conditions(self) -> None:
        src = "if (a && b && c) {\n  x = 1;\n}"
        result = mut_split_and_condition(src, _rng())
        assert result == "if (a && b) {\n        if (c) {\n  x = 1;\n}\n    }"

    def test_merge(self) -> None:
        src = "void f() { if (a) { if (b) { x = 1; } } }"
        result = mut_merge_nested_ifs(src, _rng())
        assert result == "void f() { if ((a) && (b)) { x = 1; } }"


class TestPtrArith:
    def test_combine(self) -> None:
        src = "void f() { p = p + 4;\np = p + 8; }"
        result = mut_combine_ptr_arith(src, _rng())
        assert result == "void f() { p = p + 12; }"

    def test_split(self) -> None:
        src = "p = p + 10;"
        result = mut_split_ptr_arith(src, _rng())
        assert result == "p = p + 5; p = p + 5;"

    def test_split_hex_preserves_the_sum(self) -> None:
        result = mut_split_ptr_arith("p = p + 0x10;", _rng())
        assert result == "p = p + 8; p = p + 8;"


class TestReturnType:
    def test_change(self) -> None:
        src = "int my_func() {\n  return 0;\n}"
        result = mut_change_return_type(src, _rng())
        assert result == "char my_func() {\n  return 0;\n}"


class TestPointerParam:
    def test_pointer_to_int(self) -> None:
        src = "int f(char *ptr) {\n  return *ptr;\n}"
        result = mut_pointer_to_int_param(src, _rng())
        assert result is not None
        assert result.split("{")[0] == "int f(int ptr) "

    def test_int_to_pointer(self) -> None:
        src = "int f(int param) {\n  return param;\n}"
        result = mut_int_to_pointer_param(src, _rng())
        assert result == "int f(char *param) {\n  return param;\n}"


class TestEarlyReturn:
    def test_to_accum(self) -> None:
        src = "int f() {\n  int ret = 1;\n  if (!check()) return 0;\n  return ret;\n}"
        result = mut_early_return_to_accum(src, _rng())
        assert result == "int f() {\n  int ret = 1;\n  ret &= check();\n  return ret;\n}"

    def test_to_early_return(self) -> None:
        src = "int f() {\n  ret &= check();\n  return ret;\n}"
        result = mut_accum_to_early_return(src, _rng())
        assert result == "int f() {\n  if (!(check()))\n        return 0;\n  return ret;\n}"


# -------------------------------------------------------------------------
# Calling conventions, char signedness, and comparison boundaries
# -------------------------------------------------------------------------


class TestToggleCallingConvention:
    def test_cdecl_to_stdcall(self) -> None:
        src = "int __cdecl my_func(int a) {\n  return a;\n}"
        result = mut_toggle_calling_convention(src, _rng())
        assert result == "int __stdcall my_func(int a) {\n  return a;\n}"

    def test_stdcall_to_cdecl(self) -> None:
        src = "int __stdcall my_func(int a) {\n  return a;\n}"
        result = mut_toggle_calling_convention(src, _rng())
        assert result == "int __cdecl my_func(int a) {\n  return a;\n}"

    def test_no_convention_adds_one(self) -> None:
        src = "int my_func(int a) {\n  return a;\n}"
        result = mut_toggle_calling_convention(src, _rng())
        assert result == "int __cdecl my_func(int a) {\n  return a;\n}"

    def test_no_function_returns_none(self) -> None:
        assert mut_toggle_calling_convention("// just a comment", _rng()) is None


class TestToggleCharSignedness:
    def test_unsigned_to_signed(self) -> None:
        src = "void f() { unsigned char x = 0; }"
        result = mut_toggle_char_signedness(src, random.Random(0))
        assert result == "void f() { signed char x = 0; }"

    def test_signed_to_bare(self) -> None:
        src = "void f() { signed char x = 0; }"
        result = mut_toggle_char_signedness(src, random.Random(0))
        assert result == "void f() { char x = 0; }"

    def test_bare_to_unsigned(self) -> None:
        src = "void f() { char x = 0; }"
        result = mut_toggle_char_signedness(src, random.Random(0))
        assert result == "void f() { unsigned char x = 0; }"

    def test_no_char_returns_unchanged(self) -> None:
        src = "void f() { int x = 0; }"
        result = mut_toggle_char_signedness(src, _rng())
        assert result is None


class TestComparisonBoundary:
    def test_ge_one_to_gt_zero(self) -> None:
        # Exact: "> 0" in result also passes a wrong boundary ("if (x >= 0)")
        # or clobbered operands.
        assert mut_comparison_boundary("if (x >= 1)", _rng()) == "if (x > 0)"

    def test_gt_zero_to_ge_one(self) -> None:
        assert mut_comparison_boundary("if (x > 0)", _rng()) == "if (x >= 1)"

    def test_le_zero_to_lt_one(self) -> None:
        assert mut_comparison_boundary("if (x <= 0)", _rng()) == "if (x < 1)"

    def test_lt_one_to_le_zero(self) -> None:
        assert mut_comparison_boundary("if (x < 1)", _rng()) == "if (x <= 0)"

    def test_no_match_returns_none(self) -> None:
        assert mut_comparison_boundary("if (x == 0)", _rng()) is None


# -------------------------------------------------------------------------
# Code layout mutations
# -------------------------------------------------------------------------


class TestFlattenNestedIf:
    def test_merges_nested_ifs_with_and(self) -> None:
        src = "if (a) {\n    if (b) {\n        x = 1;\n    }\n}"
        result = mut_merge_nested_ifs(src, _rng())
        assert result is not None
        assert "&&" in result
        assert "(a) && (b)" in result

    def test_trailing_code_prevents_flatten(self) -> None:
        src = "if (a) {\n    if (b) { x = 1; }\n    y = 2;\n}"
        # Code after the inner if blocks flattening
        assert mut_merge_nested_ifs(src, _rng()) is None

    def test_no_match(self) -> None:
        assert mut_merge_nested_ifs("x = 1;", _rng()) is None


class TestExtractElseBody:
    # The if is the last statement, so the added return only replaces falling
    # off the end (see test_code_after_the_if_still_runs_after_the_else_body).
    def test_extracts_else_body_when_condition_false(self) -> None:
        src = "int f(int cond) {\nif (cond) {\n    a = 1;\n} else {\n    b = 2;\n}\n}"
        result = mut_extract_else_body(src, _rng())
        assert result is not None
        assert "if (!(cond))" in result, result
        assert "return 0;" in result

    def test_negated_cond_simplifies(self) -> None:
        src = "int f(int flag) {\nif (!flag) {\n    a = 1;\n} else {\n    b = 2;\n}\n}"
        result = mut_extract_else_body(src, _rng())
        assert result is not None
        # !(!flag) -> flag. Require the cancelled form, not a bare identifier
        # also present in unmutated src.
        assert "if (flag)" in result, result
        assert "!flag" not in result.split("\n")[1], result

    def test_no_else(self) -> None:
        # No else clause: None
        src = "if (x) { y = 1; }"
        assert mut_extract_else_body(src, _rng()) is None

    def test_else_if_skipped(self) -> None:
        # else-if is not extracted
        src = "if (a) { x = 1; } else if (b) { x = 2; }"
        assert mut_extract_else_body(src, _rng()) is None

    def test_code_after_the_if_still_runs_after_the_else_body(self) -> None:
        """An early return after B would skip ``a += 3``: refuse."""
        src = (
            "int f(int c) {\n    if (c) {\n        a = 1;\n    } else {\n        b = 2;\n"
            "    }\n    a += 3;\n    return a;\n}"
        )
        assert mut_extract_else_body(src, _rng()) is None

    def test_returning_else_body_needs_no_added_return(self) -> None:
        src = (
            "int f(int c) {\n    if (c) {\n        a = 1;\n    } else {\n        return b;\n"
            "    }\n    a += 3;\n    return a;\n}"
        )
        result = mut_extract_else_body(src, _rng())
        assert result == (
            "int f(int c) {\n    if (!(c)) {\n        return b;\n    \n    }\n        a = 1;\n"
            "    \n    a += 3;\n    return a;\n}"
        ), result

    def test_void_function_uses_bare_return(self) -> None:
        """A void function cannot compile `return 0;` — the early exit must
        be a bare return."""
        src = "void f(int c) { if (c) { a = 1; } else { b = 2; } }"
        result = mut_extract_else_body(src, _rng())
        assert result is not None
        assert "return;" in result
        assert "return 0;" not in result
        assert quick_validate(result)

    def test_pointer_function_returns_null(self) -> None:
        src = "int * f(int c) { if (c) { a = 1; } else { b = 2; } }"
        result = mut_extract_else_body(src, _rng())
        assert result is not None
        assert "return NULL;" in result
        assert quick_validate(result)

    def test_int_function_returns_zero(self) -> None:
        src = "int f(int c) { if (c) { a = 1; } else { b = 2; } }"
        result = mut_extract_else_body(src, _rng())
        assert result is not None
        assert "return 0;" in result

    def test_return_type_from_enclosing_function(self) -> None:
        # The early exit matches the function CONTAINING the if/else; taking
        # the file's first function gave a later void function `return 0;`
        # (compile error).
        src = (
            "int g(int a) {\n    return a;\n}\n\n"
            "void f(int c) {\n    if (c) { a = 1; } else { b = 2; }\n}\n"
        )
        result = mut_extract_else_body(src, _rng())
        assert result is not None
        assert "return;" in result
        assert "return 0;" not in result
        assert quick_validate(result)


class TestForToWhile:
    def test_for_becomes_while(self) -> None:
        src = "for (i = 0; i < n; i++) {\n    x = x + 1;\n}"
        result = mut_for_to_while(src, _rng())
        assert result is not None
        assert "while" in result
        assert "i = 0;" in result
        assert "i++;" in result
        assert "for" not in result

    def test_no_init(self) -> None:
        src = "for (; i < n; i++) {\n    x = x + 1;\n}"
        result = mut_for_to_while(src, _rng())
        assert result is not None
        assert "while (i < n)" in result

    def test_no_match(self) -> None:
        assert mut_for_to_while("while (1) { break; }", _rng()) is None


class TestWhileToFor:
    def test_while_becomes_for(self) -> None:
        src = "while (i < n) {\n    x = x + 1;\n}"
        result = mut_while_to_for(src, _rng())
        # Exact: `"for" in result` and `"i < n" in result` both pass on
        # unchanged src.
        assert result == "for (; i < n; ) {\n    x = x + 1;\n}"

    def test_no_match(self) -> None:
        assert mut_while_to_for("x = 1;", _rng()) is None

    def test_dowhile_skipped(self) -> None:
        """do-while should not be converted to for."""
        src = "do {\n    x = x + 1;\n} while (x < 10);"
        result = mut_while_to_for(src, _rng())
        assert result is None


class TestIfToTernary:
    def test_if_else_becomes_ternary(self) -> None:
        src = "if (flag)\n    x = 1;\nelse\n    x = 0;"
        result = mut_if_to_ternary(src, _rng())
        # Exact: `":"`/`"x ="` hold on the input; only the ternary shape
        # proves conversion.
        assert result == "x = (flag) ? 1 : 0;"

    def test_no_match(self) -> None:
        # Different variables on each side: no match
        assert mut_if_to_ternary("if (flag) x = 1; else y = 0;", _rng()) is None

    def test_block_with_another_statement_no_match(self) -> None:
        # The ternary would replace the whole ``if`` and lose ``y = 2``.
        one = "if (flag) {\n    x = 1;\n} else {\n    x = 0;\n}"
        assert mut_if_to_ternary(one, _rng()) == "x = (flag) ? 1 : 0;"
        for lost in ("    y = 2;\n    x = 0;\n", "    x = 0;\n    y = 2;\n"):
            assert mut_if_to_ternary(one.replace("    x = 0;\n", lost), _rng()) is None
            first = lost.replace("x = 0", "x = 1")
            assert mut_if_to_ternary(one.replace("    x = 1;\n", first), _rng()) is None

    def test_compound_assignment_no_match(self) -> None:
        assert mut_if_to_ternary("if (flag) x += 1; else x = 0;", _rng()) is None
        assert mut_if_to_ternary("if (flag) x = 1; else x -= 1;", _rng()) is None


class TestTernaryToIf:
    def test_ternary_becomes_if_else(self) -> None:
        src = "x = (flag) ? 1 : 0;"
        result = mut_ternary_to_if(src, _rng())
        # Exact: `x = 1;`/`x = 0;` substrings pass
        # `if (flag) x = 1; else x = 1;` (wrong false branch).
        assert result == "if ((flag))\n        x = 1;\n    else\n        x = 0;"

    def test_no_match(self) -> None:
        assert mut_ternary_to_if("x = 42;", _rng()) is None


class TestHoistReturn:
    def test_hoists_final_return(self) -> None:
        # Only the FINAL statement is hoisted (goto end skips no code), and
        # the temp is declared (an undeclared retval never compiled).
        src = "int f(int x) {\n    if (x) {\n        y = compute();\n    }\n    return 0;\n}"
        result = mut_hoist_return(src, _rng())
        assert result is not None
        assert "goto end;" in result
        assert "end:" in result
        assert "int retval;" in result
        assert quick_validate(result)

    def test_mid_function_return_rejected(self) -> None:
        # Hoisting a non-final return would `goto end` past `return 1;`,
        # changing the success value.
        src = "int f(int x) {\n    if (x) {\n        return 0;\n    }\n    return 1;\n}"
        assert mut_hoist_return(src, _rng()) is None

    def test_existing_end_label_skips(self) -> None:
        src = "int f() {\n    goto end;\nend:\n    return 0;\n}"
        assert mut_hoist_return(src, _rng()) is None

    def test_label_lands_in_its_own_function(self) -> None:
        # A later `}` (struct or sibling function) must not get the label;
        # `rfind(b"}")` put `end:` in the struct, leaving `goto end;` dangling
        # in f1 (compile error).
        src = "int f1(int a) {\n    int r = a;\n    return r;\n}\n\nstruct S { int x; };\n"
        result = mut_hoist_return(src, _rng())
        assert result is not None
        assert result.index("goto end;") < result.index("end:") < result.index("struct S")

    def test_no_match(self) -> None:
        assert mut_hoist_return("x = 1;", _rng()) is None


class TestSinkReturn:
    def test_sinks_return_into_branches(self) -> None:
        src = "int f() {\n    ret = 0;\n    goto end;\n    ret = 1;\nend:\n    return ret;\n}"
        result = mut_sink_return(src, _rng())
        assert result is not None
        assert "return 0;" in result

    def test_removes_end_label_when_unused(self) -> None:
        src = "int f() {\n    ret = 42;\n    goto end;\nend:\n    return ret;\n}"
        result = mut_sink_return(src, _rng())
        assert result is not None
        assert "return 42;" in result
        assert "end:" not in result  # label removed since no more gotos

    def test_no_match(self) -> None:
        assert mut_sink_return("x = 1;", _rng()) is None


# -------------------------
# Statement and expression mutations
# -------------------------


class TestSwapAdjacentStmts:
    def test_swaps_adjacent_statements(self) -> None:
        src = "void f() {\n    a = 1;\n    b = 2;\n}"
        result = mut_swap_adjacent_stmts(src, _rng())
        assert result is not None
        # Both statements occur in src; only order proves the swap.
        assert result.index("b = 2;") < result.index("a = 1;"), result

    def test_dependent_skipped(self) -> None:
        src = "void f() {\n    a = foo();\n    b = a + 1;\n}"
        # a is used in the second stmt: no swap
        assert mut_swap_adjacent_stmts(src, _rng()) is None

    def test_no_match(self) -> None:
        assert mut_swap_adjacent_stmts("x = 1;", _rng()) is None

    def test_compound_assignments(self) -> None:
        """Compound assignments like x += 1 should also be swappable."""
        src = "void f() {\n    x += 1;\n    y -= 2;\n}"
        result = mut_swap_adjacent_stmts(src, _rng())
        assert result is not None
        assert result.index("y -= 2;") < result.index("x += 1;")


class TestGuardClause:
    def test_hoists_early_return_as_guard(self) -> None:
        src = "int f() {\n    if (x) {\n        y = 1;\n        return 1;\n    }\n    return 0;\n}"
        result = mut_guard_clause(src, _rng())
        # Exact: `return 0;`/`return 1;` hold on the input; negating the
        # condition without hoisting the early return (inverted semantics)
        # passes substring checks.
        assert result == ("int f() {\n    if (!(x)) return 0;\n    y = 1;\n    return 1;\n}"), (
            result
        )

    def test_no_match(self) -> None:
        assert mut_guard_clause("x = 1;", _rng()) is None


class TestInvertLoopDirection:
    def test_inverts_up_loop_to_down(self) -> None:
        src = "void f() { for (i = 0; i < n; i++) { body; } }"
        result = mut_invert_loop_direction(src, _rng())
        assert result is not None
        assert "i = n - 1" in result
        assert "i >= 0" in result
        assert "i--" in result

    def test_no_match(self) -> None:
        # while loop: no match
        assert mut_invert_loop_direction("while (i < n) {}", _rng()) is None


class TestCompoundAssignToggle:
    def test_shorten(self) -> None:
        src = "x = x + 5;"
        assert mut_compound_assign_toggle(src, _rng()) == "x += 5;"

    def test_expand(self) -> None:
        src = "x += 5;"
        assert mut_compound_assign_toggle(src, _rng()) == "x = x + 5;"

    def test_no_match(self) -> None:
        assert mut_compound_assign_toggle("x = 5;", _rng()) is None

    def test_subtraction_multiterm_grouped(self) -> None:
        """x -= y - z is x = x - (y - z); x = x - y - z is (x - y) - z, no compound form."""
        assert mut_compound_assign_toggle("x -= y - z;", _rng()) == "x = x - (y - z);"
        assert mut_compound_assign_toggle("x = x - y - z;", _rng()) is None

    def test_simple_subtraction_allowed(self) -> None:
        """Single-term subtraction is always safe: x -= 5 == x = x - 5."""
        assert mut_compound_assign_toggle("x -= 5;", _rng()) == "x = x - 5;"


class TestDemorgan:
    def test_and_to_or(self) -> None:
        src = "if (!(a && b)) {}"
        # Exact: "!a" also passes when only the first operand is negated
        # ("!a && b"), flipping semantics.
        assert mut_demorgan(src, _rng()) == "if ((!a || !b)) {}"

    def test_or_to_and(self) -> None:
        src = "if (!(a || b)) {}"
        assert mut_demorgan(src, _rng()) == "if ((!a && !b)) {}"

    def test_no_match(self) -> None:
        assert mut_demorgan("if (a && b) {}", _rng()) is None

    def test_chained_and_transforms(self) -> None:
        """Chained operators nest left; the composite operand keeps its parens
        so ``!a && b || !c`` cannot silently change meaning."""
        result = mut_demorgan("if (!(a && b && c)) {}", _rng())
        assert result == "if ((!(a && b) || !c)) {}"

    def test_chained_or_transforms(self) -> None:
        result = mut_demorgan("if (!(x || y || z)) {}", _rng())
        assert result == "if ((!(x || y) && !z)) {}"


class TestPostpreIncrement:
    def test_post_to_pre(self) -> None:
        src = "i++;"
        assert mut_postpre_increment(src, _rng()) == "++i;"

    def test_pre_to_post(self) -> None:
        src = "void f() { i++; }"
        assert mut_postpre_increment(src, _rng()) == "void f() { ++i; }"

    def test_dec(self) -> None:
        src = "i--;"
        assert mut_postpre_increment(src, _rng()) == "--i;"

    def test_no_match(self) -> None:
        assert mut_postpre_increment("x = 1;", _rng()) is None


class TestXorZeroToggle:
    def test_to_xor(self) -> None:
        src = "x = 0;"
        assert mut_xor_zero_toggle(src, _rng()) == "x ^= x;"

    def test_to_zero(self) -> None:
        src = "x ^= x;"
        assert mut_xor_zero_toggle(src, _rng()) == "x = 0;"

    def test_no_match(self) -> None:
        assert mut_xor_zero_toggle("x = 5;", _rng()) is None

    def test_struct_field_rejected(self) -> None:
        """p->len = 0 must NOT be transformed to len ^= len."""
        assert mut_xor_zero_toggle("p->len = 0;", _rng()) is None

    def test_dot_field_rejected(self) -> None:
        assert mut_xor_zero_toggle("s.val = 0;", _rng()) is None

    def test_for_loop_init_rejected(self) -> None:
        """CRITICAL: for (i = 0; ...) must NOT become for (i ^= i; ...)."""
        src = "for (i = 0; i < 10; i++) { x++; }"
        for seed in range(100):
            # Exact None: an `or "^=" not in result` escape passed corrupt
            # non-for output ("i ^= i < 10") for any seed.
            assert mut_xor_zero_toggle(src, random.Random(seed)) is None, seed


class TestNegateCondition:
    def test_add_negation(self) -> None:
        src = "if (a > b) {}"
        result = mut_negate_condition(src, _rng())
        assert result is not None
        assert "!(a > b)" in result

    def test_remove_negation(self) -> None:
        src = "if (!(a > b)) {}"
        result = mut_negate_condition(src, _rng())
        # Exact: `"a > b"` holds on the input; dropping only the `!(` opener
        # would pass both checks.
        assert result == "if (a > b) {}"

    def test_no_match(self) -> None:
        assert mut_negate_condition("x = 1;", _rng()) is None

    def test_nested_parens(self) -> None:
        """Conditions with function calls must be handled correctly."""
        result = mut_negate_condition("if (foo(x)) {}", _rng())
        assert result is not None
        assert "!(foo(x))" in result

    def test_deep_nested_parens(self) -> None:
        result = mut_negate_condition("if (a && (b || c)) {}", _rng())
        assert result is not None
        assert "!(a && (b || c))" in result

    def test_not_equals_not_stripped(self) -> None:
        """x != 5 should NOT be treated as negation of '= 5'."""
        result = mut_negate_condition("if (x != 5) {}", _rng())
        assert result is not None
        assert "!(x != 5)" in result


# -------------------------------------------------------------------------
# Structural mutations for MSVC 6
# -------------------------------------------------------------------------


class TestWhileToGotoLoop:
    def test_while_becomes_goto_loop(self) -> None:
        src = "void f() { while (i < n) {\n    x = x + 1;\n} }"
        result = mut_while_to_goto_loop(src, _rng())
        assert result is not None
        assert "goto" in result
        assert "_loop_" in result
        assert "_end_" in result
        assert "while" not in result

    def test_no_while(self) -> None:
        assert mut_while_to_goto_loop("x = 1;", _rng()) is None

    def test_preserves_body(self) -> None:
        src = "void f() { while (cond) {\n    foo();\n    bar();\n} }"
        result = mut_while_to_goto_loop(src, _rng())
        # Exact: substring checks pass on unchanged src, so an identity
        # mutant never converting to gotos would pass (the sibling test pins
        # the goto shape; this case must also reject identity output).
        assert result is not None
        assert result != src, result
        assert "while" not in result, result
        assert "foo()" in result
        assert "bar()" in result
        assert result.index("foo()") < result.index("bar()"), result


class TestInjectDummyVar:
    def test_injects_dummy_variable(self) -> None:
        src = "int f() {\n    return 0;\n}"
        result = mut_inject_dummy_var(src, _rng())
        assert result is not None
        assert "_dummy_" in result
        assert "int _dummy_" in result

    def test_no_function(self) -> None:
        assert mut_inject_dummy_var("// no function", _rng()) is None


class TestInjectDummyArray:
    def test_injects_dummy_array(self) -> None:
        src = "int f() {\n    return 0;\n}"
        result = mut_inject_dummy_array(src, _rng())
        assert result is not None
        assert "_pad_" in result
        assert "char" in result

    def test_size_is_valid(self) -> None:
        src = "int f() {\n    return 0;\n}"
        sizes_seen: set[int] = set()
        for seed in range(20):
            result = mut_inject_dummy_array(src, random.Random(seed))
            assert result is not None
            matched = [s for s in (4, 8, 12, 16) if f"[{s}]" in result]
            assert matched, f"seed {seed}: expected pad size in {{4,8,12,16}}, got {result!r}"
            sizes_seen.update(matched)
        # Seeds 0..19 cover every allowed pad size; pinning the full set
        # catches collapse to one size, or an out-of-set size the per-seed
        # check misses only if the companion size list changed too.
        assert sizes_seen == {4, 8, 12, 16}

    def test_no_function(self) -> None:
        assert mut_inject_dummy_array("// no function", _rng()) is None


class TestScopeVariable:
    def test_scopes_variable_in_block(self) -> None:
        src = "int f() {\n    int x;\n    x = 5;\n    return x;\n}"
        result = mut_scope_variable(src, _rng())
        # Exact: each substring occurs in src, so identity passed; pin the
        # scoped block shape.
        assert result == (
            "int f() {\n    {\n        int x;\n        x = 5;\n    }\n    return x;\n}"
        )

    def test_no_match(self) -> None:
        assert mut_scope_variable("// no function", _rng()) is None


class TestArrayToPtrArith:
    def test_array_index_becomes_pointer_arith(self) -> None:
        src = "x = arr[i];"
        assert mut_array_to_ptr_arith(src, _rng()) == "x = *(arr + i);"

    def test_postfix_parent_keeps_deref_grouped(self) -> None:
        """``.`` binds tighter than unary ``*``: ``a[i].f`` needs the deref
        parenthesized or MSVC rejects it (C2231)."""
        assert mut_array_to_ptr_arith("x = a[i].f;", _rng()) == "x = (*(a + i)).f;"

    def test_low_precedence_index_is_grouped(self) -> None:
        assert mut_array_to_ptr_arith("x = a[i << 1];", _rng()) == "x = *(a + (i << 1));"

    def test_no_match(self) -> None:
        assert mut_array_to_ptr_arith("x = 1;", _rng()) is None


class TestPtrArithToArray:
    def test_pointer_arith_becomes_array_index(self) -> None:
        src = "x = *(p + i);"
        assert mut_ptr_arith_to_array(src, _rng()) == "x = p[i];"

    def test_cast_pointer_is_grouped(self) -> None:
        """A cast binds looser than ``[]``: ``(char*)p[i]`` would index the
        uncast pointer, a different value."""
        assert mut_ptr_arith_to_array("x = *((char*)p + i);", _rng()) == "x = ((char*)p)[i];"

    def test_no_match(self) -> None:
        assert mut_ptr_arith_to_array("x = 1;", _rng()) is None


class TestDecoupleIndexMath:
    def test_decoupled_index_temp_declared(self) -> None:
        # GA input is a full function (mutate_code passes the body with its
        # function_definition); the temp declaration is hoisted to the top.
        src = "int f(int *arr, int i) {\n    x = arr[i * 4];\n    return x;\n}"
        # Exact includes the _off_3 suffix: bare "_off_" passed even with the
        # temp unused in the index.
        assert mut_decouple_index_math(src, _rng()) == (
            "int f(int *arr, int i) {\n    int _off_3;\n"
            "    x = arr[(_off_3 = i * 4, _off_3)];\n    return x;\n}"
        )

    def test_no_match(self) -> None:
        assert (
            mut_decouple_index_math(
                "int f(int *arr, int i) {\n    x = arr[i];\n    return x;\n}", _rng()
            )
            is None
        )


class TestPreinitByteLoad:
    def test_byte_load_splits_declaration(self) -> None:
        src = "char c = *ptr;"
        # Pre-init splits decl from load; pin the widened decl and separate
        # load assignment exactly.
        assert mut_preinit_byte_load(src, _rng()) == "int c = 0;\n    c = *ptr;"

    def test_no_match_int(self) -> None:
        src = "int x = 5;"
        assert mut_preinit_byte_load(src, _rng()) is None

    def test_no_match_no_init(self) -> None:
        src = "char c;"
        assert mut_preinit_byte_load(src, _rng()) is None


class TestCastToBitmask:
    def test_no_match(self) -> None:
        assert mut_cast_to_bitmask("x = 1;", _rng()) is None


class TestSwapRegisterKeywords:
    def test_register_moves_to_next_variable(self) -> None:
        src = "int f() {\n    register int a;\n    int b;\n    return a + b;\n}"
        # Exact: "register" passes on unchanged src; the swap must move
        # register from a to b only.
        assert mut_swap_register_keywords(src, _rng()) == (
            "int f() {\n    int a;\n    register int b;\n    return a + b;\n}"
        )

    def test_no_register(self) -> None:
        src = "int f() {\n    int a;\n    int b;\n    return a + b;\n}"
        assert mut_swap_register_keywords(src, _rng()) is None

    def test_single_var(self) -> None:
        src = "register int a;"
        assert mut_swap_register_keywords(src, _rng()) is None


class TestAddVolatileIntermediate:
    def test_adds_volatile_intermediate(self) -> None:
        src = "void f() {\n    x = a + b;\n}"
        assert mut_add_volatile_intermediate(src, _rng()) == (
            "void f() {\n    volatile int _t_3;\n    _t_3 = a + b;\n    x = _t_3;\n}"
        )

    def test_no_match(self) -> None:
        assert mut_add_volatile_intermediate("x = 5;", _rng()) is None


class TestReorderRegisterVars:
    def test_reorders_register_variables(self) -> None:
        src = "int f() {\n    register int a;\n    register int b;\n    return a + b;\n}"
        result = mut_reorder_register_vars(src, _rng())
        assert result is not None
        # Both register vars remain
        assert "register int a" in result
        assert "register int b" in result
        # Order swapped
        assert result.index("register int b") < result.index("register int a")

    def test_single_register(self) -> None:
        src = "register int x;"
        assert mut_reorder_register_vars(src, _rng()) is None

    def test_no_register(self) -> None:
        src = "int f() {\n    int a;\n    int b;\n    return a + b;\n}"
        assert mut_reorder_register_vars(src, _rng()) is None


# ---------------------------------------------------------------------------
# Switch statement mutations (MSVC6 comparison chain codegen)
# ---------------------------------------------------------------------------

SWITCH_SOURCE = """\
void f(int uMsg) {
    switch (uMsg) {
        case WM_COMMAND:
            OnCommand();
            break;
        case WM_INITDIALOG:
            OnInitDialog();
            break;
        case WM_INITMENU:
            OnInitMenu();
            break;
        default:
            return;
    }
}
"""


class TestReorderSwitchCases:
    def test_reorders_switch_cases(self) -> None:
        result = mut_reorder_switch_cases(SWITCH_SOURCE, _rng())
        # Order matters: presence + ``!=`` passed a whitespace-only rewrite.
        # _rng() is seeded, so case-label order is pinned exactly (taken from
        # the implementation).
        assert result is not None
        assert result != SWITCH_SOURCE
        labels = [
            line.strip() for line in result.splitlines() if "case " in line or "default:" in line
        ]
        assert labels == [
            "case WM_INITDIALOG:",
            "case WM_COMMAND:",
            "case WM_INITMENU:",
            "default:",
        ], result

    def test_no_match_single_case(self) -> None:
        src = "void f(int x) { switch(x) { case 1: break; } }"
        assert mut_reorder_switch_cases(src, _rng()) is None

    def test_fallthrough_cases_stay_in_place(self) -> None:
        """Case 1 falls into case 2: moving either changes what x == 1 runs."""
        src = (
            "void f(int x) { switch(x) { case 1: y += 1; case 2: y += 2; break; "
            "case 3: y = 3; break; } }"
        )
        for seed in range(16):
            assert mut_reorder_switch_cases(src, random.Random(seed)) is None

    def test_no_switch(self) -> None:
        assert mut_reorder_switch_cases("int f() { return 0; }", _rng()) is None


class TestSwitchToIfChain:
    def test_switch_becomes_if_chain(self) -> None:
        result = mut_switch_to_if_chain(SWITCH_SOURCE, _rng())
        assert result is not None
        assert "switch" not in result
        assert "if (" in result
        assert "else if (" in result
        assert "WM_COMMAND" in result
        assert "WM_INITDIALOG" in result

    def test_preserves_default(self) -> None:
        result = mut_switch_to_if_chain(SWITCH_SOURCE, _rng())
        assert result is not None
        assert "else {" in result

    def test_no_switch(self) -> None:
        assert mut_switch_to_if_chain("int f() { return 0; }", _rng()) is None

    def test_stacked_labels_share_one_branch(self) -> None:
        """``case 1: case 2:`` is one branch; case 1 used to get an empty one."""
        src = (
            "void f(int m) {\n    switch (m) {\n    case 1:\n    case 2: y = 1; break;\n"
            "    case 3: y = 3; break;\n    }\n}\n"
        )
        result = mut_switch_to_if_chain(src, _rng())
        assert result is not None
        assert (
            "if (m == 1 || m == 2) {\n        y = 1;\n    }"
            " else if (m == 3) {\n        y = 3;\n    }"
        ) in result
        assert "empty" not in result

    def test_refuses_a_fallthrough(self) -> None:
        """Case 1 falls into case 2's statements; separate branches would lose them."""
        src = (
            "void f(int m) {\n    switch (m) {\n    case 1: y += 1;\n"
            "    case 2: y += 2; break;\n    }\n}\n"
        )
        for seed in range(8):
            assert mut_switch_to_if_chain(src, random.Random(seed)) is None

    def test_refuses_a_break_that_would_leave_an_enclosing_loop(self) -> None:
        """``if (c) break;`` in a case leaves the switch; in an if chain it leaves the ``for``."""
        src = (
            "void f(int m, int c) {\n    for (;;) {\n        switch (m) {\n"
            "        case 1: if (c) break; y = 1; break;\n        case 2: y = 2; break;\n"
            "        }\n    }\n}\n"
        )
        for seed in range(8):
            assert mut_switch_to_if_chain(src, random.Random(seed)) is None

    def test_keeps_a_break_of_a_loop_inside_a_case(self) -> None:
        src = (
            "void f(int m, int n) {\n    switch (m) {\n"
            "    case 1: for (i = 0; i < n; i++) { if (a[i]) break; } y = 1; break;\n"
            "    case 2: y = 2; break;\n    }\n}\n"
        )
        result = mut_switch_to_if_chain(src, _rng())
        assert result is not None
        assert "switch" not in result
        assert "if (a[i]) break;" in result


class TestSplitSwitch:
    def test_splits_switch_once(self) -> None:
        source = SWITCH_SOURCE.replace("WM_COMMAND", "1").replace("WM_INITDIALOG", "2")
        result = mut_split_switch(source.replace("WM_INITMENU", "3"), _rng())
        assert result is not None
        assert result.count("switch") == 2
        assert "if (" in result
        assert "else" in result

    def test_named_case_values_refused(self) -> None:
        """The ``<=`` pivot needs values it can order; names are not read."""
        assert mut_split_switch(SWITCH_SOURCE, _rng()) is None

    def test_needs_three_cases(self) -> None:
        two_case = "void f(int x) { switch(x) { case 1: break; case 2: break; } }"
        assert mut_split_switch(two_case, _rng()) is None

    def test_no_switch(self) -> None:
        assert mut_split_switch("int f() { return 0; }", _rng()) is None


class TestMoveSwitchDefault:
    def test_moves_switch_default(self) -> None:
        result = mut_move_switch_default(SWITCH_SOURCE, _rng())
        # Position, not presence ("default" is in the input): default must
        # lead.
        assert result is not None
        assert result != SWITCH_SOURCE
        labels = [
            line.strip() for line in result.splitlines() if "case " in line or "default:" in line
        ]
        assert labels[0] == "default:", result
        assert set(labels) == {
            "case WM_COMMAND:",
            "case WM_INITDIALOG:",
            "case WM_INITMENU:",
            "default:",
        }, result

    def test_no_default(self) -> None:
        no_default = "void f(int x) { switch(x) { case 1: break; case 2: break; } }"
        assert mut_move_switch_default(no_default, _rng()) is None

    def test_no_switch(self) -> None:
        assert mut_move_switch_default("int f() { return 0; }", _rng()) is None


class TestIfChainToSwitch:
    def test_if_chain_becomes_switch(self) -> None:
        if_chain = "void f(int x) { if (x == 1) { return 1; } else if (x == 2) { return 2; } else { return 3; } }"
        result = mut_if_chain_to_switch(if_chain, _rng())
        assert result is not None
        assert "switch" in result
        assert "case 1:" in result
        assert "case 2:" in result

    def test_no_if_chain(self) -> None:
        assert mut_if_chain_to_switch("int f() { return 0; }", _rng()) is None


class TestSwitchAddExplicitDefault:
    def test_adds_explicit_default(self) -> None:
        no_default = "void f(int x) { switch(x) { case 1: break; case 2: break; } }"
        result = mut_switch_add_explicit_default(no_default, _rng())
        assert result is not None
        assert "default:" in result

    def test_has_default(self) -> None:
        has_default = "void f(int x) { switch(x) { case 1: break; default: break; } }"
        assert mut_switch_add_explicit_default(has_default, _rng()) is None

    def test_no_switch(self) -> None:
        assert mut_switch_add_explicit_default("int f() { return 0; }", _rng()) is None


class TestWrapInElse:
    def test_wraps_fallthrough_return_in_else(self) -> None:
        ret_early = "void f(int x) { if (x) { return 1; } return 0; }"
        result = mut_wrap_in_else(ret_early, _rng())
        assert result is not None
        # The fall-through return moves into an else block
        assert result.split("else {")[1].strip().startswith("return 0;")
        assert result.count("return 0;") == 1

    def test_no_early_return(self) -> None:
        assert mut_wrap_in_else("int f() { return 0; }", _rng()) is None


class TestSwitchBreakToReturn:
    def test_switch_break_becomes_return(self) -> None:
        with_break = "int f(int x) { switch(x) { case 1: break; } return 0; }"
        result = mut_switch_break_to_return(with_break, _rng())
        assert result is not None
        assert "return 0;" in result
        assert "break;" not in result

    def test_no_break(self) -> None:
        no_break = "int f(int x) { switch(x) { case 1: return 1; } return 0; }"
        assert mut_switch_break_to_return(no_break, _rng()) is None


class TestSplitAndCondition:
    def test_and_condition_splits_into_nested_ifs(self) -> None:
        src = "if (a && b) {\n    x = 1;\n}"
        res = mut_split_and_condition(src, _rng())
        assert res is not None
        assert "if (a) {\n        if (b) {\n    x = 1;\n}" in res

    def test_no_match(self) -> None:
        src = "if (a || b) {\n    x = 1;\n}"
        assert mut_split_and_condition(src, _rng()) is None


class TestSplitOrCondition:
    def test_or_condition_splits_into_else_if(self) -> None:
        src = "if (a || b) {\n    x = 1;\n}"
        res = mut_split_or_condition(src, _rng())
        assert res is not None
        assert "if (a) {\n    x = 1;\n}\n    else if (b) {\n    x = 1;\n}" in res

    def test_no_match(self) -> None:
        src = "if (a && b) {\n    x = 1;\n}"
        assert mut_split_or_condition(src, _rng()) is None


class TestMergeNestedIfs:
    def test_merges_nested_ifs(self) -> None:
        src = "void f() { if (a) {\n    if (b) {\n        x = 1;\n    }\n} }"
        res = mut_merge_nested_ifs(src, _rng())
        assert res is not None
        assert "if ((a) && (b))" in res


class TestExtractConditionToVar:
    def test_extracts_condition_to_temp(self) -> None:
        src = "int f(int a, int b) {\n    if (a == b) {\n        x = 1;\n    }\n}"
        res = mut_extract_condition_to_var(src, _rng())
        assert res is not None
        assert "int _cond_" in res
        assert " = (a == b);" in res


class TestLoopConditionExtraction:
    def test_loop_condition_becomes_break_guard(self) -> None:
        src = "while (a < b) {\n    x = 1;\n}"
        res = mut_loop_condition_extraction(src, _rng())
        assert res is not None
        assert "while (1) {" in res
        assert "if (!(a < b)) break;" in res


class TestExtractArgsToTemps:
    def test_extracts_complex_arg_to_temp(self) -> None:
        src = "void f() { foo(a + b + c); }"
        res = mut_extract_complex_args(src, _rng())
        assert res is not None
        assert "int _t" in res
        assert " = a + b + c;" in res
        assert "foo(_t" in res

    def test_no_match_simple_arg(self) -> None:
        src = "void f() { foo(a); }"
        assert mut_extract_complex_args(src, _rng()) is None

    def test_no_match_string_literal(self) -> None:
        src = 'void f() { foo("hello"); }'
        assert mut_extract_complex_args(src, _rng()) is None

    def test_multiple_args(self) -> None:
        src = "void f() { foo(a, x * y * z, c); }"
        res = mut_extract_complex_args(src, _rng())
        assert res is not None
        assert "int _t" in res
        assert " = x * y * z;" in res
        assert "foo(a, _t" in res


class TestWrongCodeRegression:
    """These operators used to emit semantically wrong or uncompilable code;
    each now either produces correct output or refuses the unsafe case."""

    def test_split_cmp_chain_skips_if_with_else(self) -> None:
        src = "void f() { if (a && b) { x = 1; } else { y = 2; } }"
        assert mut_split_and_condition(src, _rng()) is None

    def test_flatten_nested_if_skips_if_with_else(self) -> None:
        src = "void f() { if (a) { if (b) { x = 1; } } else { y = 2; } }"
        assert mut_merge_nested_ifs(src, _rng()) is None

    def test_flatten_nested_if_skips_inner_else(self) -> None:
        src = "void f() { if (a) { if (b) { x = 1; } else { y = 2; } } }"
        assert mut_merge_nested_ifs(src, _rng()) is None

    def test_while_to_goto_requires_compound_body(self) -> None:
        # Single-statement bodies used to be brace-stripped into garbage (x++; → ++).
        src = "void f() { while (c) i++; }"
        assert mut_while_to_goto_loop(src, _rng()) is None

    def test_while_to_goto_compound_body_still_works(self) -> None:
        src = "void f() { while (c) { i++; } }"
        result = mut_while_to_goto_loop(src, _rng())
        assert result is not None
        assert "goto" in result
        assert quick_validate(result)

    def test_decouple_index_math_declares_temp(self) -> None:
        src = "int f(int *p, int i) { return p[i * 4]; }"
        result = mut_decouple_index_math(src, _rng())
        assert result is not None
        # The temp must be declared (C89) and the comma-expression parenthesized.
        assert "int _off_" in result
        assert "(_off_" in result and ", _off_" in result
        assert quick_validate(result)

    def test_invert_if_else_skips_logical_operators(self) -> None:
        # && ↔ || without negating operands is not De Morgan; must be refused.
        src = "void f() { if (a && b) { x = 1; } else { y = 2; } }"
        assert mut_invert_if_else(src, _rng()) is None

    def test_invert_if_else_comparison_still_works(self) -> None:
        src = "void f() { if (a == b) { x = 1; } else { y = 2; } }"
        result = mut_invert_if_else(src, _rng())
        assert result is not None
        assert "a != b" in result

    def test_extract_complex_args_preserves_return(self) -> None:
        # Used to splice mid-statement: `return _t = h(b, c); g(a, _t);`.
        src = "int g(int a, int b);\nint h(int b, int c);\nint f(int a, int b, int c) {\n    return g(a, h(b, c));\n}"
        result = mut_extract_complex_args(src, _rng())
        assert result is not None
        assert "int _t" in result
        # The assignment precedes the statement; the return still wraps the call.
        assert "_t" in result and "= h(b, c);" in result
        assert "return g(a, _t" in result
        assert quick_validate(result)


class TestRound2Regression:
    """Regression tests for nested-if merging and else-chain inversion."""

    def test_merge_cmp_chain_skips_outer_sibling_statements(self) -> None:
        # Merging would drop `x = 1;` — must refuse.
        src = "void f() { if (a) { x = 1; if (b) { y = 2; } } }"
        assert mut_merge_nested_ifs(src, _rng()) is None

    def test_merge_cmp_chain_pure_nesting_still_works(self) -> None:
        src = "void f() { if (a) { if (b) { y = 2; } } }"
        result = mut_merge_nested_ifs(src, _rng())
        assert result is not None
        assert "&&" in result
        assert quick_validate(result)

    def test_invert_if_else_else_if_chain_stays_braced(self) -> None:
        # A bare `else if` arm must not re-bind the final else (dangling else).
        src = "void f() { if (a < b) { x = 1; } else if (c) { x = 2; } }"
        result = mut_invert_if_else(src, _rng())
        assert result is not None
        # The swapped else-arm is the original consequence, braced.
        assert "else { x = 1; }" in result
        # The original else-if arm becomes the new consequence, braced.
        assert "{ else if (c) { x = 2; } }" not in result  # braces protect binding
        assert quick_validate(result)


class TestReturnToGotoLabelPlacement:
    """The ret_false label must land on a real `return 0;` statement — never
    inside a string literal or before an arbitrary later return."""

    def test_label_lands_on_return_zero_after_goto(self) -> None:
        src = "int f() {\n    if (err) return 0;\n    return 1;\n}"
        result = mut_return_to_goto(src, _rng())
        assert result is not None
        assert "goto ret_false;" in result
        # The error path must return 0, not 1.
        goto_idx = result.index("goto ret_false;")
        label_idx = result.index("ret_false:")
        assert label_idx > goto_idx
        assert "ret_false:\n    return 0;" in result

    def test_string_literal_not_matched(self) -> None:
        src = (
            'int f() {\n    const char *s = "return 0;";\n    if (err) return 0;\n    return 1;\n}'
        )
        result = mut_return_to_goto(src, _rng())
        assert result is not None
        # The label must be a real statement, not injected into the literal.
        assert "ret_false:" in result
        assert '"ret_false:' not in result
        assert quick_validate(result)


class TestReorderElseIf:
    """Swapping else-if branches must guard the second branch with !(first)
    and preserve any trailing else."""

    def test_preserves_trailing_else_and_semantics(self) -> None:
        src = "int f(int a, int b) {\n    if (a) { return 1; } else if (b) { return 2; } else { return 3; }\n}"
        result = mut_reorder_elseif(src, _rng())
        assert result is not None
        # The swapped second branch is guarded: when both hold, A still wins.
        assert "if ((b) && !(a)) { return 2; }" in result
        assert "else if (a) { return 1; }" in result
        assert "else { return 3; }" in result
        assert quick_validate(result)

    def test_without_trailing_else_guarded(self) -> None:
        # Even without a trailing else, the swap must guard the second branch
        # with !(a) so the both-true outcome (A wins) is preserved.
        src = "int f(int a, int b) {\n    if (a) { return 1; } else if (b) { return 2; }\n}"
        result = mut_reorder_elseif(src, _rng())
        assert result is not None
        assert "if ((b) && !(a)) { return 2; }" in result
        assert "else if (a) { return 1; }" in result
        assert quick_validate(result)


class TestHoistRepeatedDeref:
    _SRC = (
        "void f(void) {\n"
        "    if (*(int *)0x415880) {\n"
        "        g = *(int *)0x415880;\n"
        "    }\n"
        "    h = *(int *)0x415880;\n"
        "}\n"
    )

    def test_hoists_repeated_deref(self) -> None:
        result = mut_hoist_repeated_deref(self._SRC, _rng())
        assert result is not None
        # The declaration carries the one remaining copy of the expression.
        assert result.count("*(int *)0x415880") == 1
        assert "void *_ptr" in result
        assert quick_validate(result)

    def test_multibyte_offsets_do_not_garble(self) -> None:
        # AST offsets are UTF-8 bytes; slicing the str shifted indices per
        # multibyte char, dropping the opening brace and inserting the
        # declaration inside the nested if.
        src = "/* caf\u00e9 */\n" + self._SRC
        result = mut_hoist_repeated_deref(src, _rng())
        assert result is not None
        assert "/* caf\u00e9 */" in result
        assert "void f(void) {\n    void *_ptr" in result
        assert result.count("*(int *)0x415880") == 1
        assert quick_validate(result)


class TestCallConvInsertionKeepsBody:
    def test_insert_does_not_delete_the_body(self) -> None:
        """The insert branch captured the whole `function_definition` as
        `@stmt`, and `_apply_query_once` splices `stmt`, so the body vanished
        and the mutant could not compile."""
        src = "int f(int x) { return x + 1; }\n"
        result = mut_toggle_calling_convention(src, _rng())
        assert result is not None
        assert "return x + 1" in result
        # Seeded (_rng) toggle inserts __cdecl; accepting either convention
        # hides a wrong insertion.
        assert "__cdecl f" in result, result
        assert "__stdcall" not in result, result
        assert quick_validate(result)


class TestRedundantParensSkipsFunctionName:
    def test_declared_name_is_not_wrapped(self) -> None:
        """`int (f)(int x) { ... }` is legal C but the validator's function-start
        gate rejects it, so the mutant never reached the compiler."""
        src = "int f(int x) { return x + 1; }\n"
        applied = 0
        for seed in range(20):
            result = mut_add_redundant_parens(src, random.Random(seed))
            if result is None:
                continue
            applied += 1
            assert not result.startswith("int (f)"), result
            assert quick_validate(result), result
        assert applied >= 1, "mut_add_redundant_parens never applied across 20 seeds"


class TestPragmaAnchorOrdering:
    """Pragma levers must not separate an ADDRESS anchor from its definition.

    The anchor scan allows comments and blank lines between the marker and the
    definition; a directive in between breaks it, which makes the mutant
    unmeasurable (GA champions hit this on guild-rebrew).
    """

    ANCHORED = "/* ADDRESS: GOLDTL 0x401000 */\nint f(void){\n    return 1;\n}\n"

    @staticmethod
    def _definition_line_after_anchor(source: str) -> int:
        lines = source.splitlines()
        anchor = next(index for index, line in enumerate(lines) if "ADDRESS:" in line)
        definition = next(index for index, line in enumerate(lines) if line.startswith("int f"))
        return definition - anchor

    def test_check_stack_lands_before_the_anchor(self) -> None:
        out = mut_toggle_check_stack_pragma(self.ANCHORED, _rng())
        assert out is not None
        assert out.splitlines()[0] == "#pragma check_stack(off)"
        assert out.splitlines()[1] == "/* ADDRESS: GOLDTL 0x401000 */"
        # the anchor stays directly above the definition
        assert self._definition_line_after_anchor(out) == 1
        assert quick_validate(out)

    def test_auto_inline_lands_before_the_anchor(self) -> None:
        out = mut_add_auto_inline_pragma(self.ANCHORED, _rng())
        assert out is not None
        assert out.splitlines()[0] == "#pragma auto_inline(off)"
        assert out.splitlines()[1] == "/* ADDRESS: GOLDTL 0x401000 */"
        assert out.splitlines()[-1] == "#pragma auto_inline(on)"
        assert self._definition_line_after_anchor(out) == 1
        assert quick_validate(out)

    def test_no_anchor_still_prepends(self) -> None:
        source = "int f(void){\n    return 1;\n}\n"
        out = mut_toggle_check_stack_pragma(source, _rng())
        assert out is not None
        assert out.startswith("#pragma check_stack(off)")
        assert out.splitlines()[1] == "int f(void){"
        assert quick_validate(out)
