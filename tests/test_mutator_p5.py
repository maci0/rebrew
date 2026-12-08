"""Tests for Phase 5 mutation operators in rebrew.matcher.mutator."""

import random
import re

import pytest

from rebrew.matcher.mutator import (
    ALL_MUTATIONS,
    mut_commute_add_general,
    mut_commute_bit_and,
    mut_commute_bit_or,
    mut_commute_bit_xor,
    mut_commute_mul_general,
    mut_inject_block_register,
    mut_inject_dummy_registers,
    mut_retype_local_equiv,
    mut_zero_to_bitand,
)

_RNG_SEED = 42


def _rng() -> random.Random:
    """Return a fresh RNG with a fixed seed for deterministic, order-independent tests."""
    return random.Random(_RNG_SEED)


# ---------------------------------------------------------------------------
# 1. Commutative bitwise operand swapping
# ---------------------------------------------------------------------------


class TestCommuteBitwiseOps:
    def test_swap_or(self) -> None:
        src = "void f() {\n    x = a | b;\n}"
        res = mut_commute_bit_or(src, _rng())
        assert res == "void f() {\n    x = b | a;\n}"

    def test_swap_and(self) -> None:
        src = "void f() {\n    x = a & b;\n}"
        res = mut_commute_bit_and(src, _rng())
        assert res == "void f() {\n    x = b & a;\n}"

    def test_swap_xor(self) -> None:
        src = "void f() {\n    x = a ^ b;\n}"
        res = mut_commute_bit_xor(src, _rng())
        assert res == "void f() {\n    x = b ^ a;\n}"

    def test_each_operator_ignores_the_other_bitwise_ops(self) -> None:
        """``a | b`` in the xor result would let a wrong-operator swap pass."""
        assert mut_commute_bit_xor("void f() {\n    x = a & b;\n}", _rng()) is None
        assert mut_commute_bit_xor("void f() {\n    x = a | b;\n}", _rng()) is None
        assert mut_commute_bit_and("void f() {\n    x = a | b;\n}", _rng()) is None
        assert mut_commute_bit_or("void f() {\n    x = a & b;\n}", _rng()) is None

    def test_no_swap_identical(self) -> None:
        src = "void f() {\n    x = a | a;\n}"
        res = mut_commute_bit_or(src, _rng())
        assert res is None  # identical operands → no change

    def test_complex_subexpressions(self) -> None:
        src = "void f() {\n    x = (w >> 8) | (w << 8);\n}"
        res = mut_commute_bit_or(src, _rng())
        assert res is not None
        # Both operands occur in src too; only order proves the swap.
        assert res.index("(w << 8)") < res.index("(w >> 8)"), res


# ---------------------------------------------------------------------------
# 2. Generalized arithmetic commutative swaps
# ---------------------------------------------------------------------------


class TestCommuteGeneralArith:
    def test_swap_complex_add(self) -> None:
        src = "void f() {\n    *lpDest = (WORD)((w >> 8) + (w << 8));\n}"
        res = mut_commute_add_general(src, _rng())
        assert res is not None
        # The swap should put (w << 8) before (w >> 8); both occur in src.
        assert res.index("(w << 8)") < res.index("(w >> 8)"), res

    def test_swap_complex_mul(self) -> None:
        src = "void f() {\n    x = (a + 1) * (b + 2);\n}"
        res = mut_commute_mul_general(src, _rng())
        assert res is not None
        assert res.index("(b + 2)") < res.index("(a + 1)"), res

    def test_no_swap_identical_add(self) -> None:
        src = "void f() {\n    x = a + a;\n}"
        res = mut_commute_add_general(src, _rng())
        assert res is None


# ---------------------------------------------------------------------------
# 3. Block-scoped register injection
# ---------------------------------------------------------------------------


class TestInjectBlockRegister:
    def test_wrap_loop_body(self) -> None:
        src = "void f() {\n    while (x) {\n        a = 1;\n    }\n}"
        res = mut_inject_block_register(src, _rng())
        # Exact output: `a = 1;` is in src too, so substring-only asserts
        # would pass an identity (return-src) mutator.
        assert res == (
            "void f() {\n    while (x) {\n        register int _reg_81;\n"
            "        a = 1;\n    \n    }\n}"
        ), res

    def test_wrap_adjacent_stmts(self) -> None:
        src = "void f() {\n    a = 1;\n    b = 2;\n}"
        res = mut_inject_block_register(src, _rng())
        assert res == (
            "void f() {\n    {\n        register int _reg_81;\n"
            "        a = 1;\n        b = 2;\n    }\n}"
        ), res

    def test_no_duplicate_reg_name(self) -> None:
        # Force a specific RNG seed where _reg_N collides
        rng = random.Random(0)
        reg_id = rng.randint(0, 99)
        name = f"_reg_{reg_id}"
        src = f"void f() {{\n    int {name};\n    a = 1;\n    b = 2;\n}}"
        # Re-seed to get same _reg_N
        rng2 = random.Random(0)
        res = mut_inject_block_register(src, rng2)
        assert res is None  # should refuse to add duplicate


# ---------------------------------------------------------------------------
# 4. Equivalent-size local type retyping
# ---------------------------------------------------------------------------


class TestRetypeLocalEquiv:
    @pytest.mark.parametrize(
        ("decl", "expected"),
        [
            ("int count;", "DWORD count"),
            ("DWORD count;", "long count"),
            ("register int count;", "register DWORD count"),
        ],
    )
    def test_retypes_local(self, decl: str, expected: str) -> None:
        src = f"void f() {{\n    {decl}\n    count = 0;\n}}"
        res = mut_retype_local_equiv(src, _rng())
        # Exact output: `expected in res` alone also holds for an identity
        # result on the register case partial retype; pin old type removal.
        assert res == f"void f() {{\n    {expected};\n    count = 0;\n}}", res

    def test_unsupported_type_no_match(self) -> None:
        src = "void f() {\n    HANDLE h;\n    h = 0;\n}"
        res = mut_retype_local_equiv(src, _rng())
        assert res is None


# ---------------------------------------------------------------------------
# 5. Zero-to-bitand transform
# ---------------------------------------------------------------------------


class TestZeroToBitand:
    def test_forward(self) -> None:
        src = "void f() {\n    x = 0;\n}"
        res = mut_zero_to_bitand(src, _rng())
        # Exact output: "x = 0;" substring check on reverse would pass identity.
        assert res == "void f() {\n    x &= 0;\n}", res

    def test_reverse(self) -> None:
        src = "void f() {\n    x &= 0;\n}"
        res = mut_zero_to_bitand(src, _rng())
        assert res == "void f() {\n    x = 0;\n}", res

    def test_skips_for_init(self) -> None:
        src = "void f() {\n    for (i = 0; i < 10; i++) {\n        a = 1;\n    }\n}"
        res = mut_zero_to_bitand(src, _rng())
        # for-loop initializer should be skipped — no candidates
        assert res is None


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------


class TestPhase5Registration:
    def test_new_mutators_registered(self) -> None:
        names = {m.__name__ for m in ALL_MUTATIONS}
        expected = {
            "mut_commute_bit_or",
            "mut_commute_bit_and",
            "mut_commute_bit_xor",
            "mut_commute_add_general",
            "mut_commute_mul_general",
            "mut_inject_block_register",
            "mut_inject_dummy_registers",
            "mut_retype_local_equiv",
            "mut_zero_to_bitand",
        }
        assert expected.issubset(names), f"Missing: {expected - names}"


# ---------------------------------------------------------------------------
# 6. Register pressure manipulation — mut_inject_dummy_registers
# ---------------------------------------------------------------------------


class TestInjectDummyRegisters:
    def test_injects_register_int(self) -> None:
        src = "int foo(int a, int b) {\n    return a + b;\n}"
        res = mut_inject_dummy_registers(src, random.Random(42))
        # Exact output: substring asserts would pass a mutator that
        # returned src unchanged (no dummy register injected).
        assert res == (
            "int foo(int a, int b) {\n    register int _dummy_reg_94 = 0;\n    return a + b;\n}"
        ), res

    def test_injects_1_to_3_declarations(self) -> None:
        src = "int foo(int a) {\n    return a;\n}"
        # Run several seeds and check we get varying counts
        counts: set[int] = set()
        applied = 0
        for seed in range(100):
            res = mut_inject_dummy_registers(src, random.Random(seed))
            if res is None:
                continue
            applied += 1
            n = res.count("register int _dummy_reg_")
            assert 1 <= n <= 3
            counts.add(n)
        assert applied >= 50, f"expected most seeds to apply, got {applied}/100"
        # With 100 seeds we should see at least 2 different counts
        assert len(counts) >= 2

    def test_no_duplicate_names(self) -> None:
        src = "int foo() {\n    return 0;\n}"
        applied = 0
        for seed in range(50):
            res = mut_inject_dummy_registers(src, random.Random(seed))
            if res is None:
                continue
            applied += 1
            # Extract all _dummy_reg_NN names
            names = re.findall(r"_dummy_reg_\d+", res)
            assert len(names) == len(set(names)), f"Duplicate names in seed {seed}: {names}"
        assert applied >= 25, f"expected most seeds to apply, got {applied}/50"

    def test_skips_if_name_collision(self) -> None:
        src = "int foo() {\n    register int _dummy_reg_42 = 0;\n    return 0;\n}"
        # Seed 42 draws _dummy_reg_94 (no collision with the existing
        # _dummy_reg_42), so the mutation applies; a production change that
        # returned None or re-emitted _dummy_reg_42 must fail here, not pass
        # through the old either/or guard.
        res = mut_inject_dummy_registers(src, random.Random(42))
        assert res == (
            "int foo() {\n"
            "    register int _dummy_reg_94 = 0;\n"
            "    register int _dummy_reg_42 = 0;\n"
            "    return 0;\n}"
        )

    def test_no_function_returns_none(self) -> None:
        src = "int x = 5;"
        res = mut_inject_dummy_registers(src, random.Random(42))
        assert res is None


class TestMutDummyStackVars:
    """Dedicated tests for mut_dummy_stack_vars (volatile stack-pad injection)."""

    def test_injects_volatile_pad_into_body(self) -> None:
        from rebrew.matcher.mutator import mut_dummy_stack_vars

        src = "int foo(void) { return 1; }\n"
        res = mut_dummy_stack_vars(src, random.Random(42))
        assert res is not None  # clean source never collides with _spad_N
        assert res != src
        # Seed 42 injects the char[20] pad; the int form is covered by the
        # seed sweep below (test_injected_size_matches_volatile_char_array).
        assert "volatile char _spad_3[20];" in res, res
        # The function definition and original body are preserved.
        assert "int foo(void) {" in res
        assert "return 1;" in res

    def test_injected_size_matches_volatile_char_array(self) -> None:
        from rebrew.matcher.mutator import mut_dummy_stack_vars, quick_validate

        # Force a non-4 size by exhausting seed 0..99 for the 4-byte path:
        # _STACK_PAD_SIZES contains exactly one 4; assert any non-int
        # declaration carries the [N] array plus a first-element write placed
        # where C89 allows a statement (after the block's declarations).
        src = "int foo(void) { return 1; }\n"
        seen = set()
        for seed in range(300):
            res = mut_dummy_stack_vars(src, random.Random(seed))
            if res is None:
                continue
            if "volatile char _spad_" in res:
                m = re.search(r"_spad_(\d+)\[(\d+)\];", res)
                assert m, res
                write = f"_spad_{m.group(1)}[0] = 0;"
                assert write in res, res
                assert res.index(write) > m.end(), res
                assert quick_validate(res), res
                seen.add("char")
            elif "volatile int _spad_" in res:
                seen.add("int")
        assert seen == {"char", "int"}, f"expected both pad paths across seeds, got {seen}"

    def test_no_function_body_returns_none(self) -> None:
        from rebrew.matcher.mutator import mut_dummy_stack_vars

        src = "int g_global = 5;\n"
        assert mut_dummy_stack_vars(src, random.Random(42)) is None

    def test_exhausted_pad_names_returns_none(self) -> None:
        from rebrew.matcher.mutator import mut_dummy_stack_vars

        # All _spad_0.._spad_99 names already present → no room to inject.
        src = (
            "int foo(void) { " + " ".join(f"int _spad_{i};" for i in range(100)) + " return 1; }\n"
        )
        assert mut_dummy_stack_vars(src, random.Random(42)) is None


class TestMutHoistRepeatedDeref:
    """Hoist repeated absolute-pointer dereferences into a kept-live local."""

    def test_hoists_repeated_address(self) -> None:
        import random

        from rebrew.matcher.mutator import mut_hoist_repeated_deref

        src = (
            "void f(void) {\n"
            "    void *p;\n"
            "    if (!*(void **)0x415880) return;\n"
            "    p = *(void **)(*(char **)0x415880 + 0x14);\n"
            "    if (p) { *(void **)(*(char **)0x415880 + 0x14) = 0; }\n"
            "}\n"
        )
        out = mut_hoist_repeated_deref(src, random.Random(1))
        assert out is not None
        assert "void *_ptr" in out
        # Exactly one occurrence of the address remains (the initializer).
        assert out.count("0x415880") == 1
        # The guard and the field access read the hoisted local.
        assert "if (!_ptr" in out
        assert "+ 0x14" in out and "_ptr" in out

    def test_single_deref_no_change(self) -> None:
        import random

        from rebrew.matcher.mutator import mut_hoist_repeated_deref

        src = "void f(void) { if (!*(void **)0x415880) return; }\n"
        assert mut_hoist_repeated_deref(src, random.Random(1)) is None

    def test_distinct_addresses_no_change(self) -> None:
        import random

        from rebrew.matcher.mutator import mut_hoist_repeated_deref

        src = (
            "void f(void) {\n"
            "    if (!*(void **)0x1000) return;\n"
            "    if (!*(void **)0x2000) return;\n"
            "}\n"
        )
        assert mut_hoist_repeated_deref(src, random.Random(1)) is None

    def test_mutation_registered(self) -> None:
        from rebrew.matcher.mutator import ALL_MUTATIONS, mut_hoist_repeated_deref

        assert mut_hoist_repeated_deref in ALL_MUTATIONS
