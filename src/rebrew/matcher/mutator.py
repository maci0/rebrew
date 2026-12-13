"""mutator.py – Unified C source mutation engine for GA-based binary matching.

Provides mutation functions that transform C89 source code to explore
the MSVC6 code generation space.  Uses tree-sitter AST for most mutations,
with regex fallback for complex multi-statement patterns.

Public API: ``mutate_code(source, rng, track_mutation=False,
mutation_weights=None)`` applies a random mutation.  When ``track_mutation=True``,
returns ``(mutated_source, mutation_name)`` instead of just str.  Returns original
source unchanged if all attempts fail, paired with ``"none"`` when tracking.
"""

from __future__ import annotations

import logging
import threading
from collections import OrderedDict
from typing import Any, Literal, overload
lazy import itertools
lazy import math
lazy import random
lazy from bisect import bisect_right
lazy from collections.abc import Callable

from rebrew.matcher.mutations.basic import (
    compute_population_diversity,
    crossover,
    mut_accum_to_early_return,
    mut_add_cast,
    mut_add_redundant_parens,
    mut_add_register_keyword,
    mut_bitand_to_if_false,
    mut_change_array_index_order,
    mut_change_param_order,
    mut_change_return_type,
    mut_combine_ptr_arith,
    mut_comparison_boundary,
    mut_compound_assign_toggle,
    mut_demorgan,
    mut_dowhile_to_while,
    mut_duplicate_loop_body,
    mut_early_return_to_accum,
    mut_extract_else_body,
    mut_flip_eq_zero,
    mut_flip_lt_ge,
    mut_fold_constant_add,
    mut_for_to_while,
    mut_goto_to_return,
    mut_guard_clause,
    mut_hoist_return,
    mut_if_false_to_bitand,
    mut_if_to_ternary,
    mut_insert_noop_block,
    mut_int_to_pointer_param,
    mut_introduce_local_alias,
    mut_introduce_temp_for_call,
    mut_invert_loop_direction,
    mut_materialize_constant,
    mut_merge_declaration_init,
    mut_negate_condition,
    mut_pointer_to_int_param,
    mut_postpre_increment,
    mut_reassociate_add,
    mut_remove_cast,
    mut_remove_register_keyword,
    mut_remove_temp_var,
    mut_reorder_declarations,
    mut_reorder_elseif,
    mut_return_to_goto,
    mut_sink_return,
    mut_split_declaration_init,
    mut_split_ptr_arith,
    mut_struct_vs_ptr_access,
    mut_swap_adjacent_declarations,
    mut_swap_adjacent_stmts,
    mut_swap_and_operands,
    mut_swap_eq_operands,
    mut_swap_if_else,
    mut_swap_ne_operands,
    mut_swap_or_operands,
    mut_ternary_to_if,
    mut_toggle_bool_not,
    mut_toggle_calling_convention,
    mut_toggle_char_signedness,
    mut_toggle_signedness,
    mut_toggle_volatile,
    mut_tweak_integer_literal,
    mut_unfold_constant_add,
    mut_volatile_access,
    mut_while_to_dowhile,
    mut_while_to_for,
    mut_xor_zero_toggle,
    preamble_is_clean,
    quick_validate,
    split_preamble_body,
)
from rebrew.matcher.mutations.codegen import (
    mut_commute_add_general,
    mut_commute_bit_and,
    mut_commute_bit_or,
    mut_commute_bit_xor,
    mut_commute_mul_general,
    mut_dummy_stack_vars,
    mut_extract_complex_args,
    mut_hoist_repeated_deref,
    mut_inject_block_register,
    mut_inject_dummy_registers,
    mut_invert_if_else,
    mut_retype_local_equiv,
    mut_zero_to_bitand,
)
from rebrew.matcher.mutations.logical import (
    mut_add_loop_break,
    mut_commute_float_operands,
    mut_extract_condition_to_var,
    mut_hoist_common_tail,
    mut_if_else_call_to_ternary_arg,
    mut_loop_condition_extraction,
    mut_loop_to_memcpy,
    mut_memcpy_to_loop,
    mut_merge_nested_ifs,
    mut_register_param,
    mut_remove_loop_break,
    mut_sink_common_tail,
    mut_split_and_condition,
    mut_split_or_condition,
    mut_ternary_arg_to_if_else_call,
    mut_toggle_dllimport,
    mut_unregister_param,
    mut_widen_local_type,
)
from rebrew.matcher.mutations.pragmas import (
    mut_add_auto_inline_pragma,
    mut_add_intrinsic_pragma,
    mut_add_optimize_pragma,
    mut_remove_auto_inline_pragma,
    mut_remove_intrinsic_pragma,
    mut_remove_optimize_pragma,
    mut_toggle_check_stack_pragma,
)
from rebrew.matcher.mutations.structural import (
    mut_add_volatile_intermediate,
    mut_array_to_ptr_arith,
    mut_call_prototype_view,
    mut_cast_to_bitmask,
    mut_compare_negate_to_ternary,
    mut_decouple_index_math,
    mut_home_byte_in_param_slot,
    mut_if_chain_to_switch,
    mut_inject_dummy_array,
    mut_inject_dummy_var,
    mut_move_switch_default,
    mut_preinit_byte_load,
    mut_ptr_arith_to_array,
    mut_reorder_register_vars,
    mut_reorder_switch_cases,
    mut_scope_variable,
    mut_split_switch,
    mut_swap_register_keywords,
    mut_switch_add_explicit_default,
    mut_switch_break_to_return,
    mut_switch_to_if_chain,
    mut_ternary_lift_constant,
    mut_walk_in_parameter,
    mut_while_to_goto_loop,
    mut_wrap_in_else,
)
lazy from rebrew.matcher.ast_engine import encode_source
lazy from rebrew.matcher.mutations.runtime import (
    MUTATION_ATTEMPTS,
    get_target_range,
    set_target_range,
)

logger = logging.getLogger(__name__)

#: Names of mutations that raised; each is warned about once per process.
_FAILED_MUTATIONS: set[str] = set()


_BUILTIN_MUTATIONS = [
    mut_hoist_repeated_deref,
    mut_tweak_integer_literal,
    mut_flip_eq_zero,
    mut_flip_lt_ge,
    mut_add_redundant_parens,
    mut_swap_eq_operands,
    mut_swap_ne_operands,
    mut_reassociate_add,
    mut_swap_or_operands,
    mut_swap_and_operands,
    mut_toggle_bool_not,
    mut_return_to_goto,
    mut_goto_to_return,
    mut_swap_if_else,
    mut_add_cast,
    mut_remove_cast,
    mut_toggle_volatile,
    # --- Per-access qualifier and constant materialization (MSVC6 codegen
    #     levers a declaration-level qualifier cannot reach) ---
    mut_volatile_access,
    mut_materialize_constant,
    mut_add_register_keyword,
    mut_remove_register_keyword,
    mut_if_false_to_bitand,
    mut_reorder_elseif,
    mut_bitand_to_if_false,
    mut_introduce_temp_for_call,
    mut_remove_temp_var,
    mut_toggle_signedness,
    mut_swap_adjacent_declarations,
    mut_split_declaration_init,
    mut_merge_declaration_init,
    mut_while_to_dowhile,
    mut_dowhile_to_while,
    mut_early_return_to_accum,
    mut_accum_to_early_return,
    mut_pointer_to_int_param,
    mut_int_to_pointer_param,
    mut_duplicate_loop_body,
    mut_fold_constant_add,
    mut_unfold_constant_add,
    mut_change_array_index_order,
    mut_struct_vs_ptr_access,
    mut_change_return_type,
    mut_combine_ptr_arith,
    mut_split_ptr_arith,
    mut_change_param_order,
    mut_toggle_calling_convention,
    mut_toggle_char_signedness,
    mut_comparison_boundary,
    mut_insert_noop_block,
    mut_introduce_local_alias,
    mut_reorder_declarations,
    mut_extract_else_body,
    mut_for_to_while,
    mut_while_to_for,
    mut_if_to_ternary,
    mut_ternary_to_if,
    mut_hoist_return,
    mut_sink_return,
    mut_swap_adjacent_stmts,
    mut_guard_clause,
    mut_invert_loop_direction,
    mut_compound_assign_toggle,
    mut_demorgan,
    mut_postpre_increment,
    mut_xor_zero_toggle,
    mut_negate_condition,
    # --- MSVC6 structural mutations ---
    mut_while_to_goto_loop,
    mut_inject_dummy_var,
    mut_inject_dummy_array,
    mut_scope_variable,
    mut_array_to_ptr_arith,
    mut_ptr_arith_to_array,
    mut_decouple_index_math,
    mut_preinit_byte_load,
    mut_cast_to_bitmask,
    mut_swap_register_keywords,
    mut_add_volatile_intermediate,
    mut_reorder_register_vars,
    # --- Switch statement mutations (MSVC6 comparison chain codegen) ---
    mut_reorder_switch_cases,
    mut_switch_to_if_chain,
    mut_split_switch,
    mut_move_switch_default,
    # --- Control flow & switch edge cases ---
    mut_if_chain_to_switch,
    mut_switch_add_explicit_default,
    mut_wrap_in_else,
    mut_switch_break_to_return,
    # --- Logical and evaluation mutations ---
    mut_split_and_condition,
    mut_merge_nested_ifs,
    mut_split_or_condition,
    mut_extract_condition_to_var,
    mut_loop_condition_extraction,
    # --- MSVC6 type-width and code-generation mutations ---
    mut_widen_local_type,
    mut_toggle_dllimport,
    mut_memcpy_to_loop,
    mut_loop_to_memcpy,
    mut_commute_float_operands,
    # --- Parameter register and loop-break mutations ---
    mut_register_param,
    mut_unregister_param,
    mut_remove_loop_break,
    mut_add_loop_break,
    mut_if_else_call_to_ternary_arg,
    mut_ternary_arg_to_if_else_call,
    mut_hoist_common_tail,
    mut_sink_common_tail,
    # --- Operand order, block registers, local types, and bitwise clearing ---
    mut_commute_bit_or,
    mut_commute_bit_and,
    mut_commute_bit_xor,
    mut_commute_add_general,
    mut_commute_mul_general,
    mut_inject_block_register,
    mut_retype_local_equiv,
    mut_zero_to_bitand,
    # --- Branch layout, stack padding, and inversion ---
    mut_invert_if_else,
    mut_dummy_stack_vars,
    mut_inject_dummy_registers,
    mut_extract_complex_args,
    # --- Lever operators: shapes a real MSVC6 build keys its codegen off ---
    mut_ternary_lift_constant,
    mut_compare_negate_to_ternary,
    mut_walk_in_parameter,
    mut_home_byte_in_param_slot,
    mut_call_prototype_view,
    # --- Pragma levers: #pragma optimize / intrinsic / check_stack /
    #     auto_inline (codegen switches that flags cannot reach) ---
    mut_add_optimize_pragma,
    mut_remove_optimize_pragma,
    mut_add_intrinsic_pragma,
    mut_remove_intrinsic_pragma,
    mut_toggle_check_stack_pragma,
    mut_add_auto_inline_pragma,
    mut_remove_auto_inline_pragma,
]

# ---------------------------------------------------------------------------
# Registry assembly: packaged mutations + entry-point mutations
# ---------------------------------------------------------------------------

#: Entry-point group registering extra GA mutations: ``module:attr`` naming a
#: callable ``(source: str, rng: random.Random) -> str | None`` (like the
#: ``mut_*`` operators). Discovered mutations join ``ALL_MUTATIONS``; a
#: duplicate name is skipped with a warning, keeping the packaged operator (the
#: GA must never pick between two operators of one name).
MUTATION_ENTRY_POINT_GROUP = "rebrew.mutations"


def _merge_entry_point_mutations() -> list[Callable[..., str | None]]:
    """The full mutation list: packaged operators + ``rebrew.mutations``.

    An optional registry: a broken or conflicting plugin mutation is
    skipped with a warning (the GA keeps the packaged operators) instead of
    bricking ``rebrew match run``."""
    from rebrew.registry import RegistryError, iter_optional_callables, merge_into

    merged: dict[str, Callable[..., str | None]] = {m.__name__: m for m in _BUILTIN_MUTATIONS}
    for reg, mut_fn in iter_optional_callables(
        MUTATION_ENTRY_POINT_GROUP,
        logger,
        expected="mutation",
        sort_key=lambda reg: (reg.name, reg.module, reg.attr),
    ):
        try:
            merge_into(merged, reg.name, mut_fn, reg.origin, group=reg.group)
        except RegistryError as exc:
            logger.warning("skipping %s registration %r: %s", reg.group, reg.name, exc)
    return list(merged.values())


ALL_MUTATIONS = _merge_entry_point_mutations()
#: Pairs each ``ALL_MUTATIONS`` rebind with its weight-memo clear so a GA
#: thread in :func:`mutate_code` never reads weights for another list
#: (``rng.choices`` raises on length mismatch).
_MUTATIONS_LOCK = threading.Lock()

#: Cumulative weights by ``(population identity, weights snapshot)`` under
#: ``_MUTATIONS_LOCK``, LRU-ordered. A single slot thrashes when two GA runs
#: with different weights share the process (batch workers): alternating
#: dicts recomputed the O(M) weight list on every call. Bounded so a stream
#: of one-off dicts cannot grow it without limit; overflow evicts the least
#: recently used entry. Cleared when :data:`ALL_MUTATIONS` is rebound (the
#: memo is positional over it).
_WEIGHT_MEMO_MAX = 8
_WEIGHT_MEMO: OrderedDict[tuple[int, tuple[tuple[Any, ...], ...]], tuple[float, ...] | None] = (
    OrderedDict()
)
_WEIGHT_MEMO_POPULATION: list[Callable[..., str | None]] | None = None
_WEIGHT_MEMO_LAST_KEY: tuple[int, tuple[tuple[Any, ...], ...]] | None = None
_POPULATION_NAMES: tuple[str, ...] = ()
_MISSING: Any = object()


def _clear_weight_memo() -> None:
    """Drop the weight memo under :data:`_MUTATIONS_LOCK` (tests/refresh)."""
    global _WEIGHT_MEMO_POPULATION, _WEIGHT_MEMO_LAST_KEY, _POPULATION_NAMES
    with _MUTATIONS_LOCK:
        _WEIGHT_MEMO.clear()
        _WEIGHT_MEMO_POPULATION = None
        _WEIGHT_MEMO_LAST_KEY = None
        _POPULATION_NAMES = ()


def export_bindings(names: list[str]) -> dict[str, Any]:
    """Snapshot of the named bindings under the mutations lock.

    Used by :mod:`rebrew.matcher`'s lazy export fill so a concurrent
    :func:`refresh_mutations` cannot leave the package holding a population
    list that no longer matches :func:`mutate_code`.  *names* is typically
    this module's ``__all__``; missing names are skipped (partial import).
    """
    with _MUTATIONS_LOCK:
        return {name: globals()[name] for name in names if name in globals()}


def refresh_mutations() -> list[Callable[..., str | None]]:
    """Re-run discovery and refresh the :data:`ALL_MUTATIONS` snapshot.

    Long-lived GA runs can pick up mutation plugins installed after startup
    without a restart."""
    global ALL_MUTATIONS, _WEIGHT_MEMO_POPULATION, _WEIGHT_MEMO_LAST_KEY, _POPULATION_NAMES
    import sys

    merged = _merge_entry_point_mutations()
    with _MUTATIONS_LOCK:
        ALL_MUTATIONS = merged
        # The weight memo is positional over ALL_MUTATIONS.
        _WEIGHT_MEMO.clear()
        _WEIGHT_MEMO_POPULATION = None
        _WEIGHT_MEMO_LAST_KEY = None
        _POPULATION_NAMES = ()
        # ``rebrew.matcher.__getattr__`` / ``_load_mutator_exports`` cache this
        # list on the package; leave it pointing at the new snapshot so a
        # concurrent ``from rebrew.matcher import ALL_MUTATIONS`` cannot keep
        # serving the pre-refresh population while ``mutate_code`` uses the new
        # one (``rng.choices`` length mismatch, or silent wrong operators).
        pkg = sys.modules.get("rebrew.matcher")
        if pkg is not None and "ALL_MUTATIONS" in pkg.__dict__:
            pkg.__dict__["ALL_MUTATIONS"] = merged
    return list(merged)


# Re-export only PACKAGED operators (module attributes here, so
# `from .mutator import *` binds them). Plugin mutations (rebrew.mutations)
# live in the plugin's module: they join ALL_MUTATIONS, never __all__.
# String-literal base list lets the type checker resolve `import *` re-exports; extend()
# avoids a starred expression (PLE0604).
__all__ = [
    "ALL_MUTATIONS",
    "MUTATION_ATTEMPTS",
    "MutationLog",
    "compute_population_diversity",
    "crossover",
    "export_bindings",
    "get_target_range",
    "mutate_chain",
    "mutate_code",
    "quick_validate",
    "refresh_mutations",
    "set_target_range",
    "split_preamble_body",
]
__all__ += [m.__name__ for m in _BUILTIN_MUTATIONS]


def _weights_key(mutation_weights: dict[str, float]) -> tuple[tuple[Any, ...], ...]:
    """Snapshot of *mutation_weights* for the weight memo, in dict order.

    Plain ``tuple(items)`` (no sort): the GA reuses one dict, so this is the
    looked-up key. NaN still hits when the same float object is reused
    (tuple equality has an identity shortcut); a fresh NaN object misses
    and recomputes identical weights — a lost hit, never a wrong result.
    """
    return tuple(mutation_weights.items())


def _cum_weights_locked(
    mutation_weights: dict[str, float], population: list[Callable[..., str | None]]
) -> tuple[float, ...] | None:
    """Cumulative weights for *population*, memoized one slot under the lock.

    Caller holds :data:`_MUTATIONS_LOCK` and passes the
    :data:`ALL_MUTATIONS` snapshot it read under the same lock, so the
    positional result can never describe another population.
    """
    global _WEIGHT_MEMO_POPULATION, _WEIGHT_MEMO_LAST_KEY, _POPULATION_NAMES
    key = _weights_key(mutation_weights)
    if population is not _WEIGHT_MEMO_POPULATION:
        # A rebound population (refresh) invalidates every positional entry.
        _WEIGHT_MEMO.clear()
        _WEIGHT_MEMO_POPULATION = population
        _WEIGHT_MEMO_LAST_KEY = None
        _POPULATION_NAMES = tuple(getattr(m, "__name__", type(m).__name__) for m in population)
    memo_key = (id(population), key)
    cached = _WEIGHT_MEMO.get(memo_key, _MISSING)
    if cached is not _MISSING:
        if memo_key != _WEIGHT_MEMO_LAST_KEY:
            _WEIGHT_MEMO.move_to_end(memo_key)
            _WEIGHT_MEMO_LAST_KEY = memo_key
        return cached
    result = _build_cum_weights(mutation_weights, _POPULATION_NAMES)
    _WEIGHT_MEMO[memo_key] = result
    _WEIGHT_MEMO_LAST_KEY = memo_key
    while len(_WEIGHT_MEMO) > _WEIGHT_MEMO_MAX:
        _WEIGHT_MEMO.popitem(last=False)
    return result


def _build_cum_weights(
    mapping: dict[str, float], names: tuple[str, ...]
) -> tuple[float, ...] | None:
    """Build cumulative weights from *mapping* aligned with *names*."""
    # ``rng.choices`` rejects a non-finite total; negative weights poison the
    # cumulative walk. NaN/inf/negative weights read as 0.0 (never drawn),
    # like the all-zero fallback below.
    get = mapping.get
    weights = [w if _finite_positive_weight(w) else 0.0 for w in (get(name, 1.0) for name in names)]
    peak = max(weights, default=0.0)
    if peak <= 0.0:
        return None
    # Scale by the max weight before accumulating: two finite 1e308 weights
    # sum to inf, and ``rng.choices`` rejects a non-finite total. Relative
    # weights are unchanged by a common positive scale.
    if peak > 1.0:
        weights = [w / peak for w in weights]
    return tuple(itertools.accumulate(weights))


def _mutation_weight_list(
    weights_key: tuple[tuple[Any, ...], ...],
    population: list[Callable[..., str | None]] | None = None,
) -> tuple[float, ...] | None:
    """Flatten a mutation-weight mapping into cumulative weights for ``rng.choices``.

    Cached by the caller (:func:`mutate_code`): the GA passes the same
    ``mutation_weights`` dict for every call, and rebuilding + accumulating
    the per-mutation weight list on every attempt was pure O(M) overhead in
    the per-generation mutation loop.  Returns ``None`` when no weight is
    positive (caller then falls back to uniform ``rng.choice``).
    Positional over ``ALL_MUTATIONS``: call under :data:`_MUTATIONS_LOCK`.
    """
    if population is None:
        population = ALL_MUTATIONS
    names = tuple(getattr(m, "__name__", type(m).__name__) for m in population)
    return _build_cum_weights(dict(weights_key), names)


# Test-reset seam: existing tests invalidated the old ``lru_cache`` via
# ``_mutation_weight_list.cache_clear()``; keep that spelling pointing at
# :func:`_clear_weight_memo` (production clears under the lock in
# :func:`refresh_mutations`). Not a general cache API.
_mutation_weight_list.cache_clear = _clear_weight_memo  # ty: ignore[missing-attribute] -- test-reset seam named above


def _finite_positive_weight(value: float) -> bool:
    """True when *value* is a usable ``rng.choices`` weight: finite and > 0.

    ``math.isfinite`` coerces its argument to float, so a huge int past
    float range (``10**400``) raises ``OverflowError``; compare in the
    input type first, as the GA score lanes do, and read it as unusable.
    """
    if type(value) is float:
        return math.isfinite(value) and value > 0.0
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(value) and value > 0
    except OverflowError:
        return False


@overload
def mutate_code(
    source: str,
    rng: random.Random,
    track_mutation: Literal[False] = False,
    mutation_weights: dict[str, float] | None = None,
) -> str: ...


@overload
def mutate_code(
    source: str,
    rng: random.Random,
    track_mutation: Literal[True],
    mutation_weights: dict[str, float] | None = None,
) -> tuple[str, str]: ...


def mutate_code(
    source: str,
    rng: random.Random,
    track_mutation: bool = False,
    mutation_weights: dict[str, float] | None = None,
) -> str | tuple[str, str]:
    """Apply a random mutation to the source code.

    Attempts up to ``MUTATION_ATTEMPTS`` mutations to find a syntactically
    valid change.  Returns original source unchanged if all attempts fail.

    When *mutation_weights* is provided, it maps mutation function names
    (e.g. ``"mut_swap_if_else"``) to relative weights.  Mutations not
    listed default to weight 1.0.  With ``track_mutation=True``, a
    call returns ``(mutated_source, mutation_name)`` or ``(source, "none")``
    when no change succeeds. Without tracking, it returns the source string.
    """
    preamble, body = split_preamble_body(source)
    clean_preamble = bool(preamble) and preamble_is_clean(preamble)

    # The GA target range is in full-source bytes (preamble included, in
    # bytes), but mutations query the preamble-stripped body: convert once
    # here, since cursor never sees the source text. Saved and restored around
    # the loop; a leftover narrowed range would silently scope later
    # mutations of other sources (e.g. crossover, which bypasses this).
    saved_range = get_target_range()
    if saved_range is not None:
        body_offset = len(encode_source(preamble)) + 1 if preamble else 0
        set_target_range(max(0, saved_range[0] - body_offset), max(0, saved_range[1] - body_offset))

    try:
        if mutation_weights:
            with _MUTATIONS_LOCK:
                population = ALL_MUTATIONS
                cum_weights = _cum_weights_locked(mutation_weights, population)
        else:
            population = ALL_MUTATIONS
            cum_weights = None

        rng_type = type(rng)
        use_fast_weighted = (
            cum_weights is not None
            and rng_type.__name__ == "Random"
            and rng_type.__module__ == "random"
        )
        total = cum_weights[-1] + 0.0 if use_fast_weighted and cum_weights else 0.0
        hi = len(population) - 1
        rand = rng.random if use_fast_weighted else None
        choice = rng.choice if cum_weights is None else None

        for _ in range(MUTATION_ATTEMPTS):
            if cum_weights is not None:
                if rand is not None:
                    mut_func = population[bisect_right(cum_weights, rand() * total, 0, hi)]
                else:
                    mut_func = rng.choices(population, cum_weights=cum_weights, k=1)[0]
            else:
                assert choice is not None
                mut_func = choice(population)
            try:
                new_body = mut_func(body, rng)
            except Exception as exc:
                mutation_name = getattr(mut_func, "__name__", type(mut_func).__name__)
                # A raising plugin mutation is a failed attempt, not a GA abort.
                with _MUTATIONS_LOCK:
                    first_failure = mutation_name not in _FAILED_MUTATIONS
                    if first_failure:
                        _FAILED_MUTATIONS.add(mutation_name)
                if first_failure:
                    logger.warning(
                        "mutation %s raised %s: %s (treated as no-op)",
                        mutation_name,
                        type(exc).__name__,
                        exc,
                    )
                continue
            if new_body and new_body != body:
                # The separator belongs to the split: no preamble means no
                # separator, matching body_offset above.
                new_source = preamble + "\n" + new_body if preamble else new_body
                if quick_validate(new_body if clean_preamble else new_source):
                    if track_mutation:
                        return new_source, getattr(mut_func, "__name__", type(mut_func).__name__)
                    return new_source
    finally:
        if saved_range is not None:
            set_target_range(*saved_range)

    if track_mutation:
        return source, "none"
    return source


class MutationLog:
    """Track each successful mutation by saving the source it replaced.

    Undo consumes one saved source at a time, newest first. Undoing all
    mutations restores the original bytes.

    One instance may be shared across threads (a GA pool handing one log
    to its workers): every stack read-modify-write runs under the log's
    lock, so a peer's ``undo`` cannot consume this thread's inverse between
    its ``depth`` check and its ``pop``. The lock is per-instance and is
    never held across :func:`mutate_code`, so no lock order forms.
    """

    def __init__(self) -> None:
        self._stack: list[str] = []
        self._lock = threading.Lock()

    @property
    def depth(self) -> int:
        """Number of applied (not yet undone) mutations."""
        with self._lock:
            return len(self._stack)

    def apply(
        self, source: str, rng: random.Random, mutation_weights: dict[str, float] | None = None
    ) -> tuple[str, str]:
        """Mutate *source*, record the inverse, return ``(mutated, name)``.

        A mutation that left the source unchanged (``"none"``) records no
        inverse — its inverse would be the identity, which changes nothing.
        """
        mutated, name = mutate_code(
            source, rng, track_mutation=True, mutation_weights=mutation_weights
        )
        if mutated != source:
            with self._lock:
                self._stack.append(source)
        return mutated, name

    def undo(self) -> str | None:
        """Revert the most recent mutation; returns the restored source.

        Returns ``None`` when the log is empty (nothing to revert — the
        inverse is never fired twice, it is consumed by this call).
        """
        with self._lock:
            if not self._stack:
                return None
            return self._stack.pop()

    def undo_all(self) -> str | None:
        """Revert every mutation in LIFO order; returns the original source.

        Returns ``None`` when the log is empty.
        """
        with self._lock:
            if not self._stack:
                return None
            oldest = self._stack[0]
            self._stack.clear()
            return oldest


def mutate_chain(
    source: str,
    rng: random.Random,
    max_steps: int = 4,
    mutation_weights: dict[str, float] | None = None,
    *,
    guard: Callable[[str], bool] | None = None,
) -> tuple[str, MutationLog]:
    """Apply up to *max_steps* mutations to *source*, recording inverses.

    Each step mutates the current source; a *guard* (checked before each
    step) can stop the chain at a step boundary. The log retains the inverses
    recorded before the guard stopped the chain.

    Returns ``(final_source, log)``; ``log.undo_all()`` restores *source*
    byte-identically (LIFO).  ``max_steps`` caps the chain, not the log.
    """
    log = MutationLog()
    current = source
    for _ in range(max_steps):
        if guard is not None and not guard(current):
            break
        current, _name = log.apply(current, rng, mutation_weights=mutation_weights)
    return current, log
