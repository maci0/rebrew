"""matcher – Core GA engine for binary matching.

Public names resolve lazily via :func:`__getattr__` so importing
``rebrew.matcher.parsers`` (compile / verify infrastructure) does not load the
GA mutator or compiler stack.  Flag tables stay at package root
(``rebrew.flag_data``) for the same reason.
"""

from __future__ import annotations

import threading
from typing import TYPE_CHECKING, Any
lazy from importlib import import_module

lazy from rebrew.flag_data import COMMON_MSVC_FLAGS, MSVC6_FLAGS, MSVC_SWEEP_TIERS
lazy from rebrew.flags import Checkbox, Flags, FlagSet

if TYPE_CHECKING:
    # Mirror _LAZY_EXPORTS so type-checking ``from rebrew.matcher import build_candidate`` sees
    # the real signature instead of __getattr__’s ``Any``. tests/test_sdk_surface.py guards
    # drift. No import-time execution.
    from .ast_engine import parse_c_ast
    from .compiler import (
        build_candidate,
        build_candidate_obj_only,
        flag_sweep,
        generate_flag_combinations,
    )
    from .core import BuildResult, GACheckpoint, Score, StructuralSimilarity
    from .mutations.runtime import MUTATION_ATTEMPTS, get_target_range, set_target_range
    from .mutator import (
        ALL_MUTATIONS,
        MutationLog,
        compute_population_diversity,
        crossover,
        mutate_chain,
        mutate_code,
        quick_validate,
        refresh_mutations,
        split_preamble_body,
    )
    from .parsers import (
        extract_function_from_binary,
        list_obj_symbols,
        parse_obj_relocs_full,
        parse_obj_symbol_and_relocs,
        parse_obj_symbol_bytes,
    )
    from .scoring import (
        code_similarity,
        diff_functions,
        precompute_target,
        score_candidate,
        structural_similarity,
    )
    from .solutions import (
        SolutionEntry,
        backup_ga_runs,
        find_similar,
        iter_ga_runs,
        load_ga_runs,
        load_solutions,
        load_solutions_file,
        record_ga_run,
        restore_ga_runs,
        save_solution,
        save_solutions,
        utc_now_iso,
    )

# (submodule, attribute): resolved on first attribute access.
_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "parse_c_ast": (".ast_engine", "parse_c_ast"),
    "build_candidate": (".compiler", "build_candidate"),
    "build_candidate_obj_only": (".compiler", "build_candidate_obj_only"),
    "flag_sweep": (".compiler", "flag_sweep"),
    "generate_flag_combinations": (".compiler", "generate_flag_combinations"),
    "BuildResult": (".core", "BuildResult"),
    "GACheckpoint": (".core", "GACheckpoint"),
    "Score": (".core", "Score"),
    "StructuralSimilarity": (".core", "StructuralSimilarity"),
    "set_target_range": (".mutations.runtime", "set_target_range"),
    "get_target_range": (".mutations.runtime", "get_target_range"),
    "MUTATION_ATTEMPTS": (".mutations.runtime", "MUTATION_ATTEMPTS"),
    "extract_function_from_binary": (".parsers", "extract_function_from_binary"),
    "list_obj_symbols": (".parsers", "list_obj_symbols"),
    "parse_obj_relocs_full": (".parsers", "parse_obj_relocs_full"),
    "parse_obj_symbol_and_relocs": (".parsers", "parse_obj_symbol_and_relocs"),
    "parse_obj_symbol_bytes": (".parsers", "parse_obj_symbol_bytes"),
    "code_similarity": (".scoring", "code_similarity"),
    "diff_functions": (".scoring", "diff_functions"),
    "precompute_target": (".scoring", "precompute_target"),
    "score_candidate": (".scoring", "score_candidate"),
    "structural_similarity": (".scoring", "structural_similarity"),
    "SolutionEntry": (".solutions", "SolutionEntry"),
    "find_similar": (".solutions", "find_similar"),
    "iter_ga_runs": (".solutions", "iter_ga_runs"),
    "load_ga_runs": (".solutions", "load_ga_runs"),
    "load_solutions": (".solutions", "load_solutions"),
    "load_solutions_file": (".solutions", "load_solutions_file"),
    "record_ga_run": (".solutions", "record_ga_run"),
    "save_solution": (".solutions", "save_solution"),
    "save_solutions": (".solutions", "save_solutions"),
    "utc_now_iso": (".solutions", "utc_now_iso"),
    "backup_ga_runs": (".solutions", "backup_ga_runs"),
    "restore_ga_runs": (".solutions", "restore_ga_runs"),
    # mutator core surface (ops arrive via _load_mutator_exports)
    "mutate_code": (".mutator", "mutate_code"),
    "ALL_MUTATIONS": (".mutator", "ALL_MUTATIONS"),
    "MutationLog": (".mutator", "MutationLog"),
    "compute_population_diversity": (".mutator", "compute_population_diversity"),
    "crossover": (".mutator", "crossover"),
    "mutate_chain": (".mutator", "mutate_chain"),
    "quick_validate": (".mutator", "quick_validate"),
    "refresh_mutations": (".mutator", "refresh_mutations"),
    "split_preamble_body": (".mutator", "split_preamble_body"),
}

__all__ = [
    "ALL_MUTATIONS",
    "COMMON_MSVC_FLAGS",
    "MSVC6_FLAGS",
    "MSVC_SWEEP_TIERS",
    "MUTATION_ATTEMPTS",
    "BuildResult",
    "Checkbox",
    "FlagSet",
    "Flags",
    "GACheckpoint",
    "MutationLog",
    "Score",
    "SolutionEntry",
    "StructuralSimilarity",
    "backup_ga_runs",
    "build_candidate",
    "build_candidate_obj_only",
    "code_similarity",
    "compute_population_diversity",
    "crossover",
    "diff_functions",
    "extract_function_from_binary",
    "find_similar",
    "flag_sweep",
    "generate_flag_combinations",
    "get_target_range",
    "iter_ga_runs",
    "list_obj_symbols",
    "load_ga_runs",
    "load_solutions",
    "load_solutions_file",
    "mutate_chain",
    "mutate_code",
    "parse_c_ast",
    "parse_obj_relocs_full",
    "parse_obj_symbol_and_relocs",
    "parse_obj_symbol_bytes",
    "precompute_target",
    "quick_validate",
    "record_ga_run",
    "refresh_mutations",
    "restore_ga_runs",
    "save_solution",
    "save_solutions",
    "score_candidate",
    "set_target_range",
    "split_preamble_body",
    "structural_similarity",
    "utc_now_iso",
]

_mutator_loaded = False

#: Serializes :func:`_load_mutator_exports` and :func:`__getattr__`'s cache
#: stores.  The fill publishes a batch of ``globals()`` entries before flipping
#: ``_mutator_loaded``, and the GA pool plus ``match batch --all-targets`` reach this
#: from several threads at once, so the flag and the batch it guards have to
#: become visible together.  Reentrant: the fill imports ``.mutator``, which
#: loads ``rebrew.mutations`` plugins, and a plugin that asks this package for
#: an export (``from rebrew.matcher import mutate_code`` or a packaged
#: ``mut_*`` op) calls back into :func:`__getattr__` on the same thread.  A
#: plain Lock would self-deadlock there; the import runs while the lock is
#: held because the publication must be one section.
_LAZY_EXPORT_LOCK = threading.RLock()


def _load_mutator_exports() -> None:
    """Bind packaged ``mut_*`` ops into this package and fold them into ``__all__``.

    Always enters :data:`_LAZY_EXPORT_LOCK` for the loaded check: an unlocked
    ``if _mutator_loaded: return`` under free-threading can observe the flag
    before the ``globals()`` batch it guards is visible, so a concurrent
    ``from rebrew.matcher import mut_*`` would raise ``AttributeError``.
    The lock release is the barrier that makes the published bindings
    visible to every waiter.
    """
    global _mutator_loaded, __all__
    with _LAZY_EXPORT_LOCK:
        if _mutator_loaded:
            return
        mutator = import_module(".mutator", __name__)
        mut_all: list[str] = list(mutator.__all__)
        # ``export_bindings`` takes the mutations lock so ``ALL_MUTATIONS``
        # cannot be a list a concurrent ``refresh_mutations`` has already
        # replaced (refresh takes only that lock; no deadlock with LAZY).
        for name, value in mutator.export_bindings(mut_all).items():
            globals()[name] = value
        __all__ = list(dict.fromkeys([*__all__, *mut_all]))
        _mutator_loaded = True


def __getattr__(name: str) -> Any:
    if name in _LAZY_EXPORTS:
        mod_name, attr = _LAZY_EXPORTS[name]
        # Mutator names: load the whole batch first and return the published
        # binding.  A single getattr+store before ``_load_mutator_exports``
        # can return a pre-refresh ``ALL_MUTATIONS`` list while the package
        # dict already holds the post-refresh snapshot (or the reverse).
        if mod_name == ".mutator":
            _load_mutator_exports()
            if name in globals():
                return globals()[name]
        mod = import_module(mod_name, __name__)
        value = getattr(mod, attr)
        with _LAZY_EXPORT_LOCK:
            globals()[name] = value
        return value
    # Packaged mut_* ops: do not load mutator for submodule names
    # (``from rebrew.matcher import compiler`` must raise so importlib can
    # bind the submodule).
    if name.startswith("mut_"):
        _load_mutator_exports()
        if name in globals():
            return globals()[name]
        # Defense in depth: if the batch fill's bindings are not yet visible
        # on this thread, fetch from the mutator module and publish under the
        # export lock (same shape as the non-mutator lazy path above).
        mutator = import_module(".mutator", __name__)
        try:
            value = getattr(mutator, name)
        except AttributeError:
            raise AttributeError(f"module {__name__!r} has no attribute {name!r}") from None
        with _LAZY_EXPORT_LOCK:
            globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(__all__) | {n for n in globals() if not n.startswith("_")})
