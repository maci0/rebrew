"""core.py – Data types for the GA matching engine.

Defines Score, StructuralSimilarity, BuildResult, and GACheckpoint
(serializable run state).  Same-run compiles memoize in memory; only native
(image-less) toolchains also reuse the shared compile cache across runs.
"""

from __future__ import annotations

import math
import sys
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from rebrew.compare.coff_reloc import CoffRelocRecord

#: A total below this is a byte-exact (or reloc-only) match.  Any non-reloc
#: byte difference costs >= 1000 while the prologue bonus is -100, so every
#: non-exact score sits far above it and every exact one is 0 or -100.
EXACT_SCORE_THRESHOLD = 0.1

#: Weights of the five components of :attr:`Score.total`.  They live here, not
#: in scoring.py, because ``total`` is derived from them: a stored total could
#: disagree with the fields it summarizes, and the weights a reader needs to
#: recompute it are the definition of the score rather than a scoring detail.
WEIGHT_LEN_DIFF = 3.0  # per missing/extra byte
WEIGHT_BYTE = 1000.0  # per raw byte difference (weighted)
WEIGHT_RELOC = 500.0  # per reloc-normalized byte difference
WEIGHT_MNEMONIC = 200.0  # per mnemonic-level difference (0-100 scale)


@dataclass
class Score:
    """Multi-metric fitness score for a compiled candidate.

    ``total`` is a property, not a field: it is the weighted sum of the five
    components, so storing it would let a mutated or hand-built Score carry a
    total its own fields do not imply.
    """

    length_diff: int
    byte_score: float
    reloc_score: float
    mnemonic_score: float
    prologue_bonus: float

    @property
    def total(self) -> float:
        """Weighted sum of the five components; lower is better."""
        try:
            total = (
                (self.length_diff * WEIGHT_LEN_DIFF)
                + (self.byte_score * WEIGHT_BYTE)
                + (self.reloc_score * WEIGHT_RELOC)
                + (self.mnemonic_score * WEIGHT_MNEMONIC)
                + self.prologue_bonus
            )
        except OverflowError:
            # A huge int length_diff (past float range) overflows the
            # int*float term instead of saturating like an inf total.
            return sys.float_info.max
        # A component at float max overflows its weighted term to inf even
        # though every component is finite; callers round a finite total and
        # store None for inf, silently dropping a real (terrible) candidate
        # from best-score tracking.  Saturate at float max instead.
        # A NaN component (byte_score=NaN from a corrupt score) likewise
        # slips past an isinf-only guard: NaN comparisons are always
        # False, so the candidate would never win best-score tracking
        # yet JSON-emit as bare NaN.  Treat it as worst-possible.
        if math.isnan(total):
            return sys.float_info.max
        if math.isinf(total):
            return sys.float_info.max
        # Components are magnitudes (byte counts, diff percentages) plus the
        # prologue bonus, the only negative term (-100 at most). A negative
        # length_diff, byte score, or reloc score is corrupt input, not a
        # better-than-exact candidate: left alone it drives total below
        # EXACT_SCORE_THRESHOLD and the exact-match gate accepts a mismatch.
        # Floor at the bonus alone, the lowest total score_candidate emits.
        if total < self.prologue_bonus:
            return sys.float_info.max
        return total


@dataclass
class StructuralSimilarity:
    """Breakdown of structural vs flag-fixable differences.

    Helps distinguish when compiler flags might improve a match versus
    when differences are purely structural (register allocation, etc.)
    and flag sweeping will be fruitless.
    """

    total_insns: int
    exact: int
    reloc_only: int
    register_only: int
    structural: int
    mnemonic_match_ratio: float
    structural_ratio: float
    flag_sensitive: bool


@dataclass
class BuildResult:
    """Result of compiling and scoring a single candidate source."""

    ok: bool
    score: Score | None = None
    obj_bytes: bytes | None = None
    reloc_offsets: dict[int, str] | None = None
    error_msg: str = ""
    #: Memoized GA fitness (score.total + excess penalty).  Populated by
    #: rebrew.matching.ga's _compute_fitness; a warm-cache rerun of the same stub
    #: skips re-scoring.  ``None`` = not scored yet.
    fitness: float | None = None
    typed_relocs: list[CoffRelocRecord] | None = None


@dataclass
class GACheckpoint:
    """Serializable GA state for resuming an interrupted run.

    Captured at the end of each generation: the next generation to run, the
    best result so far, the current population, and the RNG state.  JSON-safe
    (the RNG stores a version, a nested tuple of integers, and a cached
    Gaussian value or ``None``).

    Mutation provenance, restart budget, and stagnation count are preserved
    so resume retains the adaptive mutation rate and restart schedule.
    """

    generation: int  # next generation index to run
    best_score: float
    best_source: str | None
    population: list[str]
    rng_state: Any
    args_hash: str  # rejects stale checkpoints when GA parameters change
    applied_mutations: set[str] = field(default_factory=set)
    restarts: int = 0
    stagnant_gens: int = 0
    #: Seed the run started from; replay it with ``--seed``.
    rng_seed: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize for JSON (rng_state → list for round-tripping)."""
        # A fresh GA has best_score=inf (nothing scored yet), and json.dumps
        # writes that as a bare ``Infinity`` — not valid JSON, which strict
        # consumers and ``allow_nan=False`` readers reject outright. Saturate
        # to finite float max exactly as from_dict does on read, so the
        # checkpoint stays portable JSON and round-trips to the same value
        # a hand-edited non-finite checkpoint resumes as.
        best_score: Any = self.best_score
        if isinstance(best_score, bool) or (
            isinstance(best_score, float) and not math.isfinite(best_score)
        ):
            best_score = sys.float_info.max
        elif isinstance(best_score, int):
            try:
                best_score = float(best_score)
            except OverflowError:
                best_score = sys.float_info.max
        # A finite negative best_score (hand-edited checkpoint) resumes as a
        # score no candidate can beat, so best.c never updates; the floor is
        # the prologue bonus alone, the lowest total a real run emits.
        if isinstance(best_score, float) and best_score < -100.0:
            best_score = sys.float_info.max
        return {
            "generation": self.generation,
            "best_score": best_score,
            "best_source": self.best_source,
            "population": self.population,
            "rng_state": list(self.rng_state),
            "args_hash": self.args_hash,
            "applied_mutations": sorted(self.applied_mutations),
            "restarts": self.restarts,
            "stagnant_gens": self.stagnant_gens,
            "rng_seed": self.rng_seed,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> GACheckpoint:
        """Deserialize from :meth:`to_dict` output.

        JSON stores the RNG state as a list containing a version, a list of
        625 integers, and the cached Gaussian value. Convert both lists back
        to tuples for ``setstate``.
        """

        def _to_tuple(v: Any) -> Any:
            if isinstance(v, list):
                return tuple(_to_tuple(x) for x in v)
            return v

        def _counter(value: Any, *, field: str) -> int:
            # Bare int() truncates a hand-edited 12.9 to 12 and reads True
            # as 1, resuming at a generation the run never reached;
            # int(inf) raises OverflowError out of the reader. Raise so
            # read_ga_checkpoint restarts from scratch, as for any corrupt
            # checkpoint, instead of resuming on invented counters.
            from rebrew.utils import try_parse_int

            parsed = try_parse_int(value)
            if parsed is None or parsed < 0:
                raise ValueError(f"checkpoint {field} must be a non-negative integer")
            return parsed

        raw_state = d.get("rng_state", [])
        raw_mutations = d.get("applied_mutations", [])
        seed = d.get("rng_seed")
        raw_population = d.get("population", [])
        # A NaN/inf or huge-int best_score (hand-edited checkpoint) must
        # not resume as a score every comparison reads as unbeatable:
        # NaN < candidate is always False, so best.c would never update.
        # Saturate non-finite/huge to float max, like Score.total.
        raw_best = d["best_score"]
        if (
            isinstance(raw_best, bool)
            or not isinstance(raw_best, (int, float))
            or (isinstance(raw_best, float) and not math.isfinite(raw_best))
        ):
            best_score = sys.float_info.max
        else:
            try:
                best_score = float(raw_best)
            except OverflowError:
                best_score = sys.float_info.max
        # Below the prologue-bonus floor no real score lands: a hand-edited
        # negative (or -inf-shaped) best would read as already exact and
        # never yield to a scored candidate.
        if best_score < -100.0:
            best_score = sys.float_info.max
        return cls(
            generation=_counter(d["generation"], field="generation"),
            best_score=best_score,
            best_source=d.get("best_source"),
            # A non-list population (a hand-edited string would split into
            # characters) and a non-list rng_state (setstate would raise mid
            # resume) are dropped rather than passed through.
            population=list(raw_population) if isinstance(raw_population, list) else [],
            rng_state=_to_tuple(raw_state) if isinstance(raw_state, list) else None,
            args_hash=str(d.get("args_hash", "")),
            applied_mutations=(
                {str(m) for m in raw_mutations} if isinstance(raw_mutations, list) else set()
            ),
            restarts=_counter(d.get("restarts", 0), field="restarts"),
            stagnant_gens=_counter(d.get("stagnant_gens", 0), field="stagnant_gens"),
            rng_seed=seed if isinstance(seed, int) else None,
        )
