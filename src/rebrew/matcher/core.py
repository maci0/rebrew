"""core.py – Data types for the GA matching engine.

Defines Score, StructuralSimilarity, BuildResult, and GACheckpoint
(serializable run state).  Same-run compiles memoize in memory; only native
(image-less) toolchains also reuse the shared compile cache across runs.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
lazy import math
lazy import sys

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


@dataclass(slots=True)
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
            # A huge int length_diff (past float range) overflows the int*float term.
            return sys.float_info.max
        # Saturate inf and NaN at float max.  A finite component at float max
        # weights to inf, which callers store as None, dropping a real
        # candidate from best-score tracking.  A NaN component (corrupt
        # score) never wins a comparison yet JSON-emits as bare NaN.
        if math.isnan(total):
            return sys.float_info.max
        if math.isinf(total):
            return sys.float_info.max
        # Only the prologue bonus (>= -100) may be negative; a negative
        # length/byte/reloc score is corrupt and would pass the exact-match
        # gate (EXACT_SCORE_THRESHOLD).  The bonus alone is the lowest total
        # score_candidate emits.  A bonus below -100 is itself corrupt: the
        # ``total < prologue_bonus`` floor would then admit a total far
        # below the threshold (``Score(0,0,0,0,-1000).total == -1000``).
        if self.prologue_bonus < -100.0 or total < self.prologue_bonus:
            return sys.float_info.max
        return total


@dataclass(slots=True)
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


@dataclass(slots=True)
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


@dataclass(slots=True)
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
        # A fresh GA's best_score=inf dumps as bare ``Infinity`` (invalid
        # JSON for strict / ``allow_nan=False`` readers).  Saturate to float
        # max as from_dict does on read, so it stays portable and round-trips to
        # the value a hand-edited non-finite checkpoint resumes as.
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
        # Below the prologue-bonus floor (lowest real total), a hand-edited
        # best_score is unbeatable and best.c never updates.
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
            # Drop a bool seed the same way from_dict does: True/False are
            # ints under isinstance and would JSON-emit as true/false.
            "rng_seed": self.rng_seed if type(self.rng_seed) is int else None,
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
            # Bare int() truncates 12.9, reads True as 1, and raises
            # OverflowError on inf.  Raise ValueError so read_ga_checkpoint
            # restarts from scratch, as for any corrupt checkpoint, instead of
            # resuming at a generation the run never reached.
            from rebrew.utils import try_parse_int

            parsed = try_parse_int(value)
            if parsed is None or parsed < 0:
                raise ValueError(f"checkpoint {field} must be a non-negative integer")
            return parsed

        raw_state = d.get("rng_state", [])
        raw_mutations = d.get("applied_mutations", [])
        seed = d.get("rng_seed")
        raw_population = d.get("population", [])
        # Saturate a NaN/inf/huge-int best_score to float max, like
        # Score.total: NaN never compares less, so best.c would never update.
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
        # Below the prologue-bonus floor, a hand-edited best reads as exact
        # and never yields to a scored candidate.
        if best_score < -100.0:
            best_score = sys.float_info.max
        return cls(
            generation=_counter(d["generation"], field="generation"),
            best_score=best_score,
            best_source=d.get("best_source"),
            # Drop a non-list population (a string splits into characters)
            # and rng_state (setstate raises mid-resume).
            population=list(raw_population) if isinstance(raw_population, list) else [],
            rng_state=_to_tuple(raw_state) if isinstance(raw_state, list) else None,
            args_hash=str(d.get("args_hash", "")),
            applied_mutations=(
                {str(m) for m in raw_mutations} if isinstance(raw_mutations, list) else set()
            ),
            restarts=_counter(d.get("restarts", 0), field="restarts"),
            stagnant_gens=_counter(d.get("stagnant_gens", 0), field="stagnant_gens"),
            # type() rejects bool: isinstance(True, int) is true, so a
            # hand-edited ``"rng_seed": true`` would resume as Random(1).
            rng_seed=seed if type(seed) is int else None,
        )
