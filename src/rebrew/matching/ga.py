"""The genetic-algorithm matching engine.

The BinaryMatchingGA engine, its mutation-focus weighting, the GA cache key
and argument hash, and the checkpoint reader.
"""

from __future__ import annotations

import logging
import threading
lazy import hashlib
lazy import json
lazy import math
lazy import random
lazy import re
lazy import subprocess
lazy import sys
lazy import time
lazy from collections.abc import Callable
lazy from concurrent.futures import Future
lazy from pathlib import Path
lazy from typing import TYPE_CHECKING, Any, Self, cast

lazy import msgspec

lazy from rebrew.compiler.cache import CacheBackend, header_dependency_hash, source_digest
lazy from rebrew.compiler.toolchain import (
    batch_image_admission,
    include_cache_scope,
    warm_session_scope,
)
lazy from rebrew.config import ProjectConfig
lazy from rebrew.config.constants import MAX_COMPILE_TIMEOUT
lazy from rebrew.formats.binary_loader import capstone_target_config
lazy from rebrew.matcher import compiler as compile_seam
lazy from rebrew.matcher.core import EXACT_SCORE_THRESHOLD, BuildResult, GACheckpoint
lazy from rebrew.matcher.mutator import (
    compute_population_diversity,
    crossover,
    mutate_code,
    quick_validate,
)
lazy from rebrew.matcher.scoring import score_candidate
lazy from rebrew.utils import (
    atomic_write_text,
    byte_size,
    clamp_finite_float,
    counted,
    file_lock,
    filename_component,
    floor_places,
    interruptible_pool,
    read_json_text,
    replace_lone_surrogates,
    try_parse_int,
)

if TYPE_CHECKING:
    from rebrew.matching.sweep import BuildParams

lazy from rebrew.cli import console

log = logging.getLogger(__name__)

#: Fitness of a candidate that yields no object, and of one below half of the
#: target's length.
COMPILE_FAILED_SCORE = 10_000_000.0
TOO_SMALL_SCORE = 5_000_000.0

#: Serializes in-process ``--collect-pairs`` JSONL appends: ``match batch -j N``
#: stubs share one file, and records (full source plus hex obj bytes) exceed
#: PIPE_BUF, so bare O_APPEND can interleave into corrupt JSON. Processes
#: serialize via ``flock`` on a ``.lock`` sidecar (see ``_write_pair``).
_COLLECT_PAIRS_LOCK = threading.Lock()

#: Parsed ``--collect-pairs`` fingerprints per path, so a ``match batch``
#: process parses each corpus once. Only the latest stat generation is kept
#: (collect appends per stub); paths are bounded too, or multi-project and
#: long-lived processes retain every corpus. FIFO eviction like other per-path
#: memos.
#:
#: Fingerprint ``(mtime_ns, size, inode, ctime_ns)``: inode catches same-size
#: rename-over within one mtime tick, ctime in-place rewrites restoring mtime.
_PAIR_KEYS_MEMO: dict[str, tuple[int, int, int, int, frozenset[str]]] = {}
_PAIR_KEYS_MEMO_MAX = 8
_PAIR_KEYS_MEMO_LOCK = threading.Lock()


def _memo_pair_keys(key: str, entry: tuple[int, int, int, int, frozenset[str]]) -> None:
    """Store one corpus-key memo, evicting the oldest path when full."""
    with _PAIR_KEYS_MEMO_LOCK:
        if key not in _PAIR_KEYS_MEMO and len(_PAIR_KEYS_MEMO) >= _PAIR_KEYS_MEMO_MAX:
            del _PAIR_KEYS_MEMO[next(iter(_PAIR_KEYS_MEMO))]
        _PAIR_KEYS_MEMO[key] = entry


def _saturate_fitness(value: float) -> float:
    """float(value) saturated to +/-float max on overflow or non-finite."""
    try:
        fitness = float(value)
    except OverflowError:
        return sys.float_info.max if value >= 0 else -sys.float_info.max
    if math.isnan(fitness):
        return sys.float_info.max
    if math.isinf(fitness):
        return math.copysign(sys.float_info.max, fitness)
    return fitness


def _pair_fingerprint(src: str, obj_bytes: bytes, cflags: str, symbol: str) -> str:
    """Stable content key for one training pair (excludes score)."""
    h = hashlib.sha256()
    h.update(src.encode("utf-8", errors="surrogateescape"))
    h.update(b"\0")
    h.update(obj_bytes)
    h.update(b"\0")
    h.update(cflags.encode("utf-8", errors="surrogateescape"))
    h.update(b"\0")
    h.update(symbol.encode("utf-8", errors="surrogateescape"))
    return h.hexdigest()


def _scan_pair_keys(path: Path, *, offset: int = 0) -> set[str]:
    """Fingerprint every record in the ``--collect-pairs`` JSONL at *path*.

    Streams line by line from *offset*: the corpus embeds full source plus hex
    obj bytes per record, so reading it whole cost two copies of the file (text
    plus ``splitlines()`` list) for a value that is one 64-char string per
    record.  Passing the previously observed file size scans only newly
    appended tail records in O(delta) instead of O(N) per append.
    """
    keys: set[str] = set()
    with Path(path).open("rb") as handle:
        if offset > 0:
            handle.seek(offset)
        for raw_line in handle:
            line = raw_line.strip()
            if not line:
                continue
            try:
                rec = msgspec.json.decode(line)
            except ValueError:
                continue
            if not isinstance(rec, dict):
                continue
            src = rec.get("source")
            compiled = rec.get("compiled_bytes")
            if not isinstance(src, str) or not isinstance(compiled, str):
                continue
            try:
                obj = bytes.fromhex(compiled)
            except ValueError:
                continue
            keys.add(
                _pair_fingerprint(src, obj, str(rec.get("cflags", "")), str(rec.get("symbol", "")))
            )
    return keys


def ga_runs_dir(cfg: ProjectConfig, rel: Path | None = None) -> Path:
    """Resolve the GA run output directory, honoring ``[project].output_dir``.

    Uses ``<project>/output`` when there is no configured output directory.
    """
    base = getattr(cfg, "output_dir", None) or (cfg.root / "output")
    if rel is None:
        return base / "ga_runs"
    return base / "ga_runs" / rel.with_suffix("")


_MUTATION_FOCUS_CATEGORIES = ("register", "equivalent", "structural")
MUTATION_FOCUS_WEIGHT = 6.0

#: ``NEAR_MATCHING: <category> (`` marker in a BLOCKER string; older projects store a dash.
_NEAR_MATCHING_RE = re.compile(r"NEAR_MATCHING(?::| —) (REGISTER|EQUIVALENT|STRUCTURAL) \(")

#: Generations between full-population checkpoint writes (an interrupted run
#: redoes at most this many generations of deterministic work).
_CHECKPOINT_INTERVAL = 5

#: Tournament size; the lowest-fitness draw becomes a parent. Drawing from the
#: whole scored population, not just the elite, keeps breeding from
#: bottlenecking on `elitism` members and preserves gene-pool spread.
_TOURNAMENT_SIZE = 3

#: Adaptive mutation: each generation without a new best adds
#: `_MUTATION_PROB_STEP` to per-child mutation probability, capped at a
#: `_MUTATION_PROB_BOOST_CAP` increase and `_MUTATION_PROB_MAX`, widening the
#: search on plateaus.
_MUTATION_PROB_STEP = 0.05
_MUTATION_PROB_BOOST_CAP = 0.25
_MUTATION_PROB_MAX = 0.95


def _clamp_probability(value: float) -> float:
    """A GA draw probability confined to ``[0.0, 1.0]``.

    Comparison precedes ``isfinite``/float conversion so a huge int clamps
    to ``1.0`` instead of raising ``OverflowError``; NaN and other
    non-finite values read as unmeasured (``0.0``), and ``bool`` is not a
    probability — mirroring ``verify.cache._clamp_percent``.
    """
    return clamp_finite_float(value, 1.0, inf_hi=True)


#: Stagnation restart: after half the stagnation budget without improvement,
#: this population fraction is replaced by fresh random walks from the seed;
#: at most `_MAX_STAGNATION_RESTARTS` per run, so the run stays bounded.
_IMMIGRANT_DIVISOR = 4
_MAX_STAGNATION_RESTARTS = 2

#: Immigrant random-walk length (mutation steps), beyond the initial 1-4 so a
#: restart lands further out than a cold start.
_IMMIGRANT_MIN_STEPS = 2
_IMMIGRANT_MAX_STEPS = 6

#: Cap on the per-run in-memory compile cache / fitness memo (LRU, touch on
#: hit), sized for several generations of elites + recent mutants. Keeping all
#: ~300k unique BuildResults (and error_msg) until ``close()`` dominated RSS.
_GA_MEMO_MAX_FLOOR = 1024
_GA_MEMO_MAX_FACTOR = 32

#: Bit width of the seed drawn from OS entropy when the caller passes none.
#: Fits a signed 64-bit int so it round-trips through JSON and ``--seed``.
_DRAWN_SEED_BITS = 63


def mutation_focus_weights(
    focus: str | None, blocker: str | None = None
) -> dict[str, float] | None:
    """GA mutation selection weights biased toward a diagnose near category.

    *focus* is a diagnose near category (``register``/``equivalent``/``structural``)
    or ``"auto"``, which derives the category from *blocker* — the function's
    BLOCKER metadata written by ``rebrew diagnose near --fix-blocker`` (verdict text like
    ``NEAR_MATCHING: REGISTER (57% of delta); try: ...``).  The category's
    suggested operators (``rebrew.compare.near_analysis.MUTATION_SUGGESTIONS``) get
    ``MUTATION_FOCUS_WEIGHT``; unlisted operators keep weight 1.0.

    Returns None when there is nothing to bias (no focus, ``reloc`` — whose
    delta is relocation-masked, or ``auto`` with no derivable verdict) — the
    GA then samples mutations uniformly.
    """
    from rebrew.compare.near_analysis import MUTATION_SUGGESTIONS

    if focus == "auto":
        if not blocker:
            return None
        m = _NEAR_MATCHING_RE.search(blocker)
        focus = m.group(1).lower() if m else None
    if focus not in _MUTATION_FOCUS_CATEGORIES:
        return None
    ops = MUTATION_SUGGESTIONS.get(focus) or []
    if not ops:
        return None
    return dict.fromkeys(ops, MUTATION_FOCUS_WEIGHT)


def live_mutation_weights(
    params: BuildParams, *, clock: Callable[[], float] | None = None
) -> dict[str, float] | None:
    """Diagnose near category of the CURRENT implementation, for auto focus.

    ``--mutation-focus auto`` normally derives its category from a verdict
    BLOCKER (written by ``rebrew diagnose near --fix-blocker``); when none exists, this
    compiles the seed once and classifies it against the target live, so the
    GA's first generations already sample the category's operators.  Returns
    None (uniform sampling) when the seed does not compile or the delta is
    not cleanly classifiable (reloc-masked, compiler-version encoding).

    *clock* signals replay (its value is never read): an injected virtual
    clock raises the per-compile bound exactly like the GA candidates and
    flag sweeps, so a slow replay machine cannot flip this classification
    to ``None`` by timing the seed compile out and silently sampling
    mutations uniformly instead of from the recorded weights.
    """
    if not params.seed_src:
        return None
    replay = clock is not None
    try:
        from rebrew.compare.near_analysis import analyze

        res = compile_seam.build_candidate_obj_only(
            params.seed_src,
            params.cl,
            params.inc,
            params.cflags,
            params.symbol,
            env=params.msvc_env,
            cache=params.cc,
            timeout=MAX_COMPILE_TIMEOUT if replay else getattr(params.cfg, "compile_timeout", 60),
            timeout_override=MAX_COMPILE_TIMEOUT if replay else None,
            extra_include_dirs=[str(params.seed_c.parent.resolve())],
            posix_style=getattr(params.cfg, "posix_style", False),
            profile=getattr(params.cfg, "compiler_profile", ""),
            cfg=params.cfg,
        )
        if not res.ok or not res.obj_bytes:
            return None
        cs_arch, cs_mode = capstone_target_config(params.cfg)
        diag = analyze(
            params.target_bytes,
            res.obj_bytes,
            set(res.reloc_offsets or {}),
            params.va_int,
            cs_arch=cs_arch,
            cs_mode=cs_mode,
        )
        mutations = diag.get("mutations") or []
        if not mutations:
            return None
        return dict.fromkeys(mutations, MUTATION_FOCUS_WEIGHT)
    except Exception:
        # Best-effort: a live classification failure degrades to uniform.
        log.debug("mutation-focus classification failed; using uniform weights", exc_info=True)
        return None


def _find_function_range(source: str, symbol: str) -> tuple[int, int] | None:
    """Byte range of the function matching *symbol* in *source*, or None.

    Used to scope GA mutation queries to the target function (only its
    compiled bytes are scored).  The symbol may be cdecl ``_name``,
    stdcall ``_name@N``, vectorcall ``name@@N``, or fastcall ``@name@N``.
    ``__foo`` is the function ``_foo``, not ``foo``.  Returns None when
    the symbol cannot be located — the caller then leaves mutations unscoped.
    """
    try:
        from rebrew.matcher import parse_c_ast
        from rebrew.source.c_rename import c_name_from_symbol
    except Exception as exc:  # tree-sitter unavailable: no scoping
        log.warning(
            "tree-sitter unavailable (%s); GA mutations are scored against the whole file", exc
        )
        return None
    try:
        tree = parse_c_ast(source)
        wanted = c_name_from_symbol(symbol)
        for node in tree.root_node.children:
            if node.type != "function_definition":
                continue
            declarator = node.child_by_field_name("declarator")
            if declarator is None:
                continue
            name_node: Any = declarator
            # function_declarator -> declarator -> identifier
            while name_node is not None and name_node.type != "identifier":
                name_node = name_node.child_by_field_name("declarator") or name_node.named_child(0)
            if name_node is None or name_node.type != "identifier":
                continue
            if name_node.start_byte == name_node.end_byte:
                continue
            ident = (name_node.text or b"").decode("utf-8", "replace")
            # One optional cdecl underscore on the definition. A second
            # underscore is part of the name (``__foo`` is not ``foo``).
            bare = ident[1:] if ident.startswith("_") and not ident.startswith("__") else ident
            if wanted in (ident, bare):
                return node.start_byte, node.end_byte
    except Exception as exc:
        # Unscoped, the whole file is scored and the GA may drift a mutated
        # sibling; warn, since the result looks like a normal search.
        log.warning(
            "could not locate %s in the source (%s); GA mutations are scored against the whole file",
            symbol,
            exc,
        )
        return None
    return None


# ---------------------------------------------------------------------------
# GA engine
# ---------------------------------------------------------------------------


def _ga_header_digest(src: str, inc_dir: str, extra_include_dirs: list[str] | None) -> str:
    """Reached-header digest for a GA compile (seed source as the unit).

    The disk tier keys on this same digest via ``compile_cache_key``; the
    in-memory memo and the checkpoint fingerprint must too, or a header
    edit under the same include dirs serves pre-edit results/checkpoints.
    """
    from rebrew.matcher.mutations.basic import split_preamble_body

    preamble, body = split_preamble_body(src)
    # GA mutations edit only the body; without an ``include`` token there,
    # hashing the shared preamble gives the same include closure and hits
    # ``_INCLUDE_CLOSURE_MEMO`` every candidate.
    unit = preamble if "include" not in body else src
    return header_dependency_hash(
        unit,
        None,
        [inc_dir, *(extra_include_dirs or [])] if inc_dir else list(extra_include_dirs or []),
    )


def _enc(s: str) -> bytes:
    """Encode cache-key text preserving non-UTF-8 paths via surrogateescape."""
    return s.encode("utf-8", errors="surrogateescape")


def _ga_cache_key(
    src: str,
    cflags: str,
    cl_cmd: str,
    inc_dir: str,
    extra_include_dirs: list[str] | None = None,
    defines: list[str] | None = None,
    symbol: str = "",
    profile: str = "",
    *,
    link_mode: tuple[str | None, str | None, str | None, tuple[tuple[str, str], ...] | None]
    | None = None,
) -> str:
    """Cache key for a GA compile result.

    Must cover everything that changes the produced .obj: the source text,
    the compiler flags, the compiler command, the include directory, the
    extra include dirs (different headers → different codegen), the
    reached-header contents (:func:`header_dependency_hash`; an in-place
    header edit under the same include dir changes the bytes, so the dir
    path alone cannot key the in-memory memo), the per-target defines (a
    version switch changes ``#ifdef``-driven codegen), the extracted
    symbol, and the toolchain profile.  The same source
    compiled for different symbols yields different bytes; without the
    profile an msvc-6.0 object is reused for a borland-5.5 or borland-3.1
    run on the same source (``cl_cmd`` is empty and ``inc_dir`` the same
    default for every image-backed toolchain, which all compile through
    docker).
    """

    # Incremental hashing (no per-candidate buffer).
    h = hashlib.sha256()
    h.update(source_digest(src).encode("ascii"))
    h.update(b"\x00cflags=" + _enc(cflags))
    h.update(b"\x00cmd=" + _enc(cl_cmd))
    h.update(b"\x00inc=" + _enc(inc_dir))
    h.update(b"\x00sym=" + _enc(symbol))
    h.update(b"\x00profile=" + _enc(profile))
    for d in sorted(extra_include_dirs or []):
        h.update(b"\x00" + _enc(d))
    # Reached-header contents, as the disk tier keys via compile_cache_key;
    # else a mid-run header edit serves stale BuildResult/fitness.
    h.update(b"\x00headers=" + _enc(_ga_header_digest(src, inc_dir, extra_include_dirs)))
    for d in sorted(defines or []):
        h.update(b"\x00defines=" + _enc(d))
    if link_mode is not None:
        # Linked-exe mode (compare_obj=False): lib_dir/ldflags/link_cmd/env
        # change linked bytes, so a cross-sweep cache must key on them.
        lib_dir, ldflags, link_cmd, env = link_mode
        h.update(b"\x00lib=" + _enc(lib_dir or ""))
        h.update(b"\x00ldflags=" + _enc(ldflags or ""))
        h.update(b"\x00link=" + _enc(link_cmd or ""))
        for k, v in sorted(env or ()):
            h.update(b"\x00env=" + _enc(k) + b"=" + _enc(v))
    return h.hexdigest()[:16]


class BinaryMatchingGA:
    """Genetic algorithm engine for finding byte-identical or relocation-equivalent C source matches."""

    def __init__(
        self,
        seed_source: str,
        target_bytes: bytes,
        cl_cmd: str,
        inc_dir: str,
        cflags: str,
        symbol: str,
        out_dir: Path,
        pop_size: int = 64,
        num_generations: int = 100,
        mutation_prob: float = 0.85,
        crossover_prob: float = 0.7,
        elitism: int = 4,
        num_jobs: int = 4,
        mutation_weights: dict[str, float] | None = None,
        stagnation_limit: int = 40,
        verbose: int = 1,
        rng_seed: int | None = None,
        compare_obj: bool = True,
        lib_dir: str | None = None,
        link_cmd: str | None = None,
        ldflags: str | None = None,
        env: dict[str, str] | None = None,
        compile_cache: CacheBackend | None = None,
        compile_timeout: int = 60,
        extra_seeds: list[str] | None = None,
        collect_pairs_path: Path | None = None,
        extra_include_dirs: list[str] | None = None,
        posix_style: bool = False,
        resume_from: GACheckpoint | None = None,
        cs_mode: int | None = None,
        profile: str = "",
        cfg: Any = None,
    ) -> None:
        """Initialize the genetic algorithm matching engine.

        *resume_from* (a :class:`GACheckpoint` with a matching ``args_hash``)
        restores the population, best result, and RNG state instead of
        starting fresh from the seed source.
        """
        self.posix_style = posix_style
        # Structural scoring decodes in the target's architecture and mode
        # (16-bit for DOS/NE); an explicit *cs_mode* overrides the mode.
        self.cs_arch, cfg_mode = capstone_target_config(cfg)
        self.cs_mode = cs_mode if cs_mode is not None else cfg_mode
        # Toolchain-backed profiles (borland-3.1/borland-2.0/watcom-2.0-win16/...)
        # compile via compile_to_obj (DOSBox), not the DOS binary natively.
        self.profile = profile
        self.cfg = cfg
        self._mips_bindings: dict[str, int] | None = None
        if getattr(cfg, "arch", "") in {"mips32", "mips64"}:
            from rebrew.compare.coff_reloc import build_name_to_va

            self._mips_bindings = build_name_to_va(cfg)
        self.seed_source = seed_source
        self.target_bytes = target_bytes
        self.cl_cmd = cl_cmd
        self.inc_dir = inc_dir
        self.extra_include_dirs = extra_include_dirs or []
        self.cflags = cflags
        self.symbol = symbol
        self.out_dir = Path(out_dir)
        self.pop_size = pop_size
        self.num_generations = num_generations
        # Clamp to [0, 1] before the args hash and draws: NaN makes
        # ``rng.random() < prob`` always False while ``min(cap, nan + boost)``
        # order-dependently saturated to the cap; negative never fires, >1
        # always does. Non-finite reads as 0.0 like other probability clamps;
        # bool is not a probability.
        mutation_prob = _clamp_probability(mutation_prob)
        crossover_prob = _clamp_probability(crossover_prob)
        self.mutation_prob = mutation_prob
        self.crossover_prob = crossover_prob
        self.elitism = elitism
        # ThreadPoolExecutor(max_workers=0) raises; --jobs 0 (CLI bypasses
        # config validation) clamps to serial, as in flag_sweep.
        self.num_jobs = max(1, num_jobs)
        self.stagnation_limit = stagnation_limit
        self.verbose = verbose
        # Unseeded runs draw a ``self.rng`` seed replayable with ``--seed``;
        # ``args_hash`` keeps the caller's value for resume. A private Random
        # keeps parallel batches and other modules off a shared generator.
        self.rng_seed: int = (
            rng_seed
            if rng_seed is not None
            else random.SystemRandom().getrandbits(_DRAWN_SEED_BITS)
        )
        self.compare_obj = compare_obj
        self.lib_dir = lib_dir
        self.link_cmd = link_cmd
        self.ldflags = ldflags
        self.env = env
        self.compile_timeout = compile_timeout
        self.collect_pairs_path = collect_pairs_path
        if collect_pairs_path is not None:
            # ``rebrew metadata backup`` carries only ``.rebrew/<name>.jsonl``
            # corpora (``extra_durable_sources``); warn once while the path is
            # still the operator's choice, since nothing later can.
            path = Path(collect_pairs_path)
            parts = path.parts
            in_rebrew = ".rebrew" in parts and parts[-1].casefold().endswith(".jsonl")
            if not in_rebrew:
                log.warning(
                    "--collect-pairs path %s is outside .rebrew/; "
                    "rebrew metadata backup will not carry it; "
                    "keep the corpus at .rebrew/<name>.jsonl or back it up separately",
                    collect_pairs_path,
                )
        self.pairs_count = 0
        # Content-addressed keys already present in collect_pairs_path (lazy).
        # Re-runs skip duplicates so the JSONL does not accumulate copies.
        self._pair_keys: set[str] | None = None
        # File stat behind ``_pair_keys``; a sibling stub's append moves it,
        # which is how a warm instance notices its key set went stale.
        self._pair_keys_stat: tuple[int, int, int, int] | None = None
        # Appends since the last corpus-memo publish (see _refresh_pair_keys_memo).
        self._pair_keys_dirty = False
        # ``pairs_count`` and lazy ``_target_hex`` are set under
        # ``_COLLECT_PAIRS_LOCK`` in ``_write_pair_locked``, so racing workers
        # hex once. Every pair repeats the target bytes; re-hexing per
        # candidate dominated --collect-pairs overhead.
        self._target_hex: str | None = None

        self.rng = random.Random(self.rng_seed)  # ruff: ignore[suspicious-non-cryptographic-random-usage] -- seeded GA, replayable by design
        self.mutation_weights = mutation_weights or {}
        # One-shot flag: _save_checkpoint warns once per run on failure
        # (per-generation repetition would flood a long batch's log).
        self._checkpoint_warned = False
        self._pairs_warned = False

        self.population: list[str] = []
        self.best_source: str | None = None
        self.best_score: float = float("inf")
        self.stagnant_gens: int = 0
        #: Stagnation restarts performed by this run (bounded by
        #: ``_MAX_STAGNATION_RESTARTS``; reported in the JSON payload).
        self.restarts: int = 0
        self.elapsed_sec: float = 0.0
        #: Mutation operators applied during this run (tracked for solution
        #: provenance; see SolutionEntry.mutations).  Filled by _mutate().
        self.applied_mutations: set[str] = set()

        self.cache: dict[str, BuildResult] = {}
        self.compile_cache = compile_cache
        self.extra_seeds = extra_seeds or []

        # Process-local fitness memo by source hash: fresh BuildResults have
        # fitness=None until scored, so _compute_fitness's warm path needs it;
        # unchanged elites reuse scores without a disk write. Locked, since
        # ``num_jobs`` workers check-then-act on it and ``self.cache``.
        # Bounded (LRU): see :data:`_GA_MEMO_MAX_FLOOR` / ``_GA_MEMO_MAX_FACTOR``.
        self._fitness_memo: dict[str, float] = {}
        self._memo_lock = threading.Lock()
        # Serializes the fitness publish + obj strip on a BuildResult shared
        # by duplicate sources in one generation (see _compute_fitness).
        self._result_lock = threading.Lock()
        # Serializes the warn-once flag check-then-set in _save_checkpoint:
        # a checkpoint failure racing a second save must not warn twice.
        self._checkpoint_lock = threading.Lock()
        self._memo_max = max(_GA_MEMO_MAX_FLOOR, pop_size * _GA_MEMO_MAX_FACTOR)
        #: ``_cache_key`` memo, created here race-free (a lazy publish could
        #: orphan a dict and double-evict under free threading). Guarded by
        #: ``_memo_lock`` like the other memos.
        self._cache_key_memo: dict[Any, str] = {}

        # Pre-compute target normalization and mnemonics once for scoring hot path
        from rebrew.matcher import precompute_target

        # Score in the candidate's disassembly mode: a 16-bit target decoded
        # as 32-bit has different boundaries and mnemonics.
        self._pre_norm_target, self._pre_target_mnems = precompute_target(
            target_bytes, cs_arch=self.cs_arch, cs_mode=self.cs_mode
        )

        # Stable fingerprint of the GA parameters: rejects stale checkpoints.
        self.args_hash = _ga_args_hash(
            seed_source,
            target_bytes,
            symbol,
            cflags,
            pop_size,
            num_generations,
            rng_seed,
            mutation_weights=mutation_weights,
            mutation_prob=mutation_prob,
            crossover_prob=crossover_prob,
            elitism=elitism,
            stagnation_limit=stagnation_limit,
            profile=self.profile,
            compare_obj=self.compare_obj,
            cs_mode=self.cs_mode,
            posix_style=self.posix_style,
            extra_include_dirs=self.extra_include_dirs,
            defines=list(getattr(self.cfg, "defines", None) or []),
            cl_cmd=self.cl_cmd,
            inc_dir=self.inc_dir,
        )
        if self._mips_bindings is not None:
            self.args_hash = hashlib.sha256(
                self.args_hash.encode("utf-8")
                + b"\0mips-jump-bindings\0"
                + json.dumps(self._mips_bindings, sort_keys=True).encode("utf-8")
            ).hexdigest()
        self._start_generation = 0
        # Generations actually executed by the last run() (resume-aware), read
        # by the batch driver to record the run in .rebrew/ga_runs.jsonl.
        self.generation = 0

        # Resume restores population/best/RNG instead of a fresh start.
        if resume_from is not None and resume_from.args_hash == self.args_hash:
            self.population = list(resume_from.population)
            self.best_source = resume_from.best_source
            # Saturate like scored fitness: a hand-built or stale checkpoint
            # with NaN/inf makes ``best_score < self.best_score`` always false,
            # so best.c never updates (concrete: best_score=float("nan")).
            self.best_score = _saturate_fitness(resume_from.best_score)
            self.applied_mutations = set(resume_from.applied_mutations)
            self.restarts = try_parse_int(resume_from.restarts) or 0
            self.stagnant_gens = try_parse_int(resume_from.stagnant_gens) or 0
            if resume_from.rng_state:
                self.rng.setstate(resume_from.rng_state)
            if resume_from.rng_seed is not None:
                self.rng_seed = resume_from.rng_seed
            self._start_generation = resume_from.generation
        else:
            self._init_population()

    def _mutate(self, src: str) -> str:
        """Apply one weighted mutation and log its operator for solution provenance.

        matching.run._save_solution records winning operators in SolutionEntry.mutations.

        Mutation queries are scoped to the target function's byte range in
        *src*: only its compiled bytes are scored, so mutating siblings in a
        multi-function file is waste (whole-file query cost was ~270x higher
        on large seeds).  The range is located per source because every
        mutation shifts it; a range taken from the seed spills into the next
        function once the target shrinks and misses its tail once it grows.
        """
        from rebrew.matcher import set_target_range

        set_target_range(*(_find_function_range(src, self.symbol) or (None, None)))
        try:
            new_src, mut_name = mutate_code(
                src, self.rng, mutation_weights=self.mutation_weights, track_mutation=True
            )
        finally:
            set_target_range(None, None)
        if mut_name:
            self.applied_mutations.add(mut_name)
        return new_src

    def _random_walk(self, base: str, low: int, high: int) -> str:
        """Mutate *base* ``rng.randint(low, high)`` times."""
        src = base
        for _ in range(self.rng.randint(low, high)):
            src = self._mutate(src)
        return src

    def _init_population(self) -> None:
        self.population = [self.seed_source]
        seen_init = {self.seed_source}
        for seed_src in self.extra_seeds:
            if seed_src not in seen_init:
                seen_init.add(seed_src)
                self.population.append(seed_src)
                if len(self.population) < self.pop_size:
                    mutated = self._mutate(seed_src)
                    self.population.append(mutated)
                    seen_init.add(mutated)
        while len(self.population) < self.pop_size:
            self.population.append(self._random_walk(self.seed_source, 1, 4))

    def _tournament(self, scored_pop: list[tuple[float, str]]) -> str:
        """Pick a parent: the best of ``_TOURNAMENT_SIZE`` drawn members."""
        contenders = [self.rng.choice(scored_pop) for _ in range(_TOURNAMENT_SIZE)]
        return min(contenders, key=lambda scored: scored[0])[1]

    def _effective_mutation_prob(self) -> float:
        """Per-child mutation probability, raised while the search is flat.

        Adds ``_MUTATION_PROB_STEP`` per generation without a new best, up to
        ``_MUTATION_PROB_BOOST_CAP`` and never past ``_MUTATION_PROB_MAX``.
        """
        boost = min(_MUTATION_PROB_BOOST_CAP, _MUTATION_PROB_STEP * self.stagnant_gens)
        return min(_MUTATION_PROB_MAX, self.mutation_prob + boost)

    def _reseed(self, next_pop: list[str]) -> int:
        """Append fresh immigrants to *next_pop* and arm the next cycle.

        Replaces ``1/_IMMIGRANT_DIVISOR`` of the population with random walks
        from the seed, resets the stagnation counter, and returns how many
        were appended.  The elite already in *next_pop* survives untouched.
        """
        count = max(
            0, min(max(1, self.pop_size // _IMMIGRANT_DIVISOR), self.pop_size - len(next_pop))
        )
        for _ in range(count):
            next_pop.append(
                self._random_walk(self.seed_source, _IMMIGRANT_MIN_STEPS, _IMMIGRANT_MAX_STEPS)
            )
        self.restarts += 1
        self.stagnant_gens = 0
        return count

    def _cache_key(self, src: str) -> str:
        """Disk-cache key for *src* under this run's compile configuration.

        Single source of truth: ``compile_source`` reads with it and
        ``_compute_fitness`` stores with it, so a successful build is reused
        across processes.
        """
        link_mode = (
            None
            if self.compare_obj
            else (
                self.lib_dir,
                self.ldflags,
                self.link_cmd,
                tuple(sorted((self.env or {}).items())),
            )
        )
        memo_key = (src, self.cflags, self.symbol, self.profile, link_mode)
        with self._memo_lock:
            # Instances built without ``__init__`` (pickles, test doubles) may
            # lack the memo; ``setdefault`` publishes one dict under races.
            key_memo = self.__dict__.setdefault("_cache_key_memo", {})
            hit = key_memo.get(memo_key)
            if hit is not None:
                return cast("str", hit)
        computed = _ga_cache_key(
            src,
            self.cflags,
            str(self.cl_cmd),
            self.inc_dir,
            self.extra_include_dirs,
            getattr(self.cfg, "defines", None) or [],
            self.symbol,
            self.profile,
            link_mode=link_mode,
        )
        with self._memo_lock:
            # Re-check under the lock (a peer may have stored the key); evict
            # only for a new key so racing stores never pop two for one slot.
            key_memo = self.__dict__.setdefault("_cache_key_memo", {})
            existing = key_memo.get(memo_key)
            if existing is not None:
                return cast("str", existing)
            if len(key_memo) >= self._memo_max:
                key_memo.pop(next(iter(key_memo)), None)
            key_memo[memo_key] = computed
        return computed

    @staticmethod
    def _lru_get(table: dict[str, Any], key: str) -> Any | None:
        """Return *table[key]*, refreshing LRU order.  Caller holds ``_memo_lock``."""
        if key not in table:
            return None
        value = table.pop(key)
        table[key] = value
        return value

    def _lru_put(self, table: dict[str, Any], key: str, value: Any) -> None:
        """Insert *key*→*value* with LRU eviction past ``_memo_max``.

        Caller holds ``_memo_lock``.  Re-inserting an existing key refreshes
        its LRU position so elites that keep scoring are not aged out by
        one-shot mutants.
        """
        if key in table:
            del table[key]
        elif len(table) >= self._memo_max:
            table.pop(next(iter(table)))
        table[key] = value

    def compile_source(self, src: str, *, use_memo: bool = True, pch: Any = None) -> BuildResult:
        """Compile *src* to a build result; memo hits carry no ``obj_bytes``."""
        # Same-run memo (plain dict) for unchanged elites and resumed
        # populations. Only the native raw path persists across runs
        # (`self.compile_cache`); image candidates compile in a fresh directory
        # without the disk cache. The key covers everything changing the .obj,
        # so a sweep-then-GA or CFLAGS-metadata change never reuses stale flags.
        #
        # Memo results have ``obj_bytes`` stripped (``_compute_fitness``) to
        # bound RSS; consumers needing bytes pass ``use_memo=False`` (no memo
        # reads or writes), costing one shared on-disk cache lookup.
        src_hash = self._cache_key(src)
        if use_memo:
            with self._memo_lock:
                cached = self._lru_get(self.cache, src_hash)
            if cached is not None:
                return cast("BuildResult", cached)

        if self.compare_obj:
            extra_kw: dict[str, Any] = {"pch": pch} if pch is not None else {}
            res = compile_seam.build_candidate_obj_only(
                src,
                self.cl_cmd,
                self.inc_dir,
                self.cflags,
                self.symbol,
                env=self.env,
                cache=self.compile_cache,
                timeout=self.compile_timeout,
                # The docker/remote path otherwise ignores ``timeout`` and
                # uses ``cfg.compile_timeout``: under an injected virtual
                # clock the caller raises this bound (see ``run_single_ga``)
                # so a slow replay machine cannot flip fitness by timing a
                # compile out. Equal to the cfg bound in production.
                timeout_override=self.compile_timeout,
                extra_include_dirs=self.extra_include_dirs,
                posix_style=getattr(self, "posix_style", False),
                profile=self.profile,
                cfg=self.cfg,
                **extra_kw,
            )
        else:
            if not self.lib_dir or not self.ldflags:
                raise ValueError("lib dir and ldflags must be set when compare_obj is False")
            # The linked-exe path runs a host subprocess (self.cl_cmd); shipped
            # profiles are docker-only, so only image-less profiles get it.
            if self.profile:
                from rebrew.compiler.toolchain import TOOLCHAINS

                _spec = TOOLCHAINS.get(self.profile)
                if _spec is not None and _spec.image is not None:
                    raise ValueError(
                        f"linked-exe GA ({self.profile}) needs a host-run compiler; every "
                        "shipped profile is docker-only; use object comparison (default) instead"
                    )
            res = compile_seam.build_candidate(
                src,
                self.cl_cmd,
                self.inc_dir,
                self.lib_dir,
                self.cflags,
                self.ldflags,
                self.symbol,
                link_cmd=self.link_cmd,
                env=self.env,
                timeout=self.compile_timeout * 2,
            )

        # One write per candidate: successes are stored scored by
        # _compute_fitness's put; failures return early before it, so they are
        # stored here.  Do not replace a scored success: workers for duplicate
        # sources stay in flight while the main thread scores earlier futures,
        # and a late failure (flaky Wine/docker) must not orphan the warm hit
        # that already landed under this key.
        if not res.ok and use_memo:
            with self._memo_lock:
                cached = self.cache.get(src_hash)
                if cached is None or not cached.ok:
                    self._lru_put(self.cache, src_hash, res)
        return res

    def _compute_fitness(self, res: BuildResult, src_hash: str, src: str) -> float:
        # Gated on self.verbose: in batch mode (verbose=0, -j N) per-candidate
        # Rich prints serialized workers on the Console lock and flooded
        # stderr with pop_size × generations × stubs lines.
        def _log(line: str) -> None:
            if self.verbose:
                console.print(line, markup=False)

        # Warm path: a source hash already scored in-process (same stub and
        # flags → same bytes and score) skips re-disassembly and re-scoring,
        # saving ~2.8s per 300k-candidate warm batch of persisting elites.
        with self._memo_lock:
            memoized = self._lru_get(self._fitness_memo, src_hash)
        if memoized is not None:
            return cast("float", memoized)
        # Snapshot payload under ``_result_lock``: a peer scoring this shared
        # ``BuildResult`` (duplicate source) publishes ``fitness`` then strips
        # ``obj_bytes`` under it, so unlocked reads of ``res.obj_bytes`` /
        # ``res.reloc_offsets`` could see a half-stripped pair. Locked, the pair
        # is both-live or both-stripped (the latter takes the peer re-check
        # below). Cached fitness is read in the same snapshot so warm and
        # payload paths agree on one generation.
        with self._result_lock:
            snapshot_obj = res.obj_bytes
            snapshot_reloc_offsets = res.reloc_offsets
            snapshot_typed_relocs = res.typed_relocs
            snapshot_fitness = res.fitness
        if res.ok and snapshot_fitness is not None:
            # Corrupt cached fitness (NaN sorts first and wins best.c; huge
            # int overflows float()) saturates to the worst score.
            fitness = _saturate_fitness(snapshot_fitness)
            with self._memo_lock:
                self._lru_put(self._fitness_memo, src_hash, fitness)
            return fitness
        if not res.ok or snapshot_obj is None:
            # A peer scoring this shared BuildResult sets ``fitness`` then
            # strips ``obj_bytes`` under ``_result_lock``: re-check fitness
            # before reporting a compile error, else a good candidate reads as
            # a 1e7 failure.
            with self._result_lock:
                peer_fitness = res.fitness
            if res.ok and peer_fitness is not None:
                peer_value = _saturate_fitness(peer_fitness)
                with self._memo_lock:
                    self._lru_put(self._fitness_memo, src_hash, peer_value)
                return peer_value
            _log(
                f"[{src_hash[:8]}] does not compile: {res.error_msg.removeprefix('Compile failed: ')}"
            )
            return COMPILE_FAILED_SCORE
        obj_bytes = snapshot_obj

        # Size-ratio floor: reject far-too-small candidates so the GA cannot
        # "optimize" by deleting large code blocks. Compare in integers
        # (``2 * len < target``): ``target * 0.5`` is a float, and past 2**53
        # the half no longer lands on a whole byte.
        target_len = len(self.target_bytes)
        if target_len > 0 and len(obj_bytes) * 2 < target_len:
            _log(
                f"[{src_hash[:8]}] {byte_size(len(obj_bytes))}, less than half of the target ({byte_size(target_len)})"
            )
            return TOO_SMALL_SCORE

        # Oversized candidates: score the overlap normally plus a penalty
        # proportional to the excess (not silent truncation), discouraging bloat.
        excess = max(0, len(obj_bytes) - target_len)
        if excess > 0:
            _log(
                f"[{src_hash[:8]}] {byte_size(excess)} longer than the target ({byte_size(target_len)})"
            )
        score_bytes = obj_bytes[:target_len]
        offsets: dict[int, str] | list[int] | None = snapshot_reloc_offsets
        mips_match = True
        if self._mips_bindings is not None:
            from rebrew.compare.coff_reloc import smart_reloc_compare

            mips_match, _, _, offsets, _ = smart_reloc_compare(
                score_bytes,
                self.target_bytes,
                snapshot_typed_relocs or [],
                name_to_va=self._mips_bindings,
            )
        reloc_widths = {
            rec.offset: rec.width for rec in (snapshot_typed_relocs or []) if rec.width
        } or None
        sc = score_candidate(
            self.target_bytes,
            score_bytes,
            offsets,
            _pre_norm_target=self._pre_norm_target,
            _pre_target_mnems=self._pre_target_mnems,
            cs_arch=self.cs_arch,
            cs_mode=self.cs_mode,
            reloc_widths=reloc_widths,
            # 16-bit targets carry 2-byte reloc slots (omf16 rel16/disp16):
            # the 4-byte default would mask the bytes after every slot.
            pointer_size=4
            if self._mips_bindings is not None
            else getattr(self.cfg, "pointer_size", 4),
        )
        excess_penalty = excess * 1500.0  # per-byte penalty comparable to byte_score weight
        total = sc.total + excess_penalty
        # A saturated float-max Score.total plus excess penalty overflows to
        # inf; keep memo/checkpoint fitness finite for JSON.
        if math.isnan(total):
            total = sys.float_info.max
        elif math.isinf(total):
            total = math.copysign(sys.float_info.max, total)
        if not mips_match:
            total = max(total, EXACT_SCORE_THRESHOLD)
        # Memoize fitness on the BuildResult so warm reruns skip
        # re-disassembly and re-scoring (~2.8s per 300k-candidate warm batch).
        if self.collect_pairs_path is not None:
            self._write_pair(src, obj_bytes, total)
        cache_key = self._cache_key(src)
        # Publish + strip + memo-store atomically against a peer scoring this
        # shared BuildResult: its obj-None re-check must see memo/fitness or
        # live bytes, never stripped-but-unpublished (a false 1e7 failure).
        # Lock order: ``_result_lock`` before ``_memo_lock`` (only here).
        with self._result_lock:
            res.fitness = total
            # Drop the .obj payload before storing: warm hits never re-read
            # obj_bytes, and keeping every variant's bytes (pop × gens)
            # dominated RSS. Failures already store without bytes above.
            res.obj_bytes = None
            with self._memo_lock:
                self._lru_put(self._fitness_memo, src_hash, total)
                # The one memo store per candidate (compile_source defers on a
                # miss): persists the scored result for later warm skips. Keyed
                # on ``_cache_key``, NOT ``src_hash`` (the bare source digest),
                # which ``compile_source`` never reads.
                self._lru_put(self.cache, cache_key, res)
        _log(
            f"[{src_hash[:8]}] score {floor_places(total, 2):,.2f}, {byte_size(len(obj_bytes))}"
            if math.isfinite(total) and abs(total) < 1e15
            else f"[{src_hash[:8]}] score n/a, {byte_size(len(obj_bytes))}"
        )

        return total

    def _load_pair_keys(self) -> set[str]:
        """Return fingerprints already on disk for ``collect_pairs_path``."""
        path = self.collect_pairs_path
        if path is None:
            return set()
        try:
            st = path.stat()
        except OSError:
            return set()
        with _PAIR_KEYS_MEMO_LOCK:
            memo = _PAIR_KEYS_MEMO.get(str(path))
        if (
            memo is not None
            and memo[0] == st.st_mtime_ns
            and memo[1] == st.st_size
            and memo[2] == st.st_ino
            and memo[3] == st.st_ctime_ns
        ):
            return set(memo[4])
        keys = _scan_pair_keys(path)
        _memo_pair_keys(
            str(path), (st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns, frozenset(keys))
        )
        return keys

    def _pair_keys_stale(self) -> bool:
        """Whether the corpus file changed since ``_pair_keys`` was loaded.

        Caller holds ``_COLLECT_PAIRS_LOCK`` and the file lock, so no append
        is in flight. A missing file before any append is not stale: the
        first append creates it, and there is nothing to revalidate.
        """
        return self._corpus_stat() != getattr(self, "_pair_keys_stat", None)

    def _corpus_stat(self) -> tuple[int, int, int, int] | None:
        """Stat fingerprint of the corpus file, or ``None`` when absent."""
        path = self.collect_pairs_path
        if path is None:
            return None
        try:
            st = path.stat()
        except OSError:
            return None
        return (st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)

    def _write_pair(self, src: str, obj_bytes: bytes, score: float) -> None:
        """Append a source-binary pair to the JSONL collection file.

        The caller guards ``collect_pairs_path is not None`` before calling,
        so no in-function re-check is needed (the old one sat AFTER the
        record was built, i.e. unreachable).  Duplicate content (same
        source/bytes/cflags/symbol) is skipped so a CLI re-run does not
        pollute the training corpus.
        """
        assert self.collect_pairs_path is not None  # caller guards it
        try:
            self._write_pair_locked(src, obj_bytes, score)
        except (OSError, ValueError) as exc:
            # The corpus is a side record: an unwritable path (read-only dir,
            # disk full) must not drop the candidate or read as a compile
            # failure. Warn once; check-then-set under ``_COLLECT_PAIRS_LOCK``
            # so concurrent workers never warn twice.
            with _COLLECT_PAIRS_LOCK:
                first_failure = not getattr(self, "_pairs_warned", False)
                if first_failure:
                    self._pairs_warned = True
            if first_failure:
                log.warning(
                    "collect-pairs write to %s failed (%s); pairs for this run are lost",
                    self.collect_pairs_path,
                    exc,
                )

    def _write_pair_locked(self, src: str, obj_bytes: bytes, score: float) -> None:
        assert self.collect_pairs_path is not None
        # surrogateescape code points (legacy-encoded source) break
        # ``msgspec.json.encode``: store U+FFFD like the metadata writers and
        # fingerprint the stored text so re-scans dedup against it.
        src = replace_lone_surrogates(src)
        key = _pair_fingerprint(
            src,
            obj_bytes,
            replace_lone_surrogates(self.cflags),
            replace_lone_surrogates(self.symbol),
        )
        pairs_lock = Path(str(self.collect_pairs_path) + ".lock")
        with _COLLECT_PAIRS_LOCK, file_lock(pairs_lock):
            if self._pair_keys is None:
                self._pair_keys = self._load_pair_keys()
                self._pair_keys_stat = self._corpus_stat()
            elif key not in self._pair_keys and self._pair_keys_stale():
                # A sibling stub may have appended this pair since keys
                # loaded: revalidate under the append locks, or overlapping
                # stubs re-append duplicates. When the file simply grew on the
                # same inode, scan only the appended tail bytes instead of
                # re-parsing the entire corpus from byte 0.
                current_stat = self._corpus_stat()
                prev_stat = getattr(self, "_pair_keys_stat", None)
                if (
                    current_stat is not None
                    and prev_stat is not None
                    and current_stat[2] == prev_stat[2]
                    and current_stat[1] > prev_stat[1]
                ):
                    fresh = _scan_pair_keys(self.collect_pairs_path, offset=prev_stat[1])
                else:
                    fresh = self._load_pair_keys()
                self._pair_keys_stat = current_stat
                # Union, never replace: ``fresh`` holds this run's durable
                # appends, but a memo row another writer published mid-scan
                # must not drop a key written here and not yet republished.
                self._pair_keys |= fresh
                if key in self._pair_keys:
                    return
            if key in self._pair_keys:
                return
            if self._target_hex is None:
                self._target_hex = self.target_bytes.hex()
            record = {
                "source": src,
                "compiled_bytes": obj_bytes.hex(),
                "target_bytes": self._target_hex,
                # Non-finite fitness (corrupt scorer) would persist as
                # ``null`` and poison training rows reading a number; store
                # ``None`` so readers skip the score, not the pair. Floored,
                # not round(): round(0.09997, 4) == 0.1 flips exact
                # (< EXACT_SCORE_THRESHOLD) to inexact, and round(0.10004, 4)
                # == 0.1 reads inexact as at-threshold.
                "score": floor_places(score, 4) if math.isfinite(score) else None,
                "cflags": replace_lone_surrogates(self.cflags),
                "symbol": replace_lone_surrogates(self.symbol),
            }
            line = msgspec.json.encode(record) + b"\n"
            # Durable append: the corpus is the only record of collected
            # compile results, so fsync before advancing in-memory key/count.
            # A crash can leave a torn tail (readers skip it line-wise); the
            # append first terminates it, else the retried record fuses onto
            # the fragment as one undecodable line and every retry loses it.
            import os

            fd = os.open(self.collect_pairs_path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o644)
            try:
                separator = b""
                size = os.fstat(fd).st_size
                if size:
                    os.lseek(fd, size - 1, os.SEEK_SET)
                    if os.read(fd, 1) != b"\n":
                        separator = b"\n"
                view = memoryview(separator + line)
                while view:
                    view = view[os.write(fd, view) :]
                os.fsync(fd)
            finally:
                os.close(fd)
            self._pair_keys.add(key)
            self._pair_keys_stat = self._corpus_stat()
            self.pairs_count += 1
            self._pair_keys_dirty = True

    def _refresh_pair_keys_memo(self) -> None:
        """Republish this run's corpus keys once the run is over.

        Snapshotting per appended record copies every key written so far,
        which is quadratic over a run.  The memo is only read to skip a
        corpus re-parse for the next stub, and it is revalidated against
        the file's full stat fingerprint (mtime, size, inode, change time),
        so one refresh per run carries the same information.

        The stat, the re-scan and the publish sit inside
        ``_COLLECT_PAIRS_LOCK`` and the corpus ``.lock`` flock — the same
        pair ``_write_pair_locked`` takes (process lock outermost) — so a
        sibling process cannot append mid-scan and the fingerprint and key
        set describe one generation of the file.  The set is also unioned
        with what is on disk: a sibling stub's append never reaches this
        run's ``_pair_keys``, and publishing this run's set alone would
        claim the corpus is missing those keys, so the next stub would
        re-append them as duplicates.
        """
        path = self.collect_pairs_path
        with _COLLECT_PAIRS_LOCK:
            keys = self._pair_keys
            self._pair_keys_dirty = False
            if path is None or keys is None:
                return
            # Same lock order as ``_write_pair_locked``: process lock, then
            # flock. Without the flock a peer process can append while this
            # scan runs, so the published fingerprint can describe a file
            # generation whose keys this scan never saw (duplicate appends).
            with file_lock(Path(str(path) + ".lock")):
                try:
                    st = path.stat()
                except OSError:
                    return
                scanned = _scan_pair_keys(path)
                _memo_pair_keys(
                    str(path),
                    (
                        st.st_mtime_ns,
                        st.st_size,
                        st.st_ino,
                        st.st_ctime_ns,
                        frozenset(keys | scanned),
                    ),
                )

    def run(
        self, deadline: float | None = None, *, clock: Callable[[], float] | None = None
    ) -> tuple[str | None, float]:
        """Run the GA and return ``(best_source, best_score)``.

        *deadline* is a *clock* timestamp; when reached, the loop stops
        between generations and returns the best result so far.  This is a
        cooperative, thread-safe timeout (unlike SIGALRM, which only fires
        in the main thread) — it exists so parallel batch runs can bound
        each stub without signals.

        *clock* is the only time source the loop reads, deadline checks and
        ``elapsed_sec`` alike, so a caller replaying a seed can drive the
        generation budget from virtual time and get the same run every
        time instead of one cut short by wall-clock speed.
        """
        last_generation = self._start_generation
        now = clock if clock is not None else time.monotonic

        def _charge_generation(gen_start: float) -> None:
            # Injected clocks need not be monotonic (tests replay tick
            # lists): charge only finite positive deltas so elapsed_sec never
            # goes negative, saturating like the reporting-site JSON writer.
            delta = now() - gen_start
            if math.isfinite(delta) and delta > 0:
                self.elapsed_sec += delta
                if not math.isfinite(self.elapsed_sec):
                    self.elapsed_sec = 0.0

        unpatched_compile = (
            self.compare_obj
            and type(self).compile_source is BinaryMatchingGA.compile_source
            and "compile_source" not in self.__dict__
            and getattr(compile_seam.build_candidate_obj_only, "__module__", "")
            == "rebrew.matcher.compiler"
        )
        can_batch = unpatched_compile and compile_seam.can_batch_candidates(
            profile=self.profile, cfg=self.cfg
        )
        batch_chunk_size = 12
        pch_session: Any = None
        last_clean_verified_src: str | None = None

        def _write_champion(champion: str) -> None:
            atomic_write_text(
                self.out_dir / f"{filename_component(self.symbol)}.best.c",
                champion,
                encoding="utf-8",
                errors="surrogateescape",
            )
            atomic_write_text(
                self.out_dir / "best.c",
                champion,
                encoding="utf-8",
                errors="surrogateescape",
            )

        def _verify_clean(candidate_src: str) -> float:
            """Re-compile *candidate_src* clean without PCH to guarantee byte-exact parity."""
            nonlocal last_clean_verified_src
            clean_res = self.compile_source(candidate_src, use_memo=False)
            clean_score = self._compute_fitness(
                clean_res, source_digest(candidate_src), candidate_src
            )
            last_clean_verified_src = candidate_src
            return clean_score

        # One executor, image-admission scope, include-cache scope, and warm session pool for the whole run.
        with (
            batch_image_admission(),
            warm_session_scope(workers=self.num_jobs),
            include_cache_scope(),
            interruptible_pool(self.num_jobs) as executor,
        ):
            if (
                self.compare_obj
                and self.population
                and (
                    unpatched_compile
                    or getattr(compile_seam.create_msvc_pch_session, "__module__", "")
                    != "rebrew.matcher.compiler"
                )
            ):
                pch_session = compile_seam.create_msvc_pch_session(
                    self.population[0],
                    self.cflags,
                    extra_include_dirs=self.extra_include_dirs,
                    profile=self.profile,
                    cfg=self.cfg,
                    timeout=self.compile_timeout,
                )
            try:
                for gen in range(self._start_generation, self.num_generations):
                    if deadline is not None and now() > deadline:
                        break
                    gen_start = now()
                    scored_pop = []
                    # Check the fitness memo BEFORE submitting: surviving members
                    # skip compile_source and its per-generation cache lookup.
                    # Full SHA-256 hex key: 32-bit truncation gives ~10 collision
                    # pairs at ~300k sources (birthday bound), mixing scores.
                    if can_batch:
                        gen_entries: list[tuple[str, str, str, BuildResult | None]] = []
                        uncached_order: list[tuple[str, str]] = []
                        seen_uncached: set[str] = set()
                        for src in self.population:
                            src_hash = source_digest(src)
                            with self._memo_lock:
                                memoized = self._lru_get(self._fitness_memo, src_hash)
                            if memoized is not None:
                                scored_pop.append((memoized, src))
                                continue
                            cache_key = self._cache_key(src)
                            with self._memo_lock:
                                cached_res = self._lru_get(self.cache, cache_key)
                            if cached_res is not None:
                                gen_entries.append(
                                    (src, src_hash, cache_key, cast("BuildResult", cached_res))
                                )
                                continue
                            gen_entries.append((src, src_hash, cache_key, None))
                            if cache_key not in seen_uncached:
                                seen_uncached.add(cache_key)
                                uncached_order.append((cache_key, src))

                        batch_results: dict[str, BuildResult] = {}
                        if len(uncached_order) >= 2:
                            chunk_futs: list[
                                tuple[list[tuple[str, str]], Future[list[BuildResult]]]
                            ] = []
                            for start in range(0, len(uncached_order), batch_chunk_size):
                                chunk = uncached_order[start : start + batch_chunk_size]
                                chunk_srcs = [s for _, s in chunk]
                                batch_kw: dict[str, Any] = (
                                    {"pch": pch_session} if pch_session is not None else {}
                                )
                                fut_batch = executor.submit(
                                    compile_seam.build_candidates_batch,
                                    chunk_srcs,
                                    self.cl_cmd,
                                    self.inc_dir,
                                    self.cflags,
                                    self.symbol,
                                    env=self.env,
                                    cache=self.compile_cache,
                                    timeout=self.compile_timeout,
                                    timeout_override=self.compile_timeout,
                                    extra_include_dirs=self.extra_include_dirs,
                                    posix_style=getattr(self, "posix_style", False),
                                    profile=self.profile,
                                    cfg=self.cfg,
                                    chunk_size=batch_chunk_size,
                                    **batch_kw,
                                )
                                chunk_futs.append((chunk, fut_batch))
                            for chunk, fut_batch in chunk_futs:
                                try:
                                    built = fut_batch.result()
                                except (
                                    FileNotFoundError,
                                    OSError,
                                    ValueError,
                                    RuntimeError,
                                    subprocess.SubprocessError,
                                ) as exc:
                                    built = [
                                        BuildResult(
                                            ok=False,
                                            error_msg=f"exception during compilation: {exc}",
                                        )
                                        for _ in chunk
                                    ]
                                for (ckey, _csrc), res in zip(chunk, built, strict=True):
                                    batch_results[ckey] = res
                                    if not res.ok:
                                        with self._memo_lock:
                                            existing = self.cache.get(ckey)
                                            if existing is None or not existing.ok:
                                                self._lru_put(self.cache, ckey, res)
                        elif len(uncached_order) == 1:
                            ckey, csrc = uncached_order[0]
                            try:
                                batch_results[ckey] = (
                                    self.compile_source(csrc, pch=pch_session)
                                    if pch_session is not None
                                    else self.compile_source(csrc)
                                )
                            except (
                                FileNotFoundError,
                                OSError,
                                ValueError,
                                RuntimeError,
                                subprocess.SubprocessError,
                            ) as exc:
                                batch_results[ckey] = BuildResult(
                                    ok=False, error_msg=f"exception during compilation: {exc}"
                                )

                        for src, src_hash, cache_key, cached_res in gen_entries:
                            res = cached_res if cached_res is not None else batch_results[cache_key]
                            scored_pop.append((self._compute_fitness(res, src_hash, src), src))
                    else:
                        submitted: dict[str, Future[BuildResult]] = {}
                        pending: list[tuple[Future[BuildResult], str, str]] = []
                        for src in self.population:
                            src_hash = source_digest(src)
                            with self._memo_lock:
                                memoized = self._lru_get(self._fitness_memo, src_hash)
                            if memoized is not None:
                                scored_pop.append((memoized, src))
                                continue
                            fut = submitted.get(src_hash)
                            if fut is None:
                                fut = (
                                    executor.submit(self.compile_source, src, pch=pch_session)
                                    if pch_session is not None
                                    else executor.submit(self.compile_source, src)
                                )
                                submitted[src_hash] = fut
                            pending.append((fut, src, src_hash))
                        # Collect in submission order: scoring appends --collect-pairs
                        # lines and updates the LRU memo, so thread timing must not
                        # order them under one seed.
                        for fut, src, src_hash in pending:
                            try:
                                res = fut.result()
                            except (
                                FileNotFoundError,
                                OSError,
                                ValueError,
                                RuntimeError,
                                subprocess.SubprocessError,
                            ) as exc:
                                res = BuildResult(
                                    ok=False, error_msg=f"exception during compilation: {exc}"
                                )
                            scored_pop.append((self._compute_fitness(res, src_hash, src), src))

                    scored_pop.sort()
                    if not scored_pop:
                        # An empty population still cost a generation's
                        # scheduling and dispatch; charge it to elapsed_sec.
                        _charge_generation(gen_start)
                        continue
                    best_score, best_src = scored_pop[0]
                    diversity = compute_population_diversity(self.population)

                    # Search-only PCH invariant: before accepting an early-exit
                    # EXACT match, re-compile clean without PCH.
                    if pch_session is not None and best_score < EXACT_SCORE_THRESHOLD:
                        best_score = _verify_clean(best_src)

                    if best_score < self.best_score:
                        self.best_score = best_score
                        self.best_source = best_src
                        self.stagnant_gens = 0
                        # Per-symbol champion: ``match batch -j N`` stubs that
                        # share one ``out_dir`` (several functions in one .c)
                        # must not overwrite each other's mid-run champion. The
                        # unqualified ``best.c`` stays as the single-stub alias
                        # (last writer under a parallel batch).
                        _write_champion(best_src)
                    else:
                        self.stagnant_gens += 1

                    if self.verbose:
                        # Guard like run.py: an unscored/failed generation's
                        # saturated fitness (float max) would flood the log with
                        # a 300-digit number; non-finite would print verbatim.
                        best_text = (
                            f"{floor_places(best_score, 2):,.2f}"
                            if math.isfinite(best_score) and abs(best_score) < 1e15
                            else "n/a"
                        )
                        console.print(
                            f"Generation {gen}: best score {best_text}, "
                            f"diversity {floor_places(diversity, 2):.2f}, "
                            f"{self.stagnant_gens} without progress"
                        )

                    if (
                        best_score < EXACT_SCORE_THRESHOLD
                        or self.stagnant_gens >= self.stagnation_limit
                    ):
                        _charge_generation(gen_start)
                        break

                    # Distinct sources only: an unchanged child is a clone of its
                    # parent, and clones of the best would fill every elite slot.
                    next_pop = list(dict.fromkeys(s for _, s in scored_pop))[: self.elitism]
                    next_pop_set = set(next_pop)

                    # Stagnation restart: after half the stagnation budget without
                    # a new best, reseed a quarter of the population from the seed
                    # (a flat search sits in a basin its mutants cannot leave).
                    # Bounded by _MAX_STAGNATION_RESTARTS so the run terminates.
                    restart_after = max(1, self.stagnation_limit // 2)
                    if (
                        self.stagnant_gens >= restart_after
                        and self.restarts < _MAX_STAGNATION_RESTARTS
                        and self.pop_size > self.elitism
                    ):
                        immigrants = self._reseed(next_pop)
                        if self.verbose:
                            console.print(
                                f"  Restart {self.restarts}: {counted(immigrants, 'new candidate')} "
                                f"from the seed after {counted(self.stagnant_gens, 'generation')} without progress"
                            )

                    mutation_prob = self._effective_mutation_prob()
                    max_attempts = self.pop_size * 10
                    attempts = 0
                    while len(next_pop) < self.pop_size and attempts < max_attempts:
                        attempts += 1
                        p1 = self._tournament(scored_pop)
                        child_validated = False
                        if self.rng.random() < self.crossover_prob:
                            p2 = self._tournament(scored_pop)
                            child = crossover(p1, p2, self.rng)
                            if child != p1:
                                child_validated = True
                        else:
                            child = p1

                        if self.rng.random() < mutation_prob:
                            # Multi-mutation: 35% chance of chaining 2-3 mutations for
                            # bigger jumps in the search space.
                            n_muts = 1
                            if self.rng.random() < 0.35:
                                n_muts = self.rng.randint(2, 3)
                            for _ in range(n_muts):
                                prev = child
                                child = self._mutate(child)
                                if child != prev:
                                    child_validated = True

                        if child not in next_pop_set and (child_validated or quick_validate(child)):
                            next_pop.append(child)
                            next_pop_set.add(child)

                    while len(next_pop) < self.pop_size:
                        next_pop.append(self._tournament(scored_pop))

                    self.population = next_pop

                    # Charge the FULL generation (scoring + mutation + crossover);
                    # stopping at the break above under-reported cache-warm runs
                    # by ~99% (mutation dominates).
                    _charge_generation(gen_start)

                    # Checkpoint every _CHECKPOINT_INTERVAL generations (the
                    # full-population JSON write is not free) so an interrupted
                    # batch redoes only the generations since, not the stub.
                    if (gen + 1) % _CHECKPOINT_INTERVAL == 0:
                        self._save_checkpoint(gen + 1)
                    last_generation = gen + 1

                # Guarantee the final winning candidate is always verified clean
                # WITHOUT PCH before returning or checkpointing.
                if (
                    pch_session is not None
                    and self.best_source is not None
                    and self.best_source != last_clean_verified_src
                ):
                    self.best_score = _verify_clean(self.best_source)
                    _write_champion(self.best_source)
            finally:
                if pch_session is not None:
                    pch_session.close()

        # Always leave a fresh checkpoint on orderly exit (converged,
        # stagnant, deadline, or completed) so resume sees final state.
        if last_generation > self._start_generation:
            self._save_checkpoint(last_generation)

        if self._pair_keys_dirty:
            self._refresh_pair_keys_memo()

        self.generation = last_generation
        return self.best_source, self.best_score

    def _save_checkpoint(self, next_generation: int) -> None:
        """Write the current GA state as a JSON checkpoint (best-effort)."""
        try:
            # Snapshot under _memo_lock (the same lock guarding cache/memo):
            # workers may concurrently extend `population` / mutate the rng
            # via _mutate during a parallel generation, so an unlocked
            # list()/set()/getstate() could tear mid-append under free threading.
            with self._memo_lock:
                checkpoint = GACheckpoint(
                    generation=next_generation,
                    best_score=self.best_score,
                    best_source=self.best_source,
                    population=list(self.population),
                    rng_state=self.rng.getstate(),
                    rng_seed=self.rng_seed,
                    args_hash=self.args_hash,
                    applied_mutations=set(self.applied_mutations),
                    restarts=self.restarts,
                    stagnant_gens=self.stagnant_gens,
                )
            ckpt_dir = self.out_dir / "checkpoints"
            ckpt_dir.mkdir(parents=True, exist_ok=True)
            atomic_write_text(
                ckpt_dir / f"{filename_component(self.symbol)}.json",
                json.dumps(checkpoint.to_dict(), indent=1),
                encoding="utf-8",
            )
        except OSError, TypeError, ValueError:
            # Best-effort, but persistent failure silently disables --resume
            # (hours of GA lost on interruption): warn once. Check-then-set
            # under _checkpoint_lock so concurrent saves never warn twice.
            with self._checkpoint_lock:
                first_failure = not self._checkpoint_warned
                if first_failure:
                    self._checkpoint_warned = True
            if first_failure:
                log.warning(
                    "Checkpoint save failed for %s; --resume unavailable",
                    self.symbol,
                    exc_info=True,
                )

    def close(self) -> None:
        """Drop the in-memory compile cache and fitness memo held for the run."""
        with self._memo_lock:
            self.cache.clear()
            self._fitness_memo.clear()
            self._cache_key_memo.clear()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def _ga_args_hash(
    seed_source: str,
    target_bytes: bytes,
    symbol: str,
    cflags: str,
    pop_size: int,
    num_generations: int,
    rng_seed: int | None,
    mutation_weights: dict[str, float] | None = None,
    mutation_prob: float = 0.85,
    crossover_prob: float = 0.7,
    elitism: int = 4,
    stagnation_limit: int = 40,
    profile: str = "",
    compare_obj: bool = True,
    cs_mode: int = 0,
    posix_style: bool = False,
    extra_include_dirs: list[str] | None = None,
    defines: list[str] | None = None,
    cl_cmd: str = "",
    inc_dir: str = "",
) -> str:
    """Stable fingerprint of the GA parameters — invalidates stale checkpoints.

    Every tuning parameter that shapes the search is folded in: resuming
    after changing ``mutation_weights`` / ``num_generations`` / ``elitism``
    etc. must reject the old checkpoint instead of silently continuing the
    previous population with stale RNG state.

    The compile inputs are folded in for the same reason.  A checkpoint
    restores a population selected by *scoring* candidates this run will
    produce with a different compiler or disassembler, so resuming across a
    toolchain change (``profile``), a compare-object switch
    (``compare_obj``), a 16-bit switch (``cs_mode``), a posix toolchain
    switch (``posix_style``), or a different include/define set continues a
    search whose ``best_score`` and ``best.c`` describe a compile that never
    happened.  ``_ga_cache_key`` already keys the compile cache on exactly
    these; a checkpoint that survived what the cache rejects would be the
    inconsistent half of the pair.

    The params tuple is JSON-encoded with sorted keys and compact separators:
    the old ``str(tuple_with_dict)`` inherited dict insertion order and
    CPython's ``', '`` separators, so equal ``mutation_weights`` mappings
    built in different orders hashed differently (and any repr change across
    versions silently invalidated every checkpoint)."""
    h = hashlib.sha256()
    h.update(seed_source.encode("utf-8", errors="surrogateescape"))
    h.update(target_bytes)
    h.update(symbol.encode("utf-8", errors="surrogateescape"))
    h.update(cflags.encode("utf-8", errors="surrogateescape"))
    h.update(
        json.dumps(
            {
                "pop_size": pop_size,
                "num_generations": num_generations,
                "rng_seed": rng_seed,
                "mutation_weights": mutation_weights,
                "mutation_prob": mutation_prob,
                "crossover_prob": crossover_prob,
                "elitism": elitism,
                # num_jobs is absent on purpose: it is scheduling
                # parallelism, not search identity. Futures are collected
                # in submission order, so one seed replays the same
                # trajectory at any job count; folding it in would reject
                # a resume across `-j` and split one run's checkpoint
                # bytes by machine width.
                "stagnation_limit": stagnation_limit,
                # Compile-side identity, as in _ga_cache_key: a different
                # compiler or disassembler invalidates the stored best_score.
                "profile": profile,
                "compare_obj": compare_obj,
                "cs_mode": cs_mode,
                "posix_style": posix_style,
                "extra_include_dirs": sorted(extra_include_dirs or []),
                "defines": sorted(defines or []),
                "cl_cmd": cl_cmd,
                "inc_dir": inc_dir,
                # Reached-header contents (seed source): a header edit must
                # not resume a checkpoint scored against the old headers.
                "headers_hash": _ga_header_digest(seed_source, inc_dir, extra_include_dirs),
                # Loop-shape module constants: a release changing selection,
                # the mutation-rate ramp, or restart policy must not resume an
                # older loop's checkpoint.
                "tournament_size": _TOURNAMENT_SIZE,
                "mutation_prob_step": _MUTATION_PROB_STEP,
                "mutation_prob_boost_cap": _MUTATION_PROB_BOOST_CAP,
                "mutation_prob_max": _MUTATION_PROB_MAX,
                "immigrant_divisor": _IMMIGRANT_DIVISOR,
                "max_stagnation_restarts": _MAX_STAGNATION_RESTARTS,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    )
    return h.hexdigest()


def read_ga_checkpoint(out_dir: Path, symbol: str) -> GACheckpoint | None:
    """Parse the checkpoint for *symbol* without hash validation.

    The GA constructor validates ``args_hash`` itself; this raw reader is
    for the batch path where the final cflags are only known inside the GA.

    A checkpoint that exists but cannot be parsed (truncated write, corrupt
    JSON) is reported at WARNING: resume would silently restart from
    scratch, discarding all prior generations for this stub.
    """
    ckpt = Path(out_dir) / "checkpoints" / f"{filename_component(symbol)}.json"
    if not ckpt.is_file():
        return None
    try:
        data = json.loads(read_json_text(ckpt))
        if not isinstance(data, dict):
            raise ValueError("checkpoint must be a JSON object")
        return GACheckpoint.from_dict(data)
    except OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError:
        log.warning("Checkpoint %s is unreadable; GA restarts %s from scratch", ckpt, symbol)
        return None
