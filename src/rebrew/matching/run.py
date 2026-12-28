"""The batch GA and flag-sweep run drivers.

Drives single-function and batch GA runs, solution persistence, the
recently-run filter, and the batch flag sweep.
"""

from __future__ import annotations

import logging
import threading
from typing import TYPE_CHECKING, Any, NamedTuple
lazy import math
lazy from collections import deque
lazy from collections.abc import Callable
lazy from fractions import Fraction
lazy from pathlib import Path

if TYPE_CHECKING:
    from datetime import datetime

lazy import typer
lazy from rich.markup import escape

lazy from rebrew.cli import EXIT_MISMATCH, console, error_exit, json_print
lazy from rebrew.compiler.compile import resolve_compiler_env
lazy from rebrew.compiler.overrides import batch_override_scope
lazy from rebrew.compiler.toolchain import (
    batch_image_admission,
    include_cache_scope,
    warm_session_scope,
)
lazy from rebrew.config import ProjectConfig, target_module
lazy from rebrew.config.constants import MAX_COMPILE_TIMEOUT
lazy from rebrew.formats.binary_loader import extract_raw_bytes
lazy from rebrew.limits import NO_DELTA
lazy from rebrew.matcher import GACheckpoint, SolutionEntry, iter_ga_runs
lazy from rebrew.matcher.core import EXACT_SCORE_THRESHOLD
lazy from rebrew.matching.batch import (
    StubInfo,
    find_all_matching,
    find_all_stubs,
    find_near_miss,
    find_size_mismatch,
    update_cflags_annotation,
    update_stub_to_matched,
)
lazy from rebrew.matching.ga import (
    COMPILE_FAILED_SCORE,
    MUTATION_FOCUS_WEIGHT,
    TOO_SMALL_SCORE,
    BinaryMatchingGA,
    ga_runs_dir,
    read_ga_checkpoint,
)
lazy from rebrew.matching.sweep import (
    SCORE_HEAD,
    BuildParams,
    compile_cflags,
    run_flag_sweep,
    timeout_deadline,
)
lazy from rebrew.metadata.bindings import read_source_bindings
lazy from rebrew.metadata.storage import metadata_write_lock
lazy from rebrew.status_style import STATUS_COLORS
lazy from rebrew.utils import (
    TerminalTable,
    atomic_write_text,
    byte_size,
    counted,
    error_text,
    filename_component,
    floor_pct,
    floor_places,
    interruptible_pool,
    read_compile_source,
    resolved_path,
    truncate_text,
    try_parse_int,
    untrusted_ident,
    untrusted_literal,
)
lazy from rebrew.workspace.status import proof_supported

log = logging.getLogger(__name__)

#: Guards the one-shot construction of the shared reloc-validation catalog, so
#: a parallel batch builds it once instead of once per racing worker.
_BATCH_CATALOG_LOCK = threading.Lock()


def _utc_now_iso(now: Callable[[], datetime] | None = None) -> str:
    """The current UTC instant, as the ``ts`` every other writer emits.

    Use an explicit UTC offset so every consumer reads the same instant.

    *now* overrides the instant, so a batch replayed under one seed writes a
    ``ga_runs.jsonl`` that differs from the first run only in the stamps it
    was given, which is what makes two replays diffable against each other.
    The default is the wall clock, so nothing but a replay sees the change.
    """
    from rebrew.matcher import utc_now_iso

    if now is None:
        return utc_now_iso()
    moment = now()
    from datetime import UTC

    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC).isoformat()


def _now_instant(now: Callable[[], datetime] | None = None) -> datetime | None:
    """The instant *now* supplies in UTC, or ``None`` to let the writer read the wall clock.

    Normalize aware values to UTC like :func:`_utc_now_iso` and
    ``rebrew.coverage.toml._utc_now``: returning a ``ZoneInfo`` value
    unchanged leaves fold/offset handling to each consumer, and
    ``timedelta`` arithmetic on a non-UTC zone is wall-clock arithmetic
    (a 24h window across spring-forward spans 23 absolute hours).
    """
    if now is None:
        return None
    from datetime import UTC

    moment = now()
    return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment.astimezone(UTC)


class _GaRunRecord(NamedTuple):
    """One ``ga_runs.jsonl`` line, built by a batch worker and appended by the
    driver.

    A parallel batch hands each stub to a thread; the record is carried back
    and appended in stub order so the run log is a function of the batch
    contents and the seeds, not of which worker finished first.
    """

    target: str
    va: str
    symbol: str
    matched: bool
    score: float
    generations: int
    rng_seed: int | None
    #: UTC instant the run finished, carried from the worker so the log dates
    #: the run, not the moment the batch ended.  ``--skip-recent`` reads it as
    #: the last time this stub was attempted.
    ts: str


def run_single_ga(
    p: BuildParams,
    out_dir: str,
    generations: int,
    pop_size: int,
    jobs: int,
    compare_obj: bool,
    lib: str | None,
    ldflags: str | None,
    seed: int | None,
    json_output: bool,
    extra_seed: list[str] | None,
    no_seed: bool,
    collect_pairs: str | None = None,
    llm_seed: bool = False,
    kuna_seed: bool = False,
    dry_run: bool = False,
    mutation_weights: dict[str, float] | None = None,
    link: str | None = None,
    clock: Callable[[], float] | None = None,
    now: Callable[[], datetime] | None = None,
) -> None:
    """Run the full GA matching engine for a single source file.

    *clock* is the time source the GA loop and LLM seeding read (the
    default is the real monotonic clock), so an injected virtual clock
    makes ``elapsed_sec``, the generation count, and every LLM retry /
    deadline decision and recorded duration a function of the seed alone.
    Without an injected
    clock, ``elapsed_sec`` is the measured duration, also under
    ``SOURCE_DATE_EPOCH`` (a duration does not depend on the epoch), so a
    seed + epoch replay matches the JSON payload in every field but
    ``elapsed_sec``.  *now* is the wall-clock
    source of every persisted stamp (the solution entry's ``solved_at`` and
    a documented GA-ceiling blocker's ``updated_at``; the default is the
    current UTC instant), so a replayed run writes the same
    ``.rebrew/ga_runs.jsonl`` and the same metadata store bytes.
    """
    out_dir_path = Path(out_dir)
    if not out_dir_path.is_absolute():
        # Resolve relative to the project root, not the CWD: running
        # `rebrew match run` from anywhere must write into the project's
        # output/ga_runs (consistent with the batch path).
        out_dir_path = getattr(p.cfg, "root", Path.cwd()) / out_dir_path
    out_dir_path.mkdir(parents=True, exist_ok=True)

    loaded_seeds: list[str] = []
    if not no_seed and extra_seed:
        for extra_path in extra_seed:
            ep = Path(extra_path)
            if ep.exists():
                text = read_compile_source(ep)
                loaded_seeds.append(text)

    # Optional LLM-assisted seeding: ask the configured endpoint for
    # alternative C implementations of the current source.  Off by default;
    # degrades to a warning when no endpoint is configured, and to an error
    # line when the LLM config itself is invalid.
    if llm_seed and not no_seed:
        from rebrew.matching.llm_seed import (
            build_prompt,
            llm_config,
            request_seeds,
            sanitize_log_value,
            seed_usage_total,
        )

        try:
            conf = llm_config(p.cfg)
        except ValueError as exc:
            # llm_config validates endpoint/model/budget and raises on a bad
            # one.  Report it as the config error it is, rather than letting it
            # unwind as a traceback out of a GA run that is already hours in.
            # The message quotes the offending endpoint / model id / budget
            # verbatim, so it is sanitized before it reaches the console (which
            # also reads [...] as Rich markup) exactly as it is before logging.
            detail = sanitize_log_value(exc)
            console.print(
                f"[red bold]error:[/red bold] LLM seeding misconfigured: {escape(detail)}"
            )
            console.print("[yellow]warning:[/yellow] running without LLM seeds")
            # Nothing to bill and nothing to preview, so --dry-run stops here
            # for the same reason an absent endpoint does.
            if dry_run:
                return
        else:
            if conf is None:
                console.print(
                    "[yellow]warning:[/yellow] --seed-llm set but no LLM endpoint configured "
                    "(set \\[llm] endpoint or REBREW_LLM_ENDPOINT), running without LLM seeds"
                )
                # --dry-run promised "preview, no GA": without an endpoint there
                # is nothing to preview and the GA must NOT run (falling through
                # would burn hours of Wine compiles despite --dry-run).
                if dry_run:
                    console.print(
                        "Dry run: there is no prompt to preview without an LLM endpoint. No GA run."
                    )
                    return
            elif dry_run:
                # Prompt preview only: never bill the endpoint or run the GA.
                console.print("[bold]LLM seed prompt[/bold]\n")
                # Verbatim: C subscripts like b[i] would otherwise parse as
                # markup.  Stripped of terminal controls and invisible
                # bidi first, so an ESC or RLO pasted into the source cannot
                # drive the terminal the operator is reading the prompt in.
                console.print(
                    untrusted_literal(build_prompt(p.seed_src)), markup=False, highlight=False
                )
                console.print("\nDry run: no request to the LLM and no GA run.")
                return
            llm_snippets = request_seeds(p.cfg, p.seed_src, clock=clock)
            if llm_snippets:
                console.print(
                    f"[dim]LLM seeding:[/dim] "
                    f"{counted(len(llm_snippets), 'valid alternative implementation')} "
                    "added to the initial population"
                )
                loaded_seeds.extend(llm_snippets)
            # Report potentially billed requests accumulated on this thread.
            # A watch rerun can reuse cached seeds without adding a charge.
            usage = seed_usage_total()
            if usage is not None:
                console.print(f"[dim]LLM cost:[/dim] {usage.describe()}")

    # Optional Kuna-assisted seeding: decompile the target function with the
    # Kuna decompiler (agent-first Ghidra port), fix it up so it compiles
    # (rebrew source fix), and inject it into the GA's initial population.  Off by
    # default; degrades to a warning when kuna is unavailable.
    if kuna_seed and not no_seed:
        from rebrew.c_syntax.parser import (
            extract_function_name_and_proto,
            function_signatures,
            prototype_type_key,
        )
        from rebrew.decompiler import kuna_seed_source
        from rebrew.matching.llm_seed import MAX_SEED_CHARS
        from rebrew.source.c_rename import c_name_from_symbol, rename_function_source

        rejection = ""
        try:
            kuna_snippet = kuna_seed_source(p.cfg.target_binary, p.va_int, p.cfg.root)
            if kuna_snippet is not None:
                if len(kuna_snippet) > MAX_SEED_CHARS:
                    raise ValueError(
                        "Kuna body exceeds the GA seed size budget; "
                        "use rebrew skeleton --decomp --decomp-body for the complete body"
                    )
                name = c_name_from_symbol(p.symbol)
                expected = function_signatures(p.seed_src).get(name)
                if expected is None:
                    raise ValueError(f"selected source signature for {name!r} is unavailable")
                kuna_snippet = rename_function_source(kuna_snippet, name)
                if len(kuna_snippet) > MAX_SEED_CHARS:
                    raise ValueError("adapted Kuna body exceeds the GA seed size budget")
                actual = extract_function_name_and_proto(kuna_snippet)
                expected_types = prototype_type_key(expected)
                if (
                    actual is None
                    or expected_types is None
                    or (prototype_type_key(actual[1]) != expected_types)
                ):
                    raise ValueError("Kuna prototype differs from the selected source function")
        except ValueError as exc:
            rejection = str(exc)
            kuna_snippet = None
        if kuna_snippet is None:
            if rejection:
                console.print(
                    f"[yellow]warning:[/yellow] {escape(rejection)}; running without the Kuna seed"
                )
            else:
                console.print(
                    "[yellow]warning:[/yellow] Kuna returned no decompilation; "
                    "check the provider and run without --seed-kuna if it is unavailable"
                )
            if dry_run:
                console.print("Dry run: there is no Kuna seed to preview. No GA run.")
                return
        else:
            console.print("[dim]Kuna seeding:[/dim] decompilation added to the initial population")
            loaded_seeds.append(kuna_snippet)
        if dry_run:
            console.print("[bold]Kuna seed[/bold]\n")
            console.print(untrusted_literal(kuna_snippet), markup=False, highlight=False)
            return

    ga = BinaryMatchingGA(
        p.seed_src,
        p.target_bytes,
        p.cl,
        p.inc,
        p.cflags,
        p.symbol,
        out_dir_path,
        pop_size=pop_size,
        num_generations=generations,
        num_jobs=jobs,
        compare_obj=compare_obj,
        lib_dir=lib,
        link_cmd=link,
        ldflags=ldflags,
        env=p.msvc_env,
        rng_seed=seed,
        compile_cache=p.cc,
        compile_timeout=MAX_COMPILE_TIMEOUT if clock is not None else p.cfg.compile_timeout,
        verbose=0 if json_output else 1,
        extra_seeds=loaded_seeds or None,
        collect_pairs_path=Path(collect_pairs) if collect_pairs else None,
        extra_include_dirs=[str(p.seed_c.parent.resolve())],
        posix_style=getattr(p.cfg, "posix_style", False),
        mutation_weights=mutation_weights,
        profile=getattr(p.cfg, "compiler_profile", ""),
        cfg=p.cfg,
    )
    ceiling_blocker: str | None = None
    if not json_output:
        console.print(f"[dim]GA seed:[/dim] {ga.rng_seed} (replay with --seed {ga.rng_seed})")
    try:
        best_src, best_score = ga.run(clock=clock)
        # GA exhausted without a match: if the champion's residual delta is
        # register-only (effective match), document the ceiling (needs the
        # warm build cache, so run before ga.close()).
        if best_src is not None and best_score >= EXACT_SCORE_THRESHOLD:
            try:
                annos = read_source_bindings(
                    p.seed_c,
                    metadata_dir=p.cfg.metadata_dir,
                    project_root=getattr(p.cfg, "root", None),
                )
            except Exception as exc:
                # WARNING, not DEBUG: the parse failure skips ceiling
                # documentation entirely, so at the default level the run
                # looks identical to one with no ceiling: the operator
                # cannot tell why no BLOCKER was written.
                log.warning(
                    "ceiling annotation parse failed for %s: %s", p.seed_c, exc, exc_info=True
                )
                annos = []
            # The GA compared this target's bytes at p.va_int. A symbol also
            # names the function's bindings in other modules, so choosing by
            # symbol wrote the blocker under a twin module at this VA.
            module = target_module(p.cfg)
            if any(a.module == module and a.va == p.va_int for a in annos):
                ceiling_blocker = _maybe_document_ga_ceiling(
                    p.cfg,
                    module,
                    p.va_int,
                    p.target_bytes,
                    ga,
                    best_src,
                    best_score,
                    ga.generation,
                    now=now,
                )
    finally:
        ga.close()

    if collect_pairs and ga.pairs_count > 0:
        console.print(
            f"[bold]Collected {counted(ga.pairs_count, 'source-binary pair')}[/bold] "
            f"→ {untrusted_ident(collect_pairs)}"
        )

    # Prefer the per-symbol champion: under ``match batch -j`` the
    # shared ``best.c`` can be another stub's last write.
    best_path = out_dir_path / f"{filename_component(p.symbol)}.best.c"
    if not best_path.is_file():
        best_path = out_dir_path / "best.c"
    if json_output:
        ga_payload: dict[str, Any] = {
            "source": str(p.seed_c),
            "symbol": p.symbol,
            "mode": "ga",
            "generations": generations,
            "pop_size": pop_size,
            "best_score": floor_places(best_score, 2) if math.isfinite(best_score) else None,
            "exact": best_score < EXACT_SCORE_THRESHOLD,
            "elapsed_sec": floor_places(ga.elapsed_sec, 2)
            if math.isfinite(ga.elapsed_sec)
            else None,
            "stagnant_gens": ga.stagnant_gens,
            "restarts": ga.restarts,
            "seed": ga.rng_seed,
        }
        if best_src is not None:
            ga_payload["best_source_path"] = str(best_path)
        json_print(ga_payload)
    elif why := _no_score(best_score):
        console.print(f"\nBest candidate: none, {why}")
    else:
        # Floor like the JSON lane: ``:.2f`` nearest would print an inexact
        # 0.09997 as the exact-threshold 0.10 beside the mismatch verdict.
        from rebrew.utils import rel_display_path

        shown = rel_display_path(best_path, getattr(p.cfg, "root", Path.cwd()))
        console.print(
            f"\nBest candidate: {untrusted_ident(shown)}, "
            f"score {floor_places(best_score, 2):,.2f} (lower is better)"
        )
        if best_score < EXACT_SCORE_THRESHOLD:
            # The score masks each relocation: only the verifier gives a status.
            console.print(
                "No byte differs outside the relocations, whose addresses the score does not "
                "compare. Put the function into its source; 'rebrew test' gives its status."
            )

    if best_score < EXACT_SCORE_THRESHOLD:
        _save_solution(
            p.cfg,
            p.symbol,
            p.cflags,
            p.target_size,
            str(p.seed_c),
            best_score,
            generations,
            mutations=tuple(sorted(getattr(ga, "applied_mutations", ()))),
            now=now,
        )
    else:
        # Documented exit-code contract: 0 = match, 1 = no match, 2 = build
        # or config error.
        provable = proof_supported(p.cfg)
        next_step = (
            "For a register or structural difference, 'rebrew prove' can establish semantic "
            "equivalence."
            if provable
            else f"'rebrew diff {untrusted_ident(str(p.seed_c))}' shows what differs."
        )
        console.print(
            f"\nNo match found. {next_step} 'rebrew diagnose near --fix-blocker' records the "
            "kind of difference."
        )
        if ceiling_blocker:
            console.print(
                "GA ceiling recorded: later GA runs skip this function. "
                + (
                    "Next is 'rebrew prove', and for an encoding difference "
                    "'rebrew match toolchains'."
                    if provable
                    else "For an encoding difference, try 'rebrew match toolchains'."
                )
            )
        raise typer.Exit(code=EXIT_MISMATCH)


def _patch_verify_cache_best_effort(
    cfg: ProjectConfig, stub: Any, status: str, inputs: Any
) -> None:
    """Patch one function's verify-cache entry; log and continue on failure."""
    try:
        from rebrew.verify.cache import patch_verify_cache_entries

        patch_verify_cache_entries(
            cfg,
            [
                {
                    "va": int(stub.va, 16),
                    "status": status,
                    "match_count": stub.size or 0,
                    "total": stub.size or 0,
                    "delta": 0,
                    "inputs": inputs,
                    "size": stub.size,
                }
            ],
        )
    except Exception:  # cache patch is best-effort
        log.warning(
            "Verify-cache patch failed for %s (status may be stale)", stub.symbol, exc_info=True
        )


def _save_solution(
    cfg: Any,
    symbol: str,
    cflags: str,
    target_size: int,
    source_file: str,
    score: float,
    generations: int,
    *,
    mutations: tuple[str, ...] = (),
    collect_out: list[SolutionEntry] | None = None,
    now: Callable[[], datetime] | None = None,
) -> None:
    """Save an exact-match solution to the solutions database.

    *mutations* are the ``mut_*`` operators the winning GA run applied (see
    ``SolutionEntry.mutations``) — the cross-function learning signal.

    With *collect_out* set, the entry is appended to that worker-private list
    instead of written immediately. The batch driver banks (fsyncs) each
    stub's entries the moment the stub returns, under a persist lock, so an
    interrupt mid-batch keeps every earlier win; leftover entries from a
    failed bank are flushed once at the end in stub order. Log line order
    follows completion order -- record dedup is content-based, so same-seed
    outcomes are unaffected.

    *now* is the wall-clock source of ``solved_at`` (the default is the
    current UTC instant), so a replayed batch writes the same
    ``.rebrew/ga_runs.jsonl`` twice instead of differing in one field per entry.
    """
    try:
        from rebrew.matcher import save_solution

        entry = SolutionEntry(
            symbol=symbol,
            cflags=cflags,
            size=target_size or 0,
            source_file=source_file,
            target=getattr(cfg, "target_name", ""),
            score=score,
            solved_at=_utc_now_iso(now),
            generations=generations,
            mutations=mutations,
        )
        if collect_out is not None:
            collect_out.append(entry)
            return
        save_solution(cfg.root, entry, now=_now_instant(now))
    except Exception:
        # A failed save silently breaks --seed-solved / find_similar for
        # this function; visible at WARNING, not swallowed at DEBUG.
        log.warning("Solution save failed for %s", symbol, exc_info=True)


# ---------------------------------------------------------------------------
# Batch: in-process GA runner
# ---------------------------------------------------------------------------


def _no_score(best_score: float) -> str:
    """Why no candidate of a run has a score, or ``""`` when one has."""
    if isinstance(best_score, float) and not math.isfinite(best_score):
        return "no candidate was scored"
    if best_score == COMPILE_FAILED_SCORE:
        return "no candidate compiled"
    if best_score == TOO_SMALL_SCORE:
        return "no candidate has half of the target's size"
    return ""


def _score_text(best_score: float) -> str:
    """The best score of a run, or why no candidate has one."""
    return _no_score(best_score) or (
        f"best score {floor_places(best_score, 2):,.2f} (a match needs 0 or less)"
    )


def _run_one_stub_ga(
    stub: StubInfo,
    cfg: ProjectConfig,
    generations: int,
    pop: int,
    jobs: int,
    timeout_min: int,
    extra_seed_paths: list[str] | None = None,
    cflags_override: str | None = None,
    rng_seed: int | None = None,
    resume_from: GACheckpoint | None = None,
    mutation_weights: dict[str, float] | None = None,
    solutions_out: list[SolutionEntry] | None = None,
    collect_pairs_path: Path | None = None,
    name_to_va: dict[str, int] | None = None,
    clock: Callable[[], float] | None = None,
    now: Callable[[], datetime] | None = None,
) -> tuple[bool, str, float, int, int | None]:
    """Run one GA pass for a single stub in-process.

    Returns ``(matched, summary, best_score, generations, rng_seed)`` —
    ``generations`` is what the run actually executed (resume-aware), not the
    requested budget, and ``rng_seed`` is the seed the GA ran from (drawn
    when *rng_seed* is None; None when no GA ran), so the batch driver records the truth in
    ``ga_runs.jsonl``.

    *cflags_override* replaces ``stub.cflags`` (used by
    ``match batch --algorithm flags-then-ga`` to seed the GA with the
    flag-sweep's best variant).  *resume_from* is a
    validated :class:`GACheckpoint` (batch ``--resume``).  *solutions_out*
    collects SolutionEntry for the batch driver's single end-of-batch flush
    (see ``_save_solution``); when None the entry is written immediately.

    *clock* is the time source the timeout budget is stamped from and the GA
    loop reads it back from.  It defaults to :func:`time.monotonic`, so an NTP
    step or a manual clock change cannot stretch or invert the budget;
    injecting one (virtual time) makes the generation count a function of the
    seed rather than of how fast the compiles ran, so a replay reproduces the
    run exactly.

    *now* is the wall-clock source of the ``solved_at`` stamp the collected
    entry carries (the default is the current UTC instant), so two replays of
    one seed flush an identical ``.rebrew/ga_runs.jsonl``.
    """
    from rebrew.metadata.functions import METADATA_FILENAME

    filepath = stub.filepath
    try:
        rel = filepath.relative_to(cfg.root)
    except ValueError:
        rel = Path(filepath.stem)
    out_dir = ga_runs_dir(cfg, rel)
    out_dir.mkdir(parents=True, exist_ok=True)

    va_int = int(stub.va, 16)
    target_bytes = extract_raw_bytes(cfg.target_binary, va_int, stub.size)
    if not target_bytes:
        return False, "Could not extract target bytes", float("inf"), 0, rng_seed

    cl_cmd, inc_dir, msvc_env, cc = resolve_compiler_env(cfg)

    # Per-function / per-library overrides resolve exactly like the
    # single-function path (resolve_compile_overrides is the shared chain:
    # metadata TOOLCHAIN/CFLAGS → nearest rebrew-libraries.toml → project).
    # Without this a library built with another compiler was recompiled with
    # the project default and could never match (docs/TOOLCHAIN.md).
    from rebrew.compiler.overrides import resolve_compile_overrides_cached

    toolchain_name, resolved_cflags = resolve_compile_overrides_cached(
        cfg,
        filepath.parent,
        getattr(stub, "toolchain", "") or None,
        cflags_override if cflags_override is not None else (stub.cflags or None),
        getattr(stub, "module", ""),
    )
    cflags = compile_cflags(
        resolved_cflags,
        getattr(cfg, "base_cflags", "") or "",
        posix_style=bool(getattr(cfg, "posix_style", False)),
    )

    seed_src = read_compile_source(filepath)

    loaded_extra: list[str] = []
    if extra_seed_paths:
        for sp in extra_seed_paths:
            p = Path(sp)
            if p.exists():
                text = read_compile_source(p)
                loaded_extra.append(text)

    ga = BinaryMatchingGA(
        seed_src,
        target_bytes,
        cl_cmd,
        inc_dir,
        cflags,
        stub.symbol,
        out_dir,
        num_generations=generations,
        pop_size=pop,
        num_jobs=jobs,
        compile_cache=cc,
        env=msvc_env,
        compile_timeout=MAX_COMPILE_TIMEOUT
        if clock is not None
        else getattr(cfg, "compile_timeout", 60),
        verbose=0,
        extra_seeds=loaded_extra or None,
        rng_seed=rng_seed,
        posix_style=getattr(cfg, "posix_style", False),
        resume_from=resume_from,
        mutation_weights=mutation_weights,
        profile=str(toolchain_name or getattr(cfg, "compiler_profile", "") or ""),
        cfg=cfg,
        collect_pairs_path=collect_pairs_path,
    )

    matched = False
    output_summary = ""
    # Cooperative deadline (thread-safe; SIGALRM only fires in the main
    # thread and would break parallel batch runs).  Compile subprocesses
    # are individually bounded by compile_timeout, so the worst-case
    # overshoot past the deadline is one in-flight compile.
    # Use the same timeout budget as the flag sweep. Zero is unbounded.
    deadline = timeout_deadline(timeout_min, clock)
    try:
        confirmed = False
        best_c = out_dir / f"{filename_component(stub.symbol)}.best.c"
        persist_cflags = cflags_override if cflags_override is not None else stub.cflags
        with (
            batch_image_admission(),
            warm_session_scope(workers=max(1, jobs)),
            include_cache_scope(),
        ):
            best_src, best_score = ga.run(deadline=deadline, clock=clock)
            matched = best_score < EXACT_SCORE_THRESHOLD
            output_summary = _score_text(best_score)

            if matched and best_src is not None:
                # Validate this stub's own champion, not the shared ``best.c``:
                # every stub of one .c file shares *out_dir*, so under
                # ``match batch -j N`` a sibling GA may have overwritten
                # ``best.c`` with its champion (this stub's body still unmatched).
                atomic_write_text(best_c, best_src, encoding="utf-8", errors="surrogateescape")
                # Authoritative validation before splicing/promoting: the GA
                # scores with score_candidate, which masks every reloc slot:
                # a candidate differing ONLY in a call/mov displacement scores
                # 0.0 without checking the reloc TARGET against the catalog, so
                # a wrong-callee source would be spliced and promoted RELOC that
                # the next test/verify immediately demotes.  Confirm with the
                # same predicate test/verify use.
                try:
                    from rebrew.compare.coff_reloc import build_name_to_va
                    from rebrew.compiler.compile import compile_and_compare

                    # A batch hands in the catalog it already built; a single-stub
                    # call builds it here.
                    n2v = name_to_va if name_to_va is not None else build_name_to_va(cfg)
                    if n2v and best_c.exists():
                        # The GA ran with compile_cflags(resolved_cflags, base);
                        # pass the raw resolved user-facing flags
                        # (compile_and_compare prepends base itself) and the same
                        # toolchain, or the confirmation validates a different
                        # compile than the GA scored.
                        cmp_res = compile_and_compare(
                            cfg,
                            best_c,
                            stub.symbol,
                            target_bytes,
                            resolved_cflags,
                            name_to_va=n2v,
                            section_va=va_int,
                            toolchain=toolchain_name,
                        )
                        confirmed = cmp_res.matched
                        if not confirmed:
                            log.warning(
                                "GA match for %s not confirmed by reloc validation "
                                "(%s: %s); not promoting",
                                stub.symbol,
                                cmp_res.status,
                                truncate_text(cmp_res.message, 120),
                            )
                except Exception as exc:  # validation is best-effort
                    log.warning("GA match validation failed for %s: %s", stub.symbol, exc)

        if matched and best_src is not None:
            if not confirmed:
                matched = False
                output_summary = f"{_score_text(best_score)}, addresses not confirmed"
            spliced_ok = False
            # Only splice a CONFIRMED champion: ``update_stub_to_matched``
            # promotes STATUS to RELOC, and an unconfirmed (reloc-masked-only)
            # candidate would claim a match the next test/verify demotes.  The
            # flag-sweep path gates identically; the two must agree.
            if confirmed and best_c.exists():
                try:
                    # Hold the metadata lock across splice + STATUS + CFLAGS so
                    # two stubs in the same .c (parallel ``match batch -j``)
                    # cannot interleave read-modify-writes of the source file.
                    # Do NOT nest the verify-cache lock here: that lock is also
                    # taken by concurrent verify/test patches, and metadata→
                    # verify-cache nesting makes AB-BA deadlock possible with
                    # any path that ever took verify-cache first.
                    #
                    # METADATA_FILENAME, not a literal: the lock is keyed by
                    # the file it guards, so a second spelling of the name is a
                    # second lock and the read-modify-write below goes
                    # unserialized against every metadata writer.
                    with metadata_write_lock(cfg.metadata_dir, METADATA_FILENAME):
                        spliced_ok = update_stub_to_matched(
                            filepath,
                            best_src,
                            stub,
                            metadata_dir=cfg.metadata_dir,
                            now=now() if now is not None else None,
                        )
                        if matched and not spliced_ok:
                            # Distinguish "not confirmed" (reloc validation
                            # rejected it) from "splice failed": a confirmed
                            # match that could not be spliced would otherwise
                            # vanish from the report as a bare "No match".
                            log.warning(
                                "GA match for %s not spliced: the stub's VA does not "
                                "bind to exactly one C definition (unrecognized "
                                "return type or no source row), the matched source "
                                "has no definition of that name, or it depends on a "
                                "#pragma outside the function; the .c still holds a "
                                "stub and %s the matched source",
                                stub.symbol,
                                best_c,
                            )
                        # Under `--algorithm flags-then-ga` the GA ran with swept
                        # flags that differ from stub.cflags: persist them or the
                        # next test/verify (which compiles with metadata CFLAGS)
                        # demotes the match immediately.
                        if spliced_ok and cflags_override is not None:
                            update_cflags_annotation(
                                filepath,
                                persist_cflags,
                                metadata_dir=cfg.metadata_dir,
                                module=stub.module,
                                va=int(stub.va, 16),
                                now=now() if now is not None else None,
                            )
                except (RuntimeError, OSError) as e:
                    console.print(
                        f"  [yellow]warning:[/yellow] GA matched but failed to update source: {error_text(str(e))}"
                    )
                # Keep status/todo in sync after releasing the metadata lock
                # (verify-cache has its own cross-process lock).  Best-effort:
                # a failed cache write must not undo the splice.
                # The splice replaced the source after the confirmation compile,
                # so inputs=None lets verify measure the final file.
                if spliced_ok:
                    _patch_verify_cache_best_effort(cfg, stub, "RELOC", None)
            if spliced_ok:
                # Append-only JSONL / in-memory collect: no metadata lock.
                _save_solution(
                    cfg,
                    stub.symbol,
                    # find_similar cross-function seeding filters on this field,
                    # so it must be the raw user-facing flags (matching the
                    # stub.cflags spelling), not the base-prefixed compile string.
                    persist_cflags,
                    stub.size,
                    str(filepath),
                    best_score,
                    generations,
                    mutations=tuple(sorted(getattr(ga, "applied_mutations", ()))),
                    collect_out=solutions_out,
                    now=now,
                )
            # Only claim a match when the source was actually updated: a
            # stub whose block could not be spliced is still a stub, and
            # must not pollute ga_runs/solutions with a false "solved".
            matched = spliced_ok

        # GA exhausted without a match: if the champion's residual delta is
        # register-only (effective match), document the ceiling so later
        # `--improve` / `--algorithm flags` runs skip this function and
        # `rebrew prove` is the sanctioned next step.  Runs before ga.close()
        # so the warm build cache can serve the champion compile.
        if not matched and best_src is not None:
            ceiling = _maybe_document_ga_ceiling(
                cfg,
                stub.module,
                va_int,
                target_bytes,
                ga,
                best_src,
                best_score,
                ga.generation,
                now=now,
            )
            if ceiling:
                output_summary += ", GA ceiling recorded"
    finally:
        ga.close()

    # Score and executed generations ride back to the batch driver so its
    # .rebrew/ga_runs.jsonl record carries them (`match history` averages the
    # scores; without them every past run reports null).
    return matched, output_summary, best_score, ga.generation, ga.rng_seed


# ---------------------------------------------------------------------------
# GA ceiling documentation
# ---------------------------------------------------------------------------


def _classify_ga_ceiling(
    ga: BinaryMatchingGA, best_src: str, target_bytes: bytes, va_int: int
) -> str | None:
    """The ceiling kind of the GA champion's residual, or None.

    Run near analysis on the champion's compiled code. The register case
    requires register differences and no structural differences. The encoding
    case requires encoding differences alone. These classifications guide
    follow-up after the search budget is exhausted.

    Classify ``BuildResult.obj_bytes`` in memory. It holds extracted function code.

    ``use_memo=False`` is required, not an optimisation: the champion is
    exactly the source the GA last scored, so the in-memory memo holds it
    with ``obj_bytes`` stripped, and the classifier would see an empty
    result and report no ceiling.  The shared compile cache still serves the
    build, so this is a cache lookup rather than a compile.
    """
    try:
        res = ga.compile_source(best_src, use_memo=False)
        if not res.ok or not res.obj_bytes:
            return None

        from rebrew.compare.near_analysis import analyze

        diag = analyze(
            target_bytes,
            res.obj_bytes,
            set(res.reloc_offsets or {}),
            va_int,
            cs_arch=getattr(ga, "cs_arch", "CS_ARCH_X86"),
            cs_mode=getattr(ga, "cs_mode", "CS_MODE_32"),
        )
        if diag.get("verdict") == "MATCH":
            return None
        cats = diag.get("categories", {}) or {}
        reg = try_parse_int((cats.get("register") or {}).get("bytes", 0)) or 0
        enc = try_parse_int((cats.get("encoding") or {}).get("bytes", 0)) or 0
        struct = try_parse_int((cats.get("structural") or {}).get("bytes", 0)) or 0
        equiv = try_parse_int((cats.get("equivalent") or {}).get("bytes", 0)) or 0
        if reg > 0 and struct == 0:
            return "register"
        if enc > 0 and reg == 0 and struct == 0 and equiv == 0:
            return "encoding"
        return None
    except Exception as exc:
        # Best-effort: a classification failure must not crash the run or
        # write a bogus ceiling marker. WARNING, not DEBUG: the failure
        # silently drops the ceiling documentation (no BLOCKER written),
        # indistinguishable from a run whose champion genuinely has no
        # classifiable ceiling at the default log level.
        log.warning("ceiling classification failed for VA 0x%x: %s", va_int, exc, exc_info=True)
        return None


#: The register blocker suggests proving. The encoding blocker also suggests
#: comparing compiler profiles. ``{score}`` is pre-formatted text: a raw
#: ``{score:.2f}`` on an unscored champion (``inf``) would persist verbatim.
_CEILING_TEXTS: dict[str, str] = {
    "register": (
        "register-only byte delta (effective match), not byte-reproducible "
        "from portable C (compiler register allocation); GA exhausted "
        "{generations} generations at best score {score}"
    ),
    "encoding": (
        "encoding-only byte delta (same instructions, different opcode "
        "bytes), so byte identity needs the original compiler build's "
        "encodings, not a C change; GA exhausted {generations} generations at "
        "best score {score}; try 'rebrew match toolchains'"
    ),
}
#: Follows the text where a symbolic proof can run.
_CEILING_PROOF_TEXTS: dict[str, str] = {
    "register": "; run 'rebrew prove' for PROVEN",
    "encoding": ", or 'rebrew prove' for PROVEN",
}


def _maybe_document_ga_ceiling(
    cfg: Any,
    module: str,
    va_int: int,
    target_bytes: bytes,
    ga: BinaryMatchingGA,
    best_src: str,
    best_score: float,
    generations_run: int,
    *,
    now: Callable[[], datetime] | None = None,
) -> str | None:
    """Write a ``GA_CEILING`` blocker when the champion is at a wall.

    Called after the GA exhausts its budget without a match.  Never clobbers
    an existing blocker; writes nothing when the champion is not cleanly
    register- or encoding-only.  Returns the blocker text written, or ``None``.

    *generations_run* is what the search executed, not the requested budget:
    a run cut short by ``--timeout-min`` would otherwise leave a blocker
    claiming a ceiling it never reached, and ``rebrew prove --all --ceiling``
    and ``todo`` both select on that text.

    *now* is the wall-clock source of the blocker's ``updated_at`` stamp
    (the default is the current UTC instant), so a replayed run lands the
    same store bytes instead of dating the ceiling to whenever it ran.
    """
    if not best_src:
        return None
    from rebrew.metadata.functions import GA_CEILING_PREFIX, get_entry, update_field

    meta_root = cfg.metadata_dir
    existing = (get_entry(meta_root, va_int, module) or {}).get("blocker")
    if existing:
        return None
    kind = _classify_ga_ceiling(ga, best_src, target_bytes, va_int)
    if kind is None:
        return None
    score_text = f"{floor_places(best_score, 2):.2f}" if math.isfinite(best_score) else "n/a"
    text = (
        GA_CEILING_PREFIX
        + " "
        + _CEILING_TEXTS[kind].format(generations=generations_run, score=score_text)
        + (_CEILING_PROOF_TEXTS[kind] if proof_supported(cfg) else "")
    )
    update_field(
        meta_root,
        va_int,
        "blocker",
        text,
        module=module,
        updated_by="match",
        now=now() if now is not None else None,
    )
    return text


# ---------------------------------------------------------------------------
# Batch: --all entry point
# ---------------------------------------------------------------------------


def _as_utc_instant(value: object) -> datetime | None:
    """Parse a stored ``ts`` into an aware instant, or ``None`` when unusable.

    The run log writes UTC, and a record written before the ``+00:00`` suffix
    landed is zone-less; both are read as UTC, so ``--skip-recent`` compares
    like with like instead of raising ``TypeError`` on a naive/aware mix.
    One rule for every reader of the field keeps the display and the filter
    from disagreeing about which run is recent.
    """
    from datetime import UTC, datetime

    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    # Accept Z-stamped records alongside explicit offsets and naive UTC stamps.
    if raw.endswith(("Z", "z")):
        raw = raw[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if moment.tzinfo is None:
        return moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC)


def _display_instant(value: object) -> str:
    """Render a stored UTC instant as the reader's local wall time.

    The log keeps instants, but ``match history`` prints them for a person
    reading over the shoulder of the person who ran the batch, so the raw
    ``+00:00`` string shows UTC to whoever is not on UTC.  A CLI has no
    per-viewer zone, so the host's local zone is the reader's.  A zone-less
    value is read as UTC (the rule :func:`_as_utc_instant` applies) and
    anything unparseable is passed through unchanged.

    The solutions table is the other reader of the same field and prints
    ``solved_at`` verbatim, because a solution list is a record to read back
    rather than a timeline to scan.

    Stored stamps are normalised to an explicit UTC offset at write time, so
    the verbatim rendering still names the zone it is in.

    The zone is rendered as its numeric UTC offset, never as a ``%Z``
    abbreviation: several zones share one abbreviation for offsets hours
    apart, so a Dublin run read in Kolkata as ``IST`` says ``11:00`` where
    the instant was ``15:30``, with nothing in the line to contradict it.
    """
    moment = _as_utc_instant(value)
    if moment is None:
        return str(value).strip()
    return moment.astimezone().strftime("%Y-%m-%d %H:%M:%S %z").strip()


def show_ga_history(cfg: ProjectConfig, json_output: bool, *, target: str = "") -> None:
    """Summarize past GA runs (``.rebrew/ga_runs.jsonl``) for at-a-glance
    effectiveness triage: how many attempts, how many converged, score trends.
    """

    # The aggregates read the whole log: `load_ga_runs` is a newest-N window,
    # so a run count taken from it silently changes meaning once the log grows
    # past that N, and the match percentage is a fraction of a window rather
    # than of every run.  Only the printed tail is a window, and it says so.
    total = 0
    matched = 0
    scored_count = 0
    # Exact running sum (not a retained score list): the log can grow past
    # thousands of runs, and two finite 1e308 floats still overflow a float
    # sum to inf (which breaks json_print allow_nan=False). Fraction keeps
    # every partial exact without buffering the window.
    score_total = Fraction(0)
    # The placeholder of a run without a scored candidate is no score to average on screen.
    real_count = 0
    real_total = Fraction(0)
    best_score: float | None = None
    # The newest-10 tail rides the same pass: a second ``load_ga_runs`` call
    # re-opened and re-decoded the whole log (its tail window misses when
    # records are sparse), doubling the dominant cost of this command.
    recent: deque[dict[str, Any]] = deque(maxlen=10)
    try:
        for rec in iter_ga_runs(cfg.root, target=target):
            recent.append(rec)
            total += 1
            if rec.get("matched"):
                matched += 1
            score = rec.get("score")
            if isinstance(score, (int, float)) and not isinstance(score, bool):
                # math.isfinite raises OverflowError on a huge int from a
                # hand-edited run log; compare before converting instead.
                if isinstance(score, float) and not math.isfinite(score):
                    continue
                try:
                    score_value = float(score)
                except OverflowError:
                    continue
                scored_count += 1
                score_total += Fraction(score_value)
                if not _no_score(score_value):
                    real_count += 1
                    real_total += Fraction(score_value)
                best_score = score_value if best_score is None else min(best_score, score_value)
    except OSError:
        log.warning("GA run history truncated: log unreadable", exc_info=True)
    records = list(reversed(recent))
    score_mean = float(score_total / scored_count) if scored_count else 0.0
    summary: dict[str, Any] = {
        "total": total,
        "matched": matched,
        "matched_pct": floor_pct(matched, total),
        "avg_score": floor_places(score_mean, 2) if scored_count else None,
        "best_score": floor_places(best_score, 2) if best_score is not None else None,
        "recent": records,
    }
    if json_output:
        json_print(summary)
        return
    from rebrew.present import ratio_bar

    scope = untrusted_ident(target or "all targets")
    if not total:
        console.print(f"No GA runs recorded for {scope}.")
        return
    console.print(
        f"[bold]{scope}[/bold]  {counted(total, 'GA run')}, {matched:,} matched "
        f"({summary['matched_pct']:.1f}%)"
    )
    console.print(ratio_bar(matched, total))
    if real_count:
        assert best_score is not None
        average = float(real_total / real_count)
        console.print(
            f"  Score (lower is better): average {floor_places(average, 2):,.2f}, "
            f"best {floor_places(best_score, 2):,.2f}"
        )
    for rec in records:
        mark = "match   " if rec.get("matched") else "[dim]no match[/dim]"
        value = rec.get("score")
        score = ""
        if value is not None:
            score = "  " + (_no_score(value) or f"score {floor_places(value, 2):,.2f}")
        console.print(
            f"  {mark}  {_display_instant(rec.get('ts', ''))}  "
            f"{untrusted_ident(rec.get('symbol', '?'))}{score}"
        )


def _filter_recently_run(
    stubs: list[StubInfo],
    cfg: ProjectConfig,
    hours: int,
    json_output: bool,
    *,
    now: datetime | None = None,
) -> list[StubInfo]:
    """Drop stubs that already have a GA run record within the last *hours*.

    Lets long batch runs resume without re-attempting recently-processed
    stubs (see ``--skip-recent``).  *now* is the window's end: passing it
    makes the kept set a function of the run log alone, so a batch replayed
    from a seed skips the stubs it skipped the first time.  Without it the
    window ends at the wall clock, also under ``SOURCE_DATE_EPOCH``, which
    pins build outputs, not runtime windows.

    A zone-less *now* is read as UTC, the same rule
    :func:`_as_utc_instant` applies to a zone-less ``ts``; comparing the two
    without that rule raises ``TypeError`` instead of filtering.
    """
    from datetime import UTC, datetime, timedelta

    from rebrew.utils import wall_clock

    end = now if now is not None else wall_clock()
    # Normalize to UTC before the window arithmetic: ``timedelta`` on a
    # non-UTC aware value is wall-clock arithmetic, so a 24h window ending
    # the day after a spring-forward (or fall-back) DST transition would
    # shrink/extend by the transition hour instead of spanning 24 absolute
    # hours. UTC has no transitions, so the subtraction stays absolute.
    end = end.replace(tzinfo=UTC) if end.tzinfo is None else end.astimezone(UTC)
    # ``timedelta(hours=...)`` raises OverflowError past C int range (and
    # past datetime's own year range): a huge --skip-recent value means
    # "everything ever run", which is the minimum representable instant.
    try:
        cutoff = end - timedelta(hours=hours)
    except OverflowError:
        cutoff = datetime.min.replace(tzinfo=UTC)
    recent_vas: set[str] = set()
    # The whole log, not a newest-N window: the window's oldest record is the
    # one that decides the answer, and a bounded read drops it first, so a
    # --skip-recent window wider than the windowed read re-runs stubs the log
    # already says were attempted.  Streaming keeps the memory flat.
    try:
        for rec in iter_ga_runs(cfg.root, target=getattr(cfg, "target_name", "")):
            dt = _as_utc_instant(rec.get("ts", ""))
            if dt is None:
                continue
            # ``dt <= end``: a stamp past the window's end is a skewed or
            # seeded-future clock, not a run that happens later; without the
            # upper bound a far-future stamp never ages out of the window
            # and suppresses the stub forever.
            if cutoff <= dt <= end:
                recent_vas.add(str(rec.get("va")))
    except OSError:
        log.warning("GA run log unreadable; --skip-recent keeps every stub", exc_info=True)
        return stubs
    if not recent_vas:
        return stubs
    kept = [s for s in stubs if s.va not in recent_vas]
    skipped = len(stubs) - len(kept)
    if skipped and not json_output:
        console.print(f"[dim]Skipping {counted(skipped, 'stub')} run in the last {hours} h[/dim]")
    return kept


def run_all(
    cfg: ProjectConfig,
    jobs: int,
    generations: int,
    pop_size: int,
    timeout_min: int,
    dry_run: bool,
    min_size: int,
    max_size: int | None,
    filter_str: str,
    near_miss: bool,
    improve: bool,
    threshold: int,
    flag_sweep: bool,
    fix_cflags: bool,
    max_stubs: int,
    seed_from_solved: bool,
    json_output: bool,
    tier: str,
    flag_sweep_then_ga: bool = False,
    skip_recent_hours: int = 0,
    seed: int | None = None,
    size_mismatch: bool = False,
    seed_solutions_path: Path | None = None,
    resume: bool = False,
    mutation_weights: dict[str, float] | None = None,
    collect_pairs: str | None = None,
    clock: Callable[[], float] | None = None,
    now: Callable[[], datetime] | None = None,
) -> tuple[int, int]:
    """Batch driver: run GA or flag sweep across all discovered functions.

    Returns ``(matched_count, failed_count)``; ``(0, 0)`` on the dry-run
    path.  The flag-sweep path reports the real exact and not-exact counts
    from :func:`_run_batch_flag_sweep`.

    *clock* is the time source every stub's budget is stamped from and read
    back from (the default is :func:`time.monotonic`), so a batch replayed
    under one seed runs the same generations for the same stubs however fast
    the machine compiles them.  *now* is the wall-clock source of the ``ts``
    each run-log record carries (the default is the current UTC instant), so
    a replay stamps the log from an injected instant and two replays of one
    seed produce byte-identical ``ga_runs.jsonl`` files.
    """
    reversed_dir = cfg.reversed_dir
    ignored = set(cfg.ignored_symbols or [])

    # One scandir for the status-set collection below (share with other
    # lanes per repo rule: scan_files once, pass scanned= through).
    from rebrew.source.discovery import scan_files

    find_kw: dict[str, Any] = {
        "ignored": ignored,
        "cfg": cfg,
        "warn_duplicates": not json_output,
        "scanned": scan_files(reversed_dir),
        "min_size": min_size,
    }
    if flag_sweep or improve:
        # Both batch modes sweep the same candidate set; only the label and
        # the driver below differ.
        stubs = find_all_matching(reversed_dir, **find_kw)
        mode_label = "NEAR_MATCHING (flag-sweep)" if flag_sweep else "NEAR_MATCHING (improve)"
    elif size_mismatch:
        stubs = find_size_mismatch(reversed_dir, **find_kw)
        mode_label = "SIZE_MISMATCH (GA)"
    elif near_miss:
        stubs = find_near_miss(reversed_dir, max_delta=threshold, **find_kw)
        mode_label = "NEAR_MATCHING (near-miss)"
    else:
        stubs = find_all_stubs(reversed_dir, **find_kw)
        mode_label = "STUB"

    if max_size is not None:
        stubs = [s for s in stubs if s.size <= max_size]
    if filter_str:
        stubs = [s for s in stubs if filter_str in str(s.filepath)]
    # Skip recently-run stubs BEFORE capping by max_stubs so --skip-recent
    # and --max-stubs compose sensibly (skip first, then limit).
    if skip_recent_hours:
        stubs = _filter_recently_run(
            stubs, cfg, skip_recent_hours, json_output, now=now() if now is not None else None
        )

    if max_stubs > 0:
        stubs = stubs[:max_stubs]

    from rebrew.utils import rel_display_path

    if not json_output:
        status, _, method = mode_label.partition(" ")
        what = counted(len(stubs), f"{status} function")
        table = TerminalTable(
            title=f"Flag sweep, {what}, tier {tier}, {counted(jobs, 'worker')}"
            if flag_sweep
            else f"{what} {method}".rstrip()
        )
        table.add_column("#", style="dim", justify="right", no_wrap=True)
        table.add_column("VA", no_wrap=True)
        table.add_column("Symbol")
        table.add_column("Size", justify="right", no_wrap=True)
        table.add_column("Delta", justify="right", no_wrap=True)
        table.add_column("CFLAGS")
        table.add_column("Source", style="dim")
        for i, stub in enumerate(stubs, 1):
            table.add_row(
                str(i),
                f"0x{int(stub.va, 16):08x}",
                untrusted_ident(stub.symbol),
                byte_size(stub.size),
                byte_size(stub.delta) if stub.delta != NO_DELTA else "-",
                untrusted_ident(stub.cflags) or "-",
                untrusted_ident(rel_display_path(stub.filepath, reversed_dir)),
            )
        console.print(table)

    if dry_run:
        if json_output:
            items = [_stub_row(stub, cflags=stub.cflags) for stub in stubs]
            json_print({"mode": mode_label, "dry_run": True, "count": len(stubs), "items": items})
        else:
            console.print("\nDry run: nothing was compiled.")
        return 0, 0

    if not stubs:
        # A batch over zero discovered stubs matched nothing and failed
        # nothing (0, 0), so the CLI exits 0 — a gate passes a run that did
        # no work (mispointed reversed_dir, over-broad filter, every stub
        # already solved). Refuse it like the empty lint/text-audit
        # verdicts; dry-run above still previews the empty selection.
        error_exit(
            f"no {mode_label} functions to process: refusing an empty match verdict "
            "(0 functions checked)",
            json_mode=json_output,
        )

    if flag_sweep:
        from rebrew.compare.coff_reloc import build_iat_region, build_name_to_va

        # Shared relocation-validation catalog (same as test/verify): the
        # sweep's reloc-masked score alone cannot certify a match: a
        # candidate differing only in a call/mov displacement scores 0.0
        # without checking the reloc TARGET, so a wrong-callee source could
        # be promoted EXACT/RELOC and demoted by the next test/verify.
        # Validate every sweep "exact" against
        # the catalog before promoting.
        name_to_va = build_name_to_va(cfg)
        iat_region = build_iat_region(cfg)
        matched, failed = _run_batch_flag_sweep(
            stubs,
            cfg,
            tier,
            jobs,
            fix_cflags,
            json_output,
            mode_label,
            name_to_va=name_to_va,
            iat_region=iat_region,
            timeout_min=timeout_min,
            clock=clock,
            now=now,
        )
        return matched, failed

    ga_runs_dir(cfg).mkdir(parents=True, exist_ok=True)

    matched_count = 0
    failed_count = 0
    ga_results: list[dict[str, Any]] = []
    # Filled on the first stub that reaches the sweep/GA; shared by every later one.
    batch_catalog: list[dict[str, int]] = []
    batch_iat: list[frozenset[int]] = []

    # With --json the list above is not printed: name the stubs on stderr.
    if json_output:
        for i, stub in enumerate(stubs, 1):
            display = rel_display_path(stub.filepath, reversed_dir)
            console.print(
                f"\\[{i}/{len(stubs)}] {untrusted_ident(display)} ({byte_size(stub.size)})"
            )

    # Precompute cross-function seeding (read-only; main thread, so the
    # dim "Seeding from solved" lines stay deterministic).  Load the
    # solutions list once: find_similar re-reads the whole file per stub
    # otherwise (N file reads + parses for N stubs).
    seed_solutions: list[Any] = []
    if seed_from_solved:
        try:
            from rebrew.matcher import load_solutions, load_solutions_file

            seed_solutions = load_solutions(cfg.root)
            if seed_solutions_path is not None:
                # Cross-project seeding: merge another project's solutions,
                # deduped by (target, symbol): local entries win.
                extra = load_solutions_file(seed_solutions_path)
                seen = {(s.target, s.symbol) for s in seed_solutions}
                for sol in extra:
                    if (sol.target, sol.symbol) not in seen:
                        seen.add((sol.target, sol.symbol))
                        seed_solutions.append(sol)
                if extra and not json_output:
                    console.print(
                        f"  [dim]Cross-project seeding:[/] {counted(len(extra), 'solution')} "
                        f"from {untrusted_ident(seed_solutions_path)}"
                    )
        except Exception:
            # Seeding is a batch-time enhancement, but a failed load silently
            # disables --seed-solved for the whole batch, so warn at
            # WARNING so the user knows the run was not seed-informed.
            log.warning("Solution list load failed; cross-project seeding disabled", exc_info=True)

    stub_seeds: list[list[str]] = []
    stub_seed_cflags: list[str | None] = []
    stub_seed_mutations: list[tuple[str, ...]] = []
    resolved_root = cfg.root.resolve()
    for stub in stubs:
        extra_ga_paths: list[str] = []
        seed_cflags: str | None = None
        seed_mutations: tuple[str, ...] = ()
        if seed_from_solved:
            try:
                from rebrew.matcher import find_similar

                similar = find_similar(
                    cfg.root,
                    size=stub.size,
                    cflags=stub.cflags,
                    target=getattr(cfg, "target_name", ""),
                    top_k=3,
                    entries=seed_solutions,
                )
                for sol in similar:
                    # --seed-solutions-file may name a run from another
                    # project, so its recorded source_file is foreign text:
                    # only a path that stays inside this project's root may
                    # be seeded from.
                    sol_path = resolved_path(cfg.root / sol.source_file)
                    if sol_path.is_relative_to(resolved_root) and sol_path.exists():
                        extra_ga_paths.append(str(sol_path))
                        if not json_output:
                            console.print(
                                f"  [dim]Seeding from solved:[/] {untrusted_ident(sol.symbol)} "
                                f"({byte_size(sol.size)})"
                            )
                    elif seed_cflags is None and sol.cflags:
                        # Cross-project: the source file lives in another
                        # project, but the winning cflags are transferable:
                        # same size + same compiler often means same flags.
                        seed_cflags = sol.cflags
                        if not json_output:
                            console.print(
                                f"  [dim]Seeding cflags from solved:[/] "
                                f"{untrusted_ident(sol.symbol)} "
                                f"({byte_size(sol.size)}, {untrusted_ident(sol.cflags)})"
                            )
                    # The winning run's mutation operators transfer too: bias
                    # this GA toward what solved the lookalike.  First usable
                    # seed's mutations win (batch --mutation-focus overrides
                    # per-stub weights: see _run_stub).
                    if not seed_mutations and sol.mutations:
                        seed_mutations = tuple(sol.mutations)
            except Exception:
                # Per-stub seed lookup failure: warn so a stub that would
                # otherwise have been seed-informed is not silently run from
                # its bare seed.
                log.warning("Solution lookup failed for %s", stub.symbol, exc_info=True)
        stub_seeds.append(extra_ga_paths)
        stub_seed_cflags.append(seed_cflags)
        stub_seed_mutations.append(seed_mutations)

    # Parallel stubs: one worker per stub, intra-GA compiles serialized so
    # total concurrency stays at ~jobs (MSVC under wine is not cheap).
    # The cooperative deadline (no SIGALRM) keeps this thread-safe.  Batch
    # parallelism comes from the executor below, never from inside a GA.
    intra_jobs = 1

    # Collect solutions per stub and bank each stub's win as it finishes.
    # ``_persist_lock`` serializes the per-stub appends so a Ctrl+C
    # mid-batch keeps every earlier win.  Deferring all saves to the end of
    # a multi-hour batch was an ack-before-persist window: matches scored
    # but never fsynced, lost on interrupt, power loss, or a later stub
    # raising.  ``solutions_out`` holds banked entries (completion order;
    # record dedup is content-based, so same-seed outcomes are unaffected)
    # and is never re-saved -- re-append would duplicate log lines.  The
    # stub-ordered outcome list carries only un-banked leftovers to the
    # final flush.
    solutions_out: list[SolutionEntry] = []
    _persist_lock = threading.Lock()

    def _run_stub(
        stub: StubInfo,
        seeds: list[str],
        seed_cflags: str | None,
        seed_mutations: tuple[str, ...] = (),
    ) -> tuple[StubInfo, bool, str, _GaRunRecord | None, list[SolutionEntry]]:
        # Worker-private: the driver concatenates these in stub order.
        stub_solutions: list[SolutionEntry] = []
        # A batch --mutation-focus overrides the per-stub transfer from the
        # seeded solution; without one, the seed's winning operators bias
        # this GA the same way a verdict blocker would.
        stub_weights: dict[str, float] | None = mutation_weights
        if stub_weights is None and seed_mutations:
            stub_weights = dict.fromkeys(seed_mutations, MUTATION_FOCUS_WEIGHT)
        # Deterministic per-stub sub-seed: same --seed + same VA ⇒ same GA.
        # (VA collisions are impossible within one batch; across batches the
        # VA is stable, so runs stay reproducible.)  Masked to 63 bits so the
        # sub-seed keeps the drawn-seed contract (fits a signed 64-bit int,
        # round-trips through JSON and ``--seed``); an unmasked sum past
        # 2**63-1 corrupts in JSON consumers that read numbers as doubles.
        stub_seed = None if seed is None else (seed + int(stub.va, 16)) & ((1 << 63) - 1)
        # The reloc-validation catalog (and IAT region for flags-then-ga) is
        # the same for every stub, and building it re-walks and re-parses the
        # whole reversed tree (tree-sitter per source).  Build it once per
        # batch, on the first stub that reaches the sweep or GA, instead of
        # once per stub.  The lock spans the emptiness test, the append, and
        # the snapshot for this stub: under ``-j N`` every worker reaches this
        # before the first one finishes its tree walk, so an unguarded test
        # would let all of them build the catalog, and an unlocked read after
        # a failed build races a peer's append under free threading.
        with _BATCH_CATALOG_LOCK:
            if not batch_catalog:
                try:
                    from rebrew.compare.coff_reloc import build_name_to_va

                    batch_catalog.append(build_name_to_va(cfg))
                except Exception as exc:
                    log.warning("reloc-validation catalog unavailable: %s", exc)
            name_to_va = batch_catalog[0] if batch_catalog else None
            if flag_sweep_then_ga and not batch_iat:
                try:
                    from rebrew.compare.coff_reloc import build_iat_region

                    batch_iat.append(build_iat_region(cfg))
                except Exception as exc:
                    log.warning("IAT region unavailable: %s", exc)
            iat_region = batch_iat[0] if batch_iat else None
        sweep_flags: str | None = None
        if flag_sweep_then_ga:
            try:
                _s, best_flags, _all = run_flag_sweep(
                    stub,
                    cfg,
                    tier=tier,
                    jobs=intra_jobs,
                    clock=clock,
                    name_to_va=name_to_va,
                    iat_region=iat_region,
                )
                if best_flags and math.isfinite(_s):
                    sweep_flags = best_flags
                    if not json_output:
                        console.print(
                            f"  [dim]Flag sweep:[/] {untrusted_ident(stub.symbol)} best "
                            f"flags {untrusted_ident(best_flags)}"
                        )
            except Exception:  # sweep failure falls back to stub flags
                # A sweep failure silently degrades the GA to the stub's own
                # cflags: visible at WARNING (batch workflow default hides
                # DEBUG), so the user can tell the result was not
                # sweep-informed.
                log.warning(
                    "Flag sweep failed for %s; GA will run with stub cflags",
                    stub.symbol,
                    exc_info=True,
                )

        # --resume: continue from the stub's last checkpoint (the GA
        # constructor re-validates args_hash: a stale one restarts fresh).
        resume_from: GACheckpoint | None = None
        if resume:
            try:
                rel = stub.filepath.relative_to(cfg.root)
            except ValueError:
                rel = Path(stub.filepath.stem)
            stub_out_dir = ga_runs_dir(cfg, rel)
            resume_from = read_ga_checkpoint(stub_out_dir, stub.symbol)
            if resume_from is not None and not json_output:
                console.print(
                    f"  [dim]Resuming {untrusted_ident(stub.symbol)} from generation "
                    f"{resume_from.generation}[/dim]"
                )
        try:
            matched, output_summary, best_score, generations_run, used_seed = _run_one_stub_ga(
                stub,
                cfg,
                generations,
                pop_size,
                intra_jobs,
                timeout_min,
                seeds or None,
                cflags_override=sweep_flags or seed_cflags,
                rng_seed=stub_seed,
                resume_from=resume_from,
                mutation_weights=stub_weights,
                solutions_out=stub_solutions,
                collect_pairs_path=Path(collect_pairs) if collect_pairs else None,
                name_to_va=name_to_va,
                clock=clock,
                now=now,
            )
        except Exception as exc:  # one bad stub must not abort the batch
            log.warning("GA run failed for %s", stub.symbol, exc_info=True)
            console.print(
                f"  [yellow]warning:[/yellow] GA run failed for {untrusted_ident(stub.symbol)}: "
                f"{exc.__class__.__name__}: {error_text(untrusted_ident(exc))}"
            )
            return stub, False, f"error: {exc.__class__.__name__}: {exc}", None, []
        # The stamp is taken here, where the run just finished.  A batch
        # appends after the last stub returns, so a stamp taken there would
        # date a 30-hour batch's 500 records to one hour-30 instant.
        record = _GaRunRecord(
            target=getattr(cfg, "target_name", ""),
            va=stub.va,
            symbol=stub.symbol,
            matched=matched,
            score=best_score,
            generations=generations_run,
            rng_seed=used_seed,
            ts=_utc_now_iso(now),
        )
        # Replay mode (an injected clock or instant): defer banking to the
        # stub-ordered flush below.  Banking at completion writes
        # ``ga_runs.jsonl`` lines in thread-completion order, so two replays
        # of one seed under ``-j N`` differ byte-for-byte in line order alone
        # -- the dedup is content-based, but the file bytes are not.  A replay
        # trades the crash window for byte-identical output; production
        # (no seam) keeps the fsync-as-you-go banking below.
        if now is not None or clock is not None:
            return stub, matched, output_summary, record, stub_solutions
        # Bank this stub's win and run record now, under the persist lock.
        # ``record_ga_run`` / ``save_solutions`` each take the metadata write
        # lock and fsync before returning, so a win ack'd here survives the
        # process (Ctrl+C, kill, power loss).  On success the entries move
        # to ``solutions_out`` (completion order) and ``stub_solutions`` is
        # cleared; on failure they stay in ``stub_solutions`` for the final
        # flush to retry.
        with _persist_lock:
            if record is not None:
                try:
                    from rebrew.matcher import record_ga_run

                    record_ga_run(cfg.root, **record._asdict())
                except Exception as exc:
                    log.warning("GA run record failed for %s", stub.symbol, exc_info=True)
                    if not json_output:
                        console.print(
                            f"  [yellow]warning:[/yellow] GA run record failed for "
                            f"{untrusted_ident(stub.symbol)}: "
                            f"{exc.__class__.__name__}: {error_text(untrusted_ident(exc))}"
                        )
            if stub_solutions:
                try:
                    from rebrew.matcher import save_solutions

                    save_solutions(cfg.root, list(stub_solutions), now=_now_instant(now))
                except Exception as exc:
                    log.warning("Batch solution save failed", exc_info=True)
                    if not json_output:
                        console.print(
                            f"  [yellow]warning:[/yellow] batch solution save failed: "
                            f"{exc.__class__.__name__}: {error_text(untrusted_ident(exc))}"
                        )
                else:
                    solutions_out.extend(stub_solutions)
                    stub_solutions = []
        return stub, matched, output_summary, record, stub_solutions

    with (
        batch_override_scope(),
        batch_image_admission(),
        warm_session_scope(workers=max(1, jobs)),
        include_cache_scope(),
    ):
        if jobs > 1 and len(stubs) > 1:
            with interruptible_pool(jobs) as executor:
                outcomes = list(
                    executor.map(
                        _run_stub, stubs, stub_seeds, stub_seed_cflags, stub_seed_mutations
                    )  # order preserved
                )
        else:
            # The three seed lists are appended in lockstep with ``stubs`` in the
            # loop above, so every zip operand has the same length; strict=True
            # makes a future append that breaks the pairing fail loudly.
            outcomes = [
                _run_stub(s, seeds, scf, sm)
                for s, seeds, scf, sm in zip(
                    stubs, stub_seeds, stub_seed_cflags, stub_seed_mutations, strict=True
                )
            ]

    # Run records and wins were banked per stub in ``_run_stub`` as each
    # stub finished.  Rebuild stub-ordered leftovers (incremental save
    # failed) for the final flush below, which retries them once.
    # ``solutions_out`` (banked, completion order) is never re-saved.
    # Records whose incremental append failed are not retried here:
    # re-appending would duplicate the log row once the original write
    # partially landed, and the failure was already surfaced on the
    # console at bank time (--skip-recent re-runs that one stub next
    # batch, the safe direction).
    # Replay mode deferred banking (see ``_run_stub``): append every run
    # record in stub order so a seeded replay's log bytes do not depend on
    # thread completion.  Production already banked each record in-thread;
    # its failures stay unretried (re-append could duplicate a row whose
    # original write partially landed; --skip-recent re-runs that stub).
    if now is not None or clock is not None:
        for _outcome_stub, _matched, _summary, _record, _sols in outcomes:
            if _record is None:
                continue
            try:
                from rebrew.matcher import record_ga_run

                record_ga_run(
                    cfg.root,
                    target=_record.target,
                    va=_record.va,
                    symbol=_record.symbol,
                    matched=_record.matched,
                    score=_record.score,
                    generations=_record.generations,
                    rng_seed=_record.rng_seed,
                    ts=_record.ts,
                )
            except Exception as exc:
                log.warning("GA run record failed for %s", _outcome_stub.symbol, exc_info=True)
                if not json_output:
                    console.print(
                        f"  [yellow]warning:[/yellow] GA run record failed for "
                        f"{untrusted_ident(_outcome_stub.symbol)}: "
                        f"{exc.__class__.__name__}: {error_text(untrusted_ident(exc))}"
                    )
    pending_solutions: list[SolutionEntry] = []
    for _outcome_stub, _matched, _summary, _record, stub_solutions in outcomes:
        pending_solutions.extend(stub_solutions)

    for stub, matched, output_summary, _record, _stub_solutions in outcomes:
        result_entry = _stub_row(stub, matched=matched)

        if matched:
            matched_count += 1
            if not json_output:
                # Verified against the binary and recorded as RELOC with the spliced source.
                console.print(
                    f"  [{STATUS_COLORS['RELOC']}]RELOC[/]     {untrusted_ident(stub.symbol)}"
                )
        else:
            failed_count += 1
            if not json_output:
                console.print(
                    f"  No match  {untrusted_ident(stub.symbol)}: {untrusted_ident(output_summary)}"
                )

        ga_results.append(result_entry)

    if json_output:
        json_print(
            {
                "mode": mode_label,
                "matched": matched_count,
                "failed": failed_count,
                "total": len(stubs),
                "seeded_cflags": sum(1 for c in stub_seed_cflags if c),
                "results": ga_results,
            }
        )
    else:
        console.print(
            f"\n{matched_count:,} of {counted(len(stubs), 'function')} matched, "
            f"{failed_count:,} without a match"
        )

    # Flush any solutions whose incremental per-stub save failed, in stub
    # order: mirrors the batch flag-sweep path.
    if pending_solutions:
        try:
            from rebrew.matcher import save_solutions

            save_solutions(cfg.root, pending_solutions, now=_now_instant(now))
        except Exception as exc:
            # The matches above are real, but the solution log --seed-solved
            # reads back is now missing them; say so where the operator is
            # looking, not only in the log.
            log.warning("Batch solution save failed", exc_info=True)
            if not json_output:
                console.print(
                    f"  [yellow]warning:[/yellow] batch solution save failed: "
                    f"{exc.__class__.__name__}: {error_text(untrusted_ident(exc))}"
                )
    return matched_count, failed_count


def _stub_row(stub: StubInfo, *, include_delta: bool = True, **extra: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "file": str(stub.filepath),
        "va": stub.va,
        "size": stub.size,
        "symbol": stub.symbol,
        **extra,
    }
    if include_delta and stub.delta != NO_DELTA:
        row["delta"] = stub.delta
    return row


def _run_batch_flag_sweep(
    stubs: list[StubInfo],
    cfg: ProjectConfig,
    tier: str,
    jobs: int,
    fix_cflags: bool,
    json_output: bool,
    mode_label: str,
    name_to_va: dict[str, int] | None = None,
    timeout_min: int = 0,
    clock: Callable[[], float] | None = None,
    now: Callable[[], datetime] | None = None,
    iat_region: frozenset[int] | None = None,
) -> tuple[int, int]:
    """Execute batch flag sweep across all discovered NEAR_MATCHING functions.

    Returns ``(exact_count, not_exact_count)`` so ``--all-targets``
    aggregation reports real numbers instead of a hardcoded ``(0, 0)``.

    *clock* is the time source the per-stub sweep budget is stamped from and
    read back from (the default is :func:`time.monotonic`), so a replayed
    batch sweeps the same number of combinations whatever the machine's speed.
    *now* is the wall-clock source of each solved entry's ``solved_at``
    (the default is the current UTC instant), so a replayed sweep flushes an
    identical ``.rebrew/ga_runs.jsonl``.
    """
    from rebrew.matcher import save_solutions
    from rebrew.metadata.functions import update_source_status
    from rebrew.utils import rel_display_path

    reversed_dir = cfg.reversed_dir
    # Bank each confirmed solution as its stub finishes, in sweep order.
    # Deferring to one end-of-batch append was an ack-before-persist window:
    # STATUS/CFLAGS were already durable per stub, but the solution log was
    # lost on interrupt.  ``solved_entries`` holds un-banked leftovers for
    # one final retry.
    solved_entries: list[SolutionEntry] = []
    if json_output:
        console.print(
            f"[bold]{mode_label}[/bold]: {counted(len(stubs), 'function')}, "
            f"{counted(jobs, 'worker')}"
        )
    improved_count = 0
    exact_count = 0
    # Of the exact ones: a score of 0 that no comparison has confirmed.
    unverified_count = 0
    sweep_results: list[dict[str, Any]] = []

    for i, stub in enumerate(stubs, 1):
        display = rel_display_path(stub.filepath, reversed_dir)
        if not json_output:
            console.print(
                f"\n\\[{i}/{len(stubs)}] [bold]{untrusted_ident(display)}[/bold]  "
                f"{byte_size(stub.size)}  {untrusted_ident(stub.symbol)}"
            )
            console.print(f"  Current flags: {untrusted_ident(stub.cflags) or 'none'}")
        else:
            console.print(
                f"\\[{i}/{len(stubs)}] {untrusted_ident(display)} ({byte_size(stub.size)})"
            )

        # Bound the sweep itself. Nonpositive budgets are unbounded,
        # as in the single-function sweep and GA paths.
        sweep_deadline = timeout_deadline(timeout_min, clock)
        try:
            best_score, best_flags, all_results = run_flag_sweep(
                stub,
                cfg,
                tier=tier,
                jobs=jobs,
                deadline=sweep_deadline,
                clock=clock,
                name_to_va=name_to_va,
                iat_region=iat_region,
            )
        except Exception as exc:  # one bad sweep must not abort the batch
            log.warning("Flag sweep failed for %s: %s", stub.symbol, exc, exc_info=True)
            sweep_results.append(
                _stub_row(
                    stub,
                    include_delta=False,
                    best_score=None,
                    best_flags=None,
                    exact=False,
                    promoted=False,
                    error=f"{exc.__class__.__name__}: {exc}",
                )
            )
            continue

        is_exact = best_score < EXACT_SCORE_THRESHOLD
        # Whether the authoritative re-verify below can run at all.  It needs
        # --fix-cflags, a winning flag combo, and the catalog used to validate
        # reloc targets.
        validation_ran = bool(is_exact and fix_cflags and best_flags and name_to_va)
        if is_exact and not validation_ran:
            # No authoritative predicate is available (typically a
            # `match batch --algorithm flags` run without --fix-cflags): the
            # JSON row reports `exact: true`, so the batch count and exit code
            # must agree instead of reporting `exact: 0` and exiting 1 (a false
            # red for CI).  When validation DID run, only a confirmed match
            # counts (the sweep score alone masks reloc targets).
            exact_count += 1
            unverified_count += 1
        result_entry = _stub_row(
            stub,
            best_score=floor_places(best_score, 2) if math.isfinite(best_score) else None,
            best_flags=best_flags or None,
            exact=is_exact,
        )

        cflags_updated = False
        confirmed = False
        verdict = ""
        refusal = ""
        resolved = ""
        measured_inputs: dict[str, str] | None = None
        if is_exact and fix_cflags and best_flags and name_to_va:
            # The sweep's reloc-masked score alone cannot certify a match:
            # score_candidate masks every reloc slot, so a candidate that
            # differs ONLY in a call/mov displacement scores 0.0 without
            # checking the reloc TARGET: promoting it would write
            # EXACT/RELOC that the next test/verify (which validates reloc
            # targets against the catalog) immediately demotes.
            # Re-verify with the authoritative
            # predicate before touching STATUS.
            try:
                from rebrew.compiler.compile import compile_and_compare
                from rebrew.compiler.overrides import resolve_compile_overrides
                from rebrew.formats.binary_loader import extract_raw_bytes
                from rebrew.verify.hash import comparison_inputs, comparison_inputs_current

                target_bytes = extract_raw_bytes(cfg.target_binary, int(stub.va, 16), stub.size)
                if target_bytes:
                    # Same effective flags AND toolchain the sweep used:
                    # resolved stub overrides (per-function → library →
                    # preset → compiler.cflags) PLUS the winning combo.
                    # compile_and_compare prepends cfg.base_cflags itself, so
                    # pass the raw resolved set: bare best_flags would drop
                    # the stub's own cflags and validate a DIFFERENT compile
                    # than the sweep scored.
                    resolved_tc, resolved = resolve_compile_overrides(
                        cfg,
                        stub.filepath.parent,
                        getattr(stub, "toolchain", "") or None,
                        stub.cflags or None,
                        getattr(stub, "module", ""),
                    )
                    measured_flags = f"{resolved} {best_flags}".strip()
                    measured_inputs = comparison_inputs(
                        cfg,
                        stub.filepath,
                        target_bytes,
                        toolchain=resolved_tc,
                        cflags=measured_flags,
                        module=stub.module,
                        va=int(stub.va, 16),
                        context_hash="",
                    )
                    cmp_res = compile_and_compare(
                        cfg,
                        stub.filepath,
                        stub.symbol,
                        target_bytes,
                        measured_flags,
                        name_to_va=name_to_va,
                        section_va=int(stub.va, 16),
                        toolchain=resolved_tc,
                    )
                    if not comparison_inputs_current(cfg, stub.filepath, measured_inputs):
                        measured_inputs = None
                    confirmed = cmp_res.matched
                    verdict = cmp_res.status
                    refusal = truncate_text(cmp_res.message.removeprefix(f"{verdict}: "), 80)
            except Exception as exc:  # validation is best-effort
                log.warning("Match validation failed for %s; not promoting: %s", stub.symbol, exc)
        # The report's `exact` field is the sweep's score-based finding and is
        # NEVER downgraded.  The console prints a status only from the comparison
        # above; promotion is the separate, gated action below.
        result_entry["promoted"] = bool(confirmed)
        if confirmed:
            # Validated exact: the authoritative compare agreed with the
            # sweep's reloc-masked score.
            exact_count += 1
            # Persist the FULL effective flag set the sweep validated: bare
            # best_flags would drop the stub's own non-axis cflags (/GX, /Zp)
            # and the next test/verify would compile different flags and
            # demote the match.
            try:
                cflags_updated = update_cflags_annotation(
                    stub.filepath,
                    f"{resolved} {best_flags}".strip(),
                    metadata_dir=cfg.metadata_dir,
                    module=stub.module,
                    va=int(stub.va, 16),
                    now=now() if now is not None else None,
                )
            except Exception as exc:  # metadata write failure must not abort batch
                log.warning("CFLAGS write failed for %s: %s", stub.symbol, exc, exc_info=True)
                cflags_updated = False
            result_entry["cflags_updated"] = cflags_updated
            try:
                recorded = update_source_status(
                    cfg.metadata_dir,
                    verdict,
                    module=stub.module,
                    va=int(stub.va, 16),
                    clear_blockers=True,
                    updated_by="match",
                    now=now() if now is not None else None,
                )
            except (OSError, ValueError) as exc:
                log.warning("STATUS write failed for %s; not promoting: %s", stub.symbol, exc)
                recorded = False
            if not recorded:
                # The promotion policy refused (parked SKIP):
                # nothing is recorded, so do not claim a promotion and do not
                # patch the verify cache to a STATUS the store does not hold.
                # The solution itself still stands: only the promotion did
                # not land.
                result_entry["promoted"] = False
                log.warning(
                    "promotion policy refused %s for %s; the function is parked",
                    verdict,
                    stub.symbol,
                )
            else:
                # Keep status/todo in sync with the fresh metadata (the
                # verify cache may hold a stale NEAR_MATCHING entry).
                _patch_verify_cache_best_effort(cfg, stub, verdict, measured_inputs)
            entry = SolutionEntry(
                symbol=stub.symbol,
                cflags=best_flags,
                size=stub.size,
                source_file=str(stub.filepath),
                target=cfg.target_name,
                score=0.0,
                solved_at=_utc_now_iso(now),
                generations=1,
            )
            try:
                save_solutions(cfg.root, [entry], now=_now_instant(now))
            except Exception as exc:
                log.warning("Batch solution save failed (metadata-only)", exc_info=True)
                if not json_output:
                    console.print(
                        f"  [yellow]warning:[/yellow] batch solution save failed: "
                        f"{exc.__class__.__name__}: {error_text(untrusted_ident(exc))}"
                    )
                solved_entries.append(entry)

        if math.isfinite(best_score):
            improved_count += 1

        if not json_output:
            if not all_results:
                console.print("  No compilable results.")
            else:
                console.print(f"  [bold]{SCORE_HEAD}  Flags[/bold]")
                for score, flags_str in all_results[:5]:
                    console.print(
                        f"  {floor_places(score, 2):{len(SCORE_HEAD)},.2f}  "
                        f"{untrusted_ident(flags_str) or '(none)'}"
                    )
                if is_exact:
                    with_flags = (
                        f"with {untrusted_ident(best_flags)}"
                        if best_flags
                        else "with the current flags"
                    )
                    if confirmed:
                        color = STATUS_COLORS.get(verdict, "bold")
                        console.print(
                            f"  [{color}]{untrusted_ident(verdict)}[/] {with_flags}, "
                            f"CFLAGS {'updated' if cflags_updated else 'unchanged'}"
                        )
                    elif verdict:
                        console.print(
                            f"  Best candidate {with_flags}. The comparison says "
                            f"{untrusted_ident(verdict)}, nothing recorded: "
                            f"{error_text(untrusted_ident(refusal))}"
                        )
                    elif best_flags and not fix_cflags:
                        console.print(
                            f"  Best candidate {with_flags}. --fix-cflags compares it with the "
                            "binary and records the flags."
                        )
                    else:
                        console.print(
                            f"  Best candidate {with_flags}. 'rebrew test' gives its status."
                        )

        sweep_results.append(result_entry)

    # Retry any per-stub saves that failed (see solved_entries).
    # save_solutions is append-only to ga_runs.jsonl (metadata-only); a
    # failure is logged but must not abort the batch sweep.
    if solved_entries:
        try:
            save_solutions(cfg.root, solved_entries, now=_now_instant(now))
        except Exception as exc:
            log.warning("Batch solution save failed (metadata-only)", exc_info=True)
            if not json_output:
                console.print(
                    f"  [yellow]warning:[/yellow] batch solution save failed: "
                    f"{exc.__class__.__name__}: {error_text(untrusted_ident(exc))}"
                )

    if json_output:
        json_print(
            {
                "mode": mode_label,
                "tier": tier,
                "exact": exact_count,
                "compilable": improved_count,
                "total": len(stubs),
                "results": sweep_results,
            }
        )
    else:
        said = [f"{exact_count - unverified_count:,} matched"] if fix_cflags else []
        if unverified_count or not fix_cflags:
            said.append(f"{unverified_count:,} with a candidate to compare")
        said.append(f"{improved_count:,} compiled")
        console.print(f"\nOf {counted(len(stubs), 'function')}: {', '.join(said)}")

    return exact_count, len(stubs) - exact_count
