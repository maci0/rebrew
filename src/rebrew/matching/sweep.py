"""Build-parameter resolution and compiler/flag sweeps.

Resolves the build parameters shared across match modes and runs the
single-function and batch flag/toolchain sweeps.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any
lazy import math
lazy import shlex
lazy import time
lazy from collections.abc import Callable

lazy import typer

lazy from rebrew.cli import (
    EXIT_MISMATCH,
    error_exit,
    error_text,
    exit_missing_source,
    json_print,
    parse_va,
)
lazy from rebrew.compare.coff_reloc import build_iat_region, smart_reloc_compare
lazy from rebrew.compiler.compile import classify_match_status, resolve_compiler_env
lazy from rebrew.compiler.toolchain import (
    batch_image_admission,
    include_cache_scope,
    warm_session_scope,
)
lazy from rebrew.config import ProjectConfig, target_module
lazy from rebrew.config.constants import MAX_COMPILE_TIMEOUT
lazy from rebrew.formats.binary_loader import capstone_target_config, extract_raw_bytes
lazy from rebrew.matcher import compiler as compile_seam
lazy from rebrew.matcher import flag_sweep, score_candidate, structural_similarity
lazy from rebrew.matcher.core import EXACT_SCORE_THRESHOLD
lazy from rebrew.matching.batch import StubInfo
lazy from rebrew.metadata.bindings import (
    SourceBinding,
    find_source_binding_by_symbol,
    min_valid_va_for,
    read_function_fields,
    read_source_bindings,
)
lazy from rebrew.status_style import STATUS_COLORS
lazy from rebrew.utils import (
    TerminalTable,
    counted,
    floor_pct,
    floor_places,
    read_compile_source,
    safe_shlex_split,
    try_parse_int,
    untrusted_ident,
)

if TYPE_CHECKING:
    from rebrew.compiler.cache import CacheBackend
lazy from rebrew.cli import console
lazy from rebrew.workspace.config import config_path

log = logging.getLogger(__name__)

#: Column head of a search score. A score masks relocations, so it is no status.
SCORE_HEAD = "Score (lower is better)"


def timeout_deadline(timeout_min: int, now: Callable[[], float] | None = None) -> float | None:
    """``now() + timeout_min * 60`` deadline, or ``None`` when unbounded.

    Non-positive budgets are unbounded. A huge budget (``10**320`` minutes
    from a programmatic caller) saturates to ``+inf`` — effectively
    unbounded but still a deadline timestamp callers compare against —
    instead of raising ``OverflowError`` on ``int * 60`` float conversion.
    ``inf`` minutes likewise reads as unbounded-far; NaN reads as
    unbounded (``nan > 0`` is false), matching the ``timeout_min > 0``
    guard the call sites already used. Bool is not a minute count
    (``True * 60`` would silently become a one-minute budget).
    """
    if isinstance(timeout_min, bool) or not (timeout_min > 0):
        return None
    clock = now if now is not None else time.monotonic
    try:
        deadline = clock() + timeout_min * 60
    except OverflowError:
        return math.inf
    return deadline if math.isfinite(deadline) else math.inf


def print_structural_similarity(sim: Any) -> None:
    """Print a :class:`StructuralSimilarity` result to the console.

    Says nothing when every instruction matches: there is no difference that flags could change.
    """
    if not (sim.register_only or sim.structural):
        return
    verdict = "other flags may help" if sim.flag_sensitive else "other flags are unlikely to help"
    console.print(f"\nStructural similarity ({verdict}):")
    kinds = [
        f"{count:,} {kind}"
        for count, kind in (
            (sim.exact, "exact"),
            (sim.reloc_only, "relocation"),
            (sim.register_only, "register"),
            (sim.structural, "structural"),
        )
        if count
    ]
    console.print(
        f"  {counted(sim.total_insns, 'instruction')}" + (f": {', '.join(kinds)}" if kinds else "")
    )
    # Floored to a tenth of a percent, like every progress figure: the
    # ``:.1%`` format rounds to nearest, so a stored 0.9999 read "100.0%"
    # for sequences that are not identical.
    console.print(
        f"  Same mnemonics: {floor_pct(sim.mnemonic_match_ratio, 1.0):.1f}%, "
        f"structural difference: {floor_pct(sim.structural_ratio, 1.0):.1f}%"
    )


def compile_cflags(cflags: str, base_cf: str, posix_style: bool = False) -> str:
    """Combine base and function flags.

    For MSVC-style compilers, prepend ``/nologo /c`` only when neither flag
    string supplies ``/c``. POSIX command builders add their own ``-c``.
    """
    if posix_style:
        return f"{base_cf} {cflags}".strip() if base_cf else cflags
    if base_cf and "/c" in base_cf:
        return f"{base_cf} {cflags}".strip()
    if "/c" not in cflags:
        if base_cf:
            return f"/nologo /c {base_cf} {cflags}".strip()
        return f"/nologo /c {cflags}".strip()
    # cflags already carries /c: keep base_cf (it may hold /MT etc.) and add no
    # second glue.  Dropping it here made every path compile a different
    # runtime configuration than the one the metadata declares.
    return f"{base_cf} {cflags}".strip() if base_cf else cflags


#: --mutation-focus category → selection weight for its suggested operators
#: (everything else keeps the default 1.0).


@dataclass(slots=True)
class BuildParams:
    """Resolved build parameters shared across all modes."""

    cfg: Any
    seed_c: Path
    seed_src: str
    cl: str
    inc: str
    cflags: str
    symbol: str
    target_bytes: bytes
    va_int: int
    target_size: int
    msvc_env: dict[str, str] | None
    cc: CacheBackend | None
    module: str = ""


def select_annotation(annos: list[SourceBinding], symbol: str | None) -> SourceBinding | None:
    """Pick the annotation whose symbol or name matches *symbol*.

    ``rebrew match run`` on a multi-function file with ``--symbol`` must target
    THAT function; falling back to the first annotation silently compares
    the wrong bytes (false EXACT + wrong solution records).
    """
    if not symbol:
        return None
    return find_source_binding_by_symbol(annos, symbol)


def resolve_arg_params(
    cfg: Any,
    seed_c: str,
    *,
    cl: str | None = None,
    inc: str | None = None,
    cflags: str | None = None,
    symbol: str | None = None,
    target_va: str | None = None,
    target_size: int | None = None,
    ignore_lint: bool = False,
    json_output: bool = False,
) -> BuildParams:
    """Resolve a CLI source argument (path, symbol, or VA) into build params.

    Shared by ``diff``, ``rebrew.compare.stack_cmp``, and ``match`` so the VA/symbol
    threading into ``resolve_build_params`` cannot drift between copies.
    """
    from rebrew.cli import resolve_source_arg

    original_arg = seed_c
    va_arg = seed_c.strip().lower().startswith("0x")
    resolved = str(resolve_source_arg(cfg, seed_c))
    if va_arg and target_va is None:
        target_va = original_arg
    if symbol is None and not va_arg and not Path(original_arg).exists():
        symbol = original_arg
    return resolve_build_params(
        cfg, resolved, cl, inc, cflags, symbol, target_va, target_size, ignore_lint, json_output
    )


_CPP_SUFFIXES = frozenset({".cc", ".cpp", ".cxx"})


def _resolve_cxx_compiler_cmd(cl_cmd: str) -> str | None:
    """Return a sibling C++ compiler command (``g++``/``clang++``) if available."""
    import shutil

    parts = safe_shlex_split(cl_cmd)
    if not parts:
        return None
    compiler = parts[-1]
    parent, sep, name = compiler.rpartition("/")
    lower = name.lower()
    if lower.endswith("gcc"):
        cxx_name = name[:-3] + "g++"
    elif lower.endswith("clang"):
        cxx_name = name[:-5] + "clang++"
    else:
        return None
    cxx_candidate = f"{parent}{sep}{cxx_name}" if sep else cxx_name
    if Path(cxx_candidate).is_file() or shutil.which(cxx_candidate):
        parts[-1] = cxx_candidate
        return shlex.join(parts)
    return None


def resolve_build_params(
    cfg: Any,
    seed_c: str,
    cl: str | None,
    inc: str | None,
    cflags: str | None,
    symbol: str | None,
    target_va: str | None,
    target_size: int | None,
    ignore_lint: bool,
    json_output: bool,
) -> BuildParams:
    """Resolve config, annotations, compiler, and target bytes into build params."""
    seed_c_path = Path(seed_c)
    if not seed_c_path.exists():
        # Run the existence check unconditionally: with an explicit --symbol
        # the old guard below was skipped and read_compile_source raised a raw
        # FileNotFoundError traceback.
        exit_missing_source(str(seed_c), json_mode=json_output)
    annos = read_source_bindings(
        seed_c_path,
        target_name=target_module(cfg),
        metadata_dir=cfg.metadata_dir,
        project_root=getattr(cfg, "root", None),
    )
    annos = [a for a in annos if a.is_function]
    # Prefer the VA-matched annotation when a VA is given (diff/match/prove
    # invoked as `rebrew diff 0x<va>` on a multi-function file must target
    # THAT function: the old first-annotation fallback silently diffed a
    # different function and reported a false match).
    anno = select_annotation(annos, symbol)
    if anno is None and target_va:
        # target_va is validated by the parse below before bytes are
        # extracted, so it is safe to parse here for the VA match.
        want_va = parse_va(target_va, json_mode=json_output)
        anno = next((a for a in annos if a.va == want_va), None)
    if anno is None:
        if target_va and not symbol:
            # A requested VA that the resolved file does not annotate must not
            # silently fall back to the first annotation: that compiles the
            # WRONG function's symbol and diffs it against the requested
            # address (the `rebrew diff 0x<va>` false-match regression class,
            # same rule as test/prove/diagnose near).  An explicit --symbol is a
            # deliberate override and still allowed.
            error_exit(
                f"No annotation for VA {target_va} in {seed_c}; the resolved "
                "file covers different functions (pass --symbol to override)",
                json_mode=json_output,
            )
        anno = annos[0] if annos else None
    if anno:
        eval_errs, eval_warns = anno.validate(min_va=min_valid_va_for(cfg))
        if not json_output:
            for e in eval_errs:
                console.print(f"[red bold]error:[/red bold] {e}")
            for w in eval_warns:
                console.print(f"[yellow]warning:[/yellow] {error_text(w)}")
        if eval_errs and not ignore_lint:
            detail = "; ".join(eval_errs[:3])
            if len(eval_errs) > 3:
                detail += f"; and {len(eval_errs) - 3} more"
            error_exit(
                "Aborting due to annotation errors "
                f"({detail}). Fix them or use --ignore-lint to override.",
                json_mode=json_output,
            )

    meta = read_function_fields(seed_c, metadata_dir=cfg.metadata_dir)
    compile_cfg = cfg

    cl_resolved, inc_resolved, msvc_env, cc = resolve_compiler_env(cfg)
    # Per-library / per-function toolchain override: the nearest
    # rebrew-libraries.toml (walk-up from the source dir) or the function's
    # own TOOLCHAIN/CFLAGS select the docker image and flags.  These must come
    # from the SELECTED annotation: ``meta`` is the file's FIRST annotation's
    # fields only, so on a multi-function file `--symbol foo` would otherwise
    # compile foo with the first block's flags.  Empty per-function fields
    # must fall through the library/project chain: not the sibling's values.
    from rebrew.compiler.overrides import resolve_compile_overrides

    if anno is not None:
        toolchain_meta = anno.toolchain or None
        cflags_meta = anno.cflags or None
    else:
        toolchain_meta = meta.get("TOOLCHAIN")
        cflags_meta = meta.get("CFLAGS")
    toolchain_name, _lib_cflags = resolve_compile_overrides(
        cfg,
        Path(seed_c).resolve().parent,
        toolchain_meta,
        cflags_meta,
        getattr(anno, "module", "") if anno else "",
    )
    if toolchain_name:
        from rebrew.compiler.toolchain import TOOLCHAINS

        tc_spec = TOOLCHAINS.get(toolchain_name)
        if tc_spec is None or tc_spec.image is None:
            error_exit(
                f"metadata TOOLCHAIN {toolchain_name!r} has no docker image; "
                "every compile runs through its docker image; "
                f"run 'rebrew toolchain build {toolchain_name}' first",
                json_mode=json_output,
            )
        # Route the GA compile through the overridden toolchain by pointing
        # the compile config at its profile (compile_to_obj resolves the
        # image from the profile).  The cl/inc/env fields stay as resolved
        # for the default profile; image-backed compiles ignore them.
        # Shallow-copy (not vars→SimpleNamespace): ProjectConfig carries
        # computed properties (metadata_dir, posix_style, capstone_*), and
        # ``vars()`` only copies stored fields: a SimpleNamespace copy
        # would silently drop them and break DIR32 name resolution.
        import copy

        compile_cfg = copy.copy(compile_cfg)
        compile_cfg.compiler_profile = toolchain_name
    elif cl is None and seed_c_path.suffix.lower() in _CPP_SUFFIXES:
        import copy

        from rebrew.compiler.toolchain import resolve_tu_toolchain

        cxx_profile = resolve_tu_toolchain(
            getattr(compile_cfg, "compiler_profile", "") or "",
            seed_c_path.suffix,
        )
        if cxx_profile:
            compile_cfg = copy.copy(compile_cfg)
            compile_cfg.compiler_profile = cxx_profile
        cxx_cmd = _resolve_cxx_compiler_cmd(cl_resolved)
        if cxx_cmd:
            cl_resolved = cxx_cmd
    if cl is not None:
        # Caller override: resolve paths relative to root.
        # safe_shlex_split, not POSIX shlex.split: a Windows compiler path
        # (``C:\tools\cl.exe``) loses every backslash under POSIX rules.
        # shlex.join on the way back out: downstream re-splits with
        # safe_shlex_split, and a spaced path rejoined with a bare space
        # would split into two argv elements again.
        cl_parts_res = []
        for part in safe_shlex_split(cl):
            p = cfg.root / config_path(part)
            cl_parts_res.append(str(p) if p.exists() else part)
        cl_resolved = shlex.join(cl_parts_res)
    if inc is not None:
        inc_path = cfg.root / config_path(inc)
        inc_resolved = str(inc_path) if inc_path.exists() else inc

    if not symbol and anno:
        symbol = anno.symbol
    if not symbol:
        if not Path(seed_c).exists():
            exit_missing_source(str(seed_c), json_mode=json_output)
        error_exit(
            "--symbol required (could not derive from C function definition)", json_mode=json_output
        )

    if not cflags:
        # Single source of truth: per-function CFLAGS → per-library
        # rebrew-libraries.toml → cflags_presets → [compiler].cflags →
        # "/O2 /Gd" (shared with verify/test/prove so every tool compiles
        # the same function with the same flags).
        cflags = _lib_cflags
    cflags = compile_cflags(
        cflags,
        getattr(compile_cfg, "base_cflags", "") or "",
        posix_style=bool(getattr(compile_cfg, "posix_style", False)),
    )

    if not target_va:
        if anno is not None:
            target_va = f"0x{anno.va:08x}"
        else:
            for marker_key in ("FUNCTION", "LIBRARY", "STUB"):
                func_meta = meta.get(marker_key)
                if func_meta and "0x" in func_meta:
                    after_hex = func_meta.split("0x")[1].split()
                    if after_hex:
                        target_va = "0x" + after_hex[0]
                        break

    if target_size is None:
        if anno and anno.size > 0:
            target_size = anno.size
        elif "SIZE" in meta and (anno is None or not annos or anno is annos[0]):
            # ``meta["SIZE"]`` is the FIRST annotation only.  A VA- or
            # ``--symbol``-selected sibling with size 0 must not borrow that
            # span (wrong byte extract → false EXACT/NEAR_MATCHING).
            target_size = try_parse_int(meta["SIZE"])
            if target_size is None or target_size <= 0:
                error_exit(f"Invalid SIZE metadata: {meta['SIZE']!r}", json_mode=json_output)

    if target_va and target_size:
        va_int = parse_va(target_va, json_mode=json_output)
        target_bytes = extract_raw_bytes(cfg.target_binary, va_int, target_size)
    else:
        error_exit("Need VA and SIZE (from source metadata or CLI)", json_mode=json_output)

    if not target_bytes:
        error_exit("Could not extract target bytes", json_mode=json_output)

    seed_src = read_compile_source(seed_c_path)

    return BuildParams(
        cfg=compile_cfg,
        seed_c=seed_c_path,
        seed_src=seed_src,
        cl=cl_resolved,
        inc=inc_resolved,
        cflags=cflags,
        symbol=symbol,
        target_bytes=target_bytes,
        va_int=va_int,
        target_size=target_size,
        msvc_env=msvc_env,
        cc=cc,
        module=getattr(anno, "module", "") if anno else "",
    )


# ---------------------------------------------------------------------------
# Single-function: flag sweep
# ---------------------------------------------------------------------------


def _reloc_widths(res: Any) -> dict[int, int] | None:
    """Map typed relocation offsets to non-zero widths, or ``None`` when empty."""
    return {
        rec.offset: rec.width for rec in (getattr(res, "typed_relocs", None) or []) if rec.width
    } or None


def _run_flag_sweep_for(
    p: BuildParams, cl_cmd: str, inc_dir: str, profile: str, tier: str, jobs: int, **kwargs: Any
) -> list[tuple[float, str]]:
    """Run :func:`flag_sweep` for *p* with the given compiler profile and options."""
    kwargs.setdefault("source_ext", p.seed_c.suffix or ".c")
    return flag_sweep(
        p.seed_src,
        p.target_bytes,
        cl_cmd,
        inc_dir,
        p.cflags,
        p.symbol,
        jobs,
        tier=tier,
        env=p.msvc_env,
        cache=p.cc,
        timeout=MAX_COMPILE_TIMEOUT if kwargs.get("clock") is not None else p.cfg.compile_timeout,
        extra_include_dirs=[str(p.seed_c.parent.resolve())],
        profile=profile,
        cfg=p.cfg,
        section_va=p.va_int,
        **kwargs,
    )


def _build_candidate(
    p: BuildParams,
    cl_cmd: str,
    inc_dir: str,
    profile: str,
    *,
    clock: Callable[[], float] | None = None,
    **kwargs: Any,
) -> Any:
    # An injected clock means replay: raise the per-compile bound (both the
    # raw ``timeout`` and the docker-path ``timeout_override``) so a slow
    # replay machine cannot flip this compile's verdict by timing it out,
    # exactly as the flag-sweep combos and the GA candidates already do.
    # *clock* is consumed here, never forwarded to the compile seam.
    replay = clock is not None
    kwargs.setdefault("source_ext", p.seed_c.suffix or ".c")
    return compile_seam.build_candidate_obj_only(
        p.seed_src,
        cl_cmd,
        inc_dir,
        p.cflags,
        p.symbol,
        env=p.msvc_env,
        cache=p.cc,
        timeout=MAX_COMPILE_TIMEOUT if replay else p.cfg.compile_timeout,
        extra_include_dirs=[str(p.seed_c.parent.resolve())],
        profile=profile,
        cfg=p.cfg,
        timeout_override=MAX_COMPILE_TIMEOUT if replay else None,
        **kwargs,
    )


def run_single_flag_sweep(
    p: BuildParams,
    tier: str,
    jobs: int,
    json_output: bool,
    timeout_min: int = 0,
    *,
    clock: Callable[[], float] | None = None,
    define_matrix: str = "",
) -> None:
    """Run compiler flag sweep on one function and report results.

    ``timeout_min`` bounds the sweep itself: the budget is checked as combos
    are fed to the pool, so in-flight compiles drain and 0 (no bound) runs the
    whole tier.  A thorough tier is 258k combos, so the caller's own deadline
    is the only guard when 0 is passed.  Any non-positive value means
    unbounded, matching the GA and batch-sweep budgets; a negative one must
    not become a deadline already in the past, which would silently report an
    empty sweep as "no flag combination matched".

    *clock* is the time source both the deadline and the sweep's own budget
    checks are read from (the default is :func:`time.monotonic`).  Injecting
    it makes the sweep replayable: the same virtual clock yields the same
    combo count on a fast and a slow machine alike.
    """
    deadline = timeout_deadline(timeout_min, clock)
    sweep_kwargs: dict[str, Any] = {
        "deadline": deadline,
        "clock": clock,
        "posix_style": getattr(p.cfg, "posix_style", False),
    }
    if define_matrix:
        sweep_kwargs["define_matrix"] = define_matrix
    try:
        results = _run_flag_sweep_for(
            p,
            p.cl,
            p.inc,
            getattr(p.cfg, "compiler_profile", ""),
            tier,
            jobs,
            **sweep_kwargs,
        )
    except ValueError as exc:
        error_exit(str(exc), json_mode=json_output)

    if not results:
        # An empty sweep searched nothing (already-expired deadline, every
        # compile failed): reporting best_score=null / EXIT_MISMATCH reads
        # the never-searched tier as "no combination matched". Refuse it
        # as an error, like the empty lint verdict — the caller cannot
        # distinguish "searched, nothing matched" from "never ran".
        error_exit(
            f"flag sweep for {p.symbol} produced no results: refusing an empty sweep verdict "
            "(no combination was scored)",
            json_mode=json_output,
        )

    sim_res = None
    res = _build_candidate(
        p,
        p.cl,
        p.inc,
        getattr(p.cfg, "compiler_profile", ""),
        posix_style=getattr(p.cfg, "posix_style", False),
        clock=clock,
    )
    if res.ok and res.obj_bytes:
        obj_bytes = res.obj_bytes
        if len(obj_bytes) > len(p.target_bytes):
            obj_bytes = obj_bytes[: len(p.target_bytes)]

        # Score as the toolchain sweep does: the target's architecture and mode,
        # and its pointer size (16-bit targets carry 2-byte reloc slots).
        sim_cs_arch, sim_cs_mode = capstone_target_config(p.cfg)
        sim_ptr_size = getattr(p.cfg, "pointer_size", 4)
        sim_res = structural_similarity(
            p.target_bytes,
            obj_bytes,
            res.reloc_offsets,
            cs_arch=sim_cs_arch,
            cs_mode=sim_cs_mode,
            pointer_size=sim_ptr_size,
            reloc_widths=_reloc_widths(res),
        )

    best_score = results[0][0] if results else float("inf")

    if json_output:
        sweep_items = [
            {
                "score": floor_places(s, 2) if math.isfinite(s) else None,
                "flags": f,
                "exact": s < EXACT_SCORE_THRESHOLD,
            }
            for s, f in results[:20]
        ]
        payload: dict[str, Any] = {
            "source": str(p.seed_c),
            "symbol": p.symbol,
            "mode": "flag_sweep",
            "tier": tier,
            "best_score": floor_places(best_score, 2) if math.isfinite(best_score) else None,
            "best_flags": results[0][1] if results else None,
            "exact": best_score < EXACT_SCORE_THRESHOLD,
            "results": sweep_items,
        }
        if sim_res is not None:
            payload["structural_similarity"] = {
                "total_insns": sim_res.total_insns,
                "exact": sim_res.exact,
                "reloc_only": sim_res.reloc_only,
                "register_only": sim_res.register_only,
                "structural": sim_res.structural,
                "mnemonic_match_ratio": sim_res.mnemonic_match_ratio,
                "structural_ratio": sim_res.structural_ratio,
                "flag_sensitive": sim_res.flag_sensitive,
            }
        json_print(payload)
    else:
        table = TerminalTable()
        table.add_column(SCORE_HEAD, justify="right")
        table.add_column("Flags")
        for score, flags_str in results[:10]:
            # Floor like JSON: nearest would print an inexact 0.09997 as 0.10.
            score_text = f"{floor_places(score, 2):,.2f}" if math.isfinite(score) else "n/a"
            table.add_row(score_text, untrusted_ident(flags_str) or "(none)")
        if results:
            console.print(table)
        if best_score < EXACT_SCORE_THRESHOLD:
            flags_text = f"with {untrusted_ident(results[0][1])}"
            console.print(
                f"\nBest candidate {flags_text if results[0][1] else 'with the current flags'}. "
                "'rebrew test' gives its status."
            )
        if sim_res is not None:
            print_structural_similarity(sim_res)

    if best_score < EXACT_SCORE_THRESHOLD:
        return
    raise typer.Exit(code=EXIT_MISMATCH)


def run_flag_sweep(
    stub: StubInfo,
    cfg: ProjectConfig,
    tier: str = "targeted",
    jobs: int = 4,
    deadline: float | None = None,
    *,
    clock: Callable[[], float] | None = None,
    name_to_va: dict[str, int] | None = None,
    iat_region: frozenset[int] | None = None,
) -> tuple[float, str, list[tuple[float, str]]]:
    """Run a compiler flag sweep on a single StubInfo in-process.

    Returns ``(best_score, best_flags, all_results)``.

    *deadline* is a *clock* timestamp and *clock* is the only time source the
    sweep reads it from, so a replayed run bounds the sweep by virtual time
    instead of by however long the compiles happen to take.  A deadline
    stamped from a different clock than the one passed here would be compared
    against unrelated readings and cut the sweep short (or never).
    """

    filepath = stub.filepath
    va_int = int(stub.va, 16)
    size = stub.size
    symbol = stub.symbol
    # Same shared override chain as the GA path (docs/TOOLCHAIN.md): a
    # library's own TOOLCHAIN/CFLAGS must drive its sweep, not the project
    # default.
    from rebrew.compiler.overrides import resolve_compile_overrides_cached

    toolchain_name, cflags = resolve_compile_overrides_cached(
        cfg,
        filepath.parent,
        getattr(stub, "toolchain", "") or None,
        stub.cflags or None,
        getattr(stub, "module", ""),
    )

    source = read_compile_source(filepath)
    target_bytes = extract_raw_bytes(cfg.target_binary, va_int, size)
    if not target_bytes:
        return float("inf"), "", []

    cl_cmd, inc_dir, msvc_env, cc = resolve_compiler_env(cfg)

    # Unconditional, like the single-function and batch-GA paths: a resolved
    # CFLAGS that already contains /c must not skip base_cflags (/MT etc.).
    cflags = compile_cflags(
        cflags,
        getattr(cfg, "base_cflags", "") or "",
        posix_style=bool(getattr(cfg, "posix_style", False)),
    )

    # NOTE: no redirect_stdout here; mutating process-global stdout is not
    # thread-safe under a `--algorithm flags-then-ga` batch (-j N) and silently
    # loses later prints (incl. the --json report).  flag_sweep logs via
    # logging, not stdout.
    try:
        with batch_image_admission(), warm_session_scope(workers=jobs), include_cache_scope():
            results = flag_sweep(
                source,
                target_bytes,
                cl_cmd,
                inc_dir,
                cflags,
                symbol,
                n_jobs=jobs,
                tier=tier,
                env=msvc_env,
                cache=cc,
                extra_include_dirs=[str(filepath.parent.resolve())],
                timeout=MAX_COMPILE_TIMEOUT if clock is not None else cfg.compile_timeout,
                posix_style=bool(getattr(cfg, "posix_style", False)),
                profile=str(toolchain_name or getattr(cfg, "compiler_profile", "") or ""),
                cfg=cfg,
                deadline=deadline,
                clock=clock,
                section_va=va_int,
                name_to_va=name_to_va,
                iat_region=iat_region,
            )
    except ValueError as exc:
        # A POSIX profile without a registered flag set has no safe axes to
        # sweep; surface the refusal as a per-function failure.
        return float("inf"), str(exc), []

    if not results:
        return float("inf"), "", []

    best_score, best_flags = results[0]
    return best_score, best_flags, results


# ---------------------------------------------------------------------------
# Single-function: GA run
# ---------------------------------------------------------------------------


def _sweep_filter_matches(name: str, verarch: str, filters: list[str]) -> bool:
    """True when *name* (profile id, e.g. msvc-6.0-sp6) matches a sweep filter.

    A filter matches when it is the profile name itself ("msvc-6.0"), a prefix
    of the profile id ("msvc-2" -> msvc-2.0), or a substring of the version-arch
    ("6.0" -> every 6.0 line incl. SPs; "win16" -> all 16-bit DOSBox
    toolchains).  This is what lets a Y2K binary exclude the pre-5.0 line
    with --exclude-toolchains 2.0,4.0."""
    n = name.lower()
    va = verarch.lower()
    for f in filters:
        f = f.strip().lower()
        if not f:
            continue
        if f == n or n.startswith(f) or f in va:
            return True
    return False


def _vendored_msvc_toolchains(
    cfg: Any, only: str = "", exclude: str = ""
) -> list[tuple[str, str, str]]:
    """Return (profile, cl_cmd, inc_dir) for every image-backed MSVC toolchain.

    Execution is docker-only: the cl_cmd/inc_dir are inert for image-backed
    profiles (the image bakes the compiler + includes), so they are returned
    empty and only the profile names matter — the sweep routes each compile
    through that profile's image.  *only* / *exclude* are comma-separated
    profile-name or version-prefix filters (see :func:`_sweep_filter_matches`);
    the configured profile's own compiler is prepended as the baseline and is
    subject to the same filters ("--toolchains 4.0" means ONLY 4.0).
    """

    only_f = [f for f in (only or "").split(",") if f.strip()]
    excl_f = [f for f in (exclude or "").split(",") if f.strip()]

    from rebrew.compiler import toolchain

    registry, _origins = toolchain.registry_snapshot()
    out: list[tuple[str, str, str]] = []
    for name, spec in sorted(registry.items()):
        if (
            spec.image is not None
            and spec.family == "msvc"
            and spec.binary == "cl"
            and not spec.withdrawn
        ):
            verarch = spec.image.rsplit(":", 1)[-1] if spec.image else ""
            if only_f and not _sweep_filter_matches(name, verarch, only_f):
                continue
            if _sweep_filter_matches(name, verarch, excl_f):
                continue
            out.append((name, "", ""))
    # The configured profile's own compiler joins the sweep as the baseline
    # under the same filters: "--toolchains msvc-4.0" means ONLY that
    # toolchain, so the configured msvc-6.0 must not be silently swept anyway.
    # Drop any loop entry for it first, then prepend: the baseline stays
    # first without being listed twice.
    configured = getattr(cfg, "compiler_profile", "") or "msvc-6.0"
    out = [entry for entry in out if entry[0] != configured]
    cfg_spec = registry.get(configured)
    verarch = cfg_spec.image.rsplit(":", 1)[-1] if cfg_spec is not None and cfg_spec.image else ""
    only_ok = not only_f or _sweep_filter_matches(configured, verarch, only_f)
    excl_ok = not _sweep_filter_matches(configured, verarch, excl_f)
    if only_ok and excl_ok and not (cfg_spec is not None and cfg_spec.withdrawn):
        out.insert(0, (configured, "", ""))
    return out


def _installed_toolchains(
    cfg: Any, toolchains: list[tuple[str, str, str]]
) -> tuple[list[tuple[str, str, str]], list[str]]:
    """Split *toolchains* into those the remote compile service can run and the names it cannot.

    A remote sweep leaves out a profile the recompile service lists as not
    installed on its deployment: every compile of it would be refused.  Without
    a listing that says (a local backend, recompile before 13) nothing is left out.
    """
    from rebrew.compiler.compile import remote_installed_compilers
    from rebrew.config import ConfigError

    try:
        installed = remote_installed_compilers(cfg)
    except ConfigError as exc:
        # A configuration error (a bad job-socket spelling) is a usage
        # refusal here, not a traceback: name it and exit like a bad flag.
        error_exit(str(exc), kind="usage")
    if installed is None:
        return toolchains, []
    return (
        [entry for entry in toolchains if entry[0] in installed],
        [entry[0] for entry in toolchains if entry[0] not in installed],
    )


def sweep_candidate_count(
    p: BuildParams,
    tier: str,
    *,
    toolchains: bool,
    flags: bool,
    only: str = "",
    exclude: str = "",
    define_matrix: str = "",
) -> int:
    """How many compiles a flag or toolchain search of *p* makes, compiling nothing.

    The same selection the searches run: a flag search compiles every
    combination of *tier* for the function's profile and then the seed once;
    a toolchain comparison compiles the seed with each selected profile the
    remote compile service has installed, or, with *flags*, every combination
    of *tier* for each.  A search a deadline cuts short makes fewer, so the
    count is a ceiling.
    """
    profile = str(getattr(p.cfg, "compiler_profile", "") or "")
    define_factor = 1
    if define_matrix:
        define_factor = 1 << len(compile_seam.parse_define_matrix(define_matrix))
    if not toolchains:
        return compile_seam.count_flag_combinations(tier=tier, profile=profile) * define_factor + 1
    installed, _held_back = _installed_toolchains(
        p.cfg, _vendored_msvc_toolchains(p.cfg, only, exclude)
    )
    selected = [name for name, _cl, _inc in installed]
    if not flags:
        return len(selected)
    return sum(
        compile_seam.count_flag_combinations(tier=tier, profile=name) * define_factor
        for name in selected
    )


def run_single_toolchain_sweep(
    p: BuildParams,
    json_output: bool,
    only: str = "",
    exclude: str = "",
    *,
    clock: Callable[[], float] | None = None,
) -> None:
    """Compile the seed with each registered MSVC profile and report the best.

    A profile the remote compile service has not installed is left out and
    named in the report's ``not_installed``.

    *clock* signals replay to :func:`_build_candidate` (the default is the
    real monotonic clock): an injected virtual clock raises the per-compile
    bound so a slow replay machine scores the same profiles as the run did.
    """
    toolchains, not_installed = _installed_toolchains(
        p.cfg, _vendored_msvc_toolchains(p.cfg, only, exclude)
    )
    # Catalog + IAT region are constant across toolchains: compute once so
    # reloc targets are validated (a wrong-callee source must not tag EXACT).
    from rebrew.compare.coff_reloc import build_name_to_va

    name_to_va = build_name_to_va(p.cfg)
    iat_region = build_iat_region(p.cfg)
    # Target normalization is loop-invariant: every toolchain scores the same
    # target bytes, so disassemble and normalize them once here instead of
    # once per toolchain (the flag sweep already precomputes them).
    from rebrew.matcher import precompute_target

    cs_arch, cs_mode = capstone_target_config(p.cfg)
    ptr_size = getattr(p.cfg, "pointer_size", 4)
    pre_norm_target, pre_target_mnems = precompute_target(
        p.target_bytes, cs_arch=cs_arch, cs_mode=cs_mode
    )
    results: list[tuple[float, bool, int, int, str]] = []
    statuses: dict[str, str] = {}
    for profile, cl_cmd, inc_dir in toolchains:
        res = _build_candidate(p, cl_cmd, inc_dir, profile, clock=clock)
        if not (res.ok and res.obj_bytes):
            results.append((float("inf"), False, 0, 0, profile))
            continue
        obj = res.obj_bytes
        # 16-bit targets must be scored in 16-bit mode with 2-byte reloc
        # slots (omf16 emits rel16/disp16); the 32-bit defaults would
        # produce wrong mnemonics and mask the bytes after every reloc.
        score = score_candidate(
            p.target_bytes,
            obj,
            res.reloc_offsets,
            _pre_norm_target=pre_norm_target,
            _pre_target_mnems=pre_target_mnems,
            cs_arch=cs_arch,
            cs_mode=cs_mode,
            pointer_size=ptr_size,
            reloc_widths=_reloc_widths(res),
        )
        score_val: float = score.total
        # As compile_and_compare compares: typed records (a REL32 call is checked against its
        # callee) over the common prefix, and a candidate of another length never matches;
        # the byte count is out of the longer side (D-engines10-1206).
        common = min(len(obj), len(p.target_bytes))
        matched, count, _total, relocs, _inv = smart_reloc_compare(
            obj[:common],
            p.target_bytes[:common],
            res.typed_relocs or res.reloc_offsets,
            name_to_va=name_to_va,
            section_va=p.va_int,
            iat_region=iat_region,
            check_known_bindings=bool(getattr(p.cfg, "check_known_bindings", False)),
        )
        total = max(len(obj), len(p.target_bytes))
        matched = matched and len(obj) == len(p.target_bytes)
        if matched and count == total:
            statuses[profile] = classify_match_status(True, total, relocs=relocs)
        results.append((score_val, matched, count, total, profile))

    results.sort(key=lambda r: (r[0], r[4]))
    if json_output:
        json_print(
            {
                "sweep": "toolchain",
                "symbol": p.symbol,
                "results": [
                    {
                        "toolchain": profile,
                        # Failed compiles carry the inf sentinel; JSON cannot
                        # represent it (json_print uses allow_nan=False), so
                        # emit null like the other sweep reports.
                        "score": floor_places(score, 2) if math.isfinite(score) else None,
                        "matched": matched,
                        "bytes": f"{count}/{total}",
                    }
                    for score, matched, count, total, profile in results
                ],
                "best": results[0][4] if results else None,
                "not_installed": not_installed,
            }
        )
        return

    table = TerminalTable(title="Toolchain sweep")
    table.add_column("Toolchain")
    table.add_column(SCORE_HEAD, justify="right")
    table.add_column("Matched bytes", justify="right")
    if statuses:
        table.add_column("Status")
    silent = [profile for _score, _matched, _count, total, profile in results if not total]
    for score_val, _matched, count, total, profile in results:
        if not total:
            continue
        status = statuses.get(profile, "")
        tag = f"[{STATUS_COLORS[status]}]{status}[/]" if status else ""
        score_text = f"{floor_places(score_val, 2):,.2f}" if math.isfinite(score_val) else "n/a"
        table.add_row(profile, score_text, f"{count:,} of {total:,}", *([tag] if statuses else []))
    console.print(table)
    if silent:
        console.print(
            f"\nNo object from {counted(len(silent), 'profile')} (not installed, or the source "
            f"does not compile there): {', '.join(silent)}"
        )
    if not_installed:
        console.print(
            "Not installed on the recompile service, left out: " + ", ".join(not_installed)
        )
    if results and results[0][4] in statuses:
        console.print(
            f"\n{results[0][4]} matches. Set it as the profile of the project or as TOOLCHAIN of "
            "the function."
        )


def run_single_toolchain_flag_sweep(
    p: BuildParams,
    tier: str,
    jobs: int,
    json_output: bool,
    only: str = "",
    exclude: str = "",
    *,
    timeout_min: int = 0,
    clock: Callable[[], float] | None = None,
) -> None:
    """Flag-sweep with each registered MSVC profile; report per-profile best.

    Answers "which MSVC version AND which flags built this function" in one
    run — the two-dimension question a decompiler faces when the configured
    profile does not byte-match (``match toolchains`` without ``--flags`` only tries the
    project's cflags; ``match flags`` alone only tries the project's
    compiler).  A profile the remote compile service has not installed is left
    out and named in the report's ``not_installed``.

    *timeout_min* bounds each per-profile sweep (0 = unbounded, matching
    :func:`run_single_flag_sweep`); any non-positive value is unbounded so a
    negative budget cannot become an already-past deadline that reports an
    empty sweep as "no match".  *clock* is the time source both the deadline
    and the sweep's own budget checks read from (the default is
    :func:`time.monotonic`), so a replayed sweep is bounded by virtual time
    instead of by however long the compiles happen to take.
    """
    toolchains, not_installed = _installed_toolchains(
        p.cfg, _vendored_msvc_toolchains(p.cfg, only, exclude)
    )
    # Catalog + IAT region are constant across toolchains: compute once instead
    # of letting flag_sweep rebuild them on every toolchain iteration.
    if toolchains and hasattr(p.cfg, "reversed_dir"):
        from rebrew.compare.coff_reloc import build_name_to_va

        name_to_va: dict[str, int] | None = build_name_to_va(p.cfg)
        iat_region: frozenset[int] | None = build_iat_region(p.cfg)
    else:
        name_to_va = None
        iat_region = None
    rows: list[dict[str, Any]] = []
    for profile, cl_cmd, inc_dir in toolchains:
        sweep_deadline = timeout_deadline(timeout_min, clock)
        results = _run_flag_sweep_for(
            p,
            cl_cmd,
            inc_dir,
            profile,
            tier,
            jobs,
            deadline=sweep_deadline,
            clock=clock,
            name_to_va=name_to_va,
            iat_region=iat_region,
        )
        best_score, best_flags = results[0] if results else (float("inf"), "")
        rows.append(
            {
                "toolchain": profile,
                "best_score": floor_places(best_score, 2) if math.isfinite(best_score) else None,
                "flags": best_flags,
                "exact": best_score < EXACT_SCORE_THRESHOLD,
            }
        )

    # Total order: score, then the row's own identity.  A score-only key
    # leaves ties in sweep order: the registry's insertion order, which a
    # plugin/toolchain install can change between the run and its replay:
    # so the reported "best" (and which exact toolchain a replay names)
    # would come from discovery order, not from the sweep result.  The
    # sibling toolchain sweep already sorts on (score, profile).
    rows.sort(
        key=lambda r: (
            r["best_score"] is None,
            r["best_score"] if r["best_score"] is not None else float("inf"),
            str(r["flags"]),
            str(r["toolchain"]),
        )
    )
    if json_output:
        json_print(
            {
                "sweep": "toolchain+flags",
                "results": rows,
                "best": rows[0]["toolchain"] if rows else None,
                "not_installed": not_installed,
            }
        )
        return

    table = TerminalTable(title="Toolchain + flag sweep")
    table.add_column("Toolchain")
    table.add_column(SCORE_HEAD, justify="right")
    table.add_column("Flags")
    for r in rows:
        score = f"{floor_places(r['best_score'], 2):,.2f}" if r["best_score"] is not None else "n/a"
        table.add_row(
            r["toolchain"],
            score,
            r["flags"] or "(no flags)",
        )
    console.print(table)
    if not_installed:
        console.print(
            "Not installed on the recompile service, left out: " + ", ".join(not_installed)
        )
    if rows and rows[0]["exact"]:
        flags_text = rows[0]["flags"]
        console.print(
            f"\nBest candidate: {rows[0]['toolchain']}"
            f"{f' with {untrusted_ident(flags_text)}' if flags_text else ''}. Set TOOLCHAIN"
            f"{' and CFLAGS' if flags_text else ''} of the function; 'rebrew test' then gives "
            "its status."
        )
