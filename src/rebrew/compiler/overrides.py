"""compiler/overrides.py: resolve effective toolchain + CFLAGS for a source.

Domain resolution for the compiler/flags fallback chain (per-function
metadata → nearest ``rebrew-libraries.toml`` → per-module CFLAGS preset →
project defaults).  Lives outside :mod:`rebrew.cli` so library code
(``compile``, ``verify``, ``match``, …) does not depend on the CLI transport
layer for a pure config decision.
"""

from __future__ import annotations

import contextlib
import threading
from contextvars import ContextVar
lazy from collections.abc import Generator
lazy from pathlib import Path
lazy from typing import Any

from rebrew.utils import BoundedLRU
lazy from rebrew.config import ProjectConfig
lazy from rebrew.utils import preset_module_key

_BATCH_LIB_FP: ContextVar[dict[tuple[str, str], Any] | None] = ContextVar(
    "_BATCH_LIB_FP", default=None
)
_BATCH_RESOLVED: ContextVar[dict[tuple[Any, ...], tuple[str | None, str]] | None] = ContextVar(
    "_BATCH_RESOLVED", default=None
)
#: Guards the per-batch fingerprint and resolved-override maps :data:`_BATCH_LIB_FP`
#: and :data:`_BATCH_RESOLVED` hold. ContextVars copy into ``ThreadPoolExecutor``
#: workers as the same dict objects (``verify -j N`` / a shared
#: :class:`~rebrew.verify.hash._SimilarityChecker`), so check-then-store without
#: this lock races under free-threaded builds.
_BATCH_LIB_FP_LOCK = threading.Lock()


@contextlib.contextmanager
def batch_override_scope() -> Generator[None]:
    """Memoize ``library_override_fingerprint`` and resolved overrides for a read-only batch."""
    if _BATCH_LIB_FP.get() is not None:
        yield
        return
    fp_token = _BATCH_LIB_FP.set({})
    res_token = _BATCH_RESOLVED.set({})
    try:
        yield
    finally:
        _BATCH_RESOLVED.reset(res_token)
        _BATCH_LIB_FP.reset(fp_token)


def resolve_cflags(
    cfg: ProjectConfig | None, per_function_cflags: str | None, module: str = ""
) -> str:
    """Resolve the effective CFLAGS for a function.

    Fallback chain: per-function metadata CFLAGS → per-module
    ``cflags_presets`` (``rebrew cfg module set-cflags``) → ``[compiler].cflags``
    → ``"/O2 /Gd"`` for an MSVC-style profile when the key is absent.  An
    explicitly empty ``[compiler].cflags`` means "no default flags", and a
    posix-style profile falls back to no flags instead of the MSVC spelling.
    An explicitly empty per-module preset also means "no flags".
    Single source of truth so match/diff/verify/test/
    prove/probe/diagnose gap agree on the flags a function compiles with; a per-module preset
    must not make ``rebrew match run`` report EXACT while ``rebrew verify``
    recompiles with different flags and demotes it.
    """
    cflags = (per_function_cflags or "").strip()
    if not cflags and cfg is not None:
        presets = getattr(cfg, "cflags_presets", {})
        module_key = preset_module_key(module)
        if module_key in presets:
            preset: str = presets[module_key]
            return preset
    if not cflags:
        cfg_cflags = getattr(cfg, "cflags", "") if cfg is not None else ""
        # An EXPLICITLY set empty cflags means "no default flags": the
        # /O2 /Gd fallback applies only when the key is absent.
        if not (cfg is not None and getattr(cfg, "cflags_explicit", False)):
            # The /O2 /Gd fallback is MSVC-only: gcc/watcom/tcc reject "/O2"
            # as a nonexistent input file.  Posix-style profiles fall back to
            # no user flags instead, mirroring the base_cflags loader
            # default in rebrew.config, which fixed this same bug class there.
            msvc_default = "" if getattr(cfg, "posix_style", False) else "/O2 /Gd"
            cfg_cflags = cfg_cflags or msvc_default
        cflags = cfg_cflags
    return cflags


def resolve_overrides_steps(
    cfg: ProjectConfig | None,
    source_dir: str | Path,
    per_function_toolchain: str | None,
    per_function_cflags: str | None,
    module: str = "",
) -> tuple[str | None, str, list[dict[str, Any]]]:
    """Resolve the effective (toolchain, cflags) and record the decision chain.

    Core of :func:`resolve_compile_overrides`: same fallback chain, plus a
    list of *steps* documenting every decision point so ``rebrew diagnose config``
    can explain *why* a function compiles with the compiler+flags it does.
    Each step is a dict with a ``source`` key: ``"function"`` (per-function
    metadata), ``"library"`` (nearest ``rebrew-libraries.toml`` + presets), or
    ``"project"`` (project defaults and which fallbacks applied).
    """
    steps: list[dict[str, Any]] = []
    toolchain = (per_function_toolchain or "").strip() or None
    cflags = (per_function_cflags or "").strip()
    steps.append({"source": "function", "toolchain": toolchain or "", "cflags": cflags})
    if toolchain is None or not cflags:
        from rebrew.metadata.functions import find_library_override

        root = getattr(cfg, "root", None) if cfg is not None else None
        ovr = find_library_override(source_dir, root)
        if ovr is not None:
            if toolchain is None and ovr.toolchain:
                toolchain = ovr.toolchain
            if not cflags and ovr.cflags:
                cflags = ovr.cflags
            steps.append(
                {
                    "source": "library",
                    "path": str(ovr.path),
                    "toolchain": ovr.toolchain,
                    "cflags": ovr.cflags,
                    "presets": list(ovr.presets),
                }
            )
        else:
            steps.append({"source": "library", "path": None})
    final_cflags = resolve_cflags(cfg, cflags or None, module)
    steps.append(
        {
            "source": "project",
            "profile": getattr(cfg, "compiler_profile", "") if cfg is not None else "",
            "cflags": getattr(cfg, "cflags", "") if cfg is not None else "",
            "cflags_explicit": bool(getattr(cfg, "cflags_explicit", False))
            if cfg is not None
            else False,
            "posix_style": bool(getattr(cfg, "posix_style", False)) if cfg is not None else False,
            "module_preset": (
                getattr(cfg, "cflags_presets", {}).get(preset_module_key(module), "")
                if cfg is not None
                else ""
            ),
        }
    )
    return toolchain, final_cflags, steps


def resolve_compile_overrides(
    cfg: ProjectConfig | None,
    source_dir: str | Path,
    per_function_toolchain: str | None,
    per_function_cflags: str | None,
    module: str = "",
) -> tuple[str | None, str]:
    """Resolve the effective (toolchain, cflags) for one source file.

    Fallback chain, most specific first:

    1. per-function metadata (rebrew-functions.toml TOOLCHAIN / CFLAGS),
    2. the nearest per-library ``rebrew-libraries.toml`` (walk-up from
       *source_dir*; its known-library presets fill missing fields),
    3. the matching per-module ``cflags_presets`` entry (CFLAGS only),
    4. project defaults (``[compiler]`` profile/cflags via ``resolve_cflags``).

    This is the single source of truth so verify / test / match / prove all
    compile every function of a library with the same compiler + flags.
    Returns ``(toolchain, cflags)``; toolchain is ``None`` when no override
    names a compiler (project default profile applies).
    """
    toolchain, cflags, _steps = resolve_overrides_steps(
        cfg, source_dir, per_function_toolchain, per_function_cflags, module
    )
    return toolchain, cflags


#: Bounded memo for :func:`resolve_compile_overrides`, which walks the
#: ``rebrew-libraries.toml`` parents (a stat per level) on every call.
#: Batch paths (verify, test) resolve once per function over the same handful
#: of (config, source dir, toolchain, cflags, module) tuples, so a large
#: project pays the same walk thousands of times.
_OVERRIDE_MEMO_MAX = 512
_override_memo: BoundedLRU[tuple[Any, ...], tuple[str | None, str]] = BoundedLRU(_OVERRIDE_MEMO_MAX)


def _override_memo_key(
    cfg: ProjectConfig | None, source_dir: str | Path, toolchain: str, cflags: str, module: str
) -> tuple[Any, ...]:
    """Cache key carrying every input ``resolve_compile_overrides`` reads.

    The resolution falls back per-function metadata → nearest
    ``rebrew-libraries.toml`` → per-module preset → project defaults, so the
    key must span all four levels:

    * the target and the project-default flags (``cflags``,
      ``cflags_explicit``, ``posix_style``, ``compiler_profile``, the module
      preset): ``verify --all-targets`` builds one config per target in a
      single process, and without them a shared source resolves against the
      FIRST target's flags for every later target.
    * the stat fingerprint of the nearest library file: a ``rebrew library
      set`` write (or a hand edit during ``verify --watch``) otherwise leaves
      the pre-write toolchain/CFLAGS in force for the process lifetime.
    * the library-preset generation: a preset plugin installed after startup
      (``refresh_all()``) fills toolchain/cflags for a library file that
      declares only ``library = "..."``, and that write touches no file the
      file fingerprint can see.
    """
    from rebrew.metadata.functions import library_override_fingerprint, library_presets_generation

    root = getattr(cfg, "root", None)
    if toolchain and cflags:
        lib_fp: Any = None
    else:
        batch = _BATCH_LIB_FP.get()
        if batch is not None:
            bkey = (str(source_dir), "" if root is None else str(root))
            with _BATCH_LIB_FP_LOCK:
                hit = bkey in batch
                lib_fp = batch[bkey] if hit else None
            if not hit:
                # Fingerprint walk (stats / store queries) stays outside the
                # lock; a peer may publish the same key first, so re-check
                # before storing (same singleflight shape as headers_hash).
                lib_fp = library_override_fingerprint(source_dir, root)
                with _BATCH_LIB_FP_LOCK:
                    if bkey in batch:
                        lib_fp = batch[bkey]
                    else:
                        batch[bkey] = lib_fp
        else:
            lib_fp = library_override_fingerprint(source_dir, root)
    presets = getattr(cfg, "cflags_presets", None)
    preset_val = str(presets.get(preset_module_key(module), "")) if presets else ""
    return (
        str(getattr(cfg, "root", "")),
        str(getattr(cfg, "target_name", "")),
        str(source_dir),
        toolchain,
        cflags,
        module,
        str(getattr(cfg, "compiler_profile", "")),
        str(getattr(cfg, "cflags", "")),
        bool(getattr(cfg, "cflags_explicit", False)),
        bool(getattr(cfg, "posix_style", False)),
        preset_val,
        lib_fp,
        library_presets_generation(),
    )


def _resolve_from_lib_fp(
    cfg: ProjectConfig | None,
    toolchain: str,
    cflags: str,
    module: str,
    lib_fp: Any,
) -> tuple[str | None, str]:
    """Resolve ``(toolchain, cflags)`` reusing *lib_fp* from :func:`_override_memo_key`."""
    tc = toolchain.strip() or None
    cf = cflags.strip()
    if (tc is None or not cf) and lib_fp is not None:
        from rebrew.metadata.functions import apply_library_presets, parse_library_metadata

        found_path = Path(lib_fp[0])
        meta = parse_library_metadata(found_path)
        merged, _presets = apply_library_presets(meta)
        if tc is None:
            lib_tc = str(merged.get("toolchain") or "").strip()
            if lib_tc:
                tc = lib_tc
        if not cf:
            lib_cf = str(merged.get("cflags") or "").strip()
            if lib_cf:
                cf = lib_cf
    return tc, resolve_cflags(cfg, cf or None, module)


def resolve_compile_overrides_cached(
    cfg: ProjectConfig | None,
    source_dir: str | Path,
    per_function_toolchain: str | None,
    per_function_cflags: str | None,
    module: str = "",
) -> tuple[str | None, str]:
    """:func:`resolve_compile_overrides` behind a bounded memo.

    Same answers as the uncached call; the key spans every input the
    resolution reads (see :func:`_override_memo_key`), so a library
    override write, a different target's config, or a different source
    directory never reads another entry's value.
    """
    tc_in = per_function_toolchain or ""
    cf_in = per_function_cflags or ""
    batch_res = _BATCH_RESOLVED.get()
    if batch_res is not None:
        rkey = (id(cfg), str(source_dir), tc_in, cf_in, module)
        with _BATCH_LIB_FP_LOCK:
            hit = batch_res.get(rkey)
        if hit is not None:
            return hit
        key = _override_memo_key(cfg, source_dir, tc_in, cf_in, module)
        hit = _override_memo.get(key)
        if hit is None:
            hit = _resolve_from_lib_fp(cfg, tc_in, cf_in, module, key[11])
            _override_memo.put(key, hit)
        with _BATCH_LIB_FP_LOCK:
            batch_res[rkey] = hit
        return hit
    key = _override_memo_key(cfg, source_dir, tc_in, cf_in, module)
    hit = _override_memo.get(key)
    if hit is not None:
        return hit
    # key[11] is lib_fp already resolved by _override_memo_key: reusing it
    # skips a redundant nearest_library_metadata_path walk on every miss.
    resolved = _resolve_from_lib_fp(cfg, tc_in, cf_in, module, key[11])
    _override_memo.put(key, resolved)
    return resolved
