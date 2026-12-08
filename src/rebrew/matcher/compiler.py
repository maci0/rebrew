"""compiler.py – the GA compilation backend.

Build candidates and sweep flags through the configured toolchain. Image-backed
profiles use the shared compile backend. Image-less toolchains use the host
subprocess path. ``generate_flag_combinations`` enumerates flags for a sweep.
"""

import functools
import logging
import re
import threading
lazy import contextlib
lazy import copy
lazy import itertools
lazy import math
lazy import os
lazy import shutil
lazy import subprocess
lazy import tempfile
lazy import time
lazy import warnings
lazy from collections.abc import Callable
lazy from pathlib import Path
lazy from typing import Any

from rebrew.flag_data import (
    BORLAND_FLAGS,
    BORLAND_SWEEP_TIERS,
    COMMON_MSVC_FLAGS,
    GCC_FLAGS,
    GCC_SWEEP_TIERS,
    MSVC6_FLAGS,
    MSVC152_FLAGS,
    MSVC152_SWEEP_TIERS,
    MSVC_SWEEP_TIERS,
    WATCOM_FLAGS,
    WATCOM_SWEEP_TIERS,
)
lazy from rebrew.compiler.cache import CacheBackend, compile_cache_key
lazy from rebrew.compiler.toolchain_spec import FlagsStyle
lazy from rebrew.config import profile_flags_style
lazy from rebrew.flags import Checkbox, Flags, FlagSet
lazy from rebrew.utils import (
    interruptible_pool,
    read_source_text,
    run_process_group,
    safe_shlex_split,
)

lazy from .core import EXACT_SCORE_THRESHOLD, BuildResult
lazy from .parsers import extract_function_from_binary, parse_obj_symbol_and_relocs

log = logging.getLogger(__name__)


def _sweep_scoring_params(cfg: Any) -> tuple[int, int, int]:
    """Capstone arch, mode and pointer size for sweep scoring, from config.

    Shared by ``flag_sweep`` so the sweep scores in the target's architecture, as
    the GA in ``rebrew.matching.ga`` does (``binary_loader.capstone_target_config``).
    ``capstone`` and ``rebrew.formats.binary_loader`` import lazily: compiler.py loads
    early, and binary_loader must not be pulled in at import time.
    """
    from rebrew.formats.binary_loader import capstone_target_config

    cs_arch, cs_mode = capstone_target_config(cfg)
    pointer_size = getattr(cfg, "pointer_size", 4) or 4
    return cs_arch, cs_mode, int(pointer_size)


def _filter_wine_stderr(text: str) -> str:
    """Filter Wine noise from stderr text (lazy-imported from rebrew.compiler.compile).

    Imported lazily because rebrew.compiler.compile imports rebrew.compare.coff_reloc, which imports
    rebrew.matcher — a module-level import here would be circular.
    """
    from rebrew.compiler.compile import filter_wine_stderr

    return filter_wine_stderr(text)


def _maybe_headless_wine(
    cmd: list[str], env: dict[str, str] | None
) -> tuple[list[str], dict[str, str] | None]:
    """Wrap a ``wine`` command under xvfb-run (lazy-imported, see above)."""
    from rebrew.compiler.compile import maybe_headless_wine

    return maybe_headless_wine(cmd, env)


# Fallback function size (in bytes) when both LIEF symbol table and MAP
# heuristics fail to determine the actual size.  1000 bytes is a conservative
# upper bound that covers most MSVC6 game functions without reading too far
# past the function boundary — excess bytes are trimmed later by
# ``rebrew.binary.sections.trim_trailing_padding``.
_DEFAULT_SYMBOL_SIZE = 1000

# Warn when flag sweep produces more than this many combinations
_MAX_SWEEP_COMBOS = 100_000

# Pre-compiled regex for MAP file symbol parsing
_MAP_SYM_RE = re.compile(
    r"^\s*\d+:[0-9a-fA-F]+\s+\S+\s+([0-9a-fA-F]+)",
    re.MULTILINE,
)


@functools.lru_cache(maxsize=256)
def _map_symbol_re(symbol: str) -> re.Pattern[str]:
    """Return a compiled regex for looking up *symbol* in a MAP file."""
    return re.compile(
        r"^\s*\d+:[0-9a-fA-F]+\s+" + re.escape(symbol) + r"\s+([0-9a-fA-F]+)",
        re.MULTILINE,
    )


# Map of profiles → synced Flags lists (the packaged base; entry-point
# providers in rebrew.flag_sets extend/override per profile — see
# _merged_flag_sets below).
_PACKAGED_FLAGS_MAP: dict[str, Flags] = {
    "msvc": COMMON_MSVC_FLAGS,
    "msvc-7.0": COMMON_MSVC_FLAGS,  # VC 7.0 RTM, cl 13.00.9466 (same source as msvc-7.0-rtm)
    "msvc-7.0-rtm": COMMON_MSVC_FLAGS,
    "msvc-7.1": COMMON_MSVC_FLAGS,
    "msvc-8.0": COMMON_MSVC_FLAGS,
    "msvc-6.0": MSVC6_FLAGS,  # excludes MSVC 7.x+ only flags (/fp:*, /GS-)
    "msvc-1.52": MSVC152_FLAGS,
    "watcom-2.0-win32": WATCOM_FLAGS,
    "watcom-2.0-win16": WATCOM_FLAGS,  # same wcc flag family (16-bit wcc)
    "borland-3.1": BORLAND_FLAGS,
    "borland-2.0": BORLAND_FLAGS,
    "borland-5.5": BORLAND_FLAGS,
    "gcc-16.2.0": GCC_FLAGS,
    "gcc-14.2.0": GCC_FLAGS,
    "gcc-12.3.0": GCC_FLAGS,  # same GCC flag family
    "mingw-16.2.0": GCC_FLAGS,  # MinGW accepts the same GCC flag family
    "mingw-14.2.0": GCC_FLAGS,
    "clang-23.1.4": GCC_FLAGS,
    "clang-18.1.8": GCC_FLAGS,
    "clang-16.0.4": GCC_FLAGS,
}

#: Packaged sweep-tier dispatch: profile → {tier: [flag-axis ids]}.  Profiles
#: without an entry fall back to MSVC_SWEEP_TIERS (the historic default).
_PACKAGED_FLAG_TIERS: dict[str, dict[str, list[str] | None]] = {
    "gcc-16.2.0": GCC_SWEEP_TIERS,
    "gcc-14.2.0": GCC_SWEEP_TIERS,
    "gcc-12.3.0": GCC_SWEEP_TIERS,
    "mingw-16.2.0": GCC_SWEEP_TIERS,
    "mingw-14.2.0": GCC_SWEEP_TIERS,
    "clang-23.1.4": GCC_SWEEP_TIERS,
    "clang-18.1.8": GCC_SWEEP_TIERS,
    "clang-16.0.4": GCC_SWEEP_TIERS,
    "watcom-2.0-win32": WATCOM_SWEEP_TIERS,
    "watcom-2.0-win16": WATCOM_SWEEP_TIERS,
    "msvc-1.52": MSVC152_SWEEP_TIERS,
    "borland-3.1": BORLAND_SWEEP_TIERS,
    "borland-2.0": BORLAND_SWEEP_TIERS,
    "borland-5.5": BORLAND_SWEEP_TIERS,
}

#: Sweep axes for a profile with no entry above, keyed by the registry spec's
#: ``flags_style``: a posix compiler must not be handed MSVC's ``/Gd`` axes.
#: A profile outside the registry keeps the MSVC default.
_DEFAULT_FLAGS_BY_STYLE: dict[FlagsStyle, Flags] = {"msvc": MSVC6_FLAGS, "posix": GCC_FLAGS}
_DEFAULT_TIERS_BY_STYLE: dict[FlagsStyle, dict[str, list[str] | None]] = {
    "msvc": MSVC_SWEEP_TIERS,
    "posix": GCC_SWEEP_TIERS,
}


def _default_flag_set(profile: str) -> tuple[Flags, dict[str, list[str] | None]]:
    """Flag set + sweep tiers for a profile with no packaged/plugin entry."""
    style: FlagsStyle = profile_flags_style(profile) or "msvc"
    return _DEFAULT_FLAGS_BY_STYLE[style], _DEFAULT_TIERS_BY_STYLE[style]


#: setuptools entry-point group whose members register sweep flag sets.  A
#: member is a zero-arg callable returning ``dict[profile, (Flags, tiers)]``
#: where *tiers* is ``{tier: [axis ids]}`` (``"full": None`` = all axes).
#: Flag sets are tuning data, not identity-critical components: unlike
#: toolchains/decompilers (where a duplicate name is a RegistryError), a
#: provider may override a packaged profile's axes — that is the point of a
#: sweep-tuning plugin.
FLAG_SET_ENTRY_POINT_GROUP = "rebrew.flag_sets"


def _merged_flag_sets() -> tuple[dict[str, Flags], dict[str, dict[str, list[str] | None]]]:
    """The (flags, tiers) registries: packaged defs + ``rebrew.flag_sets``.

    Packaged profiles are the base; entry-point providers override per
    profile name in discovery order (last provider wins).  An optional
    registry: a broken provider is skipped with a warning (the packaged
    sweep axes stand)."""
    from rebrew.registry import iter_optional_provider_dicts

    flags = {name: list(axes) for name, axes in _PACKAGED_FLAGS_MAP.items()}
    tiers = copy.deepcopy(_PACKAGED_FLAG_TIERS)
    for reg, provided in iter_optional_provider_dicts(
        FLAG_SET_ENTRY_POINT_GROUP, log, expected="dict[profile, (Flags, tiers)]"
    ):
        for name, value in provided.items():
            # Validate each entry before unpacking: a malformed value
            # (e.g. {"msvc-6.0": None}) must be skipped, not raise out of
            # module import.
            if not (isinstance(value, tuple) and len(value) == 2):
                log.warning(
                    "skipping %s provider %r entry %r: expected (Flags, tiers), got %s",
                    reg.group,
                    reg.name,
                    name,
                    type(value).__name__,
                )
                continue
            profile_flags, profile_tiers = value
            if not (
                isinstance(name, str)
                and isinstance(profile_flags, list)
                and all(
                    isinstance(axis, FlagSet | Checkbox)
                    and isinstance(axis.id, str)
                    and bool(axis.id)
                    and (
                        isinstance(axis.flag, str)
                        if isinstance(axis, Checkbox)
                        else isinstance(axis.flags, tuple)
                        and all(isinstance(flag, str) for flag in axis.flags)
                    )
                    for axis in profile_flags
                )
                and isinstance(profile_tiers, dict)
                and all(
                    isinstance(tier, str)
                    and (
                        axes is None
                        or (isinstance(axes, list) and all(isinstance(axis, str) for axis in axes))
                    )
                    for tier, axes in profile_tiers.items()
                )
            ):
                log.warning(
                    "skipping %s provider %r entry %r: expected (Flags, tiers)",
                    reg.group,
                    reg.name,
                    name,
                )
                continue
            axis_ids = {axis.id for axis in profile_flags}
            if len(axis_ids) != len(profile_flags):
                log.warning(
                    "skipping %s provider %r entry %r: duplicate flag axis ids",
                    reg.group,
                    reg.name,
                    name,
                )
                continue
            if any(
                axis not in axis_ids
                for axes in profile_tiers.values()
                if axes is not None
                for axis in axes
            ):
                log.warning(
                    "skipping %s provider %r entry %r: tier references an unknown flag axis",
                    reg.group,
                    reg.name,
                    name,
                )
                continue
            flags[name] = list(profile_flags)
            tiers[name] = copy.deepcopy(profile_tiers)
    return flags, tiers


_FLAGS_MAP, _TIERS_MAP = _merged_flag_sets()

#: Held across the resolve-and-publish of the sweep tables.  A GA or sweep
#: pool reads them from its worker threads while ``refresh_flag_sets`` can
#: rebind them from a long-lived process (``rebrew.registry.refresh_all``, the
#: dashboard serving a plugin install).  A tuple assignment stores the two
#: globals one after another, so without this a reader could take the new flag
#: set against the previous tiers and sweep axes the flags do not define.
_FLAG_SETS_LOCK = threading.Lock()


def _flag_set_snapshot() -> tuple[dict[str, Flags], dict[str, dict[str, list[str] | None]]]:
    """Return the published ``(flags, tiers)`` tables from one refresh.

    Every reader goes through this: the lock is what makes the two globals one
    generation, so callers must not read them separately.
    """
    with _FLAG_SETS_LOCK:
        return _FLAGS_MAP, _TIERS_MAP


def refresh_flag_sets() -> tuple[dict[str, Flags], dict[str, dict[str, list[str] | None]]]:
    """Re-run discovery and refresh the ``_FLAGS_MAP``/``_TIERS_MAP`` snapshots.

    Long-lived processes can pick up sweep-flag plugins installed after
    startup without a restart."""
    global _FLAGS_MAP, _TIERS_MAP

    flags, tiers = _merged_flag_sets()
    with _FLAG_SETS_LOCK:
        _FLAGS_MAP, _TIERS_MAP = flags, tiers
    return ({name: list(axes) for name, axes in flags.items()}, copy.deepcopy(tiers))


def _ensure_wine_env(env: dict[str, str] | None, cmd: list[str]) -> dict[str, str]:
    """Return an env dict with WINEDEBUG=-all when running under Wine/wibo.

    If *env* is already provided, returns it unchanged (but ensures
    WINEDEBUG is set when the command is a Wine/wibo invocation, since
    callers may supply an env that does not yet carry it).
    Otherwise copies ``os.environ`` and suppresses Wine diagnostic noise
    when the first command token is ``wine`` or ``wibo``. ``zine`` is not
    listed here: its host-compile path does not go through this helper.
    """
    from rebrew.config.env import pe_runner_name

    if env is not None:
        cmd_head = pe_runner_name(cmd[0]) if cmd else ""
        if cmd_head in {"wine", "wibo"} and "WINEDEBUG" not in env:
            env = {**env, "WINEDEBUG": "-all"}
        return env
    env = {**os.environ}
    cmd_head = pe_runner_name(cmd[0]) if cmd else ""
    if cmd_head in {"wine", "wibo"}:
        env["WINEDEBUG"] = "-all"
    return env


#: Wine reads its prefix, DLL path and (non-headless) display from these;
#: ``maybe_headless_wine`` reads REBREW_WINE_HEADLESS from the compile env.
_WINE_ENV = ("WINEPREFIX", "WINEDEBUG", "WINEPATH", "DISPLAY", "XAUTHORITY", "REBREW_WINE_HEADLESS")


def _keyed_compile_env(env: dict[str, str] | None, workdir: Path | None = None) -> dict[str, str]:
    """The environment a cached raw compile may run with.

    A caller *env* (``msvc_env_from_config``) keeps INCLUDE and LIB, which it
    sets from ``[compiler]``; ambient values of those, CPATH, CL or _CL_ would
    change the object without reaching the cache key.  *workdir* (the temp
    staging dir the compiler runs in) is prefix-mapped out via
    ``BUILD_PATH_PREFIX_MAP`` so ``-g``/absolute-include ``__FILE__`` bytes
    stay portable across checkouts; the map is not in the cache key
    (staged source name is already relative).
    """
    from rebrew.compiler.toolchain import native_compiler_env

    if env is None:
        return native_compiler_env(os.environ, _WINE_ENV, workdir=workdir)
    return native_compiler_env(env, (*_WINE_ENV, "INCLUDE", "LIB"), workdir=workdir)


#: Profiles whose compiler runs ONLY through its docker image.  Derived from
#: the toolchain registry (all specs with an image); the raw subprocess path
#: is reserved for a registered toolchain with no image (a plugin/overlay
#: native compiler).  ``None`` means "not resolved yet": see
#: :func:`docker_backed_profiles`.
_DOCKER_BACKED_PROFILES: frozenset[str] | None = None

#: Held across the resolve-and-publish of :data:`_DOCKER_BACKED_PROFILES`.  The
#: GA pool calls :func:`docker_backed_profiles` per candidate compile, and
#: :func:`refresh_docker_backed_profiles` can drop the memo while those workers
#: run, so the read, the registry walk, and the store have to be one section.
_DOCKER_BACKED_PROFILES_LOCK = threading.Lock()


def docker_backed_profiles() -> frozenset[str]:
    """The image-backed toolchain profiles, resolved from the registry.

    A failed probe is never cached: the initial resolution runs while
    ``rebrew.compiler.toolchain`` may still be initializing, and pinning the empty set
    from a transient failure would route every shipped ``msvc-*`` profile to a
    host ``cl.exe`` subprocess for the rest of the process.  Only a successful
    resolution is memoized, and :func:`refresh_docker_backed_profiles` drops
    the memo when the toolchain registry is rebuilt.
    """
    global _DOCKER_BACKED_PROFILES
    cached = _DOCKER_BACKED_PROFILES
    if cached is not None:
        return cached
    with _DOCKER_BACKED_PROFILES_LOCK:
        cached = _DOCKER_BACKED_PROFILES
        if cached is not None:
            return cached
        from rebrew.compiler.toolchain import TOOLCHAINS

        cached = frozenset(n for n, s in TOOLCHAINS.items() if s.image is not None)
        _DOCKER_BACKED_PROFILES = cached
    return cached


def refresh_docker_backed_profiles() -> frozenset[str]:
    """Re-derive the set after the toolchain registry is refreshed.

    Paired with :func:`rebrew.compiler.toolchain.refresh_toolchain_registry` in
    :func:`rebrew.registry.refresh_all`, so a toolchain plugin installed into a
    long-lived process routes through its image instead of the host path.
    """
    global _DOCKER_BACKED_PROFILES
    with _DOCKER_BACKED_PROFILES_LOCK:
        _DOCKER_BACKED_PROFILES = None
    return docker_backed_profiles()


try:
    _DOCKER_BACKED_PROFILES = docker_backed_profiles()
except Exception as exc:  # import cycle or a plugin that raises: resolve on first use
    logging.getLogger(__name__).debug("docker profile probe deferred to first use: %s", exc)


def _compiler_cmd_parts(cl_cmd: str, env: dict[str, str] | None) -> list[str]:
    from rebrew.compiler.toolchain import select_host_pe_runner

    # REBREW_COMPILER_RUNNER is an internal handoff from
    # ``msvc_env_from_config`` (written from ``[compiler] runner``), never an
    # operator knob: honoring an ambient value here would let a shell export
    # run a different program than the project configures on every path that
    # forwards ``os.environ`` — e.g. build_candidate with env=None falls back
    # to it in ``_ensure_wine_env`` — bypassing the pop in msvc_env.
    # ``resolve_cl_command`` already embeds cfg's runner as argv[0], so ignore
    # the env copy entirely: a copied dict cannot prove provenance, and a
    # caller that built env by hand must put the runner in cl_cmd instead.
    # ``env`` stays in the signature for its callers; it no longer decides argv.
    _ = env
    parts = safe_shlex_split(cl_cmd)
    if parts:
        parts[0] = select_host_pe_runner(parts[0])
    return parts


def _resolve_executable(part: str) -> Path | None:
    """The file a compiler command part names (a path, or a name on PATH), else None.

    A wine-run ``cl.exe`` has no exec bit, so an existing file counts
    before the ``PATH`` lookup.
    """
    if Path(part).is_file():
        return Path(part)
    found = shutil.which(part)
    return Path(found) if found else None


def _flags_to_axes(flags: Flags, tier_ids: list[str] | None = None) -> list[list[str]]:
    """Convert FlagSet/Checkbox list to list of axes (each axis = list of options).

    FlagSet  → [flag1, flag2, ..., ""]  (mutually exclusive + none)
    Checkbox → [flag, ""]              (on or off)
    """
    axes = []
    for item in flags:
        if tier_ids is not None and item.id not in tier_ids:
            continue
        if isinstance(item, FlagSet):
            axes.append(list(item.flags) + [""])
        elif isinstance(item, Checkbox):
            axes.append([item.flag, ""])
    return axes


def _run_compiler(
    cmd: list[str], workdir: Path, env: dict[str, str] | None, timeout: int, stage: str
) -> subprocess.CompletedProcess[bytes] | BuildResult:
    """Run *cmd* in *workdir*; a BuildResult carries the failure to return."""
    try:
        return run_process_group(cmd, capture_output=True, cwd=workdir, env=env, timeout=timeout)
    except subprocess.TimeoutExpired:
        return BuildResult(ok=False, error_msg=f"{stage} timed out after {timeout}s")
    except FileNotFoundError as e:
        return BuildResult(ok=False, error_msg=f"Compiler not found: {e}")
    except OSError as e:
        return BuildResult(ok=False, error_msg=f"Failed to run compiler: {e}")


def _obj_result(obj_path: Path | str, symbol: str) -> BuildResult:
    """BuildResult carrying *symbol*'s bytes from the .obj at *obj_path*."""
    code, relocs, typed = parse_obj_symbol_and_relocs(obj_path, symbol)
    if code is None:
        return BuildResult(ok=False, error_msg=f"Symbol {symbol} not found in .obj")
    return BuildResult(ok=True, obj_bytes=code, reloc_offsets=relocs, typed_relocs=typed)


def _get_pe_symbol_size(exe_path: Path, symbol: str) -> int | None:
    """Get function size from PE symbol table via LIEF.

    Looks up the symbol in the PE's COFF symbol table and returns the
    distance to the next symbol in the same section. Returns None if
    the symbol cannot be found, the section is unresolvable, or LIEF
    is not available.
    """
    try:
        import lief

        pe = lief.PE.parse(str(exe_path))
        if pe is None:
            return None

        target_sym = None
        for sym in pe.symbols:
            if sym.name == symbol:
                target_sym = sym
                break

        if target_sym is None:
            return None

        section_idx = getattr(target_sym, "section_idx", None)
        sym_value = target_sym.value
        if section_idx is None:
            return None
        next_offset = None
        for sym in pe.symbols:
            if (
                getattr(sym, "section_idx", None) == section_idx
                and sym.value > sym_value
                and (next_offset is None or sym.value < next_offset)
            ):
                next_offset = sym.value

        if next_offset is not None:
            size = next_offset - sym_value
            if 0 < size <= 10000:
                return int(size)

        return None
    except ImportError, OSError, AttributeError, ValueError:
        return None


def generate_flag_combinations(tier: str = "targeted", profile: str = "msvc-6.0") -> list[str]:
    """Generate flag combinations for the given compiler profile.

    Args:
        tier: Sweep effort level — "quick", "targeted", "normal", "thorough", or "full".
              Controls how many flag axes are included.
        profile: Compiler profile name — a registry toolchain (e.g. "msvc-6.0",
            "gcc-14.2.0") or a sweep-plugin profile.

    """
    # Packaged/plugin flag sets first; a profile without one takes axes that
    # match its registry ``flags_style`` (a posix compiler must not be handed
    # MSVC's /Gd axes), and its sweep tiers come from the same style.  Both
    # tables come from one snapshot: a refresh landing between the two reads
    # would pair this profile's flags with another generation's tiers.
    flags_map, tiers_map = _flag_set_snapshot()
    flags = flags_map.get(profile)
    if flags is None:
        flags, default_tiers = _default_flag_set(profile)
    else:
        default_tiers = MSVC_SWEEP_TIERS
    tiers = tiers_map.get(profile, default_tiers)
    if tier not in tiers:
        raise ValueError(f"Unknown sweep tier {tier!r}, valid: {list(tiers)}")
    tier_ids = tiers[tier]  # None = all axes
    axes = _flags_to_axes(flags, tier_ids)

    # Sample large products deterministically without materializing them.
    total = math.prod(len(a) for a in axes)
    if total > _MAX_SWEEP_COMBOS:
        # Integer ceil: ``total / MAX`` in float raises OverflowError once
        # the product passes float range, and rounds the stride at scale.
        step = max(1, -(-total // _MAX_SWEEP_COMBOS))
        # A stride coprime to every axis length avoids sampling a single
        # parity of a toggle such as /Op.
        axis_lcm = 1
        for _axis in axes:
            axis_lcm = axis_lcm * len(_axis) // math.gcd(axis_lcm, len(_axis))
        while math.gcd(step, axis_lcm) != 1:
            step += 1
        combos = set()
        for combo in itertools.islice(itertools.product(*axes), None, None, step):
            flags_str = " ".join(f for f in combo if f)
            combos.add(flags_str)
        warnings.warn(
            f"Flag sweep tier '{tier}' produces {total:,} combinations; "
            f"sampling every {step}th combination down to {len(combos):,} "
            f"(memory bound {_MAX_SWEEP_COMBOS:,}). Consider 'quick' or "
            f"'targeted' tier for exhaustive sweeps.",
            stacklevel=2,
        )
    else:
        combos = set()
        for combo in itertools.product(*axes):
            flags_str = " ".join(f for f in combo if f)
            combos.add(flags_str)

    return sorted(combos)


def build_candidate_obj_only(
    source_code: str,
    cl_cmd: str,
    inc_dir: str,
    cflags: str,
    symbol: str,
    env: dict[str, str] | None = None,
    source_ext: str = ".c",
    cache: CacheBackend | None = None,
    timeout: int = 60,
    extra_include_dirs: list[str] | None = None,
    posix_style: bool = False,
    profile: str = "",
    cfg: Any = None,
) -> BuildResult:
    """Compile source to .obj and extract symbol bytes (no linking).

    On the raw subprocess path, *cache* stores the raw ``.obj`` bytes under
    :func:`rebrew.compiler.cache.compile_cache_key`'s inputs (source,
    filename, flags, include dirs, toolchain identity, extension, source
    directory and build epoch); a hit runs only the LIEF symbol extraction.
    An image-backed candidate compiles from a fresh temp dir that the key
    hashes, so it never reads or writes *cache*.

    Every image-backed profile (all shipped toolchains, including mingw/
    gcc/clang) routes through the shared ``compile_to_obj`` runner
    (docker image — there is no host wine/dosbox fallback) instead of the
    raw subprocess path.  The raw subprocess path below serves only a
    registered toolchain with no ``image`` (a plugin/overlay native
    compiler).
    """
    if profile in docker_backed_profiles():
        if cfg is None:
            from types import SimpleNamespace

            cfg = SimpleNamespace(
                root=Path.cwd(),
                compiler_profile=profile,
                compiler_command=cl_cmd,
                compiler_includes=inc_dir,
                base_cflags="",
                compile_timeout=timeout,
                # build_name_to_va / scan_globals read these — without them
                # DIR32 reloc validation degrades to a silent no-op warning.
                reversed_dir=Path.cwd(),
                metadata_dir=Path.cwd(),
            )
        from rebrew.compiler.compile import compile_to_obj

        # The docker workdir must live on a real, container-visible disk:
        # under sandboxed homes the system temp dir is invisible to docker
        # and the bind mount silently loses the source (the image wrapper
        # then reports "no readable source file").  writable_temp_dir
        # prefers the workspace .cache for exactly this reason.
        from rebrew.compiler.temp_dirs import writable_temp_dir

        base = writable_temp_dir("matcher_")
        try:
            # Write the source into a *sibling* dir of the compile workdir:
            # compile_to_obj copies source_path -> workdir, which fails when
            # they are already the same path.
            src_dir = base / "src"
            src_dir.mkdir()
            src_path = src_dir / f"cand{source_ext}"
            src_path.write_text(source_code, encoding="utf-8", errors="surrogateescape", newline="")
            workdir = base / "work"
            workdir.mkdir()
            candidate_includes = list(extra_include_dirs or [])
            shared = getattr(cfg, "shared_dir", None)
            if shared is not None and Path(shared).is_dir():
                candidate_includes.append(str(Path(shared).resolve()))
            obj_file, err = compile_to_obj(
                cfg,
                src_path,
                safe_shlex_split(cflags),
                workdir,
                # The key hashes this run's temp source dir, so a stored
                # entry could never be read back; it would only evict others.
                use_cache=False,
                obj_name="cand.obj",
                # The source is compiled from a temp copy; the original
                # source's parent dir must reach the container for relative
                # #include resolution (rebrew diff / flag sweep).
                extra_include_dirs=candidate_includes,
                # A `rebrew match toolchains` run swaps the compiler per
                # iteration — the profile must drive the image, not the project
                # default.
                toolchain=profile,
            )
            if obj_file is None:
                return BuildResult(ok=False, error_msg=f"Compile failed: {err}")
            return _obj_result(obj_file, symbol)
        finally:
            from rebrew.compiler.temp_dirs import remove_temp_dir

            with contextlib.suppress(OSError):
                remove_temp_dir(base)

    src_name = f"cand{source_ext}"
    all_flags = safe_shlex_split(cflags)
    # Per-target version defines (targets.<name>.defines) — the raw
    # subprocess path must compile with the same flags compile_to_obj
    # applies, or GA/diff results diverge from verify for shared
    # multi-version sources.  (Docker-backed profiles get them inside
    # compile_to_obj; this path serves image-less plugin/overlay natives.)
    for define in getattr(cfg, "defines", None) or []:
        all_flags.append(f"{'-D' if posix_style else '/D'}{define}")
    # Shared sources: a candidate compiled from a shared file includes
    # sibling shared headers by bare name.  The raw path compiles from a
    # temp copy, so add the shared root (same rule compile_to_obj applies
    # via effective_compile_flags) — else GA/diff diverge from verify.
    shared = getattr(cfg, "shared_dir", None) if cfg is not None else None
    if shared is not None and Path(shared).is_dir():
        all_flags.append(f"{'-I' if posix_style else '/I'}{Path(shared).resolve()}")
    extra_inc = extra_include_dirs or []

    # Resolve relative /I paths in the flags (base_cflags often carry e.g.
    # /Ireferences/zlib-1.1.3). The raw subprocess path compiles from a temp
    # workdir, so a relative include path would resolve against the wrong
    # directory and fail on functions that #include those headers. Mirror the
    # resolution compile_to_obj performs for toolchain-backed profiles.
    src_parent = Path(extra_inc[0]) if extra_inc else Path.cwd()
    if any(f.startswith(("/I", "-I")) for f in all_flags):
        from rebrew.compiler.compile import resolve_include_flags

        # extra_inc carries the source's parent dir for relative #include resolution;
        # fall back to cwd when no extra inc dirs were supplied.
        cfg_root = getattr(cfg, "root", Path.cwd()) if cfg is not None else Path.cwd()
        all_flags = resolve_include_flags(all_flags, src_parent, cfg_root)

    cache_key: str | None = None
    cflags_key = all_flags + ["/c"]
    include_dirs: list[str] = []

    # The compile command is built from this env.  Later wine/headless
    # adjustments must not change which binaries the cache identity hashes.
    key_env = env

    def _host_toolchain_id() -> str | None:
        from rebrew.compiler.compile import native_binary_id

        parts: list[str] = []
        for part in _compiler_cmd_parts(cl_cmd, key_env):
            ident = native_binary_id(part, _resolve_executable(part))
            if ident is None:
                return None
            parts.append(ident)
        return " ".join(parts)

    if cache is not None:
        from rebrew.compiler.compile import extract_include_dirs

        # Key each command part on its executable's content (as compile_to_obj
        # does for native specs): a compiler upgraded in place must never be
        # served objects built by the old binary.  A part that cannot be
        # hashed is not an identity, so the cache is skipped.
        toolchain_id = _host_toolchain_id()
        include_dirs = [inc_dir, *extra_inc, *extract_include_dirs(all_flags)]
        if toolchain_id is not None:
            cache_key = compile_cache_key(
                source_content=source_code,
                source_filename=src_name,
                cflags=cflags_key,
                # The /I dirs carried by the flags join the search set so their
                # headers participate in the per-source dependency fingerprints.
                include_dirs=include_dirs,
                toolchain_id=toolchain_id,
                source_ext=source_ext,
                source_dir=str(src_parent),
            )
            cached_obj = cache.get(cache_key)
            if cached_obj is not None:
                with tempfile.TemporaryDirectory(prefix="matcher_hit_") as _td:
                    obj_path = Path(_td) / "cand.obj"
                    obj_path.write_bytes(cached_obj)
                    return _obj_result(obj_path, symbol)

    with tempfile.TemporaryDirectory(prefix="matcher_") as _td:
        workdir = Path(_td)
        obj_name = "cand.obj"
        (workdir / src_name).write_text(
            source_code, encoding="utf-8", errors="surrogateescape", newline=""
        )

        cmd = (
            _compiler_cmd_parts(cl_cmd, env)
            + all_flags
            + (
                ["-c"]
                + ([f"-I{inc_dir}"] if inc_dir else [])
                + [f"-I{d}" for d in extra_inc]
                + ["-o", obj_name, src_name]
                if posix_style
                else ["/c"]
                + ([f"/I{inc_dir}"] if inc_dir else [])
                + [f"/I{d}" for d in extra_inc]
                + [f"/Fo{obj_name}", src_name]
            )
        )
        env = _ensure_wine_env(_keyed_compile_env(env, workdir), cmd)
        cmd, env = _maybe_headless_wine(cmd, env)

        r = _run_compiler(cmd, workdir, env, timeout, "Compile")
        if isinstance(r, BuildResult):
            return r

        obj_path = workdir / obj_name

        if r.returncode != 0 or not obj_path.exists():
            err_output = _filter_wine_stderr(
                (r.stdout + b"\n" + r.stderr).decode("utf-8", errors="replace")
            )
            detailed_err = f"Command: {' '.join(cmd)}\nReturn code: {r.returncode}\nObj Exists: {obj_path.exists()}\nOutput: {err_output}"
            return BuildResult(ok=False, error_msg=detailed_err)

        if cache is not None and cache_key is not None:
            from rebrew.compiler.compile import publish_obj_cache

            fresh_id = _host_toolchain_id()
            if fresh_id is not None:
                with contextlib.suppress(OSError):
                    publish_obj_cache(
                        cache,
                        cache_key,
                        obj_path.read_bytes(),
                        fresh_key=compile_cache_key(
                            source_content=source_code,
                            source_filename=src_name,
                            cflags=cflags_key,
                            include_dirs=include_dirs,
                            toolchain_id=fresh_id,
                            source_ext=source_ext,
                            source_dir=str(src_parent),
                        ),
                    )

        return _obj_result(obj_path, symbol)


def build_candidate(
    source_code: str,
    cl_cmd: str,
    inc_dir: str,
    lib_dir: str,
    cflags: str,
    ldflags: str,
    symbol: str,
    extra_sources: list[str] | None = None,
    link_cmd: str | None = None,
    env: dict[str, str] | None = None,
    source_ext: str = ".c",
    timeout: int = 120,
) -> BuildResult:
    """Compile and link source to .exe, then extract symbol bytes.

    *link_cmd* (when provided) overrides the MSVC linker invocation — e.g.
    ``"link /SUBSYSTEM:WINDOWS"`` — replacing the default ``/link`` switch;
    the base *ldflags* and ``/LIBPATH``/``/OUT``/``/MAP`` still follow.
    """
    with tempfile.TemporaryDirectory(prefix="matcher_") as _td:
        workdir = Path(_td)
        src_name = f"cand{source_ext}"
        exe_name = "cand.exe"
        map_name = "cand.map"
        (workdir / src_name).write_text(
            source_code, encoding="utf-8", errors="surrogateescape", newline=""
        )

        cmd = (
            _compiler_cmd_parts(cl_cmd, env) + safe_shlex_split(cflags) + [f"/I{inc_dir}", src_name]
        )
        if extra_sources:
            for es in extra_sources:
                shutil.copy2(es, workdir)
                cmd.append(Path(es).name)

        link_head = safe_shlex_split(link_cmd) if link_cmd else ["/link"]
        cmd += (
            link_head
            + safe_shlex_split(ldflags)
            + [f"/LIBPATH:{lib_dir}", f"/OUT:{exe_name}", f"/MAP:{map_name}"]
        )

        env = _ensure_wine_env(env, cmd)
        cmd, env = _maybe_headless_wine(cmd, env)
        r = _run_compiler(cmd, workdir, env, timeout, "Compile+link")
        if isinstance(r, BuildResult):
            return r

        exe_path = workdir / exe_name
        map_path = workdir / map_name

        if r.returncode != 0 or not exe_path.exists() or not map_path.exists():
            err_output = _filter_wine_stderr(
                (r.stdout + b"\n" + r.stderr).decode("utf-8", errors="replace")
            )[:400]
            return BuildResult(ok=False, error_msg=err_output)

        # The MAP is written by the linker in its own codepage.  Decoding it
        # as UTF-8 with ``errors="replace"`` puts U+FFFD where an accented
        # symbol's byte was, so the lookup below can never match and the build
        # reports "Symbol not found in MAP" for a symbol that is right there.
        map_text = read_source_text(map_path)[0]

        # MSVC MAP format: "  SSSS:OOOOOOOO  _symbol  VVVVVVVV  f  obj"
        m = _map_symbol_re(symbol).search(map_text)
        if not m:
            return BuildResult(ok=False, error_msg=f"Symbol {symbol} not found in MAP")

        va = int(m.group(1), 16)

        size = _get_pe_symbol_size(exe_path, symbol)
        if size is None:
            size = _DEFAULT_SYMBOL_SIZE
            for m_next in _MAP_SYM_RE.finditer(map_text, m.end()):
                next_va = int(m_next.group(1), 16)
                estimated = next_va - va
                if 0 < estimated <= 10000:
                    size = estimated
                    break

        code = extract_function_from_binary(exe_path, va, size)
        if code is None:
            return BuildResult(ok=False, error_msg="Failed to extract from PE")

        return BuildResult(ok=True, obj_bytes=code)


def flag_sweep(
    source_code: str,
    target_bytes: bytes,
    cl_cmd: str,
    inc_dir: str,
    base_cflags: str,
    symbol: str,
    n_jobs: int = 4,
    tier: str = "targeted",
    env: dict[str, str] | None = None,
    source_ext: str = ".c",
    cache: CacheBackend | None = None,
    timeout: int = 60,
    extra_include_dirs: list[str] | None = None,
    posix_style: bool = False,
    profile: str = "",
    cfg: Any = None,
    deadline: float | None = None,
    *,
    clock: Callable[[], float] | None = None,
    section_va: int | None = None,
) -> list[tuple[float, str]]:
    """Sweep compiler flags to find the best match.

    Args:
        source_code: C source to compile.
        target_bytes: The target byte sequence to match against.
        cl_cmd: Path or command to the compiler.
        inc_dir: Base include directory.
        base_cflags: Minimum flags required.
        symbol: Symbol name to extract.
        n_jobs: Thread count.
        tier: Sweep effort level — "quick", "targeted", "normal", "thorough", or "full".
        env: MSVC environment.
        source_ext: Extension of the source file.
        cache: Optional ``CacheBackend``; only an image-less compiler's
            objects persist across runs (see :func:`build_candidate_obj_only`).
        timeout: Subprocess timeout in seconds.
        extra_include_dirs: Extra include roots (the source's own directory,
            so relative ``#include "..."`` resolves) passed to every compile.
        posix_style: Require a registered sweep flag set, as for POSIX profiles.
            Flag axes still come from the selected profile.
        profile: Compiler profile id ("msvc-6.0", "watcom-2.0-win32", "msvc-1.52", ...) —
            selects the flag set and (for toolchain-backed profiles) the
            compile runner.
        cfg: Optional project config for toolchain-backed compile routing and the
            catalog each candidate's relocations are checked against.
        deadline: *clock* value after which no further combination is
            started; ``None`` means no wall-clock bound.  Combinations
            already in flight still finish.
        clock: Time source the deadline is read from.  Injecting it lets a
            replayed run bound the sweep by virtual time instead of by
            however long the compiles happen to take.
        section_va: VA of the target function, so a candidate's PC-relative call is
            checked against its callee; ``None`` leaves such calls unchecked.

    """
    from concurrent.futures import FIRST_COMPLETED, wait

    from .scoring import precompute_target, score_candidate

    now = clock if clock is not None else time.monotonic

    if (
        posix_style or profile_flags_style(profile) == "posix"
    ) and profile not in _flag_set_snapshot()[1]:
        # The sweep needs a flag database for the profile.  A posix profile
        # WITHOUT one (a plugin toolchain that declared no flag sets) would
        # sweep the generic GCC fallback — likely invalid for the compiler, so
        # refuse loudly instead of silently wasting compiles.
        raise ValueError(
            f"flag sweep: profile {profile!r} uses posix-style flags but has no "
            "registered flag set (rebrew.flag_sets). Use rebrew match run for GA; "
            "rebrew match flags requires a registered flag set for this profile"
        )

    combos = generate_flag_combinations(tier=tier, profile=profile)
    log.info("Sweeping %d flag combinations (tier=%s)...", len(combos), tier)

    # The CLI -j flag bypasses config's positive_int validation, so `match
    # flags -j 0` reaches the pool verbatim and
    # ThreadPoolExecutor(max_workers=0) raises ValueError.  Clamp to a single
    # worker instead of aborting the sweep; 1 worker is the same serial result.
    n_jobs = max(1, n_jobs)

    # Pre-compute target normalization and mnemonics once for all workers.
    # Score in the target's architecture and mode, as the GA does, with its relocation width.
    sweep_cs_arch, sweep_cs_mode, sweep_ptr_size = _sweep_scoring_params(cfg)
    # With a project, each candidate's relocations are checked against the catalog the way
    # ``rebrew test`` checks them, so a candidate naming the wrong callee or global never
    # scores as exact (D-engines10-1206).  MIPS also scores only the validated slots.
    mips = cfg is not None and getattr(cfg, "arch", "") in {"mips32", "mips64"}
    bindings: dict[str, int] | None = None
    iat_region: frozenset[int] | None = None
    if cfg is not None:
        from rebrew.compare.coff_reloc import build_iat_region, build_name_to_va

        bindings = build_name_to_va(cfg)
        iat_region = build_iat_region(cfg)
        if mips:
            sweep_ptr_size = 4

    pre_norm_target, pre_target_mnems = precompute_target(
        target_bytes, cs_arch=sweep_cs_arch, cs_mode=sweep_cs_mode
    )

    # First compiler error(s) collected from workers — surfaced when the whole
    # sweep fails so a broken toolchain is visible, not a silent empty result.
    _compile_errors: list[str] = []
    _compile_errors_lock = threading.Lock()

    def _eval_flags(flags: str) -> tuple[float, str]:
        full_flags = f"{base_cflags} {flags}"
        res = build_candidate_obj_only(
            source_code,
            cl_cmd,
            inc_dir,
            full_flags,
            symbol,
            env=env,
            source_ext=source_ext,
            cache=cache,
            timeout=timeout,
            extra_include_dirs=extra_include_dirs,
            posix_style=posix_style,
            profile=profile,
            cfg=cfg,
        )
        if res.ok and res.obj_bytes:
            from rebrew.compare.coff_reloc import smart_reloc_compare

            offsets: dict[int, str] | list[int] | None = res.reloc_offsets
            binds = True
            if bindings is not None and mips:
                binds, _, _, offsets, _ = smart_reloc_compare(
                    res.obj_bytes, target_bytes, res.typed_relocs or [], name_to_va=bindings
                )
            reloc_widths = {
                rec.offset: rec.width
                for rec in (getattr(res, "typed_relocs", None) or [])
                if rec.width
            } or None
            score = score_candidate(
                target_bytes,
                res.obj_bytes,
                offsets,
                _pre_norm_target=pre_norm_target,
                _pre_target_mnems=pre_target_mnems,
                cs_arch=sweep_cs_arch,
                cs_mode=sweep_cs_mode,
                pointer_size=sweep_ptr_size,
                reloc_widths=reloc_widths,
            )
            if bindings is not None and not mips and score.total < EXACT_SCORE_THRESHOLD:
                # Only a would-be exact candidate needs the check; it must also be whole.
                binds = (
                    len(res.obj_bytes) == len(target_bytes)
                    and smart_reloc_compare(
                        res.obj_bytes,
                        target_bytes,
                        res.typed_relocs or res.reloc_offsets,
                        name_to_va=bindings,
                        section_va=section_va,
                        iat_region=iat_region,
                        check_known_bindings=bool(getattr(cfg, "check_known_bindings", False)),
                    )[0]
                )
            if not binds:
                return max(score.total, EXACT_SCORE_THRESHOLD), flags
            return score.total, flags
        if res.error_msg:
            with _compile_errors_lock:
                if len(_compile_errors) < 3:
                    _compile_errors.append(res.error_msg.strip()[:300])
        return float("inf"), flags

    with interruptible_pool(n_jobs) as executor:
        # Keep at most n_jobs combinations in flight to bound the queue.
        results = []
        worker_errors = 0
        # Submission order, not a set: with an injected clock the deadline
        # cut must name the same prefix of combos on every replay, and a
        # set's completion order would let thread timing choose the cut.
        pending: dict[Any, str] = {}
        combo_iter = iter(combos)
        for _ in range(min(n_jobs, len(combos))):
            flags = next(combo_iter)
            pending[executor.submit(_eval_flags, flags)] = flags
        while pending:
            done, _ = wait(pending, return_when=FIRST_COMPLETED)
            for fut in sorted(done, key=pending.__getitem__):
                del pending[fut]
                try:
                    score, flags = fut.result()
                except (OSError, subprocess.SubprocessError, ValueError, RuntimeError) as exc:
                    # Environmental failures (missing compiler, cache corruption,
                    # LIEF parse of a bad .obj).  Never silently swallowed: count
                    # them so a fully-failed sweep can't masquerade as "no match".
                    worker_errors += 1
                    if worker_errors <= 3:
                        log.warning("Flag sweep worker failed: %s", exc)
                except Exception:
                    # Unexpected exception (e.g. TypeError from scoring pipeline bug):
                    # log at WARNING so it surfaces in normal runs without crashing the sweep.
                    worker_errors += 1
                    log.warning("Unexpected error in flag_sweep worker", exc_info=True)
                else:
                    if score < float("inf"):
                        results.append((score, flags))
                # Stop submitting at the deadline and drain in-flight compiles.
                if deadline is not None and now() >= deadline:
                    combo_iter = iter(())
                with contextlib.suppress(StopIteration):
                    flags = next(combo_iter)
                    pending[executor.submit(_eval_flags, flags)] = flags

    # A sweep where EVERY combo failed is indistinguishable from "no flags
    # matched" without this: surface the first compiler error so a broken
    # toolchain / bad source is visible instead of a silent empty result.
    if not results and (_compile_errors or worker_errors):
        log.warning(
            "Flag sweep produced no matches (%d worker failure(s)); first compiler error(s):\n%s",
            worker_errors,
            "\n".join(_compile_errors) if _compile_errors else "(none — see warnings above)",
        )

    # Full-tuple sort: results arrive in thread-completion order, and flag
    # combos that compile to identical bytes tie on score, so a score-only
    # sort would let thread timing pick the winning flags.
    results.sort()
    return results
