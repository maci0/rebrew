"""compiler.py – the GA compilation backend.

Build candidates and sweep flags through the configured toolchain. Image-backed
profiles use the shared compile backend. Image-less toolchains use the host
subprocess path. ``generate_flag_combinations`` enumerates flags for a sweep.
"""

from __future__ import annotations

import functools
import logging
import re
import threading
from collections import OrderedDict
from dataclasses import dataclass
lazy import contextlib
lazy import copy
lazy import itertools
lazy import math
lazy import shutil
lazy import subprocess
lazy import tempfile
lazy import time
lazy import warnings
lazy from collections.abc import Callable, Generator
lazy from pathlib import Path
lazy from typing import Any, cast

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
lazy from rebrew.config import ProjectConfig as _ProjectConfig
lazy from rebrew.config import profile_flags_style
lazy from rebrew.flags import Checkbox, Flags, FlagSet
lazy from rebrew.utils import (
    counted,
    interruptible_pool,
    process_env_snapshot,
    read_source_text,
    resolved_path,
    run_process_group,
    safe_shlex_split,
    truncate_text,
    try_parse_int,
)

lazy from .core import EXACT_SCORE_THRESHOLD, BuildResult
lazy from .parsers import (
    extract_function_from_binary,
    parse_coff_bytes_symbol_and_relocs,
    parse_obj_symbol_and_relocs,
)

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
    parsed_ptr = try_parse_int(getattr(cfg, "pointer_size", 4))
    pointer_size = parsed_ptr if parsed_ptr is not None and parsed_ptr > 0 else 4
    return cs_arch, cs_mode, pointer_size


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


# Fallback function size in bytes when LIEF symbols and MAP heuristics both
# fail: a conservative bound covering most MSVC6 game functions without
# reading far past the boundary; excess is trimmed by
# ``rebrew.binary.sections.trim_trailing_padding``.
_DEFAULT_SYMBOL_SIZE = 1000

# Warn when flag sweep produces more than this many combinations
_MAX_SWEEP_COMBOS = 100_000
MAX_DEFINE_MATRIX_SIZE = 6


def parse_define_matrix(raw: str | list[str] | tuple[str, ...] | None) -> list[str]:
    """Parse and validate macro names for ``--define-matrix`` (max 6 unique defines).

    Accepts a comma-separated string or a sequence of macro names (with or
    without a leading ``-D``/``/D`` prefix) and preserves input order.
    """
    if not raw:
        return []
    parts = raw.split(",") if isinstance(raw, str) else list(raw)
    seen: set[str] = set()
    unique: list[str] = []
    for part in parts:
        token = str(part).strip()
        if not token:
            continue
        cleaned = token[2:] if token.startswith(("-D", "/D")) else token
        if not cleaned or any(ch.isspace() for ch in cleaned):
            raise ValueError(f"Invalid macro name in --define-matrix: {token!r}")
        if cleaned not in seen:
            seen.add(cleaned)
            unique.append(cleaned)
    if len(unique) > MAX_DEFINE_MATRIX_SIZE:
        raise ValueError(
            f"--define-matrix supports at most {MAX_DEFINE_MATRIX_SIZE} defines "
            f"({1 << MAX_DEFINE_MATRIX_SIZE} subsets), got {len(unique)}"
        )
    return unique


def expand_define_matrix(
    defines: str | list[str] | tuple[str, ...] | None, *, posix_style: bool = True
) -> list[str]:
    """Return all ``2^N`` ``-D`` (or ``/D``) subset flag strings for *defines*."""
    names = parse_define_matrix(defines)
    if not names:
        return [""]
    prefix = "-D" if posix_style else "/D"
    prefixed = [f"{prefix}{name}" for name in names]
    subsets: list[str] = []
    for r in range(len(prefixed) + 1):
        subsets.extend(" ".join(combo) for combo in itertools.combinations(prefixed, r))
    return subsets


# Pre-compiled regex for MAP file symbol parsing
_MAP_SYM_RE = re.compile(r"^\s*\d+:[0-9a-fA-F]+\s+\S+\s+([0-9a-fA-F]+)", re.MULTILINE)


@functools.lru_cache(maxsize=256)
def _map_symbol_re(symbol: str) -> re.Pattern[str]:
    """Return a compiled regex for looking up *symbol* in a MAP file."""
    return re.compile(
        r"^\s*\d+:[0-9a-fA-F]+\s+" + re.escape(symbol) + r"\s+([0-9a-fA-F]+)", re.MULTILINE
    )


# Map of profiles → synced Flags lists (the packaged base; entry-point
# providers in rebrew.flag_sets extend/override per profile: see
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
    "borland-5.0": BORLAND_FLAGS,
    "borland-5.5": BORLAND_FLAGS,
    "borland-5.6": BORLAND_FLAGS,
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
    "borland-5.0": BORLAND_SWEEP_TIERS,
    "borland-5.5": BORLAND_SWEEP_TIERS,
    "borland-5.6": BORLAND_SWEEP_TIERS,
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
#: provider may override a packaged profile's axes; that is the point of a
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
            reason: str | None = None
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
                reason = "expected (Flags, tiers)"
            else:
                axis_ids = {axis.id for axis in profile_flags}
                if len(axis_ids) != len(profile_flags):
                    reason = "duplicate flag axis ids"
                elif any(
                    axis not in axis_ids
                    for axes in profile_tiers.values()
                    if axes is not None
                    for axis in axes
                ):
                    reason = "tier references an unknown flag axis"
            if reason is not None:
                log.warning(
                    "skipping %s provider %r entry %r: %s", reg.group, reg.name, name, reason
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
    # Locked snapshot: ``{**os.environ}`` iterates the live mapping and can
    # tear a paired publish (HEAD's process_env_snapshot contract).
    env = process_env_snapshot()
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
    staging dir the compiler runs in) goes to ``BUILD_PATH_PREFIX_MAP``,
    which upstream gcc and clang do not read (see
    :func:`rebrew.compiler.toolchain.native_compiler_env`); the map is not
    in the cache key (staged source name is already relative).
    """
    from rebrew.compiler.toolchain import native_compiler_env

    if env is None:
        return native_compiler_env(process_env_snapshot(), _WINE_ENV, workdir=workdir)
    return native_compiler_env(env, (*_WINE_ENV, "INCLUDE", "LIB"), workdir=workdir)


#: Profiles whose compiler runs ONLY through its docker image.  Derived from
#: the toolchain registry (all specs with an image); the raw subprocess path
#: is reserved for a registered toolchain with no image (a plugin/overlay
#: native compiler).  ``None`` means "not resolved yet": see
#: :func:`docker_backed_profiles`.
_DOCKER_BACKED_PROFILES: frozenset[str] | None = None

#: Held across every read and the resolve-and-publish of
#: :data:`_DOCKER_BACKED_PROFILES`.  The GA pool calls
#: :func:`docker_backed_profiles` per candidate compile, and
#: :func:`refresh_docker_backed_profiles` rebinds the memo while those workers
#: run, so the load, the registry walk, and the store have to be one section:
#: an unlocked warm-path load has no acquire barrier after a refresh publish
#: and can keep routing image-backed profiles through the host ``cl.exe`` path.
_DOCKER_BACKED_PROFILES_LOCK = threading.Lock()


def docker_backed_profiles() -> frozenset[str]:
    """The image-backed toolchain profiles, resolved from the registry.

    A failed probe is never cached: the initial resolution runs while
    ``rebrew.compiler.toolchain`` may still be initializing, and pinning the empty set
    from a transient failure would route every shipped ``msvc-*`` profile to a
    host ``cl.exe`` subprocess for the rest of the process.  Only a successful
    resolution is memoized, and :func:`refresh_docker_backed_profiles` rebinds
    the memo when the toolchain registry is rebuilt.

    Every load takes :data:`_DOCKER_BACKED_PROFILES_LOCK` (same shape as
    :func:`numpy_module` / :func:`_flag_set_snapshot`): the unlocked
    ``if cached is not None: return cached`` fast path is intentionally
    absent so a post-refresh publish is visible to every worker, not only
    to the thread that held the lock during the store.
    """
    global _DOCKER_BACKED_PROFILES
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
    from rebrew.compiler.toolchain import TOOLCHAINS

    # Build then publish under the lock (same shape as ``refresh_flag_sets``):
    # clearing to ``None`` first opened a window where a concurrent
    # ``docker_backed_profiles`` reader rebuilt from a mid-refresh registry
    # view.  Readers always acquire the lock, so this store is the barrier
    # that makes the new set visible to every GA / sweep worker.
    cached = frozenset(n for n, s in TOOLCHAINS.items() if s.image is not None)
    with _DOCKER_BACKED_PROFILES_LOCK:
        _DOCKER_BACKED_PROFILES = cached
    return cached


try:
    _DOCKER_BACKED_PROFILES = docker_backed_profiles()
except Exception as exc:  # import cycle or a plugin that raises: resolve on first use
    logging.getLogger(__name__).debug("docker profile probe deferred to first use: %s", exc)


def _compiler_cmd_parts(cl_cmd: str) -> list[str]:
    from rebrew.compiler.toolchain import select_host_pe_runner

    # The runner comes from ``resolve_cl_command`` (argv[0] in *cl_cmd*);
    # ``REBREW_COMPILER_RUNNER`` in *env* is ambient and must never add one.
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


def _flag_combo_string(combo: tuple[str, ...] | list[str]) -> str:
    """Join non-empty axis choices the way a compiler command line expects."""
    return " ".join([flag for flag in combo if flag])


def _product_combo_at(axes: list[list[str]], index: int) -> list[str]:
    """Decode *index* into the ``itertools.product(*axes)`` tuple (rightmost fastest).

    Empty axis choices are dropped so the result matches
    ``" ".join(f for f in combo if f)`` over the product tuple.
    """
    remaining = index
    parts: list[str] = []
    for axis in reversed(axes):
        remaining, choice = divmod(remaining, len(axis))
        flag = axis[choice]
        if flag:
            parts.append(flag)
    parts.reverse()
    return parts


def _sample_flag_product_strings(axes: list[list[str]], step: int, total: int) -> set[str]:
    """Every *step*-th product combo via mixed-radix indexing (no odometer walk)."""
    rev_axes = tuple((axis, len(axis)) for axis in reversed(axes))
    combos: set[str] = set()
    add = combos.add
    for index in range(0, total, step):
        remaining = index
        parts: list[str] = []
        append = parts.append
        for axis, axis_len in rev_axes:
            remaining, choice = divmod(remaining, axis_len)
            flag = axis[choice]
            if flag:
                append(flag)
        parts.reverse()
        add(" ".join(parts))
    return combos


def _sample_flag_product_islice(axes: list[list[str]], step: int) -> set[str]:
    """Reference sample: ``islice(product(...), step)`` — same set, slower on large products.

    Kept so a caller (or the ``__debug__`` check below) can prove the mixed-radix
    path still selects the same combinations after a compiler or flag-table change.
    """
    return {
        _flag_combo_string(combo)
        for combo in itertools.islice(itertools.product(*axes), None, None, step)
    }


if __debug__:
    # Tiny axes only: proves the decode matches product order without paying for
    # a thorough/full tier walk on every import of this module.
    def _check_flag_product_sample_matches_islice() -> None:
        axes = [["a", "b", "c"], ["", "x"], ["1", "2", "3", "4"]]
        total = math.prod(len(axis) for axis in axes)
        for step in (1, 2, 3, 5, 7):
            fast = _sample_flag_product_strings(axes, step, total)
            slow = _sample_flag_product_islice(axes, step)
            if fast != slow:
                raise AssertionError(
                    f"flag product sample diverged from islice reference at step={step}: "
                    f"only_fast={sorted(fast - slow)[:5]!r} "
                    f"only_islice={sorted(slow - fast)[:5]!r}"
                )

    _check_flag_product_sample_matches_islice()


def _run_compiler(
    cmd: list[str], workdir: Path, env: dict[str, str] | None, timeout: int, stage: str
) -> subprocess.CompletedProcess[bytes] | BuildResult:
    """Run *cmd* in *workdir*; a BuildResult carries the failure to return."""
    try:
        return run_process_group(cmd, capture_output=True, cwd=workdir, env=env, timeout=timeout)
    except subprocess.TimeoutExpired:
        return BuildResult(ok=False, error_msg=f"{stage} timed out after {timeout} s")
    except FileNotFoundError as e:
        return BuildResult(ok=False, error_msg=f"Compiler not found: {e}")
    except OSError as e:
        return BuildResult(ok=False, error_msg=f"Failed to run compiler: {e}")


#: Content-addressed LRU memo of parsed native compile-cache hits keyed by
#: ``(sha256(obj_bytes), symbol)`` so repeated hits skip temp-dir disk writes
#: and LIEF re-parsing.
_NATIVE_OBJ_HIT_MEMO_MAX = 256
_NATIVE_OBJ_HIT_MEMO: OrderedDict[tuple[bytes, str], BuildResult] = OrderedDict()
_NATIVE_OBJ_HIT_LOCK = threading.Lock()


def _obj_result(
    obj_path: Path | str,
    symbol: str,
    *,
    cfg: Any = None,
    section_va: int | None = None,
    profile: str = "",
) -> BuildResult:
    """BuildResult carrying *symbol*'s bytes from the .obj at *obj_path*."""
    code, relocs, typed = parse_obj_symbol_and_relocs(obj_path, symbol)
    if code is None:
        return BuildResult(ok=False, error_msg=f"Symbol {symbol} not found in .obj")
    if (
        section_va is not None
        and getattr(cfg, "arch", "") == "xtensa"
        and any(rec.format == "elf-xtensa" for rec in typed)
    ):
        from rebrew.compare.coff_reloc import build_name_to_va
        from rebrew.compiler.toolchain import ToolchainError
        from rebrew.compiler.xtensa import link_xtensa_function

        try:
            code = link_xtensa_function(
                cfg, obj_path, symbol, section_va, build_name_to_va(cfg), profile
            )
        except (ToolchainError, ValueError, NotImplementedError) as exc:
            return BuildResult(ok=False, error_msg=f"Xtensa relocation: {exc}")
        relocs, typed = {}, []
    return BuildResult(ok=True, obj_bytes=code, reloc_offsets=relocs, typed_relocs=typed)


def _get_pe_symbol_size(exe_path: Path, symbol: str) -> int | None:
    """Get function size from PE symbol table via LIEF.

    Looks up the symbol in the PE's COFF symbol table and returns the
    distance to the next symbol in the same section. Returns None if
    the symbol cannot be found, the section is unresolvable, or LIEF
    is not available.
    """
    try:
        from rebrew.formats.binary_loader import lief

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


def generate_flag_combinations(
    tier: str = "targeted",
    profile: str = "msvc-6.0",
    *,
    _sample_via_islice: bool = False,
) -> list[str]:
    """Generate flag combinations for the given compiler profile.

    Args:
        tier: Sweep effort level — "quick", "targeted", "normal", "thorough", or "full".
              Controls how many flag axes are included.
        profile: Compiler profile name — a registry toolchain (e.g. "msvc-6.0",
            "gcc-14.2.0") or a sweep-plugin profile.
        _sample_via_islice: When True, sample large products with the
            ``islice(product, step)`` reference instead of mixed-radix
            indexing so a caller can prove the fast path keeps the same set.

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
        raise ValueError(f"Unknown sweep tier {tier!r}, valid: {', '.join(tiers)}")
    tier_ids = tiers[tier]  # None = all axes
    axes = _flags_to_axes(flags, tier_ids)

    # Sample large products deterministically without walking every tuple:
    # ``islice(product(...), step)`` still advances the odometer through the
    # discarded slots, so a 10M-combo full tier paid for all 10M yields before
    # keeping ~100k. Mixed-radix indexing jumps straight to every *step*-th.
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
        if _sample_via_islice:
            combos = _sample_flag_product_islice(axes, step)
        else:
            combos = _sample_flag_product_strings(axes, step, total)
        warnings.warn(
            f"Flag sweep tier '{tier}' produces {total:,} combinations; "
            f"sampling every {step}th combination down to {len(combos):,} "
            f"(memory bound {_MAX_SWEEP_COMBOS:,}). Consider 'quick' or "
            f"'targeted' tier for exhaustive sweeps.",
            stacklevel=2,
        )
    else:
        combos = {_flag_combo_string(combo) for combo in itertools.product(*axes)}

    return sorted(combos)


def count_flag_combinations(
    tier: str = "targeted",
    *,
    profile: str = "",
) -> int:
    """Return the exact ceiling count of :func:`generate_flag_combinations` without materializing strings."""
    flags_map, tiers_map = _flag_set_snapshot()
    flags = flags_map.get(profile)
    if flags is None:
        flags, default_tiers = _default_flag_set(profile)
    else:
        default_tiers = MSVC_SWEEP_TIERS
    tiers = tiers_map.get(profile, default_tiers)
    if tier not in tiers:
        raise ValueError(f"Unknown sweep tier {tier!r}, valid: {', '.join(tiers)}")
    axes = _flags_to_axes(flags, tiers[tier])
    total = math.prod(len(a) for a in axes)
    if total <= _MAX_SWEEP_COMBOS:
        return total
    step = max(1, -(-total // _MAX_SWEEP_COMBOS))
    axis_lcm = 1
    for _axis in axes:
        axis_lcm = axis_lcm * len(_axis) // math.gcd(axis_lcm, len(_axis))
    while math.gcd(step, axis_lcm) != 1:
        step += 1
    return ((total - 1) // step) + 1


# ---------------------------------------------------------------------------
# Search-only MSVC Precompiled Header (/Yc /Yu) session for GA runs
# ---------------------------------------------------------------------------

_PCH_HEADER_NAME = "_rebrew_ga_pch.h"
_PCH_FILE_NAME = "_rebrew_ga.pch"
_PCH_LITERAL_INCLUDE_RE = re.compile(
    r'^[ \t]*#[ \t]*include[ \t]+(?:"[^"\r\n]+"|<[^>\r\n]+>)[ \t]*(?://[^\r\n]*)?$'
)
_PCH_CONFLICT_FLAG_PREFIXES = ("/yc", "-yc", "/yu", "-yu", "/fp", "-fp", "/y-", "-y-")


def extract_msvc_pch_preamble(source_code: str) -> tuple[str, str] | None:
    """Return ``(preamble, remainder)`` when *source_code* starts with a pure ``#include`` preamble.

    Only blank lines, comments, and literal ``#include "..."`` / ``#include <...>``
    lines (no line continuations, no ``#define``/``#undef``/``#pragma``/``#if``)
    are admitted. Returns ``None`` when no literal ``#include`` precedes the
    first non-preamble line.
    """
    lines = source_code.splitlines(keepends=True)
    in_block_comment = False
    include_count = 0
    end_idx = 0

    for idx, line in enumerate(lines):
        stripped = line.rstrip("\r\n")
        if stripped.endswith("\\"):
            break
        s = stripped
        if in_block_comment:
            close = s.find("*/")
            if close < 0:
                end_idx = idx + 1
                continue
            in_block_comment = False
            s = s[close + 2 :].strip()
            if not s:
                end_idx = idx + 1
                continue
            break

        lead = s.lstrip(" \t")
        if not lead or lead.startswith("//"):
            end_idx = idx + 1
            continue
        if lead.startswith("/*"):
            close = lead.find("*/", 2)
            if close < 0:
                in_block_comment = True
                end_idx = idx + 1
                continue
            rest = lead[close + 2 :].strip()
            if not rest or rest.startswith("//"):
                end_idx = idx + 1
                continue
            break
        if _PCH_LITERAL_INCLUDE_RE.match(s):
            include_count += 1
            end_idx = idx + 1
            continue
        break

    if include_count == 0 or end_idx == 0:
        return None
    preamble = "".join(lines[:end_idx])
    remainder = "".join(lines[end_idx:])
    return preamble, remainder


def msvc_pch_eligible_cflags(cflags: str) -> bool:
    """True when *cflags* does not already specify conflicting MSVC PCH switches."""
    for token in safe_shlex_split(cflags):
        lower = token.lower()
        if lower.startswith(_PCH_CONFLICT_FLAG_PREFIXES):
            return False
    return True


@dataclass(slots=True)
class MsvcPchSession:
    """Search-only MSVC precompiled header (``/Yc`` + ``/Yu``) for one GA run."""

    preamble: str
    header_name: str
    pch_dir: Path
    pch_path: Path

    def rewrite_source(self, source_code: str) -> str | None:
        """Swap the static preamble for ``#include "_rebrew_ga_pch.h"``, or ``None``."""
        if not source_code.startswith(self.preamble):
            return None
        return f'#include "{self.header_name}"\n' + source_code[len(self.preamble) :]

    def yu_flags(self) -> list[str]:
        """Compiler flags that consume this precompiled header."""
        return [
            f"/I{self.pch_dir}",
            f"/Yu{self.header_name}",
            f"/Fp{self.pch_path}",
        ]

    def close(self) -> None:
        """Remove the temporary PCH directory."""
        from rebrew.compiler.temp_dirs import remove_temp_dir

        try:
            remove_temp_dir(self.pch_dir)
        except OSError as exc:
            log.warning(
                "could not remove GA PCH dir %s (leaving for stale sweep): %s", self.pch_dir, exc
            )


def create_msvc_pch_session(
    seed_source: str,
    cflags: str,
    *,
    extra_include_dirs: list[str] | None = None,
    profile: str = "",
    cfg: Any = None,
    timeout: int = 60,
    source_ext: str = ".c",
) -> MsvcPchSession | None:
    """Pre-build a search-only MSVC ``.pch`` for *seed_source*, or return ``None`` on fallback."""
    if cfg is None:
        return None
    from rebrew.compiler.compile import compile_to_obj, compiler_not_offered, recompile_url
    from rebrew.compiler.temp_dirs import remove_temp_dir, writable_temp_dir
    from rebrew.compiler.toolchain import TOOLCHAINS

    resolved_profile = profile or getattr(cfg, "compiler_profile", "")
    if not resolved_profile or resolved_profile not in docker_backed_profiles():
        return None
    if recompile_url(cfg) is not None:
        return None
    spec = TOOLCHAINS.get(resolved_profile)
    if (
        spec is None
        or spec.image is None
        or spec.family != "msvc"
        or spec.flags_style != "msvc"
        or spec.effective_arg_style != "msvc"
    ):
        return None
    if compiler_not_offered(cfg, resolved_profile) is not None:
        return None
    if not msvc_pch_eligible_cflags(cflags):
        return None
    extracted = extract_msvc_pch_preamble(seed_source)
    if extracted is None:
        return None
    preamble, _ = extracted

    # Prefer a temp dir under ``<cfg.root>/.rebrew/ga-pch`` so it rides inside the
    # already-present read-only project root mount (zero extra mounts, 100% warm
    # unshare session key reuse). Fall back to ``writable_temp_dir`` if unwritable.
    pch_dir: Path | None = None
    cfg_root = getattr(cfg, "root", None)
    if cfg_root is not None:
        try:
            pch_parent = Path(cfg_root) / ".rebrew" / "ga-pch"
            pch_parent.mkdir(parents=True, exist_ok=True)
            pch_dir = Path(tempfile.mkdtemp(prefix="matcher_pch_", dir=pch_parent))
        except OSError:
            pch_dir = None
    if pch_dir is None:
        try:
            pch_dir = writable_temp_dir("matcher_pch_")
        except OSError:
            return None

    pch_dir = resolved_path(pch_dir)
    pch_path = pch_dir / _PCH_FILE_NAME
    try:
        (pch_dir / _PCH_HEADER_NAME).write_text(
            preamble, encoding="utf-8", errors="surrogateescape", newline=""
        )
        pch_src = pch_dir / f"_rebrew_ga_pch{source_ext}"
        pch_src.write_text(
            f'#include "{_PCH_HEADER_NAME}"\n',
            encoding="utf-8",
            errors="surrogateescape",
            newline="",
        )
        candidate_includes = list(extra_include_dirs or [])
        shared = getattr(cfg, "shared_dir", None)
        if shared is not None:
            shared_path = Path(shared)
            if shared_path.is_dir():
                candidate_includes.append(str(resolved_path(shared_path)))
        yc_flags = [*safe_shlex_split(cflags), f"/Yc{_PCH_HEADER_NAME}", f"/Fp{_PCH_FILE_NAME}"]
        obj_file, err = compile_to_obj(
            cast("_ProjectConfig", cfg),
            pch_src,
            yc_flags,
            pch_dir,
            use_cache=False,
            obj_name="_rebrew_ga_pch.obj",
            extra_include_dirs=candidate_includes,
            toolchain=resolved_profile,
            timeout=timeout,
        )
        if obj_file is None or not pch_path.is_file():
            log.debug("GA MSVC PCH pre-build unavailable, falling back: %s", err)
            with contextlib.suppress(OSError):
                remove_temp_dir(pch_dir)
            return None
        return MsvcPchSession(
            preamble=preamble,
            header_name=_PCH_HEADER_NAME,
            pch_dir=pch_dir,
            pch_path=pch_path,
        )
    except Exception as exc:
        log.debug("GA MSVC PCH pre-build failed, falling back: %s", exc)
        with contextlib.suppress(OSError):
            remove_temp_dir(pch_dir)
        return None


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
    *,
    section_va: int | None = None,
    timeout_override: int | None = None,
    pch: MsvcPchSession | None = None,
) -> BuildResult:
    """Compile source to .obj and extract symbol bytes.

    A section VA enables native linking for Xtensa relocations before the
    temporary object is discarded.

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
    from rebrew.compiler.compile import compiler_not_offered, recompile_url
    from rebrew.compiler.toolchain import TOOLCHAINS, withdrawn_refusal

    profile = profile or getattr(cfg, "compiler_profile", "")
    spec = TOOLCHAINS.get(profile)
    remote = cfg is not None and recompile_url(cfg) is not None
    if profile in docker_backed_profiles() or remote:
        if cfg is None:
            from types import SimpleNamespace

            cfg = SimpleNamespace(
                root=Path.cwd(),
                compiler_profile=profile,
                compiler_command=cl_cmd,
                compiler_includes=inc_dir,
                base_cflags="",
                compile_timeout=timeout,
                # build_name_to_va / scan_globals read these: without them
                # DIR32 reloc validation degrades to a silent no-op warning.
                reversed_dir=Path.cwd(),
                metadata_dir=Path.cwd(),
            )
        from rebrew.compiler.compile import compile_to_obj

        # The docker workdir needs a container-visible disk: under sandboxed
        # homes the system temp dir is invisible to docker and the bind mount
        # silently loses the source (the wrapper reports "no readable source
        # file"). writable_temp_dir prefers the workspace .cache.
        from rebrew.compiler.temp_dirs import writable_temp_dir

        effective_source = source_code
        effective_flags = safe_shlex_split(cflags)
        use_pch = False
        if pch is not None and not remote:
            rewritten = pch.rewrite_source(source_code)
            if rewritten is not None:
                effective_source = rewritten
                effective_flags = [*effective_flags, *pch.yu_flags()]
                use_pch = True

        base = writable_temp_dir("matcher_")
        try:
            # Sibling of the workdir: compile_to_obj copies source_path ->
            # workdir, which fails on the same path.
            src_dir = base / "src"
            src_dir.mkdir()
            src_path = src_dir / f"cand{source_ext}"
            src_path.write_text(
                effective_source, encoding="utf-8", errors="surrogateescape", newline=""
            )
            workdir = base / "work"
            workdir.mkdir()
            candidate_includes = list(extra_include_dirs or [])
            shared = getattr(cfg, "shared_dir", None)
            if shared is not None:
                shared_path = Path(shared)
                if shared_path.is_dir():
                    candidate_includes.append(str(resolved_path(shared_path)))
            compile_kwargs: dict[str, Any] = {
                "obj_name": "cand.obj",
                # Compiled from a temp copy: the original's parent dir must
                # reach the container for relative #include (rebrew diff / flag sweep).
                "extra_include_dirs": candidate_includes,
                # `rebrew match toolchains` swaps the compiler per iteration:
                # the profile, not the project default, drives the image.
                "toolchain": profile,
                "timeout": timeout_override,
            }
            if use_pch and pch is not None:
                # Search-only PCH objects must never enter the shared CompileCache.
                compile_kwargs["use_cache"] = False
                compile_kwargs["extra_ro_mounts"] = [pch.pch_dir]
            elif cache is not None and extra_include_dirs:
                compile_kwargs["use_cache"] = True
                compile_kwargs["cache"] = cache
                compile_kwargs["cache_source_dir"] = Path(extra_include_dirs[0])
            else:
                # Without a real source directory, keying on this run's temp
                # source dir would never read back and would only evict others.
                compile_kwargs["use_cache"] = False
            obj_file, err = compile_to_obj(
                cast("_ProjectConfig", cfg),
                src_path,
                effective_flags,
                workdir,
                **compile_kwargs,
            )
            if obj_file is None:
                return BuildResult(ok=False, error_msg=f"Compile failed: {err}")
            return _obj_result(obj_file, symbol, cfg=cfg, section_va=section_va, profile=profile)
        finally:
            from rebrew.compiler.temp_dirs import remove_temp_dir

            try:
                remove_temp_dir(base)
            except OSError as exc:
                log.warning("could not remove temp dir %s (leaving for stale sweep): %s", base, exc)

    refusal = (
        compiler_not_offered(cfg, profile)
        if cfg is not None
        else withdrawn_refusal(spec)
        if spec is not None
        else None
    )
    if refusal is not None:
        return BuildResult(ok=False, error_msg=str(refusal))

    if not cl_cmd.strip() and spec is not None and spec.image is None and spec.runtime == "native":
        import shlex

        from rebrew.compiler.toolchain import vendored_binary

        hit = vendored_binary(spec, project_root=getattr(cfg, "root", None))
        if hit is not None:
            cl_cmd = shlex.quote(str(hit))

    src_name = f"cand{source_ext}"
    all_flags = safe_shlex_split(cflags)
    # The raw path adds per-target defines (targets.<name>.defines) as compile_to_obj applies
    # them, or GA/diff diverge from verify for shared multi-version sources.
    # (Docker-backed profiles get them in compile_to_obj; this path serves
    # image-less plugin/overlay natives.)
    for define in getattr(cfg, "defines", None) or []:
        all_flags.append(f"{'-D' if posix_style else '/D'}{define}")
    # Shared sources include sibling headers by bare name; the temp copy
    # needs the shared root (as effective_compile_flags adds it), else
    # GA/diff diverge from verify.
    shared = getattr(cfg, "shared_dir", None) if cfg is not None else None
    if shared is not None:
        shared_path = Path(shared)
        if shared_path.is_dir():
            all_flags.append(f"{'-I' if posix_style else '/I'}{resolved_path(shared_path)}")
    extra_inc = extra_include_dirs or []

    # Resolve relative /I flags (e.g. /Ireferences/zlib-1.1.3 from
    # base_cflags) as compile_to_obj does: from the temp workdir they would
    # resolve against the wrong directory and break #includes of those headers.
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

    def _host_toolchain_id() -> str | None:
        from rebrew.compiler.compile import native_binary_id

        parts: list[str] = []
        for part in _compiler_cmd_parts(cl_cmd):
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
        include_dirs = list(dict.fromkeys([inc_dir, *extra_inc, *extract_include_dirs(all_flags)]))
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
                flags_style="posix" if posix_style else "msvc",
                arg_style="posix" if posix_style else "msvc",
            )
            cached_obj = cache.get(cache_key)
            if cached_obj is not None:
                # Avoid temp-dir write + LIEF re-parse on repeated hits for the
                # same immutable .obj bytes (non-Xtensa). Always return a fresh
                # BuildResult because GA callers strip res.obj_bytes in place.
                is_xtensa = getattr(cfg, "arch", "") == "xtensa"
                obj_memo_key: tuple[bytes, str] | None = None
                if not is_xtensa:
                    import hashlib

                    obj_memo_key = (hashlib.sha256(cached_obj).digest(), symbol)
                    with _NATIVE_OBJ_HIT_LOCK:
                        hit = _NATIVE_OBJ_HIT_MEMO.get(obj_memo_key)
                        if hit is not None:
                            _NATIVE_OBJ_HIT_MEMO.move_to_end(obj_memo_key)
                    if hit is not None:
                        return BuildResult(
                            ok=hit.ok,
                            obj_bytes=hit.obj_bytes,
                            reloc_offsets=(
                                dict(hit.reloc_offsets) if hit.reloc_offsets is not None else None
                            ),
                            typed_relocs=(
                                list(hit.typed_relocs) if hit.typed_relocs is not None else None
                            ),
                            error_msg=hit.error_msg,
                        )
                coff_hit = (
                    None if is_xtensa else parse_coff_bytes_symbol_and_relocs(cached_obj, symbol)
                )
                if coff_hit is not None:
                    code, relocs, typed = coff_hit
                    parsed = (
                        BuildResult(
                            ok=True, obj_bytes=code, reloc_offsets=relocs, typed_relocs=typed
                        )
                        if code is not None
                        else BuildResult(ok=False, error_msg=f"Symbol {symbol} not found in .obj")
                    )
                else:
                    with tempfile.TemporaryDirectory(prefix="matcher_hit_") as _td:
                        obj_path = Path(_td) / "cand.obj"
                        obj_path.write_bytes(cached_obj)
                        parsed = _obj_result(
                            obj_path, symbol, cfg=cfg, section_va=section_va, profile=profile
                        )
                if obj_memo_key is not None and parsed.ok:
                    stored = BuildResult(
                        ok=parsed.ok,
                        obj_bytes=parsed.obj_bytes,
                        reloc_offsets=(
                            dict(parsed.reloc_offsets) if parsed.reloc_offsets is not None else None
                        ),
                        typed_relocs=(
                            list(parsed.typed_relocs) if parsed.typed_relocs is not None else None
                        ),
                        error_msg=parsed.error_msg,
                    )
                    with _NATIVE_OBJ_HIT_LOCK:
                        _NATIVE_OBJ_HIT_MEMO[obj_memo_key] = stored
                        _NATIVE_OBJ_HIT_MEMO.move_to_end(obj_memo_key)
                        while len(_NATIVE_OBJ_HIT_MEMO) > _NATIVE_OBJ_HIT_MEMO_MAX:
                            _NATIVE_OBJ_HIT_MEMO.popitem(last=False)
                return parsed

    with tempfile.TemporaryDirectory(prefix="matcher_") as _td:
        workdir = Path(_td)
        obj_name = "cand.obj"
        (workdir / src_name).write_text(
            source_code, encoding="utf-8", errors="surrogateescape", newline=""
        )

        cmd = (
            _compiler_cmd_parts(cl_cmd)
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
                            flags_style="posix" if posix_style else "msvc",
                            arg_style="posix" if posix_style else "msvc",
                        ),
                    )

        return _obj_result(obj_path, symbol, cfg=cfg, section_va=section_va, profile=profile)


def can_batch_candidates(*, profile: str = "", cfg: Any = None) -> bool:
    """True when *profile*/*cfg* supports multi-candidate ``compile_batch_objs``."""
    if cfg is None or getattr(cfg, "arch", "") == "xtensa":
        return False
    from rebrew.compiler.compile import compiler_not_offered, recompile_url
    from rebrew.compiler.toolchain import TOOLCHAINS

    resolved_profile = profile or getattr(cfg, "compiler_profile", "")
    if not resolved_profile or resolved_profile not in docker_backed_profiles():
        return False
    if recompile_url(cfg) is not None:
        return False
    spec = TOOLCHAINS.get(resolved_profile)
    if spec is None or spec.image is None or spec.effective_arg_style not in ("posix", "msvc"):
        return False
    return compiler_not_offered(cfg, resolved_profile) is None


def build_candidates_batch(
    sources: list[str],
    cl_cmd: str,
    inc_dir: str,
    cflags: str,
    symbol: str,
    *,
    env: dict[str, str] | None = None,
    source_ext: str = ".c",
    cache: CacheBackend | None = None,
    timeout: int = 60,
    extra_include_dirs: list[str] | None = None,
    posix_style: bool = False,
    profile: str = "",
    cfg: Any = None,
    section_va: int | None = None,
    timeout_override: int | None = None,
    chunk_size: int = 12,
    pch: MsvcPchSession | None = None,
) -> list[BuildResult]:
    """Compile multiple GA candidates sharing one toolchain/flags/includes in batches.

    Stages up to *chunk_size* candidates (``cand_0.c .. cand_{K-1}.c``) into a
    single workdir and compiles them with one :func:`compile_batch_objs` call
    (works under Docker, Podman, unshare, Wine, and wibo). Any candidate not
    produced by the batch falls back individually to
    :func:`build_candidate_obj_only`, preserving exact error messages and
    semantics.
    """
    if not sources:
        return []

    def _single(src: str) -> BuildResult:
        return build_candidate_obj_only(
            src,
            cl_cmd,
            inc_dir,
            cflags,
            symbol,
            env=env,
            source_ext=source_ext,
            cache=cache,
            timeout=timeout,
            extra_include_dirs=extra_include_dirs,
            posix_style=posix_style,
            profile=profile,
            cfg=cfg,
            section_va=section_va,
            timeout_override=timeout_override,
            pch=pch,
        )

    if len(sources) < 2 or not can_batch_candidates(profile=profile, cfg=cfg):
        return [_single(src) for src in sources]

    from rebrew.compiler.compile import (
        compile_batch_objs,
        effective_compile_flags,
        extract_include_dirs,
    )
    from rebrew.compiler.temp_dirs import remove_temp_dir, writable_temp_dir
    from rebrew.compiler.toolchain import TOOLCHAINS

    resolved_profile = profile or getattr(cfg, "compiler_profile", "")
    spec = TOOLCHAINS[resolved_profile]
    candidate_includes = list(extra_include_dirs or [])
    shared = getattr(cfg, "shared_dir", None)
    if shared is not None:
        shared_path = Path(shared)
        if shared_path.is_dir():
            candidate_includes.append(str(resolved_path(shared_path)))

    src_parent = Path(candidate_includes[0]) if candidate_includes else Path.cwd()
    all_flags = effective_compile_flags(
        cast("_ProjectConfig", cfg),
        spec,
        cflags,
        src_parent,
        extra_include_dirs=candidate_includes,
    )
    inc_prefix = "-I" if spec.flags_style == "posix" else "/I"
    flag_inc_dirs = extract_include_dirs(all_flags)
    seen_inc: set[str] = set()
    mounts: list[tuple[str, str]] = []
    batch_flags = list(all_flags)
    cfg_root = resolved_path(Path(getattr(cfg, "root", Path.cwd())))
    for inc in candidate_includes:
        try:
            rp = resolved_path(Path(inc))
        except OSError:
            continue
        rp_str = str(rp)
        if rp_str not in seen_inc:
            seen_inc.add(rp_str)
            batch_flags.append(f"{inc_prefix}{rp_str}")
            if rp == cfg_root or rp.is_relative_to(cfg_root):
                mounts.append((rp_str, rp_str))
    for inc in flag_inc_dirs:
        try:
            rp = resolved_path(Path(inc))
        except OSError:
            continue
        rp_str = str(rp)
        if rp_str not in seen_inc:
            seen_inc.add(rp_str)
            if rp == cfg_root or rp.is_relative_to(cfg_root):
                mounts.append((rp_str, rp_str))

    pch_mounts: list[tuple[str, str]] = list(mounts)
    if pch is not None:
        pch_rp = resolved_path(pch.pch_dir)
        pch_str = str(pch_rp)
        if (pch_str, pch_str) not in pch_mounts and (
            pch_rp == cfg_root or not pch_rp.is_relative_to(cfg_root)
        ):
            pch_mounts.append((pch_str, pch_str))
        elif cfg_root.is_dir() and (str(cfg_root), str(cfg_root)) not in pch_mounts:
            pch_mounts.append((str(cfg_root), str(cfg_root)))

    batch_timeout = (
        timeout_override
        if timeout_override is not None
        else int(getattr(cfg, "compile_timeout", timeout) or timeout)
    )
    exec_backend = getattr(cfg, "execution_backend", "") or None
    step = max(2, chunk_size)
    results: list[BuildResult] = []
    for start in range(0, len(sources), step):
        chunk = sources[start : start + step]
        if len(chunk) < 2:
            results.append(_single(chunk[0]))
            continue
        chunk_staged: list[str] = chunk
        chunk_flags = batch_flags
        chunk_mounts = mounts
        if pch is not None:
            rewritten_chunk = [pch.rewrite_source(src) for src in chunk]
            if all(r is not None for r in rewritten_chunk):
                chunk_staged = [cast("str", r) for r in rewritten_chunk]
                chunk_flags = [*batch_flags, *pch.yu_flags()]
                chunk_mounts = pch_mounts
        workdir = writable_temp_dir("matcher_batch_")
        try:
            src_names: list[str] = []
            for idx, src in enumerate(chunk_staged):
                name = f"cand_{idx}{source_ext}"
                (workdir / name).write_text(
                    src, encoding="utf-8", errors="surrogateescape", newline=""
                )
                src_names.append(name)
            objs, _err = compile_batch_objs(
                spec,
                src_names,
                chunk_flags,
                workdir,
                chunk_mounts,
                batch_timeout,
                execution_backend=exec_backend,
                project_root=getattr(cfg, "root", None),
            )
            chunk_results: list[BuildResult | None] = [None] * len(chunk)
            for idx, name in enumerate(src_names):
                obj_path_str = objs.get(name)
                if obj_path_str is not None:
                    chunk_results[idx] = _obj_result(
                        obj_path_str, symbol, cfg=cfg, section_va=section_va, profile=profile
                    )
        finally:
            try:
                remove_temp_dir(workdir)
            except OSError as exc:
                log.warning(
                    "could not remove temp dir %s (leaving for stale sweep): %s", workdir, exc
                )
        for idx, res in enumerate(chunk_results):
            results.append(res if res is not None else _single(chunk[idx]))
    return results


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

        cmd = _compiler_cmd_parts(cl_cmd) + safe_shlex_split(cflags) + [f"/I{inc_dir}", src_name]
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
            err_output = truncate_text(
                _filter_wine_stderr(
                    (r.stdout + b"\n" + r.stderr).decode("utf-8", errors="replace")
                ),
                400,
            )
            return BuildResult(ok=False, error_msg=err_output)

        # The linker writes the MAP in its own codepage; UTF-8 with
        # ``errors="replace"`` turns accented bytes into U+FFFD and the lookup
        # reports "Symbol not found in MAP" for a present symbol.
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
    name_to_va: dict[str, int] | None = None,
    iat_region: frozenset[int] | None = None,
    define_matrix: str | list[str] | tuple[str, ...] | None = None,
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
        name_to_va: Optional prebuilt symbol catalog mapping symbol names to VAs
            (avoids rebuilding the reversed-tree catalog per stub in batch sweeps).
        iat_region: Optional prebuilt IAT VA set paired with *name_to_va*.
        define_matrix: Optional comma-separated macro names (or sequence) to
            expand into all ``2^N`` ``-D``/``/D`` subsets combined with *tier*.

    """
    from concurrent.futures import FIRST_COMPLETED, wait

    from .scoring import precompute_target, score_candidate

    now = clock if clock is not None else time.monotonic
    use_posix = bool(posix_style or profile_flags_style(profile) == "posix")

    if use_posix and profile not in _flag_set_snapshot()[1]:
        from rebrew.compiler.toolchain import TOOLCHAINS

        spec = TOOLCHAINS.get(profile)
        binary_base = Path(getattr(spec, "binary", "") or "").name.lower() if spec else ""
        is_gcc_family = binary_base.endswith(("gcc", "g++", "clang", "clang++"))
        if not is_gcc_family:
            # The sweep needs a flag database for the profile.  A posix profile
            # WITHOUT one (a plugin toolchain that declared no flag sets) would
            # sweep the generic GCC fallback: likely invalid for the compiler, so
            # refuse loudly instead of silently wasting compiles.
            raise ValueError(
                f"flag sweep: profile {profile!r} uses posix-style flags but has no "
                "registered flag set (rebrew.flag_sets). Use rebrew match run for GA; "
                "rebrew match flags requires a registered flag set for this profile"
            )

    base_combos = generate_flag_combinations(tier=tier, profile=profile)
    define_subsets = expand_define_matrix(define_matrix, posix_style=use_posix)
    total_combos = len(base_combos) * len(define_subsets)
    combos: list[str] | Generator[str]
    if len(define_subsets) > 1:
        combos = (f"{df} {fl}".strip() for df in define_subsets for fl in base_combos)
    else:
        combos = base_combos
    log.info("Sweeping %d flag combinations (tier=%s)...", total_combos, tier)

    # CLI -j bypasses config's positive_int validation (`match flags -j 0`), and
    # ThreadPoolExecutor(max_workers=0) raises ValueError: clamp to 1 (same
    # serial result) instead of aborting.
    n_jobs = max(1, n_jobs)

    # Pre-compute target normalization and mnemonics once for all workers.
    # Score in the target's architecture and mode, as the GA does, with its relocation width.
    sweep_cs_arch, sweep_cs_mode, sweep_ptr_size = _sweep_scoring_params(cfg)
    # With a project, each candidate's relocations are checked against the catalog the way
    # ``rebrew test`` checks them, so a candidate naming the wrong callee or global never
    # scores as exact (D-engines10-1206).  MIPS also scores only the validated slots.
    mips = cfg is not None and getattr(cfg, "arch", "") in {"mips32", "mips64"}
    bindings: dict[str, int] | None = name_to_va
    resolved_iat_region: frozenset[int] | None = iat_region
    if cfg is not None:
        if bindings is None or resolved_iat_region is None:
            from rebrew.compare.coff_reloc import build_iat_region, build_name_to_va

            if bindings is None:
                bindings = build_name_to_va(cfg)
            if resolved_iat_region is None:
                resolved_iat_region = build_iat_region(cfg)
        if mips:
            sweep_ptr_size = 4

    pre_norm_target, pre_target_mnems = precompute_target(
        target_bytes, cs_arch=sweep_cs_arch, cs_mode=sweep_cs_mode
    )

    # First worker compiler error(s), surfaced when the whole sweep fails so a
    # broken toolchain is not a silent empty result.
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
            # Injected clock = replay: raise the per-compile bound so a slow
            # replay machine cannot flip a combo's score by timing it out.
            timeout_override=timeout if clock is not None else None,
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
                        iat_region=resolved_iat_region,
                        check_known_bindings=bool(getattr(cfg, "check_known_bindings", False)),
                    )[0]
                )
            if not binds:
                return max(score.total, EXACT_SCORE_THRESHOLD), flags
            return score.total, flags
        if res.error_msg:
            with _compile_errors_lock:
                if len(_compile_errors) < 3:
                    _compile_errors.append(truncate_text(res.error_msg.strip(), 300))
        return float("inf"), flags

    with interruptible_pool(n_jobs) as executor:
        # Keep at most n_jobs combinations in flight to bound the queue.
        results = []
        worker_errors = 0
        submitted = 0
        # Submission order, not a set: with an injected clock the deadline
        # cut must be the same combo prefix on every replay, not chosen by thread timing.
        pending: dict[Any, str] = {}
        combo_iter = iter(combos)
        # An already-reached deadline starts nothing, and the bound is
        # checked before *every* submission, seed batch included: seeding
        # n_jobs unchecked (or checking only once) let the admitted prefix
        # grow with the pool width, so one virtual deadline cut a
        # different prefix at every -j. Per-submission checks make the
        # admitted prefix a pure function of the readings in submission
        # order, identical at any n_jobs.
        for _ in range(min(n_jobs, total_combos)):
            if deadline is not None and now() >= deadline:
                break
            flags = next(combo_iter)
            pending[executor.submit(_eval_flags, flags)] = flags
            submitted += 1
        while pending:
            done, _ = wait(pending, return_when=FIRST_COMPLETED)
            for fut in sorted(done, key=pending.__getitem__):
                del pending[fut]
                try:
                    score, flags = fut.result()
                except (OSError, subprocess.SubprocessError, ValueError, RuntimeError) as exc:
                    # Environmental failures (missing compiler, cache corruption,
                    # LIEF parse of a bad .obj): counted so a fully-failed sweep is not "no match".
                    worker_errors += 1
                    if worker_errors <= 3:
                        log.warning("Flag sweep worker failed: %s", exc)
                except Exception:
                    # Unexpected (e.g. scoring TypeError): WARNING surfaces it in normal
                    # runs without crashing the sweep.
                    worker_errors += 1
                    log.warning("Unexpected error in flag_sweep worker", exc_info=True)
                else:
                    if score < float("inf"):
                        results.append((score, flags))
                # Refill only *after* the deadline check, one submission per
                # completed future, in submission order. Checking before
                # refilling (never after) makes the admitted prefix a pure
                # function of the clock readings: with an injected virtual
                # clock the same deadline admits the same prefix at any
                # n_jobs, whereas a post-submit check lets each extra
                # in-flight slot sneak one more combo past the bound and
                # the cut drifts with thread timing.
                if deadline is not None and now() >= deadline:
                    continue
                with contextlib.suppress(StopIteration):
                    flags = next(combo_iter)
                    pending[executor.submit(_eval_flags, flags)] = flags
                    submitted += 1

    # A deadline-truncated sweep searched only a prefix of the tier: its
    # best score is the best of what ran, not of the tier. Say so at WARNING
    # with both counts, so the verdict cannot be read as a whole-tier
    # "no exact flags" (the empty case already refuses downstream).
    if submitted < total_combos:
        log.warning(
            "Flag sweep truncated by deadline: scored %d of %d combinations (tier=%s); "
            "best score covers the submitted prefix only",
            submitted,
            total_combos,
            tier,
        )

    # Every combo failed: surface the first compiler error so a broken
    # toolchain / bad source does not read as "no flags matched".
    if not results and (_compile_errors or worker_errors):
        log.warning(
            "Flag sweep produced no matches (%s); first compiler errors:\n%s",
            counted(worker_errors, "worker failure"),
            "\n".join(_compile_errors) if _compile_errors else "(none; see warnings above)",
        )

    # Full-tuple sort: identical-byte combos tie on score, so a score-only
    # sort would let thread completion order pick the winner.
    results.sort()
    return results
