"""Unified compilation helper for rebrew.

The configured backend compiles C source to an object. Image-backed profiles
run through Docker, Podman, or experimental unshare, or through a configured
remote service. Image-less plugin toolchains can run vendored native binaries.
Commands such as ``rebrew test``, ``rebrew match run`` and ``rebrew verify``
share this interface.

Architecture
~~~~~~~~~~~~
Entry points in order of abstraction:

``resolve_cl_command(cfg)``
    Lowest level - builds the base compiler command list from the config's
    ``compiler_command`` string.  Returns ``[]`` for docker-only configs
    (empty host command; the image is the compiler).

``compile_to_obj(cfg, source_path, cflags, workdir, *, cache=None, ...)``
    Compile a source file through the configured backend and return
    ``(obj_path, error_msg)``.  Keyword-only options (cache, toolchain
    override, extra include dirs, context, error sinks) are listed on the
    function itself.

``compile_and_compare(cfg, source_path, symbol, target_bytes, cflags, *, cache=None, ...)``
    High-level - compile, extract symbol bytes, compare to *target_bytes*,
    and return a :class:`CompareResult`.  Keyword-only options (cache,
    ``name_to_va``/``section_va`` for relocation validation, toolchain
    override, context) are listed on the function itself.

``classify_compare_result(matched, msg, target_bytes, obj_bytes, reloc_offsets, inv_reloc_offsets=None, *, size_mismatch=False, size_delta=0, full_obj_size=None, full_obj_bytes=None, full_target_size=None, error=None)``
    Pure helper - classifies raw comparison outputs into a :class:`CompareResult`
    (status string, match %, delta).  Used internally by ``compile_and_compare``.

:class:`CompareResult`
    Structured return type returned by ``compile_and_compare`` and consumed by
    verify/test tools.  See the class docstring for the full field list
    (``matched``, ``status``, ``match_percent``, ``delta``, ``obj_bytes``,
    reloc data, similarity/diff stats, and the effective-match flag).

Configuration
~~~~~~~~~~~~~
All functions read from ``cfg`` (a ``ProjectConfig`` instance):

- ``cfg.compiler_command`` - host compiler command, e.g. ``"wine CL.EXE"``;
  empty for docker-only profiles (the image provides the compiler)
- ``cfg.compiler_includes`` - path to MSVC include directory
- ``cfg.base_cflags`` - always-on flags (e.g. ``/nologo /c /MT``)
- ``cfg.compile_timeout`` - seconds before subprocess is killed
- ``msvc_env_from_config(cfg)`` - environment dict with ``LIB`` / ``INCLUDE`` etc.
"""

from __future__ import annotations

import atexit
import contextlib
import re
import threading
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Literal
lazy import hashlib
lazy import heapq
lazy import json
lazy import logging
lazy import math
lazy import os
lazy import secrets
lazy import shlex
lazy import shutil
lazy import subprocess
lazy import unicodedata
lazy import uuid
lazy from collections import Counter
lazy from collections.abc import Generator, Iterator, Mapping
lazy from pathlib import Path
lazy from tempfile import TemporaryDirectory
lazy from urllib.parse import urlparse

from rebrew.compiler.linked import (
    build_linked_link_cmd as build_linked_link_cmd,
)
from rebrew.compiler.linked import (
    compile_and_compare_linked as compile_and_compare_linked,
)
from rebrew.compiler.linked import (
    extract_linked_slice as extract_linked_slice,
)
from rebrew.compiler.linked import (
    linked_pad_size as linked_pad_size,
)
from rebrew.compiler.linked import (
    linked_shell_source as linked_shell_source,
)
from rebrew.compiler.linked import (
    linked_spec,
    section_for_va,
)
from rebrew.compiler.result import (
    NEAR_MATCH_DEN as NEAR_MATCH_DEN,
)
from rebrew.compiler.result import (
    NEAR_MATCH_NUM as NEAR_MATCH_NUM,
)
from rebrew.compiler.result import (
    NEAR_MATCH_THRESHOLD as NEAR_MATCH_THRESHOLD,
)
from rebrew.compiler.result import (
    UNCLASSIFIED_DIFF as UNCLASSIFIED_DIFF,
)
from rebrew.compiler.result import (
    CompareResult as CompareResult,
)
from rebrew.compiler.result import (
    CompareResultError as CompareResultError,
)
from rebrew.compiler.result import (
    CompareStatus as CompareStatus,
)
from rebrew.compiler.result import (
    classify_compare_result as classify_compare_result,
)
from rebrew.compiler.result import (
    classify_match_status as classify_match_status,
)
from rebrew.compiler.result import (
    clears_blocker as clears_blocker,
)
from rebrew.compiler.result import (
    comparison_counts as comparison_counts,
)
from rebrew.compiler.result import (
    is_matched as is_matched,
)
from rebrew.compiler.result import (
    matched_byte_count as matched_byte_count,
)
from rebrew.compiler.result import (
    service_unavailable as service_unavailable,
)
from rebrew.formats.binary_model import (
    BinaryInfo as BinaryInfo,
)
from rebrew.formats.binary_model import (
    SectionInfo as SectionInfo,
)
lazy from rebrew.compare.coff_reloc import (
    UnresolvedSymbolError,
    apply_coff_relocations,
    binding_summary,
    build_iat_region,
    object_relocation_digest,
    relocation_binding_evidence,
    relocation_referents,
    self_relocations,
    smart_reloc_compare,
)

#: ``toolchain.TOOLCHAINS`` is republished by ``refresh_toolchain_registry``
#: and must be read through the module at call time; a module-level
#: ``from rebrew.compiler.toolchain import TOOLCHAINS`` would pin one generation for
#: the life of this module.  The local per-function override is named
#: ``toolchain`` throughout, so the module is bound under a name that cannot
#: be shadowed by it.
lazy from rebrew.compiler import toolchain as toolchain_registry
lazy from rebrew.compiler.cache import (
    CacheBackend,
    compile_cache_key,
    fresh_include_scope,
    get_project_cache,
)
lazy from rebrew.compiler.context import CONTEXT_UNIT_NAME, CompileContext
lazy from rebrew.compiler.delphi16 import Delphi16Error
lazy from rebrew.compiler.delphi_compare import build_program, compare_ne_function, is_delphi
lazy from rebrew.compiler.headless import (
    XVFB_RUN_SERVER_ARGS,
    ensure_xvfb_session,
    environ_snapshot,
)
lazy from rebrew.compiler.host import host_image_id
lazy from rebrew.compiler.msvc_env import (
    msvc_env_from_config,
    resolve_runner_path,
)
lazy from rebrew.compiler.recompile_client import Attribution, RecompileError, ServiceGate
lazy from rebrew.compiler.toolchain import (
    WRAPPER_NOT_RUN,
    CompilerNotOffered,
    ToolchainError,
    ToolchainErrorKind,
    ToolchainSpec,
    cached_image_digest,
    compiler_backend_identity,
    image_content_id,
    image_runner_override,
    run_toolchain,
    select_host_pe_runner,
    unshare_image_id,
)
lazy from rebrew.compiler.toolchain import (
    batch_image_admission as batch_image_admission,
)
lazy from rebrew.config import (
    DEFAULT_COMPILE_TIMEOUT,
    DEFAULT_RECOMPILE_CONCURRENCY,
    DEFAULT_RECOMPILE_RETRIES,
    MAX_COMPILE_TIMEOUT,
    MAX_RECOMPILE_CONCURRENCY,
    MAX_RECOMPILE_RETRIES,
    ConfigError,
    ProjectConfig,
    check_env_job_compile_socket,
    compiler_dir,
    parse_env_bool,
    pe_runner_name,
    pe_runner_override,
    project_endpoint_allowed,
    validate_http_url,
)
lazy from rebrew.errors import RebrewError
lazy from rebrew.matcher.parsers import parse_obj_symbol_and_relocs
lazy from rebrew.source.discovery import contained_path, is_folded_suffix, source_roots
lazy from rebrew.utils import (
    CONTAINERD_SHIMS,
    atomic_write_bytes,
    byte_size,
    bytes_differ,
    file_bytes_equal,
    fold_ident,
    interruptible_pool,
    is_racy_stat,
    path_is_relative_to,
    resolved_path,
    safe_shlex_split,
    split_source_lines,
    tail_text,
    truncate_text,
    try_parse_int,
)
lazy from rebrew.workspace.config import config_path

_linked_spec = linked_spec
_section_for_va = section_for_va

# ---------------------------------------------------------------------------
# Command resolution
# ---------------------------------------------------------------------------

# Display/GL init noise from headless Xvfb compiles (no [hex]: prefix -
# emitted by Mesa/wine's EGL probe when DRI3 is unavailable) is stripped
# alongside Wine/wibo diagnostics so it never drowns real compiler errors.
_WINE_NOISE_RE = re.compile(
    r"^(?:"
    r"wine: "
    r"|[0-9a-f]+:(?:err|fixme|warn):"
    r"|Application tried to create a window"
    r"|Fontconfig"
    r"|wineserver:"
    r"|Could not find Wine Gecko"
    r"|err:"
    r"|lib(?:EGL|GL) warning:"
    r"|MESA:"
    r").*\n?",
    re.MULTILINE,
)


def filter_wine_stderr(text: str) -> str:
    """Strip Wine/wibo diagnostic noise from compiler stderr output.

    Removes ``wine:``, ``err:``, ``fixme:``, ``warn:``, ``wineserver:``,
    Fontconfig, and Gecko warning lines that obscure actual compiler errors.
    """
    return _WINE_NOISE_RE.sub("", text).strip()


def _is_compiler_error_line(line: str) -> bool:
    """True for a gcc ``error:`` / ``fatal error`` line or an MSVC ``error C####``."""
    low = line.lower()
    return "error:" in low or "error c" in low or "fatal error" in low


def compiler_error_excerpt(err: str, limit: int = 200) -> str:
    """Wine-stripped compiler diagnostic, capped at *limit* characters.

    Prefer the last complete compiler error lines that fit, including MSVC
    ``error C####``, so Wine notices and trailing warnings leave room for the
    diagnostic. A raw tail slice can start in the middle of a line.
    """
    text = filter_wine_stderr(err)
    if not text:
        text = err.strip()
    if len(text) <= limit:
        return text
    # ``split_source_lines`` (``\n`` only): a diagnostic quoting a literal
    # with U+2028/VT/FF must stay one line, not gain fabricated lines the
    # excerpt then ranks as separate errors.
    lines = [ln for ln in split_source_lines(text) if ln.strip()]
    errors = [ln for ln in lines if _is_compiler_error_line(ln)]
    chosen = errors or lines
    kept: list[str] = []
    total = 0
    for ln in reversed(chosen):
        extra = len(ln) + (1 if kept else 0)
        if total + extra > limit:
            break
        kept.append(ln)
        total += extra
    if kept:
        return "\n".join(reversed(kept))
    return tail_text(chosen[-1], limit)


# Wine prefixes configured with "Emulate a virtual desktop" (winecfg) pop a
# window on every compiler invocation, and bare `wine` fails outright under
# CI with no DISPLAY.  We point wine at a persistent Xvfb (compiler/headless.py) -
# invisible AND cheap: xvfb-run's wrapper costs ~3 s per invocation, a
# persistent server pays ~200 ms once and amortizes over a whole batch.


def maybe_headless_wine(
    cmd: list[str], env: dict[str, str] | None
) -> tuple[list[str], dict[str, str] | None]:
    """Run a ``wine`` invocation headlessly (no window, works without DISPLAY).

    When the first command token is ``wine`` (or a path to it), the
    ``DISPLAY`` env is pointed at a persistent ``Xvfb`` (see
    ``rebrew.compiler.headless.ensure_xvfb_session``) so the compile runs on an invisible
    virtual display.  ``wibo`` is already headless and is left untouched.
    Set ``REBREW_WINE_HEADLESS=0`` (or ``false``/``no``/``off``) in the
    environment to force bare wine (e.g. when you genuinely want the window).
    Any other non-empty value that is not ``1``/``true``/``yes``/``on``
    raises ``ConfigError`` (via ``rebrew.config.parse_env_bool``) so a typo
    cannot silently keep headless on.

    Falls back to wrapping the command in ``xvfb-run`` when no ``Xvfb``
    binary is available, then to bare wine when neither exists.

    Returns the (possibly wrapped) command and the env dict (a copy with
    ``DISPLAY`` set when headless was applied).
    """
    if not cmd or Path(cmd[0]).name != "wine":
        return cmd, env
    raw = (os.environ if env is None else env).get("REBREW_WINE_HEADLESS", "")
    if not parse_env_bool("REBREW_WINE_HEADLESS", raw, default=True):
        return cmd, env
    session = ensure_xvfb_session()
    if session is not None:
        display, cookie = session
        # The pair comes from one locked read, so a peer republishing Xvfb
        # between selection and use cannot hand this child a cookie for
        # another server.  The env copy is taken after the pair for the same
        # reason: a copy made first could carry a peer's XAUTHORITY.
        caller_cookie = env is not None and bool(env.get("XAUTHORITY"))
        # Locked copy, not ``{**os.environ}``: a peer republishing Xvfb
        # between items tears the XAUTHORITY/display pair (and can raise
        # on the size-changing iteration); the snapshot is one generation.
        env = dict(env) if env is not None else environ_snapshot()
        env["DISPLAY"] = display
        if cookie:
            # The selected server's cookie outranks one already in *env*: that
            # value may be a copy of ``os.environ`` taken before a peer
            # republished the display, and an XAUTHORITY authenticates one
            # server.  A caller-provided cookie for the old server is equally
            # unusable against the display selected here.
            env["XAUTHORITY"] = cookie
        elif not caller_cookie:
            # The ambient XAUTHORITY belonged to whatever display was
            # published when it was copied, which may be a peer's.
            env.pop("XAUTHORITY", None)
        return cmd, env
    if shutil.which("xvfb-run") is not None:
        return ["xvfb-run", "-a", "-s", XVFB_RUN_SERVER_ARGS, *cmd], env
    return cmd, env


def resolve_cl_command(cfg: ProjectConfig) -> list[str]:
    """Build the base CL.EXE command list from config.

    Handles both runner-prefixed (``cfg.compiler_runner``) and bare ``cl.exe``
    formats.  If the runner appears as the first element of
    ``cfg.compiler_command``, it is stripped and re-prepended to avoid
    duplication.  Relative compiler paths are resolved against ``cfg.root``.

    Returns:
        List of command parts, e.g. ``["wine", "/abs/path/CL.EXE"]``.

    """
    if recompile_url(cfg) is not None:
        return []
    cmd_parts = safe_shlex_split(cfg.compiler_command)
    if not cmd_parts:
        profile = str(getattr(cfg, "compiler_profile", "") or "").strip()
        if profile:
            spec = toolchain_registry.TOOLCHAINS.get(profile)
            if spec is not None and spec.image is None and spec.runtime == "native":
                from rebrew.compiler.toolchain import vendored_binary

                hit = vendored_binary(spec, project_root=getattr(cfg, "root", None))
                if hit is not None:
                    return [str(hit)]
        # Docker-only configs (empty host command; the image is the
        # compiler) - nothing to resolve.
        return []

    runner = str(getattr(cfg, "compiler_runner", "")).strip()
    if (
        runner
        and cmd_parts
        and pe_runner_name(cmd_parts[0])
        and pe_runner_name(cmd_parts[0]) == pe_runner_name(runner)
        and len(cmd_parts) > 1
    ):
        cmd_parts = cmd_parts[1:]
    if not runner and cmd_parts and pe_runner_name(cmd_parts[0]) and len(cmd_parts) > 1:
        runner = cmd_parts[0]
        cmd_parts = cmd_parts[1:]

    # Normalize Windows separators so project-relative ``tools\\msvc\\CL.EXE``
    # resolves to tools/msvc/CL.EXE on Linux hosts.
    cl_token = cmd_parts[0] if cmd_parts else "CL.EXE"
    cl_rel = config_path(cl_token)
    if cmd_parts and not cl_rel.is_absolute() and "/" not in cl_rel.as_posix() and not runner:
        # Bare executable name (e.g. a mingw/mingw toolchain on PATH) -
        # resolve via PATH instead of the project root.
        found = shutil.which(cmd_parts[0])
        cl_abs = found or str(cfg.root / cl_rel)
    else:
        cl_abs = str(cfg.root / cl_rel) if not cl_rel.is_absolute() else str(cl_rel)
        if not cl_rel.is_absolute():
            cl_path = Path(cl_abs)
            if not cl_path.exists():
                # Project-local tools/ absent (no --link-tools-from)?  Fall
                # back to the rebrew install's own vendored tree so fresh
                # projects compile out of the box.
                from rebrew.utils import find_install_tool

                alt = find_install_tool(cl_rel)
                if alt is not None:
                    cl_abs = str(alt)
    command = [cl_abs, *cmd_parts[1:]]
    if runner:
        return [resolve_runner_path(select_host_pe_runner(runner), cfg.root), *command]
    return command


def resolve_compiler_env(
    cfg: ProjectConfig,
) -> tuple[str, str, dict[str, str] | None, CacheBackend | None]:
    """Resolve compiler command, include dir, MSVC env, and compile cache from config.

    Returns ``(cl_cmd, inc_dir, msvc_env, compile_cache)`` - the four values
    typically needed for compilation workflows.

    Args:
        cfg: ProjectConfig instance from the project root.

    Returns:
        Tuple of (cl_cmd, inc_dir, msvc_env, compile_cache) where compile_cache
        may be None if opening the configured cache store raises ``OSError``.

    """
    # shlex.join, not " ".join: consumers re-split with safe_shlex_split, and a
    # compiler path containing a space was split into two argv elements
    # ("Compiler not found").  shlex.join round-trips through that split.
    cl_cmd = shlex.join(resolve_cl_command(cfg))

    inc_dir = compiler_dir(cfg.compiler_includes)
    if inc_dir:
        inc_path = cfg.root / inc_dir
        if inc_path.exists():
            inc_dir = str(inc_path)

    env = msvc_env_from_config(cfg)

    cc: CacheBackend | None = None
    try:
        cc = get_project_cache(cfg)
    except OSError as exc:
        # Compiling uncached is correct but looks like a cold cache, so a
        # broken store stays invisible unless it is named.
        logging.getLogger(__name__).warning(
            "compile cache unavailable, compiling uncached: %s", exc
        )

    return cl_cmd, inc_dir, env, cc


# ---------------------------------------------------------------------------
# Object file compilation
# ---------------------------------------------------------------------------


#: An MSVC switch such as ``/nologo``, ``/c``, or ``/MT``. A posix compiler
#: opens that token as an input file. A path with another slash
#: (``/usr/include``) is not a switch.
_MSVC_SWITCH = re.compile(r"/[A-Za-z][^/\\]*")


def _without_msvc_switches(flags: list[str]) -> list[str]:
    """Drop MSVC switches a posix compiler would open as input files.

    Scaffolded ``base_cflags`` are often ``/nologo /c /MT`` even on a mingw
    project. gcc then reports ``error: /MT: linker input file not found``
    and the compile never starts. The posix driver adds its own ``-c``.
    """
    return [flag for flag in flags if _MSVC_SWITCH.fullmatch(flag) is None]


_EFFECTIVE_FLAGS_CACHE_MAX = 512
_EFFECTIVE_FLAGS_CACHE_LOCK = threading.Lock()
_EFFECTIVE_FLAGS_CACHE: dict[tuple[Any, ...], tuple[str, ...]] = {}


def _dir_stat_sig(path: Path) -> tuple[int, int] | None:
    try:
        st = path.stat()
        return (st.st_mtime_ns, st.st_ino)
    except OSError:
        return None


def effective_compile_flags(
    cfg: ProjectConfig,
    spec: ToolchainSpec | None,
    cflags: list[str] | str,
    src_parent: Path,
    *,
    extra_include_dirs: list[str] | None = None,
) -> list[str]:
    """Flags that shape the compile-cache key (single-file and batch).

    Mirrors ``compile_to_obj``: project ``base_cflags``, per-function
    overrides, resolved relative ``/I``/``-I``, then target ``defines``.
    A posix spec drops MSVC switches (``/nologo /c /MT``) so they are not
    hashed into the cache key or passed to gcc. Batch cache lookup/put
    must call this so a batch-built object and a later single-file compile
    share one key for the same inputs. Staged candidates inherit shared-root
    visibility from the original source directories in *extra_include_dirs*.
    """
    flags_style = getattr(spec, "flags_style", None) if spec is not None else None
    base_cflags_raw = getattr(cfg, "base_cflags", "") or ""
    defines_t = tuple(getattr(cfg, "defines", None) or ())
    shared = getattr(cfg, "shared_dir", None)
    shared_s = str(shared) if shared is not None else ""
    cflags_key: str | tuple[str, ...] = cflags if isinstance(cflags, str) else tuple(cflags)
    extra_key = tuple(extra_include_dirs) if extra_include_dirs else ()
    root_path = cfg.root
    cache_key = (
        str(root_path),
        base_cflags_raw,
        defines_t,
        shared_s,
        flags_style,
        cflags_key,
        str(src_parent),
        extra_key,
        _dir_stat_sig(src_parent),
        _dir_stat_sig(root_path),
    )
    with _EFFECTIVE_FLAGS_CACHE_LOCK:
        cached = _EFFECTIVE_FLAGS_CACHE.get(cache_key)
    if cached is not None:
        return list(cached)

    own = safe_shlex_split(cflags) if isinstance(cflags, str) else list(cflags)
    base_flags = resolve_include_flags(
        safe_shlex_split(base_cflags_raw),
        src_parent,
        root_path,
    )
    resolved = resolve_include_flags(own, src_parent, root_path)
    flags = base_flags + resolved
    for define in defines_t:
        prefix = "-D" if flags_style == "posix" else "/D"
        flags.append(f"{prefix}{define}")
    # A shared source (`src/shared/...`) includes sibling shared headers by
    # bare name (`#include "game_structs.h"`); its own directory covers
    # same-dir headers, but a nested shared file including a ROOT-level shared
    # header needs the shared root itself on the path.  It joins the flags so
    # the cache key tracks it (same rule as defines above).
    if shared is not None:
        try:
            # Resolve the shared root once: this runs per compile, and
            # resolve() stats every path component.
            shared_resolved = resolved_path(Path(shared))
            is_shared = any(
                resolved_path(Path(directory)).is_relative_to(shared_resolved)
                for directory in [str(src_parent), *(extra_include_dirs or [])]
            )
        except OSError, ValueError:
            is_shared = False
            shared_resolved = None
        if is_shared and shared_resolved is not None:
            prefix = "-I" if flags_style == "posix" else "/I"
            flags.append(f"{prefix}{shared_resolved}")
    if flags_style == "posix":
        flags = _without_msvc_switches(flags)
    result_tuple = tuple(flags)
    with _EFFECTIVE_FLAGS_CACHE_LOCK:
        if (
            cache_key not in _EFFECTIVE_FLAGS_CACHE
            and len(_EFFECTIVE_FLAGS_CACHE) >= _EFFECTIVE_FLAGS_CACHE_MAX
        ):
            _EFFECTIVE_FLAGS_CACHE.pop(next(iter(_EFFECTIVE_FLAGS_CACHE)), None)
        _EFFECTIVE_FLAGS_CACHE[cache_key] = result_tuple
    return flags


def _merged_include_tokens(flags: list[str]) -> Iterator[str]:
    """Yield *flags* with the two-token include form merged.

    ``("/I", "../Units")`` becomes ``"/I../Units"``; every other flag passes
    through unchanged.  A lone trailing ``/I`` stays a separate token, and a
    following token starting with ``-`` is another flag rather than a path, so
    a bare ``/I`` consumes only a path token. Short absolute paths such as
    ``/opt`` qualify and their headers must participate in the cache key.
    """
    i = 0
    while i < len(flags):
        flag = flags[i]
        if flag in ("/I", "-I"):
            nxt = flags[i + 1] if i + 1 < len(flags) else None
            if nxt is not None and nxt not in ("/I", "-I"):
                # Two-token form: "/I path"; the path may be absolute, and a
                # "-"-prefixed token is another flag rather than a path.
                if not nxt.startswith("-"):
                    yield flag + nxt
                    i += 2
                    continue
                yield flag
                i += 1
                continue
        yield flag
        i += 1


def _include_dir_of(flag: str) -> str | None:
    """The path named by an include flag, or ``None`` for any other flag.

    Strips the surrounding quotes CL-style flags may carry.
    """
    if not flag.startswith(("/I", "-I")):
        return None
    return flag[2:].strip('"').strip("'")


def _resolve_relative_flag_path(
    raw: str, src_parent: Path, cfg_root: Path, *, want_dir: bool
) -> str | None:
    """Resolve relative *raw* against *src_parent* then *cfg_root*, or ``None``."""
    stripped = raw.strip('"').strip("'")
    if not stripped:
        return None
    p = Path(stripped)
    if p.is_absolute():
        return None
    for base in (src_parent, cfg_root):
        candidate = resolved_path(base / p)
        if candidate.is_dir() if want_dir else candidate.is_file():
            return str(candidate)
    return None


def resolve_include_flags(flags: list[str], src_parent: Path, cfg_root: Path) -> list[str]:
    """Resolve relative ``/I``, ``-I``, ``-isystem``, and ``-include`` paths.

    The source file is copied into a staging workdir, so relative include
    search directories and forced-include files must be made absolute against
    *src_parent* then *cfg_root* before passing to the compiler.
    """
    merged = list(_merged_include_tokens(flags))
    resolved: list[str] = []
    i = 0
    while i < len(merged):
        flag = merged[i]
        inc_dir = _include_dir_of(flag)
        if inc_dir:
            found = _resolve_relative_flag_path(inc_dir, src_parent, cfg_root, want_dir=True)
            resolved.append(f"{flag[:2]}{found}" if found is not None else flag)
            i += 1
            continue
        if flag == "-isystem":
            nxt = merged[i + 1] if i + 1 < len(merged) else None
            if nxt is not None and not nxt.startswith("-"):
                found = _resolve_relative_flag_path(nxt, src_parent, cfg_root, want_dir=True)
                resolved.append(flag)
                resolved.append(found if found is not None else nxt)
                i += 2
                continue
            resolved.append(flag)
            i += 1
            continue
        if flag.startswith("-isystem") and len(flag) > len("-isystem"):
            rest = flag[len("-isystem") :]
            found = _resolve_relative_flag_path(rest, src_parent, cfg_root, want_dir=True)
            resolved.append(f"-isystem{found}" if found is not None else flag)
            i += 1
            continue
        if flag in ("-include", "--include"):
            nxt = merged[i + 1] if i + 1 < len(merged) else None
            if nxt is not None and not nxt.startswith("-"):
                found = _resolve_relative_flag_path(nxt, src_parent, cfg_root, want_dir=False)
                resolved.append(flag)
                resolved.append(found if found is not None else nxt)
                i += 2
                continue
            resolved.append(flag)
            i += 1
            continue
        if flag.startswith(("-include=", "--include=")):
            prefix, rest = flag.split("=", 1)
            found = _resolve_relative_flag_path(rest, src_parent, cfg_root, want_dir=False)
            resolved.append(f"{prefix}={found}" if found is not None else flag)
            i += 1
            continue
        resolved.append(flag)
        i += 1
    return resolved


def extract_include_dirs(flags: list[str], *, tail: tuple[str, ...] | list[str] = ()) -> list[str]:
    """Return the include dirs named by ``/I``/``-I``/``-isystem`` flags in compiler search order.

    Handles the attached (``/Ipath``, ``-isystempath``) and two-token
    (``/I path``, ``-isystem path``) forms. *flags* must already be
    include-resolved (see :func:`resolve_include_flags`) so relative paths are
    absolute.  These dirs participate in the compile cache key's
    header-dependency resolution: a dir only reachable through a flag's ``/I``
    or ``-isystem`` would otherwise have its headers untracked.
    """
    merged = list(_merged_include_tokens(flags))
    dirs: list[str] = []
    system_dirs: list[str] = []
    i = 0
    while i < len(merged):
        flag = merged[i]
        if inc_dir := _include_dir_of(flag):
            dirs.append(inc_dir)
            i += 1
            continue
        if flag == "-isystem":
            nxt = merged[i + 1] if i + 1 < len(merged) else None
            if nxt is not None and not nxt.startswith("-"):
                stripped = nxt.strip('"').strip("'")
                if stripped:
                    system_dirs.append(stripped)
                i += 2
                continue
            i += 1
            continue
        if flag.startswith("-isystem") and len(flag) > len("-isystem"):
            stripped = flag[len("-isystem") :].strip('"').strip("'")
            if stripped:
                system_dirs.append(stripped)
            i += 1
            continue
        i += 1
    system_paths = set(system_dirs)
    return [*(path for path in (*dirs, *tail) if path not in system_paths), *system_dirs]


# ``(spelling, mtime_ns, size, ino)`` -> vendored verdict, plus the resolved
# toolchains root it was judged against. Keyed on lstat like ``resolved_path``:
# status/verify ask once per entry about the same configured includes dir, so
# re-resolving both paths per entry was 43% of ``entry_headers_fp``.
_VENDORED_TREE_MEMO: dict[tuple[str, int, int, int], tuple[Path, bool]] = {}
_VENDORED_TREE_MEMO_MAX = 32
_VENDORED_TREE_MEMO_LOCK = threading.Lock()


def _is_vendored_toolchain_tree(p: Path) -> bool:
    """True when *p* lives under the recompile-toolchains checkout.

    Those trees are baked into the docker images byte-identical, so the
    container needs no bind mount for them - CL/wcc resolve their own
    includes inside the image."""
    from rebrew.compiler.toolchain_paths import toolchains_repo

    root = toolchains_repo()
    try:
        st = p.lstat()
    except OSError:
        resolved = p.resolve()
        try:
            root_resolved = resolved_path(root)
        except ValueError:
            return False
        return (
            path_is_relative_to(resolved, root_resolved)
            if os.name == "posix"
            else resolved.is_relative_to(root_resolved)
        )
    key = (str(p), st.st_mtime_ns, st.st_size, st.st_ino)
    with _VENDORED_TREE_MEMO_LOCK:
        hit = _VENDORED_TREE_MEMO.get(key)
        if hit is not None and hit[0] == root:
            return hit[1]
    try:
        resolved = resolved_path(p)
        root_resolved = resolved_path(root)
    except ValueError:
        return False
    verdict = (
        path_is_relative_to(resolved, root_resolved)
        if os.name == "posix"
        else resolved.is_relative_to(root_resolved)
    )
    with _VENDORED_TREE_MEMO_LOCK:
        _VENDORED_TREE_MEMO.pop(key, None)
        _VENDORED_TREE_MEMO[key] = (root, verdict)
        while len(_VENDORED_TREE_MEMO) > _VENDORED_TREE_MEMO_MAX:
            del _VENDORED_TREE_MEMO[next(iter(_VENDORED_TREE_MEMO))]
    return verdict


def _docker_include_rewrite(
    flags: list[str],
    workdir: Path,
    *,
    allowed_roots: list[Path] | None = None,
) -> tuple[list[str], list[tuple[str, str]]]:
    """Rewrite /I and -I flags for a docker container invocation.

    The container only sees the workdir (mounted at /work) plus explicit
    bind mounts.  Include dirs under the workdir become relative paths
    (they resolve inside /work).  Absolute host dirs under *allowed_roots*
    (project root / workdir by default) are bind-mounted at their
    **absolute host path** (same-path mount) and the flag is left
    untouched: a relative ``#include "../../x.h"`` then resolves exactly
    as it does on the host (wine's Z: mapping did this implicitly) - a
    container-root mount (``/incN``) would let ``../..`` escape to ``/``.

    Absolute dirs **outside** *allowed_roots* keep their ``/I`` flag but
    are **not** mounted: a hostile ``CFLAGS: /I/home/victim/.ssh`` must
    not expose host secrets to the compiler container.  Returns
    ``(rewritten_flags, mounts)``.
    """
    roots: list[Path] = []
    for candidate in allowed_roots if allowed_roots is not None else [workdir]:
        with contextlib.suppress(OSError):
            roots.append(resolved_path(Path(candidate)))
    mounts: list[tuple[str, str]] = []
    seen_mounts: set[str] = set()
    out: list[str] = []
    resolved_workdir = resolved_path(workdir)

    def _rewrite_path(raw: str, *, is_file: bool = False) -> str:
        d = raw.strip('"').strip("'")
        resolved_p = resolved_path(Path(d))
        if path_is_relative_to(resolved_p, resolved_workdir):
            return resolved_p.relative_to(resolved_workdir).as_posix()
        host_path = resolved_p.parent if is_file else resolved_p
        host = str(host_path)
        if roots and not any(path_is_relative_to(host_path, root) for root in roots):
            # Flag stays so the compiler reports a missing include;
            # do not bind-mount arbitrary host paths.
            return raw
        if host not in seen_mounts:
            seen_mounts.add(host)
            mounts.append((host, host))
        return raw

    i = 0
    while i < len(flags):
        flag = flags[i]
        if flag.startswith(("/I", "-I")) and len(flag) > 2:
            rewritten = _rewrite_path(flag[2:])
            out.append(flag[:2] + rewritten if rewritten != flag[2:] else flag)
            i += 1
        elif flag == "-isystem" and i + 1 < len(flags) and not flags[i + 1].startswith("-"):
            out.append(flag)
            out.append(_rewrite_path(flags[i + 1]))
            i += 2
        elif flag.startswith("-isystem") and len(flag) > len("-isystem"):
            rest = flag[len("-isystem") :]
            rewritten = _rewrite_path(rest)
            out.append(f"-isystem{rewritten}" if rewritten != rest else flag)
            i += 1
        elif (
            flag in ("-include", "--include")
            and i + 1 < len(flags)
            and not flags[i + 1].startswith("-")
        ):
            out.append(flag)
            out.append(_rewrite_path(flags[i + 1], is_file=True))
            i += 2
        elif flag.startswith(("-include=", "--include=")):
            prefix, rest = flag.split("=", 1)
            rewritten = _rewrite_path(rest, is_file=True)
            out.append(f"{prefix}={rewritten}" if rewritten != rest else flag)
            i += 1
        else:
            out.append(flag)
            i += 1
    return out, mounts


# name → (resolved_path, mtime_ns, size, inode, ctime_ns, toolchain_id). Re-stat every call: a
# compiler upgrade under the same PATH name must not serve objects keyed by old bytes. Rehash on
# any path, mtime, size, inode, or change-time change. Inode detects same-size rename-over in
# one mtime tick. Change time detects in-place rewrites restoring the old mtime. Resolved paths
# distinguish same-basename compilers in different toolchain trees. Never cache missing or
# unreadable binaries as identities.
#
# Guard multi-step eviction: verify -j N / GA workers call ``_native_toolchain_id`` concurrently
# to build cache keys.
_native_binary_cache: dict[str, tuple[str, int, int, int, int, str]] = {}
_NATIVE_BINARY_CACHE_MAX = 32
_NATIVE_BINARY_CACHE_LOCK = threading.Lock()
_SHA256_HEX_LEN = 64
_SHA256_HEX_RE = re.compile(rf"^[0-9a-f]{{{_SHA256_HEX_LEN}}}$")


def _native_toolchain_id(
    spec: ToolchainSpec, *, project_root: str | Path | None = None
) -> str | None:
    """The compile-cache toolchain id for a host-only (native) compiler.

    Image-backed specs key on the admitted docker image id
    (:func:`_toolchain_cache_id`).  A native binary has no image, so the
    resolved executable's full SHA-256 stands in for identity.  Replacing
    the compiler changes the bytes, and objects cached from the old binary
    are never served under the new one.  ``None`` when the binary is missing
    or unreadable: the compile may still run, and the cache is skipped.
    Memoized per ``(path, mtime, size, inode, ctime)`` so an in-process
    upgrade invalidates without a full restart.
    """
    name = spec.binary
    # Prefer the vendored compiler, the only path the native runner accepts.
    # This identity helper can also fingerprint a PATH hit.
    from rebrew.compiler.toolchain import vendored_binary

    resolved = vendored_binary(spec, project_root=project_root)
    if resolved is None:
        found = shutil.which(name)
        resolved = Path(found) if found else None
    return native_binary_id(name, resolved)


def _native_cache_hit(name: str, key: tuple[str, int, int, int, int]) -> str | None:
    """The memoized id for *name* if its entry still matches *key*; else None.

    Caller holds :data:`_NATIVE_BINARY_CACHE_LOCK`.
    """
    cached = _native_binary_cache.get(name)
    if cached is not None and cached[:5] == key:
        return cached[5]
    return None


def _valid_native_id(toolchain_id: str, name: str) -> bool:
    prefix = f"native:{name}@"
    if not toolchain_id.startswith(prefix):
        return False
    return _SHA256_HEX_RE.fullmatch(toolchain_id[len(prefix) :]) is not None


def native_binary_id(name: str, resolved: Path | None) -> str | None:
    """``native:<name>@<64 hex>`` for the executable at *resolved*, or None.

    None when *resolved* is missing, unreadable, or the digest is not 64
    lowercase hex.  A missing identity is not memoized.  Successful ids are
    memoized per ``(path, mtime, size, inode, ctime)`` in
    :data:`_native_binary_cache`, under the resolved path so two binaries
    that share a basename keep distinct digests.  A fresh binary is never
    served from or published to the memo (the racily-clean rule): a swap
    inside one coarse tick would otherwise keep the old digest.
    """
    if resolved is None:
        return None

    try:
        # Memoized resolve (lstat-keyed, so a retargeted link re-resolves):
        # verify asks per TU about the same compilers, and a raw resolve
        # re-walked the filesystem every call.  Stat the *unresolved*
        # spelling: the memo's key already proves it names the same file,
        # and stat on a dangling link raises OSError here as it did via
        # the resolved path, so a dangling symlink still yields None.
        resolved_p = resolved_path(Path(resolved))
        st = Path(resolved).stat()
    except OSError:
        return None
    resolved_str = str(resolved_p)

    racy = is_racy_stat(st.st_mtime_ns)
    # A fresh ctime with an aged mtime is a restored-mtime swap whose key
    # may tie: never serve the memo then, but still publish (the slot
    # semantics the keying tests pin).
    ctime_racy = is_racy_stat(st.st_ctime_ns)
    key = (resolved_str, st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)
    hit: str | None = None
    if not racy and not ctime_racy:
        with _NATIVE_BINARY_CACHE_LOCK:
            hit = _native_cache_hit(resolved_str, key)
            if hit is not None and not _valid_native_id(hit, name):
                _native_binary_cache.pop(resolved_str, None)
                hit = None
    if hit is not None:
        return hit

    digest = _native_binary_digest(Path(resolved_str))
    if digest is None or _SHA256_HEX_RE.fullmatch(digest) is None:
        return None
    toolchain_id = f"native:{name}@{digest}"
    if racy:
        return toolchain_id
    with _NATIVE_BINARY_CACHE_LOCK:
        # Re-check: another worker may have filled it while we hashed.
        # Skipped when ctime is fresh: the tied key may still hold the
        # pre-swap digest this call just replaced by hashing.
        hit = None if ctime_racy else _native_cache_hit(resolved_str, key)
        if hit is not None and _valid_native_id(hit, name):
            return hit
        if (
            len(_native_binary_cache) >= _NATIVE_BINARY_CACHE_MAX
            and resolved_str not in _native_binary_cache
        ):
            oldest = next(iter(_native_binary_cache))
            _native_binary_cache.pop(oldest, None)
        _native_binary_cache[resolved_str] = (*key, toolchain_id)
    return toolchain_id


def _native_binary_digest(path: Path) -> str | None:
    """SHA-256 hex of a native compiler binary, or None when unreadable."""
    try:
        with path.open("rb") as fh:
            return hashlib.file_digest(fh, "sha256").hexdigest()
    except OSError:
        return None


def _toolchain_cache_id(spec: ToolchainSpec, image_id: str | None) -> str | None:
    """``<tag>@<sha256:64 hex>`` for an admitted image id, or None.

    The tag is display metadata.  A missing or malformed id is not a cache
    key: the caller may still run the tag, and must not read or write the
    compile cache.  *image_id* is the id already admitted for this compile.
    This function does not inspect again.
    """
    image = spec.image
    # A toolchain always carries a non-null image tag for cache identity;
    # assert so the type checker knows `image` is a str below.
    assert image is not None, "toolchain cache id requires an image"
    if image_id is None:
        return None
    pinned = image_content_id(image_id)
    if not pinned:
        return None
    return f"{image}@{pinned}"


def recompile_url(cfg: ProjectConfig) -> str | None:
    """The recompile service base URL, or None when the local backend applies.

    Precedence: when ``REBREW_RECOMPILE_URL`` is **present** in the environment
    it wins (even if empty: empty forces the configured local backend,
    docker by default, for one run without editing TOML); otherwise
    ``[compiler] recompile_url``.
    A non-empty value that is not http(s) with a host raises ``ValueError``
    so a typo does not turn into a cryptic HTTP failure.
    """
    if "REBREW_RECOMPILE_URL" in os.environ:
        candidate = os.environ["REBREW_RECOMPILE_URL"].strip()
        label = "REBREW_RECOMPILE_URL"
    else:
        candidate = (getattr(cfg, "recompile_url", "") or "").strip()
        label = "compiler.recompile_url"
    if not candidate:
        return None
    return validate_http_url(candidate, label)


def recompile_url_from_project(cfg: ProjectConfig) -> bool:
    """Whether the URL :func:`recompile_url` resolves was named by the project file."""
    if "REBREW_RECOMPILE_URL" in os.environ:
        return False
    return getattr(cfg, "recompile_url_from_project", False)


def _check_recompile_key_destination(cfg: ProjectConfig, url: str) -> None:
    """Refuse to send the env recompile key to an untrusted project endpoint.

    A job-socket compile never forwards the key (the mediator holds its own
    upstream credential), so it is exempt. Loopback and the in-cluster host
    are handled by the client; this gate covers the project-named host.
    """
    # Validate before the exemption: a misspelled socket must not disable
    # this gate and then go out over TCP with the key stripped (the client
    # treats any truthy value as the job socket). Same parser
    # ``rebrew cfg effective`` reports, so the two agree.
    check_env_job_compile_socket(os.environ.get("REBREW_JOB_COMPILE_SOCKET", ""))
    if os.environ.get("REBREW_JOB_COMPILE_SOCKET"):
        return
    if not os.environ.get("REBREW_RECOMPILE_API_KEY", "").strip():
        return
    if not recompile_url_from_project(cfg):
        return
    from rebrew.compiler.recompile_client import insecure_cluster_host

    cluster_host = insecure_cluster_host()
    if cluster_host and urlparse(url).hostname == cluster_host:
        return
    if not project_endpoint_allowed(url):
        from rebrew.config import RECOMPILE_PROJECT_ENDPOINT_TRUST_ENV

        raise ConfigError(
            "project-supplied recompile endpoint may not receive "
            f"REBREW_RECOMPILE_API_KEY; set {RECOMPILE_PROJECT_ENDPOINT_TRUST_ENV}=1 "
            "to accept the project's endpoint, or set REBREW_RECOMPILE_URL"
        )


_recompile_client_lock = threading.Lock()
#: One pooled client per request timeout, in LRU order.
_recompile_clients: dict[float, Any] = {}
#: Cap live clients so a process that visits many configured timeouts does
#: not retain a keep-alive pool for each one indefinitely.
_RECOMPILE_CLIENTS_MAX = 4
#: Cap evicted clients still held by a caller. An evicted client cannot be
#: closed mid-request, but a caller that never releases (or a thread stuck
#: in a request past its timeout) must not retain a pooled connection, and
#: the threads holding it, without bound: past this many, the oldest retired
#: client is closed under its holders, which aborts those requests rather
#: than letting the retired set grow for the process lifetime.
_RECOMPILE_RETIRED_MAX = 16
#: Requests currently running per pooled client, keyed by ``id(client)``.
#: An evicted client cannot be closed while a thread is mid-request on it, so
#: eviction defers the close until the last holder releases; without this the
#: victim's keep-alive sockets stayed open until the GC happened to reclaim it.
_recompile_inflight: dict[int, int] = {}
#: Evicted clients still held by a caller, closed on release (or at exit).
_recompile_retired: list[Any] = []


#: Environment variable carrying the call deadline of a child command
#: ``rebrew ops`` runs: the Unix time by which its answer must be printed.
CALL_DEADLINE_ENV = "REBREW_CALL_DEADLINE"

#: Companion to :data:`CALL_DEADLINE_ENV` carrying the same deadline as the
#: seconds remaining when the parent sent it. A wall-clock step (NTP,
#: manual correction) between the parent computing the Unix time and the
#: child converting it back would shift the child's deadline by the step
#: (a +1h step makes a 300s budget look already spent; -1h grants an hour
#: the parent will kill mid-compile). Anchoring to the monotonic clock at
#: read time is immune to steps at any point. The Unix variable stays for
#: callers that set only it; this one wins when both are present.
CALL_REMAINING_ENV = "REBREW_CALL_REMAINING"


def call_deadline() -> float | None:
    """The :data:`CALL_DEADLINE_ENV` deadline as a :func:`time.monotonic` value, or ``None``."""
    import time

    from rebrew.utils import parse_finite_float

    remaining = os.environ.get(CALL_REMAINING_ENV)
    if remaining is not None:
        try:
            # parse_finite_float refuses ``float()`` spellings no writer
            # emits (underscores, non-ASCII digits) and non-finite results.
            seconds = parse_finite_float(remaining)
        except ValueError:
            raise ConfigError(
                f"{CALL_REMAINING_ENV} must be seconds remaining, got {remaining[:40]!r}"
            ) from None
        if seconds < 0:
            raise ConfigError(f"{CALL_REMAINING_ENV} must not be negative seconds remaining")
        if seconds > 31_536_000:
            raise ConfigError(f"{CALL_REMAINING_ENV} must be <= 31536000 seconds remaining")
        return time.monotonic() + seconds
    raw = os.environ.get(CALL_DEADLINE_ENV)
    if raw is None:
        return None
    try:
        at = parse_finite_float(raw)
    except ValueError:
        raise ConfigError(f"{CALL_DEADLINE_ENV} must be a Unix time, got {raw[:40]!r}") from None
    remaining_at = at - time.time()
    if remaining_at > 31_536_000:
        raise ConfigError(f"{CALL_DEADLINE_ENV} must be within one year of now")
    return time.monotonic() + remaining_at


#: Environment variables carrying a :class:`RemoteCompiles` into a child command
#: ``rebrew ops`` runs: the ledger file it appends to and the attribution JSON.
REMOTE_COMPILES_ENV = "REBREW_REMOTE_COMPILES"
ATTRIBUTION_ENV = "REBREW_RECOMPILE_ATTRIBUTION"

#: Serializes in-process ledger appends so two threads recording the same
#: call cannot both pass the already-ended check.
_REMOTE_LEDGER_LOCK = threading.Lock()


@contextlib.contextmanager
def _ledger_append_lock(path: Path) -> Generator[None]:
    """Cross-process lock (`<ledger>.lock`) around one ledger check+append.

    Same discipline as the GA run log's append lock: the thread lock covers
    in-process workers; an advisory flock covers child processes sharing
    the ledger via :data:`REMOTE_COMPILES_ENV`.
    """
    from rebrew.utils import file_lock

    with file_lock(Path(str(path) + ".lock")):
        yield


def _ledger_has_end(path: Path, call: str) -> bool:
    """Whether *path*'s ledger already holds an end line for *call*."""
    try:
        # errors="replace": a corrupt non-ASCII byte in one line must not
        # crash the dedup check for every other call (the line regexes
        # simply fail to match that line, as for any corrupt ledger line).
        text = path.read_text(encoding="ascii", errors="replace")
    except OSError:
        return False
    return any(
        (end := _END_LINE.fullmatch(line)) is not None and end[3] == call
        for line in text.splitlines()
    )


#: What one recompile call came to: ``verdict`` (billed, and the call got the
#: object or the compiler's rejection), ``billed`` (billed, and no verdict
#: reached the caller), ``unknown`` (it may have been billed and no answer said),
#: ``free`` (nothing billed).
type RemoteOutcome = Literal["verdict", "billed", "unknown", "free"]

#: The ledger line's mark for each :data:`RemoteOutcome`.
_OUTCOME_MARKS: dict[RemoteOutcome, str] = {
    "verdict": "1",
    "billed": "b",
    "unknown": "?",
    "free": "0",
}


@dataclass(frozen=True)
class RemoteCompiles:
    """Where one dispatch op call counts its recompile calls, and whom they are for.

    A call to the service appends ``+ <call>`` to *ledger* before anything is
    sent (:meth:`begin`), and one line when it ends (:meth:`record`): its
    :data:`RemoteOutcome` (``1`` billed with a verdict the caller stored, a compiled
    object written or the compiler's rejection; ``b`` billed without one, the
    :attr:`~rebrew.compiler.recompile_client.RecompileError.cost` ``billed`` or an
    object that could not be written; ``?`` billing unknown, the cost ``unknown``;
    ``0`` free), the wall milliseconds the call waited, retries and capacity waits
    included, and the call.  A call begun and never ended (its process killed) is
    unknown.  A line is one ``O_APPEND`` write, so the threads of a batch and the
    child commands an op runs share the file.
    """

    ledger: Path
    attribution: Attribution | None = None

    def environment(self) -> dict[str, str]:
        """The variables that hand this to a child command."""
        return {
            REMOTE_COMPILES_ENV: str(self.ledger),
            **(
                {}
                if self.attribution is None
                else {ATTRIBUTION_ENV: self.attribution.header_value()}
            ),
        }

    def begin(self) -> str:
        """Append a recompile call about to be sent; its id goes to :meth:`record`."""
        call = secrets.token_hex(8)
        # Same lock pair as record/close: a begin racing close must either
        # land before the rename (and be counted) or fail after it, never
        # open the pre-rename inode and write a line nobody reads.
        with _REMOTE_LEDGER_LOCK, _ledger_append_lock(self.ledger):
            self._append(f"+ {call}\n")
        return call

    def record(self, call: str, *, outcome: RemoteOutcome, wait_ms: int) -> None:
        """Append the end of the recompile call :meth:`begin` named *call*.

        A second record for the same call (a replayed ``finally``, a retried
        error path) is a no-op: the call id is the dedup key, checked against
        the ledger under the same append lock the GA log uses, so one remote
        compile can never be counted twice in :meth:`totals`.
        """
        # ``_END_LINE`` only reads a bare unsigned decimal: a negative,
        # float or bool *wait_ms* would write a line totals() then drops,
        # stranding a billed call as unsettled. Clamp at the write so the
        # ledger line always round-trips.
        if isinstance(wait_ms, bool) or not isinstance(wait_ms, int) or wait_ms < 0:
            wait_ms = 0
        line = f"{_OUTCOME_MARKS[outcome]} {wait_ms} {call}\n"
        with _REMOTE_LEDGER_LOCK, _ledger_append_lock(self.ledger):
            if _ledger_has_end(self.ledger, call):
                return
            self._append(line)

    def _append(self, line: str) -> None:
        # No O_CREAT: once the ledger is closed (:meth:`close`), a late writer fails.
        descriptor = os.open(self.ledger, os.O_RDWR | os.O_APPEND)
        try:
            # Terminate a torn tail (a full-disk partial write): without it
            # this line fuses onto the fragment and totals() drops both; a
            # billed call then reads as unsettled and its retry re-records.
            prefix = b""
            size = os.fstat(descriptor).st_size
            if size:
                os.lseek(descriptor, size - 1, os.SEEK_SET)
                if os.read(descriptor, 1) != b"\n":
                    prefix = b"\n"
            data = prefix + line.encode("ascii")
            view = memoryview(data)
            while view:
                written = os.write(descriptor, view)
                if written <= 0:
                    # A begin line cut short (a full disk) must stop the call before it is sent.
                    raise OSError(f"the remote compile ledger took part of a line: {self.ledger}")
                view = view[written:]
            # Durable before return: begin() precedes the billed call it names
            # and record() settles it, so a power loss after the send must not
            # drop either line and read a billed call as never begun. Same
            # discipline as the GA run log's `_append_durable`. Best-effort
            # only where the filesystem refuses fsync outright, matching
            # `fsync_path`: a refused sync must not fail a call already sent.
            try:
                os.fsync(descriptor)
            except OSError:
                logging.getLogger(__name__).warning(
                    "fsync of %s failed; remote compile ledger line may not be durable",
                    self.ledger,
                )
        finally:
            os.close(descriptor)

    def close(self) -> dict[str, int]:
        """Close the ledger to appends and return its :meth:`totals`.

        The ledger is renamed before it is read, so a writer that outlived the call
        fails instead of adding a line nobody reads. Closing twice (a replayed
        error path, a finally block) returns the same totals.
        """
        closed = self.ledger.with_name(f"{self.ledger.name}.closed")
        # Hold the append locks across the rename: record/begin take the
        # same pair, so a writer either lands its line before the rename
        # (counted in the totals below) or opens after it and fails on the
        # missing ledger. Without the lock a record could pass its
        # already-ended check, then write into the renamed inode after the
        # totals were read: a billed call silently dropped from the reply.
        with _REMOTE_LEDGER_LOCK, _ledger_append_lock(self.ledger):
            if not self.ledger.exists() and closed.exists():
                return _ledger_totals(closed.read_text(encoding="ascii", errors="replace"))
            # ``os.replace``, not ``Path.rename``: rename refuses an existing
            # destination on Windows (a recreated ledger closed twice raises
            # ``FileExistsError`` there, and silently discards the first
            # ledger's totals on POSIX). Replace makes both hosts agree.
            Path(self.ledger).replace(closed)
            return _ledger_totals(closed.read_text(encoding="ascii", errors="replace"))

    def totals(self) -> dict[str, int]:
        """``{"count", "billed_undelivered", "unsettled", "wait_ms"}`` over every recorded call.

        ``count`` is the calls billed with a verdict, ``billed_undelivered`` the
        calls billed without one, ``unsettled`` the calls whose billing no answer
        settled, a call begun and never ended among them; each call is in at most one
        of them.  ``wait_ms`` is the total wait of the calls that ended.
        """
        return _ledger_totals(self.ledger.read_text(encoding="ascii", errors="replace"))


#: A whole ledger line: ``+ <call>``, or ``<mark> <wait_ms> <call>``.
_BEGIN_LINE = re.compile(r"\+ ([0-9a-f]{16})")
_END_LINE = re.compile(r"([1b?0]) ([0-9]+) ([0-9a-f]{16})")
#: A ``#line`` directive (group 1), or a comment or literal that can hold its spelling.
_LINE_DIRECTIVE = re.compile(
    r"""/\*.*?(?:\*/|\Z)|//[^\n]*|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'"""
    r"""|(^[ \t]*\#[ \t]*line\b(?:\\\r?\n|[^\n])*)""",
    re.DOTALL | re.MULTILINE,
)
#: A preprocessor line marker in :func:`preprocess_source` output.
_LINE_MARKER = re.compile(r'^[ \t]*#[ \t]*(?:line[ \t]+)?([0-9]+)[ \t]+"([^"]+)"')


def _ledger_totals(text: str) -> dict[str, int]:
    """:meth:`RemoteCompiles.totals` of a ledger's *text*.

    A line cut short (a full disk) is never dropped nor counted twice: a cut begin
    line is an unsettled call, and a cut end line leaves its call's begin line
    without an end, so that call is unsettled.
    """
    totals = dict.fromkeys(("count", "billed_undelivered", "unsettled", "wait_ms"), 0)
    member = {"1": "count", "b": "billed_undelivered", "?": "unsettled"}
    begun: set[str] = set()
    ended: dict[str, tuple[str, int]] = {}
    for line in text.splitlines():
        if begin := _BEGIN_LINE.fullmatch(line):
            begun.add(begin[1])
        elif end := _END_LINE.fullmatch(line):
            mark, waited, call = end.groups()
            # Bound the digit string before ``int()``: a corrupt ledger line
            # with >4300 digits raises ``ValueError`` (Python's int-string
            # conversion limit) out of ``close()``, losing every other call's
            # totals. A wait that long is unmeasured, so it reads as 0 while
            # the call still counts by its mark.
            digits = waited.lstrip("0") or "0"
            waited_ms = int(digits) if len(digits) <= 19 else 0
            # First end wins: a duplicated end line (a replayed finally, a
            # retry after a partial write) describes the same call, so it
            # must not double-count the call or its wait.
            ended.setdefault(call, (mark, waited_ms))
        elif line.startswith("+"):
            totals["unsettled"] += 1
    for mark, waited in ended.values():
        if mark in member:
            totals[member[mark]] += 1
        totals["wait_ms"] += waited
    totals["unsettled"] += len(begun - ended.keys())
    return totals


#: The op call in flight in this thread; a child command reads its own from the environment.
_REMOTE_COMPILES: ContextVar[RemoteCompiles | None] = ContextVar(
    "rebrew_remote_compiles", default=None
)


def current_remote_compiles() -> RemoteCompiles | None:
    """The :class:`RemoteCompiles` of the op call this compile serves, or ``None`` outside one."""
    current = _REMOTE_COMPILES.get()
    if current is not None:
        return current
    ledger = os.environ.get(REMOTE_COMPILES_ENV)
    if not ledger:
        return None

    raw = os.environ.get(ATTRIBUTION_ENV)
    try:
        attribution = None if raw is None else Attribution(**json.loads(raw))
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"{ATTRIBUTION_ENV} is not an attribution: {exc}") from None
    return RemoteCompiles(Path(ledger), attribution)


@contextlib.contextmanager
def counting_remote_compiles(remote: RemoteCompiles) -> Generator[RemoteCompiles]:
    """Count the recompile calls made in this context, threads it starts excluded."""
    token = _REMOTE_COMPILES.set(remote)
    try:
        yield remote
    finally:
        _REMOTE_COMPILES.reset(token)


_service_gates_lock = threading.Lock()
#: One gate per (service URL, concurrency): every compile of the process to
#: that service shares its slots and its Retry-After hold-off.
_service_gates: dict[tuple[str, int], ServiceGate] = {}
#: Active leases per gate. An active gate cannot be evicted, or a later call
#: would create a second semaphore for the same service and exceed its bound.
_service_gate_users: dict[tuple[str, int], int] = {}
#: A long-lived worker can visit many project roots and service URLs. Keep the
#: idle registry bounded; active gates may temporarily exceed this cap.
_SERVICE_GATES_MAX = 32


def _evict_idle_service_gates_locked() -> None:
    """Trim the registry to its cap without dropping an active gate."""
    while len(_service_gates) > _SERVICE_GATES_MAX:
        victim = next((entry for entry in _service_gates if entry not in _service_gate_users), None)
        if victim is None:
            break
        evicted = _service_gates.pop(victim)
        evicted.close()


def _service_gate_locked(url: str, concurrency: int) -> ServiceGate:
    """Look up or create a gate and evict idle entries; caller holds the registry lock."""
    key = (url, concurrency)
    gate = _service_gates.pop(key, None)
    if gate is None:
        gate = ServiceGate(concurrency)
    _service_gates[key] = gate
    _evict_idle_service_gates_locked()
    return gate


@contextlib.contextmanager
def _service_gate_scope(url: str, concurrency: int) -> Generator[ServiceGate]:
    """Lease one shared service gate and release its registry claim on every exit."""
    key = (url, concurrency)
    with _service_gates_lock:
        gate = _service_gate_locked(url, concurrency)
        _service_gate_users[key] = _service_gate_users.get(key, 0) + 1
    try:
        yield gate
    finally:
        with _service_gates_lock:
            users = _service_gate_users[key] - 1
            if users:
                _service_gate_users[key] = users
            else:
                del _service_gate_users[key]
            _evict_idle_service_gates_locked()


def _recompile_http_timeout(
    cfg: Any, *, empty: float = DEFAULT_COMPILE_TIMEOUT, override: float | None = None
) -> float:
    """HTTP client timeout: ``compile_timeout`` plus transport overhead, always finite.

    A hand-mutated or overlay ``compile_timeout`` of NaN/inf is truthy, so
    ``float(nan or default)`` used to build an httpx client that never
    expires. Missing attributes still default to ``DEFAULT_COMPILE_TIMEOUT``;
    a falsy stored value falls back to *empty* (``0`` for the feature probe).
    Non-finite, non-numeric, bool, and non-positive bases fall back the same
    way, mirroring :func:`rebrew.compiler.toolchain.finite_compile_timeout`
    and ``rebrew.decompme._http_timeout``: validating only after ``+ 120``
    let a negative override through as a shortened-but-positive timeout and
    a huge int through as an effectively unbounded client.
    """
    base: Any = (
        override
        if override is not None
        else getattr(cfg, "compile_timeout", DEFAULT_COMPILE_TIMEOUT)
    )
    if (
        isinstance(base, bool)
        or not isinstance(base, (int, float))
        or (isinstance(base, float) and not math.isfinite(base))
        or base <= 0
    ):
        base = empty
    if isinstance(base, (int, float)) and not isinstance(base, bool) and base == 0:
        # ``empty=0`` sentinel (feature probe): no base, transport overhead only.
        return 120.0
    if (
        isinstance(base, bool)
        or not isinstance(base, (int, float))
        or (isinstance(base, float) and not math.isfinite(base))
        or base <= 0
    ):
        base = DEFAULT_COMPILE_TIMEOUT
    base = min(base, MAX_COMPILE_TIMEOUT)
    return float(base) + 120.0


def _recompile_concurrency(cfg: Any) -> int:
    """Positive remote-compile concurrency from *cfg*, or the project default.

    ``int(getattr(...))`` truncated ``2.9`` to 2 and turned ``True`` into 1;
    a mutated ``0`` then raised in :class:`ServiceGate`. Only an integral
    value in ``1..MAX_RECOMPILE_CONCURRENCY`` is admitted.
    """
    parsed = try_parse_int(getattr(cfg, "recompile_concurrency", DEFAULT_RECOMPILE_CONCURRENCY))
    if parsed is None or parsed < 1:
        return DEFAULT_RECOMPILE_CONCURRENCY
    return min(parsed, MAX_RECOMPILE_CONCURRENCY)


def _recompile_retries(cfg: Any) -> int:
    """Non-negative remote-compile retries from *cfg*, or the project default.

    ``int(getattr(...))`` truncated ``2.9`` to 2 and turned ``True`` into 1;
    a negative value then raised in :func:`compile_source`. Only an integral
    value in ``0..MAX_RECOMPILE_RETRIES`` is admitted (0 means one attempt).
    """
    parsed = try_parse_int(getattr(cfg, "recompile_retries", DEFAULT_RECOMPILE_RETRIES))
    if parsed is None or parsed < 0:
        return DEFAULT_RECOMPILE_RETRIES
    return min(parsed, MAX_RECOMPILE_RETRIES)


def _shared_recompile_client(timeout: float) -> Any:
    """Return the process-wide ``httpx.Client`` for the recompile backend.

    A client per compile opened a fresh TCP/TLS connection each time and
    left one TIME_WAIT socket behind per candidate, so a long GA run on the
    remote backend could exhaust ephemeral ports.  One pooled client per
    *timeout* is reused by every thread (``httpx.Client`` is thread-safe)
    and closed at exit.

    The returned client is already retained: a nonzero inflight count is
    recorded in the same critical section that hands it out.  Retaining
    separately would leave a window where a concurrent eviction reads a
    zero count and closes a client another thread is about to use.  Pair
    every call with :func:`_recompile_release`.
    """
    import httpx

    with _recompile_client_lock:
        client = _recompile_clients.pop(timeout, None)
        if client is not None:
            _recompile_clients[timeout] = client  # refresh LRU order
            _recompile_inflight[id(client)] = _recompile_inflight.get(id(client), 0) + 1
            return client
        while len(_recompile_clients) >= _RECOMPILE_CLIENTS_MAX:
            victim = _recompile_clients.pop(next(iter(_recompile_clients)))
            if _recompile_inflight.get(id(victim), 0) > 0:
                _recompile_retired.append(victim)
                # Soft cap, like the service gates: a retired client still
                # held by an in-flight compile is never closed under its
                # holder (``_recompile_release`` closes it instead); only
                # an unheld overflow entry is dropped here.
                while len(_recompile_retired) > _RECOMPILE_RETIRED_MAX:
                    overflow = next(
                        (
                            entry
                            for entry in _recompile_retired
                            if _recompile_inflight.get(id(entry), 0) <= 0
                        ),
                        None,
                    )
                    if overflow is None:
                        break
                    _recompile_retired.remove(overflow)
                    _recompile_inflight.pop(id(overflow), None)
                    overflow.close()
            else:
                _recompile_inflight.pop(id(victim), None)
                victim.close()
        client = httpx.Client(timeout=timeout, trust_env=False)
        _recompile_clients[timeout] = client
        _recompile_inflight[id(client)] = 1
        return client


def _recompile_release(client: Any) -> None:
    """Drop one hold; close *client* if eviction already retired it.

    A client no longer in either registry (closed at the atexit sweep)
    releases as a no-op, not a second close."""
    with _recompile_client_lock:
        key = id(client)
        held = _recompile_inflight.get(key)
        if held is not None and held > 1:
            _recompile_inflight[key] = held - 1
            return
        _recompile_inflight.pop(key, None)
        if client in _recompile_retired:
            _recompile_retired.remove(client)
            client.close()


def _close_recompile_client() -> None:
    """Close the shared recompile clients (``atexit`` hook)."""
    with _recompile_client_lock:
        clients = [*_recompile_clients.values(), *_recompile_retired]
        _recompile_clients.clear()
        _recompile_retired.clear()
        # In-flight holds are keyed by ``id(client)``: dropping the clients
        # without their counts leaves stale entries a future client whose
        # ``id`` the allocator reuses would inherit, so eviction would
        # defer its close as if still held (or a release would drain a
        # phantom hold). Clear them with the registries, under the lock.
        _recompile_inflight.clear()
    with contextlib.ExitStack() as cleanup:
        for client in clients:
            cleanup.callback(client.close)


# cordis-boundary: process lifetime; a shared client outlives any component,
# so the inverse is an atexit close, not a context disposal.
atexit.register(_close_recompile_client)


@dataclass(frozen=True, slots=True)
class RemoteBundle:
    """The project headers a remote compile ships beside its source.

    *source_dir* is the source's project-relative directory (``""`` for the
    project root), where the service runs the compiler.  *includes* maps each
    header's project-relative path to its text.  *flags* are the compile flags
    with every project include directory spelled relative to *source_dir*.
    """

    source_dir: str
    includes: dict[str, str]
    flags: list[str]

    @property
    def digest(self) -> str:
        """SHA-256 over the source directory and each header's path and bytes.

        Paths encode with ``surrogateescape``: a header named with
        non-UTF-8 bytes reaches the bundle as surrogateescape text, and
        the digest must hash the on-disk bytes (distinct names stay
        distinct) rather than crash before the bundle validation that
        refuses such a name cleanly.
        """
        h = hashlib.sha256(self.source_dir.encode("utf-8", "surrogateescape") + b"\0")
        for path, text in sorted(self.includes.items()):
            h.update(path.encode("utf-8", "surrogateescape") + b"\0")
            h.update(hashlib.sha256(text.encode("utf-8", "surrogateescape")).digest())
        return h.hexdigest()


#: The project directory toolchain layouts live in (``toolchain/msvc/...``,
#: :func:`rebrew.compiler.toolchain.resolve_msvc_toolchain`).
_PROJECT_TOOLCHAIN_DIR = "toolchain"


def _not_run(
    backend_errors: list[RebrewError] | None,
    message: str,
    *,
    kind: ToolchainErrorKind,
    name: str,
    retryable: bool = False,
) -> tuple[None, str]:
    """A compile that never reached the toolchain's verdict on the source.

    Records a :class:`ToolchainError` in *backend_errors* so
    :func:`~rebrew.compiler.result.classify_compare_result` attaches it and
    classifies the outcome as ``NOT_RUN`` (no compiler verdict). A
    ``COMPILE_ERROR`` without a structured ``error`` is the compiler rejecting
    the source.
    """
    if backend_errors is not None:
        backend_errors.append(ToolchainError(message, kind=kind, name=name, retryable=retryable))
    return None, message


def _within(path: Path, root: Path) -> bool:
    return path == root or path.is_relative_to(root)


def local_include_order(
    cfg: ProjectConfig,
    src_parent: Path,
    flags: list[str],
    extra_include_dirs: list[str] | None,
    *,
    spec: ToolchainSpec | None = None,
    known_include_dirs: set[str] | None = None,
) -> tuple[list[str], list[str]]:
    """Include directories a local compile searches before and after *flags*' own.

    The source's directory comes first, then *extra_include_dirs* (the
    original source's directory when the compile runs a temp copy), as a
    compiler run in the source's directory searches it; the configured
    ``[compiler] includes`` directory comes last unless the toolchain image
    already carries it.  :func:`remote_include_bundle`, the compile cache key and
    ``rebrew.verify.hash.entry_headers_fp`` keep the same order.

    *known_include_dirs* lets a caller that already extracted the flags'
    dirs (``entry_headers_fp``) pass them in instead of re-scanning *flags*.
    """
    lead = [str(src_parent), *(d for d in extra_include_dirs or [] if d)]
    inc_path = compiler_dir(getattr(cfg, "compiler_includes", None))
    if inc_path:
        inc_path = str(cfg.root / inc_path)
    image_has_headers = (
        spec is not None
        and spec.image is not None
        and inc_path
        and _is_vendored_toolchain_tree(Path(inc_path))
    )
    tail = [inc_path] if inc_path and not image_has_headers else []
    known = (
        known_include_dirs if known_include_dirs is not None else set(extract_include_dirs(flags))
    )
    return [d for d in lead if d not in known], [d for d in tail if d not in known]


def remote_include_bundle(
    cfg: ProjectConfig,
    spec: ToolchainSpec | None,
    source_text: str,
    flags: list[str],
    src_parent: Path,
    extra_include_dirs: list[str] | None = None,
    *,
    read_cache: dict[str, tuple[tuple[int, int, int, int], tuple[int, int, int, int], bytes]]
    | None = None,
) -> RemoteBundle | None:
    """The include bundle a remote compile of *source_text* ships, or None.

    None when the source reads no project header: the service compiles the
    text alone.  Otherwise the bundle holds every header the include closure
    (:func:`rebrew.compiler.cache.scan_include_closure`) reaches through the
    directories a local compile searches, in its order
    (:func:`local_include_order`), except a ``[compiler] includes`` directory
    under the project's ``toolchain/`` layout or outside the project: that is
    the toolchain's own header tree, which the service's image carries.  Its
    flags name the directories relative to the source's directory.

    Raises :class:`~rebrew.compiler.recompile_client.RecompileError`
    (``kind="validation"``) when the headers cannot ship: an ``#include`` a
    macro computes, a header outside the project root or not UTF-8, or a DOS
    toolchain, whose wrapper stages its own include tree.
    """
    from rebrew.compiler.cache import scan_include_closure

    root = resolved_path(Path(cfg.root))
    lead, tail = local_include_order(cfg, src_parent, flags, extra_include_dirs, spec=spec)
    # [compiler] includes outside the project, or in its toolchain layout
    # (``toolchain/``, resolve_msvc_toolchain), is the toolchain's own header
    # tree, which the service's image carries: neither searched nor shipped.
    toolchain_dir = root / _PROJECT_TOOLCHAIN_DIR
    tail = [
        d
        for d in tail
        if _within((resolved_d := resolved_path(Path(d))), root)
        and not resolved_d.is_relative_to(toolchain_dir)
    ]
    search = [*lead, *extract_include_dirs(flags, tail=tail)]
    anchor = next(
        (
            candidate
            for d in (str(src_parent), *(extra_include_dirs or []))
            if d and _within((candidate := resolved_path(Path(d))), root)
        ),
        root,
    )
    msvc = spec is None or spec.flags_style == "msvc"

    def spelled(path: str) -> str | None:
        original = Path(path)
        if not original.is_absolute():
            return None
        resolved = original.resolve()
        if not _within(resolved, root):
            return None
        return Path(os.path.relpath(resolved, anchor)).as_posix()

    prefix = "/I" if msvc else "-I"
    rewritten = [prefix + d for d in map(spelled, lead) if d is not None]
    forced: list[str] = []
    flags_changed = False
    tokens = iter(_merged_include_tokens(flags))
    for flag in tokens:
        option, separator, operand = flag, "", ""
        if flag in ("-isystem", "-include", "--include"):
            operand = next(tokens, "")
            separator = " "
        elif flag.startswith(("-include=", "--include=")):
            option, separator, operand = flag.partition("=")
        elif flag.startswith("-isystem"):
            option, operand = "-isystem", flag[len("-isystem") :]
        elif path := _include_dir_of(flag):
            option, operand = flag[:2], path
        path = operand.strip('"').strip("'")
        relative = spelled(path) if path else None
        is_forced = option in ("-include", "--include")
        if is_forced:
            if not path or any(ch in path for ch in '"\r\n'):
                raise RecompileError("has an invalid forced include", kind="validation")
            if Path(path).is_absolute() and relative is None:
                raise RecompileError(f"reads {path}, outside the project root", kind="validation")
            forced.append(f'#include "{path}"')
        flags_changed |= relative is not None and (is_forced or option == "-isystem")
        if separator == " ":
            rewritten.extend((option, relative or operand))
        else:
            rewritten.append(flag if relative is None else f"{option}{separator}{relative}")
    rewritten += [prefix + d for d in map(spelled, tail) if d is not None]

    contents: dict[str, bytes] = {}
    try:
        headers, computed, _stats, _consistent = scan_include_closure(
            "\n".join([*forced, source_text]) if forced else source_text,
            str(anchor),
            tuple(dict.fromkeys(search)),
            contents=contents,
            msvc_include_parents=msvc,
            # Stat-keyed header-read memo: a caller bundling many sources
            # shares one dict so each header is read+hashed once per scan
            # pass, not once per source (entries miss on any stat change).
            read_cache=read_cache,
        )
    except ValueError as exc:
        raise RecompileError(
            f"has an #include a bundle cannot resolve ({exc})", kind="validation"
        ) from None
    if computed:
        raise RecompileError(
            "computes an #include (a macro names the header), which a bundle cannot resolve",
            kind="validation",
        )
    if not headers and not flags_changed:
        return None
    if headers and spec is not None and spec.effective_arg_style == "dos":
        raise RecompileError(
            f"reads project headers, and the {spec.name} wrapper stages its own include tree",
            kind="validation",
        )
    includes: dict[str, str] = {}
    for header in headers:
        path = Path(header)
        if not _within(path, root):
            raise RecompileError(f"reads {path}, outside the project root", kind="validation")
        name = path.relative_to(root).as_posix()
        try:
            # utf-8-sig: the BOM is framing (``read_source_text`` strips it
            # the same way); shipping it would put a leading U+FEFF in the
            # bundle text the service compiles.  Genuinely non-UTF-8 bytes
            # still refuse below: the wire takes UTF-8 text only.
            includes[name] = contents[header].decode("utf-8-sig")
        except UnicodeDecodeError:
            raise RecompileError(
                f"reads {name}, which is not UTF-8 text", kind="validation"
            ) from None

    return RemoteBundle(
        source_dir="" if anchor == root else anchor.relative_to(root).as_posix(),
        includes=includes,
        flags=rewritten,
    )


def remote_bundles_supported(cfg: ProjectConfig) -> bool | None:
    """Whether the configured recompile service takes include bundles.

    ``None`` when no remote backend is configured, or the service could not be
    asked (unreachable, a malformed reply): the compile itself then reports
    that failure.  Uses the client the compile would use.
    """
    from rebrew.compiler.recompile_client import accepts_include_bundles

    url = recompile_url(cfg)
    # A bad socket spelling refuses here instead of silently reading as a
    # job compile (``None`` = ask per compile) and losing the real cause. The
    # compile itself reports the same refusal before it sends anything.
    check_env_job_compile_socket(os.environ.get("REBREW_JOB_COMPILE_SOCKET", ""))
    if url is None or os.environ.get("REBREW_JOB_COMPILE_SOCKET"):
        # A job compile asks through its own socket client, per compile.
        return None
    # empty=0 keeps the prior "unset timeout → 120s transport only" probe budget.
    timeout = _recompile_http_timeout(cfg, empty=0)
    client = _shared_recompile_client(timeout)
    try:
        return accepts_include_bundles(url, client=client)
    except RecompileError:
        return None
    finally:
        _recompile_release(client)


#: The jobs owner's compile socket, the base URL a job compiles through, and the
#: capability file the job presents to the Relumea jobs owner.
_JOB_COMPILE_SOCKET = "/run/rebrew-job/owner.sock"
_JOB_COMPILE_URL = "http://rebrew-job"
_JOB_CAPABILITY_FILE = Path("/run/rebrew-job/capability")


def _job_compile_client(url: str, timeout: float, headers: Mapping[str, str]) -> Any:
    """An ``httpx.Client`` on the jobs owner's compile socket, presenting the job's capability.

    Returns ``(message, kind)`` instead when the transport is misconfigured
    (``validation``) or the capability cannot be read (``invocation``).  The
    caller closes the client.
    """
    import httpx

    if (
        os.environ.get("REBREW_JOB_COMPILE_SOCKET") != _JOB_COMPILE_SOCKET
        or url != _JOB_COMPILE_URL
    ):
        return "Invalid job compile transport configuration", "validation"
    try:
        capability = _JOB_CAPABILITY_FILE.read_text(encoding="ascii").strip()
    except OSError, UnicodeError:
        return "Job compile capability unavailable", "invocation"
    if len(capability) != 64 or any(c not in "0123456789abcdef" for c in capability):
        return "Invalid job compile capability", "validation"
    return httpx.Client(
        timeout=timeout,
        transport=httpx.HTTPTransport(uds=_JOB_COMPILE_SOCKET),
        trust_env=False,
        headers={"X-Rebrew-Job-Capability": capability, **headers},
    )


#: Seconds the read of a recompile service's compiler listing may take: a small
#: document, so a service that does not answer it within this is not waited on
#: for a compile's whole timeout.
LISTING_TIMEOUT_SECONDS = 10.0


def remote_installed_compilers(cfg: ProjectConfig) -> frozenset[str] | None:
    """The compilers the configured recompile service lists as installed on its deployment.

    ``None`` when nothing is to be held back: no remote backend is configured,
    a listing that names no installed compiler (recompile before 13; see
    :func:`~rebrew.compiler.recompile_client.installed_compilers`), or a
    listing that could not be read, in which case the compile itself reports
    the service's failure.  Uses the client the compile would use (a job's
    asks the jobs owner's mediator, which lists only the job's compilers); the
    answer, or a failed read, is kept for the listing's 30-second window.  The
    read waits for the service gate the compiles share, and is not sent when
    it could not finish within :data:`LISTING_TIMEOUT_SECONDS` before the call's
    deadline.
    """
    import time

    from rebrew.compiler.recompile_client import installed_compilers

    url = recompile_url(cfg)
    if url is None:
        return None
    # A bad socket spelling is a configuration error this listing must name,
    # not a tuple refusal to swallow here: returning ``None`` would read as
    # "nothing held back" and let the compile fall through to the same
    # misconfiguration with a worse message. The compile itself reports the
    # same refusal before it sends anything.
    check_env_job_compile_socket(os.environ.get("REBREW_JOB_COMPILE_SOCKET", ""))
    called_by = call_deadline()
    deadline = None if called_by is None else called_by - LISTING_TIMEOUT_SECONDS
    if deadline is not None and time.monotonic() >= deadline:
        return None  # the compile refuses itself at the deadline
    job = os.environ.get("REBREW_JOB_COMPILE_SOCKET")
    client = (
        _job_compile_client(url, LISTING_TIMEOUT_SECONDS, {})
        if job
        else _shared_recompile_client(LISTING_TIMEOUT_SECONDS)
    )
    if isinstance(client, tuple):
        return None  # the compile reports the misconfigured job transport
    try:
        concurrency = _recompile_concurrency(cfg)
        with _service_gate_scope(url, concurrency) as gate, gate.attempt(deadline, time.sleep):
            return installed_compilers(url, client=client)
    except RecompileError as exc:
        logging.getLogger(__name__).warning("recompile %s compiler listing unread: %s", url, exc)
        return None
    finally:
        if job:
            client.close()
        else:
            _recompile_release(client)


def compiler_not_offered(cfg: ProjectConfig, profile: str) -> RebrewError | None:
    """The refusal of a compile with *profile*, when that compiler is not offered.

    A :class:`~rebrew.compiler.toolchain.CompilerNotOffered`: ``error_code``
    ``compiler_withdrawn`` when the registry withdrew the profile (any backend;
    the message carries the reason), ``compiler_not_installed`` when the remote
    compile service lists it as not installed (:func:`remote_installed_compilers`).
    ``None`` when the compile may run.  Nothing is sent or billed.
    """
    from rebrew.compiler.recompile_client import COMPILER_NOT_INSTALLED
    from rebrew.compiler.toolchain import withdrawn_refusal

    spec = toolchain_registry.TOOLCHAINS.get(profile)
    refused = withdrawn_refusal(spec) if spec is not None else None
    if refused is not None:
        return refused
    if recompile_url(cfg) is None:
        return None
    try:
        installed = remote_installed_compilers(cfg)
    except ConfigError as exc:
        # The listing's configuration error (a bad job-socket spelling) is
        # this compile's refusal, in the shape every caller already renders;
        # a bare raise here would escape those callers unchecked. It rides
        # ``compiler_not_installed`` so the ops closed set maps it without a
        # new code; the message carries the knob's own name.
        return CompilerNotOffered(str(exc), error_code=COMPILER_NOT_INSTALLED, name=profile)
    if installed is None or profile in installed:
        return None
    return CompilerNotOffered(
        f"the recompile service has not installed compiler {profile!r}: nothing was compiled",
        error_code=COMPILER_NOT_INSTALLED,
        name=profile,
    )


def _compile_via_recompile(
    cfg: ProjectConfig,
    source_path: Path,
    all_flags: list[str],
    workdir: Path,
    obj_name: str,
    profile: str,
    emit_assembly: bool,
    source_text: str | None = None,
    backend_errors: list[RebrewError] | None = None,
    bundle: RemoteBundle | None = None,
    remote_compiles: list[dict[str, Any]] | None = None,
    timeout: float | None = None,
) -> tuple[str | None, str]:
    """Compile one source through the recompile HTTP service.

    The source text plus the fully-resolved flag list go in one
    ``POST /api/v1/compile``; the returned artifact bytes are written to
    *workdir* / *obj_name*.  A source that reads project headers ships them
    as *bundle* (:func:`remote_include_bundle`); the caller then passes the
    bundle's flags, whose include directories are paths inside it.

    *source_text* overrides the file's own content: the caller passes the
    merged context+source compile unit, so the service compiles exactly what
    the local backend would.

    A :class:`rebrew.compiler.recompile_client.RecompileError` is also appended to
    *backend_errors* when given, so a caller that returns the result to a
    library consumer (``compile_and_compare``) can attach the structured
    fields (``kind``, ``status_code``, ``retryable``) to the
    :class:`CompareResult` instead of leaving a message string behind.  A
    successful compile appends what it ran with (``CompareResult.remote_compile``)
    to *remote_compiles* when given.
    """
    import time

    from rebrew.compiler.recompile_client import compile_source

    url = recompile_url(cfg)
    assert url is not None, "recompile backend selected without a URL"
    try:
        _check_recompile_key_destination(cfg, url)
    except ConfigError as exc:
        return _not_run(backend_errors, str(exc), kind="validation", name=profile)
    if source_text is None:
        try:
            source_text = source_path.read_text(encoding="utf-8", errors="surrogateescape")
        except OSError as exc:
            return _not_run(
                backend_errors,
                f"Failed to read source for recompile upload: {exc}",
                kind="invocation",
                name=profile,
            )
    spec = toolchain_registry.TOOLCHAINS.get(profile)
    pe_runner = image_runner_override(spec) if spec is not None else pe_runner_override()
    timeout = _recompile_http_timeout(cfg, override=timeout)
    # The service stores flags in NFC and caps that form's UTF-8 bytes, and
    # the job Intent below hashes the flag list.  Normalize once here so the
    # Intent names the compile the service fingerprints, instead of a
    # decomposed spelling the service rewrites. ASCII flags are already NFC.
    all_flags = [
        flag if flag.isascii() else unicodedata.normalize("NFC", flag) for flag in all_flags
    ]
    # A misspelled socket must refuse here rather than route over TCP (the
    # key gate above only runs on some paths). Same parser ``cfg effective``
    # reports, so the two agree.
    check_env_job_compile_socket(os.environ.get("REBREW_JOB_COMPILE_SOCKET", ""))
    job_socket = os.environ.get("REBREW_JOB_COMPILE_SOCKET")
    if job_socket:
        import json as _json

        # Intent is the job's dedup token for a logical compile: deterministic
        # from (compiler, source, flags, filename, emit_assembly, and the
        # include bundle's digest when there is one), never random, so a
        # crash-restart inside the job replays the same intent and the
        # mediator returns the retained result instead of re-executing the
        # upstream compile. The mediator sends upstream its own random
        # Idempotency-Key per attempt: the same key again after an ambiguous
        # outcome, a new one after a refusal without a verdict
        # (Relumea's compile mediator).
        logical: dict[str, Any] = {
            "compiler": profile,
            "source": source_text,
            "flags": all_flags,
            "filename": source_path.name,
            "emit_assembly": emit_assembly,
        }
        if bundle is not None:
            logical["bundle"] = bundle.digest
        if pe_runner:
            logical["pe_runner"] = pe_runner
        intent = hashlib.sha256(
            _json.dumps(logical, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        job = _job_compile_client(url, timeout, {"X-Rebrew-Compile-Intent": intent})
        if isinstance(job, tuple):
            message, kind = job
            return _not_run(backend_errors, message, kind=kind, name=profile)
        client = job
    else:
        client = _shared_recompile_client(timeout)
    waited_from = time.monotonic()
    outcome: RemoteOutcome = "free"
    call = None
    remote = None
    called_by = None
    try:
        # Deadline/ledger resolution belongs inside the guarded body: each
        # raises on a poisoned environment or a full/closed ledger, and the
        # ``finally`` below must still release the client hold (a job client
        # close, a shared client's in-flight slot) instead of stranding it
        # per failure in a long-lived worker.
        # An attempt may start only while a whole request still fits before
        # the call's deadline.
        called_by = call_deadline()
        remote = current_remote_compiles()
        if remote is not None:
            call = remote.begin()
        concurrency = _recompile_concurrency(cfg)
        with _service_gate_scope(url, concurrency) as gate:
            res = compile_source(
                url,
                compiler=profile,
                source=source_text,
                flags=all_flags,
                filename=source_path.name,
                timeout=timeout,
                emit_assembly=emit_assembly,
                client=client,
                includes=bundle.includes if bundle is not None else None,
                source_dir=bundle.source_dir if bundle is not None else "",
                # A service with no room (capacity, 429, 503) is waited out until
                # the deadline; other transient failures are retried
                # `[compiler] recompile_retries` times (default 2), so a deployment
                # pointing at a slow or flaky service can raise or drop it.  The
                # job socket's mediator keys each retry as recompile requires.
                retries=_recompile_retries(cfg),
                gate=gate,
                deadline=None if called_by is None else called_by - timeout,
                attribution=None if remote is None else remote.attribution,
                pe_runner=pe_runner,
                from_project=recompile_url_from_project(cfg),
            )
        # Billed; the verdict counts once it is stored (the object written).
        outcome = "billed"
        if not res.ok:
            outcome = "verdict"
            err = compiler_error_excerpt(res.log or "", limit=400)
            return None, err or "recompile service reported failure with no log"
        if res.obj_bytes is None:
            return None, "recompile service reported an object it did not deliver"
        obj_file = workdir / obj_name
        try:
            obj_file.write_bytes(res.obj_bytes)
        except OSError as exc:
            return _not_run(
                backend_errors,
                f"Failed to write recompile artifact: {exc}",
                kind="invocation",
                name=profile,
            )
        outcome = "verdict"
    except RecompileError as exc:
        outcome = exc.cost
        if backend_errors is not None:
            backend_errors.append(exc)
        return None, f"recompile service error: {exc}"
    finally:
        # Release the client first: a failed ledger record (closed/full
        # ledger) must not strand a job client or a shared client's
        # in-flight slot in a long-lived worker.
        try:
            if job_socket:
                client.close()
            else:
                _recompile_release(client)
        finally:
            if remote is not None and call is not None:
                # Guard before round(): round(inf) raises OverflowError and
                # round(nan) ValueError inside this finally, masking the
                # compile outcome; a backwards clock would write a negative
                # wait the ledger reader drops. A finite but huge elapsed
                # (mocked clock jump past ~1e16 ms) can still OverflowError
                # on some platforms — catch that too. An unmeasured wait
                # reads as 0 in the ledger (the line must round-trip), but
                # say so: 0.0 silently deciding latency verdicts is the
                # silent-fallback fault this guard exists to name.
                waited_ms = (time.monotonic() - waited_from) * 1000.0
                wait_ms = 0
                wait_unmeasured = not (math.isfinite(waited_ms) and waited_ms >= 0)
                if not wait_unmeasured:
                    try:
                        wait_ms = round(waited_ms)
                    except OverflowError, ValueError:
                        wait_unmeasured = True
                if wait_unmeasured:
                    logging.getLogger(__name__).warning(
                        "recompile wait unmeasured (bad monotonic read); ledger wait_ms=0 decides nothing for this call"
                    )
                remote.record(call, outcome=outcome, wait_ms=wait_ms)
    record: dict[str, Any] = {"flags": list(all_flags), "execution": res.execution}
    if bundle is not None:
        record["source_dir"] = bundle.source_dir
        record["includes"] = [
            {"path": path, "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()}
            for path, text in sorted(bundle.includes.items())
        ]
    if remote_compiles is not None:
        remote_compiles.append(record)
    return str(obj_file), ""


def contextualized_source(
    compile_context: CompileContext | None,
    source_text: str,
    source_name: str,
) -> str:
    """Merge *compile_context* and *source_text* into one compilable unit.

    The unit is the context's declarations followed by the function body,
    each introduced by ``#line 1 "<file>"`` so a compiler diagnostic names
    the file the offending line came from instead of blaming the source for
    a context error (or vice versa).  decomp.me's compiler wrapper delimits
    its scratch the same way.

    Probed by compiling a unit with the directives through every C toolchain
    in the registry: MSVC 1.52, MSVC 6.0, gcc-14.2.0, clang-18.1.8,
    mingw-16.2.0, watcom-2.0-win16/-win32, and borland-3.1/-5.5 all accept
    ``#line N "file"`` and report the logical name in diagnostics
    (``src.c(1) : error C2059``, ``src.c:1:31: error:``, ``Error! E1063``,
    ``Error E2188 src.c 1:``).  None rejects it, so the behaviour is not gated
    on the compiler; a future toolchain that does reject it must be gated
    here.

    An empty context returns *source_text* unchanged: a context that carries
    no declarations must not alter the compile unit (or, through it, the
    compile-cache key).
    """
    if compile_context is None or not compile_context.text:
        return source_text
    return (
        f'#line 1 "{CONTEXT_UNIT_NAME}"\n'
        f"{compile_context.text.rstrip()}\n"
        f'#line 1 "{source_name}"\n'
        f"{source_text}"
    )


def _cache_src_name(name: str) -> str:
    """The source name as the compiler sees it, for cache keys.

    A leading ``@`` or ``-`` would be read by the compiler as a response
    file or an option rather than a source, so both the compile command and
    the cache key spell it ``./name``.
    """
    return "./" + name if name.startswith(("@", "-")) else name


def _batch_key(key: str) -> str:
    """Cache key of the object that a batch compile gave for the inputs of *key*.

    VC6 can emit other code for a file in a batch than alone, so the two never
    share an entry.
    """
    return hashlib.sha256(f"batch\0{key}".encode()).hexdigest()


def _cache_key_for(
    cfg: ProjectConfig,
    spec: ToolchainSpec | None,
    source_content: str,
    src_name: str,
    all_flags: list[str],
    src_parent: Path,
    extra_include_dirs: list[str] | None,
    source_ext: str,
    *,
    image_id: str | None = None,
) -> str | None:
    """Compile-cache key of a single-file compile, or None.

    None means this compile has no immutable toolchain identity, so the
    caller must not read or write the cache.  That is a remote recompile
    (the service response carries no image id), an image whose admitted id
    is missing or malformed, a native binary that cannot be hashed, or no
    spec at all.  *image_id* is the id already admitted for this compile.
    A batch-built object goes under :func:`_batch_key` of this key.
    """
    backend = (
        getattr(cfg, "execution_backend", "")
        or os.environ.get("REBREW_CONTAINER_RUNTIME", "").strip()
    )
    if backend in ("unshare", *CONTAINERD_SHIMS) and spec is not None and spec.image is None:
        return None
    # Remote results are not cached.  A local Docker id is not the identity
    # of the service's runner, and the response has no image id of its own.
    if spec is not None and recompile_url(cfg) is not None:
        return None
    if spec is not None and spec.image is not None:
        toolchain_id = _toolchain_cache_id(spec, image_id)
        if toolchain_id is None:
            return None
        backend_id = compiler_backend_identity(backend)
        if backend_id:
            toolchain_id += ":" + backend_id
        if backend == "unshare" and getattr(cfg, "gust_guest_root", False):
            toolchain_id += ":gust-guest-root-v1"
        if runner := image_runner_override(spec):
            toolchain_id += ":pe-runner=" + runner
    elif spec is not None:
        # Native (host) spec: the compiler binary is the toolchain.  Two
        # native compilers must never share a cache entry, and neither may
        # a compiler upgrade (see _native_toolchain_id).
        toolchain_id = _native_toolchain_id(spec, project_root=getattr(cfg, "root", None))
        if toolchain_id is None:
            return None
    else:
        return None
    # The key resolves the headers the compile reads, in the compile's own
    # search order (local_include_order: the source's directory and
    # extra_include_dirs, the flags' /I dirs, then [compiler] includes), so
    # the header it hashes for a name is the one the compiler opens and the
    # one a remote include bundle ships.
    lead, tail = local_include_order(cfg, src_parent, all_flags, extra_include_dirs, spec=spec)
    include_dirs = list(dict.fromkeys([*lead, *extract_include_dirs(all_flags, tail=tail)]))
    # Spec-like objects (tests, plugins) may lack the derived property;
    # derive the same way ToolchainSpec.effective_arg_style does.
    effective_arg_style = getattr(spec, "effective_arg_style", None) if spec is not None else None
    if effective_arg_style is None and spec is not None:
        effective_arg_style = getattr(spec, "arg_style", None) or (
            "posix" if getattr(spec, "flags_style", None) == "posix" else "msvc"
        )
    return compile_cache_key(
        source_content=source_content,
        source_filename=src_name,
        cflags=all_flags,
        include_dirs=include_dirs,
        toolchain_id=toolchain_id,
        source_ext=source_ext,
        source_dir=str(src_parent),
        flags_style=spec.flags_style if spec is not None else None,
        arg_style=effective_arg_style,
    )


def publish_obj_cache(
    cache: CacheBackend,
    key: str,
    obj_bytes: bytes,
    *,
    fresh_key: str,
) -> None:
    """Store *obj_bytes* under *key* only when *fresh_key* is still *key*.

    The key is computed before the compiler runs. It hashes header contents
    and uses file stats to revalidate cached reads. The compiler opens
    headers live, so a header edit during compilation can invalidate the
    original key. Publish only after recomputing the key.
    """
    if fresh_key != key:
        return
    cache.put(key, obj_bytes)


def compile_to_obj(
    cfg: ProjectConfig,
    source_path: str | Path,
    cflags: list[str] | str,
    workdir: str | Path,
    *,
    cache: CacheBackend | None = None,
    use_cache: bool = True,
    obj_name: str | None = None,
    toolchain: str | None = None,
    extra_include_dirs: list[str] | None = None,
    context: CompileContext | None = None,
    backend_errors: list[RebrewError] | None = None,
    remote_compiles: list[dict[str, Any]] | None = None,
    image_receipts: list[str] | None = None,
    timeout: float | None = None,
    include_read_cache: dict[
        str, tuple[tuple[int, int, int, int], tuple[int, int, int, int], bytes]
    ]
    | None = None,
    cache_source_dir: Path | None = None,
    extra_ro_mounts: list[Path] | None = None,
    batch_objects: list[str] | None = None,
) -> tuple[str | None, str]:
    """Compile a source file to an object through the configured backend.

    Packaged Windows and DOS toolchains use images through Docker, Podman,
    or experimental unshare. The image supplies the runtime, with no host
    Wine, Wibo, or DOSBox fallback. A configured Recompile service takes
    precedence. Image-less toolchains run through the native backend.

    The source file is copied into ``workdir`` (mounted at /work in the
    container).  Relative /I flags are rewritten to container paths;
    absolute host include dirs are bind-mounted at their absolute host
    path (same-path mount) so relative ``#include "../../x.h"`` resolves
    exactly as on the host.

    When *use_cache* is ``True`` (the default), a persistent disk cache is
    consulted before invoking the compiler subprocess.  On cache hit the
    ``.obj`` bytes are written directly to *workdir*, skipping the docker
    startup overhead entirely.

    Args:
        cfg: ProjectConfig with compiler settings.
        source_path: Path to the .c source file.
        cflags: Compiler flags (string or list, e.g. "/O2 /Gd" or ["/O2", "/Gd"]).
        workdir: Working directory for compilation (mounted at /work).
        cache: Explicit cache store to use, any
            :class:`rebrew.compiler.cache.CacheBackend` (the packaged
            ``CompileCache`` or a plugin backend from the
            ``rebrew.cache_backends`` entry-point group).  When ``None``
            and *use_cache* is True, a shared instance is obtained
            automatically from the project root.
        use_cache: Set to ``False`` to bypass the cache entirely.
        obj_name: Name of the produced object inside *workdir*.  Defaults to
            the source stem plus ``.obj``; must be a plain filename (a path
            separator is refused) so the container mount stays predictable.
        toolchain: Per-function toolchain override (metadata TOOLCHAIN) -
            compile with THAT toolchain's docker image.
        extra_include_dirs: Additional absolute include dirs (e.g. the GA/
            diff source's parent, for relative #include resolution) -
            same-path mounted into the container like the other /I dirs.
        context: Project-supplied declarations to compile with the source
            (:class:`rebrew.compiler.context.CompileContext`).  Merged into the
            compile unit under ``#line`` directives, so the compiler reads the
            merged text (not the bare source) and the compile-cache key hashes
            that same text.  ``None`` compiles the source alone.
        backend_errors: Optional sink for structured backend failures.  The
            remote recompile backend appends its
            :class:`rebrew.compiler.recompile_client.RecompileError` here, so a caller
            that returns a :class:`CompareResult` can hand the consumer the
            ``kind`` / ``status_code`` / ``retryable`` fields the error
            message string does not carry.
        remote_compiles: Optional sink for what a remote compile ran with: a
            successful one appends its flags, execution provenance and shipped
            include bundle (``CompareResult.remote_compile``).  Per call, so
            concurrent compiles in one process never report each other's.
        image_receipts: Optional sink for the local runner's measured image ID.
            Unshare cache hits return the immutable image ID used in the object key.
        timeout: Per-compile bound in seconds overriding
            ``cfg.compile_timeout`` (and the remote HTTP bound derived from
            it).  ``None`` uses the configured bound.  Seeded-replay callers
            raise it so a slow machine cannot time a compile out.
        include_read_cache: Optional stat-keyed header-read memo for the
            remote bundle's include-closure scan, shared by a caller
            compiling many sources so each header is read once per scan
            pass.  ``None`` reads per call.
        cache_source_dir: Optional directory to resolve relative includes and
            key the compile cache against instead of ``source_path.parent``
            (for callers compiling a staged temp copy of a real source file).
        extra_ro_mounts: Optional trusted host directories to bind-mount
            read-only at their same host paths when not already under
            ``cfg.root`` (e.g. a search-only GA precompiled header directory).
        batch_objects: Accept a cached object of a batch compile and append its
            path here. ``None`` compiles the file alone instead.

    Returns:
        (obj_path, error_msg) - obj_path is ``None`` on failure;
        error_msg is an empty string on success.

    """
    profile = getattr(cfg, "compiler_profile", "")
    active = toolchain or profile
    backend = (
        getattr(cfg, "execution_backend", "")
        or os.environ.get("REBREW_CONTAINER_RUNTIME", "").strip()
    )
    if backend in ("unshare", "host", *CONTAINERD_SHIMS) and recompile_url(cfg):
        return _not_run(
            backend_errors,
            f"execution_backend = {backend} conflicts with remote recompile",
            kind="validation",
            name=active,
        )
    refusal = compiler_not_offered(cfg, active)
    if refusal is not None:
        if backend_errors is not None:
            backend_errors.append(refusal)
        return None, str(refusal)
    source_path = Path(source_path)
    workdir = Path(workdir)

    src_name = _cache_src_name(source_path.name)
    local_src = workdir / src_name
    # One resolve serves the obj-overwrite guard, the context/in-place checks,
    # and src_parent below; resolved_path() serves it from its lstat memo.
    source_resolved = resolved_path(source_path)

    obj_name = obj_name or (source_path.stem + ".obj")
    if obj_name != Path(obj_name).name:
        # A separator would write the object outside the workdir (and the
        # docker mount) - reject it instead of silently losing the output.
        return _not_run(
            backend_errors,
            f"obj_name must be a plain filename, got {obj_name!r}",
            kind="validation",
            name=active,
        )
    if (workdir / obj_name).resolve() == source_resolved:
        return _not_run(
            backend_errors,
            "Object output would replace the input source",
            kind="validation",
            name=active,
        )
    if (
        context is not None
        and context.text
        and recompile_url(cfg) is None
        and local_src.resolve() == source_resolved
    ):
        # Preserve the source's basename for compiler drivers that derive the
        # object name from it. Only the finished object leaves this workdir.

        try:
            with TemporaryDirectory(prefix=".rebrew-context-", dir=workdir) as isolated:
                compiled, error = compile_to_obj(
                    cfg,
                    source_path,
                    cflags,
                    isolated,
                    cache=cache,
                    use_cache=use_cache,
                    obj_name=obj_name,
                    toolchain=toolchain,
                    extra_include_dirs=extra_include_dirs,
                    context=context,
                    backend_errors=backend_errors,
                    remote_compiles=remote_compiles,
                )
                if compiled is None:
                    return None, error
                output = workdir / Path(compiled).name
                atomic_write_bytes(output, Path(compiled).read_bytes())
                return str(output), ""
        except OSError as exc:
            return _not_run(
                backend_errors,
                f"Failed to stage the context compile: {exc}",
                kind="invocation",
                name=active,
            )
    # Per-function toolchain override (metadata TOOLCHAIN, e.g. "msvc-5.0"):
    # compile with THAT toolchain's image.  Every compile runs through the
    # standardized runner - there is no host wine path.
    tc_spec = None
    if toolchain:
        tc_spec = toolchain_registry.TOOLCHAINS.get(toolchain)
        if tc_spec is None:
            return _not_run(
                backend_errors,
                toolchain_registry.unknown_toolchain(toolchain),
                kind="unknown",
                name=active,
            )
        if tc_spec.image is None and tc_spec.runtime != "native":
            return _not_run(
                backend_errors,
                f"per-function toolchain {toolchain!r} has no docker image - "
                "all compiles run through their docker images; "
                f"run 'rebrew toolchain build {toolchain}' first",
                kind="missing",
                name=active,
            )
    spec = (
        tc_spec
        if tc_spec is not None
        else (toolchain_registry.TOOLCHAINS.get(profile) if profile else None)
    )
    if backend in CONTAINERD_SHIMS and (spec is None or spec.image is None):
        return _not_run(
            backend_errors,
            f"{backend} requires a toolchain with a local container image",
            kind="validation",
            name=active,
        )

    use_timeout: float = cfg.compile_timeout if timeout is None else timeout

    src_parent = (
        resolved_path(cache_source_dir) if cache_source_dir is not None else source_resolved.parent
    )

    # Per-target version defines (targets.<name>.defines → /DV2 or -DV2)
    # join here via effective_compile_flags so they shape the cache key.
    all_flags = effective_compile_flags(
        cfg, spec, cflags, src_parent, extra_include_dirs=extra_include_dirs
    )
    if (
        spec is not None
        and spec.image is None
        and spec.effective_arg_style == "borland"
        and recompile_url(cfg) is None
    ):
        # Borland runs from the staging directory. Search the original source
        # directory and project includes, and key the cache on that order.
        lead, tail = local_include_order(cfg, src_parent, all_flags, extra_include_dirs, spec=spec)
        all_flags = [*(f"-I{d}" for d in lead), *all_flags, *(f"-I{d}" for d in tail)]

    # --- Compile cache lookup ---
    cc = cache if use_cache else None
    if cc is None and use_cache:
        try:
            cc = get_project_cache(cfg)
        except OSError as exc:
            logging.getLogger(__name__).warning(
                "compile cache unavailable, compiling uncached: %s", exc
            )
            cc = None

    # Key the cache on what the compiler reads: source plus any context
    # declarations merged under #line directives, binding objects to that
    # exact context. Return the normal failure tuple for unreadable source.
    try:
        source_bytes = source_path.read_bytes()
    except OSError as e:
        return _not_run(
            backend_errors, f"Failed to read source: {e}", kind="invocation", name=active
        )
    compile_text = contextualized_source(
        context, source_bytes.decode("utf-8", errors="surrogateescape"), src_name
    )

    # Snapshot the flags the key was computed from.  The docker path rebinds
    # ``all_flags`` and then appends mount rewrites; the publish recheck must
    # hash the same list the lookup used, not that later list.
    key_flags = list(all_flags)
    source_ext = source_path.suffix or ".c"
    # Admit the image once.  The cache key, docker run, and publish all use
    # this id.  A later inspect must not retarget publication after a tag swap.
    # Remote compiles are not admitted: the service response has no image id,
    # and a local Docker id is not that runner.
    admitted_image_id: str | None = None
    if spec is not None and spec.image is not None and recompile_url(cfg) is None:
        runtime = getattr(cfg, "execution_backend", "")
        if runtime == "unshare":
            admitted_image_id = unshare_image_id(spec.image) or None
        elif runtime == "host":
            admitted_image_id = host_image_id(spec.image) or None
        else:
            options = {"runtime": runtime} if runtime else {}
            admitted_image_id = cached_image_digest(spec.image, **options, refresh=True) or None

    def cache_key_now() -> str | None:
        """The key for the current on-disk state of the compile unit."""
        return _cache_key_for(
            cfg,
            spec,
            compile_text,
            src_name,
            key_flags,
            src_parent,
            extra_include_dirs,
            source_ext,
            image_id=admitted_image_id,
        )

    cache_key: str | None = None
    if cc is not None:
        cache_key = cache_key_now()
        cached_obj = cc.get(cache_key) if cache_key is not None else None
        from_batch = False
        if cached_obj is None and cache_key is not None and batch_objects is not None:
            cached_obj = cc.get(_batch_key(cache_key))
            from_batch = cached_obj is not None
        if cached_obj is not None:
            obj_file = workdir / obj_name
            try:
                obj_file.write_bytes(cached_obj)
            except OSError as e:
                return _not_run(
                    backend_errors,
                    f"Failed to write cached object to workdir: {e}",
                    kind="invocation",
                    name=active,
                )
            if image_receipts is not None and admitted_image_id and backend == "unshare":
                image_receipts.append(admitted_image_id)
            if from_batch and batch_objects is not None:
                batch_objects.append(str(obj_file))
            return str(obj_file), ""

    if recompile_url(cfg) is not None:
        # Remote backend: one POST carries source text + resolved flags, and
        # the project headers the source reads as an include bundle; the
        # artifact bytes come back over HTTP.  No mounts, no local image.

        try:
            bundle = remote_include_bundle(
                cfg,
                spec,
                compile_text,
                all_flags,
                src_parent,
                extra_include_dirs,
                read_cache=include_read_cache,
            )
        except RecompileError as exc:
            # The refusal names the source, so the NOT_RUN row it becomes says why.
            refusal = RecompileError(
                f"cannot ship {source_path.name} to the recompile service: it {exc}",
                kind="validation",
            )
            if backend_errors is not None:
                backend_errors.append(refusal)
            return None, str(refusal)
        remote_flags = all_flags if bundle is None else bundle.flags
        if (
            spec is not None
            and spec.effective_arg_style in ("posix", "pipeline", "borland")
            and "-c" not in remote_flags
        ):
            remote_flags = [*remote_flags, "-c"]
        obj_path, remote_err = _compile_via_recompile(
            cfg,
            source_path,
            remote_flags,
            workdir,
            obj_name,
            active,
            emit_assembly=bool(getattr(cfg, "recompile_emit_assembly", False)),
            source_text=compile_text,
            backend_errors=backend_errors,
            bundle=bundle,
            remote_compiles=remote_compiles,
            timeout=timeout,
        )
        return obj_path, remote_err

    # The local compiler is the only consumer of the workdir source copy, so
    # it is made here (miss path only) after the remote branch has returned.
    # A source already inside the workdir (compile in place) is not copied:
    # copy2 would fail with "same file".  The docker mount / workdir then
    # serves the source directly.
    # The workdir gets the keyed text, never a second read of *source_path*:
    # a rewrite between the two reads (GA splice, editor save under
    # ``verify --watch``) would store the new object under the old key.
    in_place = local_src.resolve() == source_resolved

    def source_changed() -> bool:
        if not in_place:
            return False
        try:
            return not file_bytes_equal(source_path, source_bytes)
        except OSError:
            return True

    try:
        if not in_place:
            local_src.write_bytes(
                source_bytes
                if context is None
                else compile_text.encode("utf-8", errors="surrogateescape")
            )
    except OSError as e:
        return _not_run(
            backend_errors,
            f"Failed to copy source into workdir: {e}",
            kind="invocation",
            name=active,
        )

    if spec is not None and (spec.image is not None or spec.runtime == "native"):
        # The standardized runner: the toolchain's docker image, or native
        # execution for an image-less plugin spec.  There is no host
        # wine/dosbox path.
        mounts: list[tuple[str, str]] = []
        if spec.image is not None:
            # --- docker: rewrite include flags for the container ---
            # The project root is same-path mounted: relative
            # `#include "../.."` paths in a project tree resolve exactly as
            # on the host (the source copy in /work is flat, so only /I
            # flags + the root mount can reach the original tree).
            root_dir = getattr(cfg, "root", None)
            allowed: list[Path] = [workdir]
            root_p: Path | None = None
            if root_dir is not None:
                root_p = Path(root_dir).resolve()
                if root_p.exists():
                    mounts.append((str(root_p), str(root_p)))
                    allowed.append(root_p)
            for ro_dir in extra_ro_mounts or ():
                ro_p = Path(ro_dir).resolve()
                if ro_p.is_dir():
                    allowed.append(ro_p)
                    if root_p is None or not ro_p.is_relative_to(root_p):
                        mounts.append((str(ro_p), str(ro_p)))
            all_flags, extra_mounts = _docker_include_rewrite(
                all_flags, workdir, allowed_roots=allowed
            )
            mounts += extra_mounts
            # The source's own dir (../../ includes) and any custom include dir
            # outside the vendored toolchain trees are bind-mounted; the
            # toolchain's own include tree ships inside the image (byte-identical
            # to the vendored tree it was built from) and needs no mount.  The
            # 16-bit DOSBox wrappers stage their own include tree - follow the
            # ACTIVE spec (a per-function TOOLCHAIN override may swap in a
            # 16-bit toolchain under a 32-bit project profile).
            if spec.effective_arg_style != "dos":
                prefix = "/I" if spec.flags_style == "msvc" else "-I"
                # The source's own directory (and the original's, for a GA /
                # diff temp copy) is searched before the flags' directories,
                # as a compiler run in that directory does and as the remote
                # include bundle does; the [compiler] includes dir comes last.
                lead, tail = local_include_order(
                    cfg, src_parent, key_flags, extra_include_dirs, spec=spec
                )

                workdir_resolved = resolved_path(workdir)

                def container_flags(dirs: list[str]) -> list[str]:
                    out: list[str] = []
                    for d in dirs:
                        if resolved_path(Path(d)) == workdir_resolved:
                            # /work loses the original ancestors of parent-relative includes.
                            mounts.append((d, d))
                            out.append(f"{prefix}{d}")
                            continue
                        rewritten, extra_mounts = _docker_include_rewrite(
                            [f"{prefix}{d}"], workdir, allowed_roots=allowed
                        )
                        mounts.extend(extra_mounts)
                        out += rewritten
                    return out

                all_flags = container_flags(lead) + all_flags + container_flags(tail)
                # Same-path mounts may repeat across dirs - docker rejects
                # duplicate -v targets.
                mounts = list(dict.fromkeys(mounts))
        mapped_root = None
        if not in_place and getattr(cfg, "gust_guest_root", False):
            mapping = _gust_project_mapping(
                cfg.root, spec, getattr(cfg, "execution_backend", ""), all_flags, mounts
            )
            if mapping is not None:
                all_flags, mounts = mapping
                mapped_root = Path(cfg.root)
        arg_style = spec.effective_arg_style
        if arg_style == "dos":
            # DOSBox wrappers take the source first and stage their own
            # include tree; the object may come back FAT-uppercased.
            args = [src_name, *all_flags]
        elif arg_style == "borland":
            # bcc: `-c` compiles only. Name the object: left to the source stem,
            # a loader that lowercases new files (wibo) writes winmain.obj
            # for WinMain.c.
            args = all_flags + ["-c", f"-o{obj_name}", src_name]
        elif arg_style == "watcom":
            args = all_flags + [f"-fo={obj_name}", "-zq", src_name]
        elif arg_style in ("posix", "pipeline"):
            if spec.image is None:
                # Native: the container branch above did not place the
                # source's directory first; a later duplicate -I is ignored.
                lead, tail = local_include_order(
                    cfg, src_parent, key_flags, extra_include_dirs, spec=spec
                )
                all_flags = [f"-I{d}" for d in lead] + all_flags
                all_flags += [f"-I{d}" for d in tail]
            args = all_flags + ["-c", "-o", obj_name, src_name]
        else:
            args = all_flags + [f"/Fo{obj_name}", src_name]

        def _source_changed_abort() -> tuple[None, str]:
            return _not_run(
                backend_errors,
                "Source changed during compilation",
                kind="invocation",
                name=active,
            )

        if source_changed():
            return _source_changed_abort()
        try:
            backend = getattr(cfg, "execution_backend", "")
            execution_options: dict[str, Any] = {"execution_backend": backend} if backend else {}
            if image_receipts is not None:
                execution_options["capture_image"] = True
            if not in_place and backend == "unshare" and os.environ.get("GUST_REBREW_SOCKET"):
                execution_options["gust_files"] = ((src_name,), (obj_name,))
            if mapped_root is not None:
                execution_options["gust_project_root"] = mapped_root
            if spec.image is None and getattr(cfg, "root", None) is not None:
                execution_options["project_root"] = cfg.root
            tr = run_toolchain(
                spec,
                args,
                workdir=workdir,
                timeout=use_timeout,
                mounts=mounts,
                image_id=admitted_image_id,
                **execution_options,
            )
        except ToolchainError as exc:
            if backend_errors is not None:
                backend_errors.append(exc)
            return None, str(exc)
        measured_image = image_content_id(getattr(tr, "image_id", ""))
        if image_receipts is not None and measured_image:
            image_receipts.append(measured_image)
        if source_changed():
            return _source_changed_abort()
        obj_file = workdir / obj_name
        if arg_style == "dos" and not obj_file.exists():
            # The DOSBox wrappers FAT-uppercase the object (T.OBJ).  Fold
            # (NFC + casefold), not upper: an NFD name from a macOS volume
            # uppercases to a different string than its NFC spelling.
            stem = fold_ident(Path(obj_name).stem)
            obj_file = next(
                (
                    p
                    for p in sorted(workdir.iterdir())
                    if fold_ident(p.suffix) == ".obj" and fold_ident(p.stem) == stem
                ),
                obj_file,
            )
        printed = tr.stdout + "\n" + tr.stderr
        # One stat decides every branch below: three exists() calls on the
        # same path within a few lines of each other re-stat'd a file the
        # compiler just wrote (and could disagree if it moved in between).
        obj_exists = obj_file.exists()
        if not obj_exists:
            wrapper = next(
                (
                    line.strip()
                    for line in tr.stderr.splitlines()
                    if WRAPPER_NOT_RUN.match(line.strip())
                ),
                "",
            )
            # A compiler that ran prints at least the source's name, and its diagnostics
            # when it rejects the source.  Nothing at all is a toolchain that never ran
            # (wine under too small an address space exits 5 without a word), and so is
            # the image wrapper's own failure to stage, start or deliver the compile.
            if wrapper or not printed.strip():
                return _not_run(
                    backend_errors,
                    f"the toolchain did not run the compile (exit {tr.returncode}): "
                    + (
                        truncate_text(wrapper, 300)
                        or f"it produced no object ({obj_name}) and no output"
                    ),
                    kind="invocation",
                    name=active,
                    retryable=True,
                )
        if tr.returncode == 0 and not obj_exists:
            # Success without the object is a naming problem, not a diagnostic to excerpt.
            found = ", ".join(
                sorted(p.name for p in workdir.iterdir() if is_folded_suffix(p, ".obj"))
            )
            return None, f"compiler exited 0 but wrote no {obj_name} (found: {found or 'nothing'})"
        if tr.returncode != 0 or not obj_exists:
            err = compiler_error_excerpt(printed, limit=4000)
            if not err:
                err = f"compiler produced no object ({obj_name}) and no diagnostic"
            return None, err
        if cc is not None and cache_key is not None and measured_image in ("", admitted_image_id):
            with fresh_include_scope():
                fresh_key = cache_key_now()
            # Identity can disappear between lookup and publish (the native
            # binary becomes unreadable).  That is not a cache write.
            if fresh_key is not None:
                try:
                    publish_obj_cache(cc, cache_key, obj_file.read_bytes(), fresh_key=fresh_key)
                except OSError as exc:
                    logging.getLogger(__name__).debug(
                        "obj cache publish failed for key %s: %s", cache_key, exc
                    )
        return str(obj_file), ""

    # Unknown/unregistered profile: nothing to run.  Execution is docker-
    # (or native-runner-)only; a plain command string cannot be exec'd.
    return _not_run(
        backend_errors,
        f"profile {profile!r} is not a docker/native toolchain - every compile "
        "runs through the standardized runner; "
        "run 'rebrew toolchain list' for the available profiles",
        kind="unknown",
        name=active,
    )


def preprocess_source(
    cfg: ProjectConfig,
    source: Path,
    cflags: str,
    *,
    toolchain: str | None = None,
    source_lines: list[int] | None = None,
    include_headers: bool = False,
) -> str:
    """Expand one C file, optionally appending original line numbers to *source_lines*.

    The numbers are lines of the file on disk: the ``#line`` directives of
    *source* itself are blanked first, since they renumber the output.

    With *include_headers*, return the compiler's complete output. Source
    line mappings refer to the filtered source-only output.
    """
    if include_headers and source_lines is not None:
        raise ValueError("source line mappings require source-only preprocessing")

    profile = toolchain or cfg.compiler_profile
    spec = toolchain_registry.TOOLCHAINS.get(profile)
    if spec is None or spec.effective_arg_style not in {"msvc", "posix"} or recompile_url(cfg):
        raise ValueError("definition preprocessing requires a local MSVC or POSIX compiler")
    flag = "/P" if spec.effective_arg_style == "msvc" else "-E"
    with TemporaryDirectory(prefix="rebrew-bind-source-") as directory:
        workdir = Path(directory)
        unit = source
        if source_lines is not None:
            text = source.read_text(encoding="utf-8", errors="surrogateescape", newline="")
            masked = _LINE_DIRECTIVE.sub(
                lambda match: match[0] if match[1] is None else "\n" * match[1].count("\n"), text
            )
            if masked != text:
                unit = workdir / "source" / source.name
                unit.parent.mkdir()
                unit.write_text(masked, encoding="utf-8", errors="surrogateescape", newline="")
        artifact, error = compile_to_obj(
            cfg,
            unit,
            [*safe_shlex_split(cflags), flag],
            workdir,
            obj_name=source.with_suffix(".i").name,
            toolchain=toolchain,
            use_cache=False,
            cache_source_dir=resolved_path(source).parent,
        )
        if artifact is None:
            raise ValueError(error)
        text = Path(artifact).read_text(encoding="utf-8", errors="surrogateescape")
        if include_headers:
            return text
        paths = {
            source.name,
            source.as_posix(),
            f"/work/{source.name}",
            (workdir / source.name).as_posix(),
        }
        own_lines = []
        line_numbers = []
        source_line = 0
        own_file = False
        found_source = False
        for line in split_source_lines(text, keepends=True):
            if match := _LINE_MARKER.match(line):
                # Bound before ``int()``: a marker with >4300 digits raises
                # ``ValueError`` out of the preprocess; line numbers past
                # int range clamp to 0 (no true line), keeping the scan.
                line_digits = match[1].lstrip("0") or "0"
                source_line = int(line_digits) if len(line_digits) <= 19 else 0
                spelling = match[2].replace("\\\\", "\\").replace("\\", "/").removeprefix("./")
                if spelling[:2].casefold() == "z:":
                    spelling = spelling[2:]
                own_file = spelling in paths
                found_source |= own_file
            elif own_file:
                own_lines.append(line)
                if source_lines is not None:
                    line_numbers.append(source_line)
                source_line += 1
        if not found_source:
            raise ValueError("compiler output has no line marker for the selected source")
        if source_lines is not None:
            source_lines.extend(line_numbers)
        return "".join(own_lines)


#: Wine's CreateProcess rejects a command line longer than 32767
#: characters.  The compiler path and the image wrapper sit outside the
#: argument vector, so the switch happens this far below that limit.
_WIN32_CMDLINE_LIMIT = 32767
_WIN32_CMDLINE_HEADROOM = 1024
_BATCH_RESPONSE_NAME = "rebrew-batch.rsp"


def _msvc_response_body(args: list[str]) -> str:
    """One MSVC-quoted argument per line.

    ``subprocess.list2cmdline`` is the MS C runtime quoting.  CL reads a
    response file back as those arguments, so each line is that quoting of
    one argument and a newline separates arguments.
    """
    return "".join(subprocess.list2cmdline([arg]) + "\n" for arg in args)


def _msvc_batch_args(prefix: list[str], sources: list[str], workdir: Path) -> list[str]:
    """Return the MSVC argv, moving overflow arguments into a response file.

    The image entrypoint keeps the first argument that is a readable file
    and rejects a command that has none (``rebrew_pick_source``).  A command
    that is only ``@response`` therefore never reaches CL.  The first source
    stays on the command line, in its original position, and the response
    file holds the sources that follow it.  CL inserts that file where the
    ``@`` argument stands, so the compiler still sees ``prefix``, that
    source, then the rest.

    When the flags alone still do not fit beside that source, a separate
    response file keeps them before the source. A name
    containing a newline cannot occupy one response line, so that vector
    stays inline.  The file uses the same byte-preserving encoding as the
    CMake response-file rewrite.
    """
    inline = prefix + sources
    if any("\n" in arg or "\r" in arg for arg in inline):
        return inline
    if len(subprocess.list2cmdline(inline)) <= _WIN32_CMDLINE_LIMIT - _WIN32_CMDLINE_HEADROOM:
        return inline
    if not sources:
        return inline
    kept = sources[0]
    rsp_args = sources[1:]
    command = prefix + [kept, "@" + _BATCH_RESPONSE_NAME]
    if len(subprocess.list2cmdline(command)) > _WIN32_CMDLINE_LIMIT - _WIN32_CMDLINE_HEADROOM:
        flags_rsp = workdir / "rebrew-batch-flags.rsp"
        flags_rsp.write_text(
            _msvc_response_body(prefix), encoding="utf-8", errors="surrogateescape", newline=""
        )
        command = ["@" + flags_rsp.name, kept, "@" + _BATCH_RESPONSE_NAME]
    rsp = workdir / _BATCH_RESPONSE_NAME
    rsp.write_text(
        _msvc_response_body(rsp_args), encoding="utf-8", errors="surrogateescape", newline=""
    )
    return command


def _gust_project_mapping(
    root: Path,
    spec: ToolchainSpec,
    backend: str,
    flags: list[str],
    mounts: list[tuple[str, str]],
) -> tuple[list[str], list[tuple[str, str]]] | None:
    if backend != "unshare":
        return None
    from rebrew.compiler.gust import map_project_mounts, profile_supported

    if not profile_supported(spec):
        return None
    return map_project_mounts(Path(root), flags, mounts)


def compile_batch_objs(
    spec: ToolchainSpec,
    src_names: list[str],
    all_flags: list[str],
    workdir: Path,
    mounts: list[tuple[str, str]],
    timeout: int,
    *,
    image_id: str | None = None,
    execution_backend: str | None = None,
    image_receipts: list[str] | None = None,
    project_root: str | Path | None = None,
    gust_project_root: Path | None = None,
) -> tuple[dict[str, str], str]:
    """Compile N sources already staged in *workdir* with one container run.

    posix/msvc styles only (``-c a b...`` / ``/c a b...`` with default-named
    outputs); dos/borland/watcom keep single-file compiles.  A posix command
    always lists its sources.  An msvc command does too while it fits the
    Win32 command-line limit.  Past that, the first source stays on the
    command line and the remaining sources are written, unchanged, to a
    response file in *workdir*.  Returns ``({src_name: obj_path}, error)``.
    On nonzero exit the map keeps the objects the run did emit and the error
    carries the combined output (caller falls back per file for the rest,
    per ADR-021).

    *image_id* is the image id admitted for this batch.  When set, the
    container runs that id.  When omitted, the run uses ``spec.image``.
    """
    style = spec.effective_arg_style
    if style not in ("posix", "msvc"):
        return {}, f"batch compile needs posix/msvc style, got {style!r}"
    # Objects land in the workdir root by stem, so same-stem sources from
    # different dirs would overwrite each other (case-insensitive: CL runs
    # on a Windows filesystem).  Leave them out; callers compile them singly.
    # The stem is folded (NFC + casefold): NFD and NFC spellings of one
    # source, and ``straße.c`` vs ``STRASSE.c``, are the same object name.
    # Fold each stem once: the list was re-folded per source by the filter.
    folded_stems = [fold_ident(Path(s).stem) for s in src_names]
    stem_counts = Counter(folded_stems)
    src_names = [
        s for s, stem in zip(src_names, folded_stems, strict=True) if stem_counts[stem] == 1
    ]
    if not src_names:
        return {}, ""
    # A source name is a path from the annotation's ``file`` field, so it can
    # start with ``@`` (a CL response file) or ``-`` (a compiler option).
    # ``./`` keeps the same file while staying a filename, matching the
    # single-file path.  The dict keys keep the bare name.
    if gust_project_root is not None:
        mapping = _gust_project_mapping(
            gust_project_root, spec, execution_backend or "", all_flags, mounts
        )
        if mapping is not None:
            all_flags, mounts = mapping
        else:
            gust_project_root = None
    argv_srcs = [f"./{s}" if s.startswith(("@", "-")) else s for s in src_names]
    if style == "posix":
        args = all_flags + ["-c", *argv_srcs]
    else:
        try:
            args = _msvc_batch_args(all_flags + ["/c"], argv_srcs, workdir)
        except OSError as exc:
            return {}, f"cannot write batch response file: {exc}"
    execution_options: dict[str, Any] = (
        {"execution_backend": execution_backend} if execution_backend else {}
    )
    if image_receipts is not None:
        execution_options["capture_image"] = True
    if project_root is not None:
        execution_options["project_root"] = project_root
    if gust_project_root is not None:
        execution_options["gust_project_root"] = gust_project_root
    if execution_backend == "unshare" and os.environ.get("GUST_REBREW_SOCKET"):
        execution_options["gust_files"] = (
            tuple(src_names),
            tuple(Path(src).stem + ".obj" for src in src_names),
        )
    try:
        tr = run_toolchain(
            spec,
            args,
            workdir=workdir,
            timeout=timeout,
            mounts=mounts,
            image_id=image_id,
            **execution_options,
        )
    except ToolchainError as exc:
        return {}, str(exc)
    measured_image = image_content_id(getattr(tr, "image_id", ""))
    if image_receipts is not None and measured_image:
        image_receipts.append(measured_image)
    # The emitted extension is the spec's declared ``obj_ext``, not the
    # arg-style default: mingw (posix style) emits ``.obj`` and sdcc emits
    # ``.rel``.  Specs without the field (test doubles) keep the default.
    ext = getattr(spec, "obj_ext", "") or (".o" if style == "posix" else ".obj")
    out: dict[str, str] = {}
    for src in src_names:
        # CL/GCC drop the object in the process CWD (the workdir root),
        # not next to the source, even for subdir/staged paths.
        obj = workdir / (Path(src).stem + ext)
        if obj.is_file():
            out[src] = str(obj)
    if tr.returncode != 0:
        # Partial success: CL compiles each TU independently, so siblings
        # of a broken file still emit objects; keep them, and report the
        # error so the caller falls back per file for the REST (ADR-021).
        err = (
            compiler_error_excerpt(tr.stdout + "\n" + tr.stderr, limit=4000)
            or "batch compile failed with no output"
        )
        return out, err
    return out, ""


#: Lasting temp dirs this process still owes a removal: the batch-published
#: ``.obj`` dirs (see :func:`precompile_batch`) plus any per-compile sandbox
#: whose removal kept failing (see :func:`discard_temp_dir`).  Cleared by
#: :func:`cleanup_batch_obj_dirs`.
#: Guarded: append (precompile, per-compile release) and pop (cleanup/atexit)
#: share the list; two overlapping runs must not lose a dir handle.
_BATCH_OBJ_DIRS: list[Path] = []
#: Published-object roots of runs still in flight (``precompile_batch``).
#: Separate from the busy queue above: a busy dir is one whose remove failed,
#: so any sweep may retry it, but a lasting root holds ``.obj`` files its run
#: has not extracted yet.  An overflow drain triggered from a worker thread
#: (``discard_temp_dir``) must never claim one: deleting it under the
#: extracting caller loses verified objects.  Only the owning run's scoped
#: cleanup (``only=``) or the atexit sweep, when no worker can be running,
#: claims a lasting root.  Guarded by ``_BATCH_OBJ_DIRS_LOCK``.
_BATCH_LASTING_DIRS: list[Path] = []
_BATCH_ATEXIT_REGISTERED = False
_BATCH_OBJ_DIRS_LOCK = threading.Lock()
#: Serializes stores into a caller-supplied batch ``image_receipts`` dict:
#: group workers publish disjoint keys concurrently (see
#: ``precompile_batch``), and uncoordinated dict stores can lose an entry
#: when two workers resize the dict at once on a free-threaded interpreter.
_BATCH_RECEIPTS_LOCK = threading.Lock()
#: Cap on :data:`_BATCH_OBJ_DIRS`.  Without a drain, a long ``rebrew match
#: batch`` or GA run against a runtime that keeps a bind mount busy past
#: :func:`~rebrew.compiler.temp_dirs.remove_temp_dir`'s retry window
#: re-queued one dir per compile and never retried any of them before exit.
#: :func:`cleanup_batch_obj_dirs` (verify and similar) drains the queue each
#: pass; :func:`discard_temp_dir` also drains on overflow and then drops the
#: oldest still-busy entries, which the 24 h stale sweep still reclaims on disk.
_BATCH_OBJ_DIRS_MAX = 64


def discard_temp_dir(path: Path) -> None:
    """Remove a per-compile sandbox, keeping a retry handle if it stays busy.

    ``remove_temp_dir`` retries to absorb a container that has not released
    its mount; a dir still busy after that is left on disk.  Dropping the
    path strands it: a long-lived process (a GA run, ``verify --watch``)
    that keeps hitting an unmount race then accumulates one sandbox per
    compile, and only the once-per-process stale sweep (24 h) reclaims it.
    Re-queue instead, so the next :func:`cleanup_batch_obj_dirs` / atexit
    pass tries again.

    Past :data:`_BATCH_OBJ_DIRS_MAX` the queue is drained here:
    :func:`cleanup_batch_obj_dirs` and the atexit hook are the other retry
    points, and a long match/GA run may not reach them soon enough.  Whatever
    is still busy after that drain is dropped oldest-first rather than held
    for the rest of the process.
    """
    from rebrew.compiler.temp_dirs import remove_temp_dir

    try:
        remove_temp_dir(path)
        return
    except OSError as exc:
        # Deferred cleanup is silent unless named here: with no handle the
        # sandbox would strand until the 24 h stale sweep. DEBUG, because the
        # retry queue below owns the surfacing if it never drains.
        logging.getLogger(__name__).debug(
            "temp dir %s still busy, deferred to cleanup queue: %s", path, exc
        )
    with _BATCH_OBJ_DIRS_LOCK:
        _BATCH_OBJ_DIRS.append(path)
        overflow = len(_BATCH_OBJ_DIRS) > _BATCH_OBJ_DIRS_MAX
    _register_batch_obj_atexit()
    if overflow:
        cleanup_batch_obj_dirs()


def cleanup_batch_obj_dirs(only: list[Path] | None = None) -> None:
    """Remove the lasting temp dirs this process still holds.

    That is the batch-published ``.obj`` dirs left by
    :func:`precompile_batch` and any sandbox :func:`discard_temp_dir`
    could not remove.  Safe to call when none exist.  Verify invokes this
    after extracting symbol bytes so long-lived processes do not accumulate
    one dir per ``--no-cache`` run; an atexit registration is the crash
    backstop.

    *only* restricts the sweep to the dirs one run created (reported through
    :func:`precompile_batch`'s ``lasting`` list).  Without it, a verify pass
    in a long-lived process would delete the batch dirs of an earlier pass
    whose interrupted workers are still compiling and reading them; the
    atexit hook stays the owner of those until the process exits.  The
    full sweep therefore claims only the busy queue; a lasting root still
    tracked belongs to a live run and stays put.  Scoped cleanup (the
    owning run, after extraction) and the atexit sweep are what remove
    lasting roots.

    A path is dropped from the tracking list only after a successful remove
    (or when it is already gone).  A busy mount that raises leaves the entry
    for the next cleanup / atexit pass instead of orphaning it on disk with
    no retry handle, up to :data:`_BATCH_OBJ_DIRS_MAX` entries; past that the
    oldest are released to the stale sweep so a run that never drains cannot
    grow the list for its whole lifetime.
    """
    from rebrew.compiler.temp_dirs import remove_temp_dir

    with _BATCH_OBJ_DIRS_LOCK:
        if only is None:
            pending = list(_BATCH_OBJ_DIRS)
            _BATCH_OBJ_DIRS.clear()
            lasting_pending: list[Path] = []
        else:
            selected = set(only)
            pending = [path for path in _BATCH_OBJ_DIRS if path in selected]
            _BATCH_OBJ_DIRS[:] = [path for path in _BATCH_OBJ_DIRS if path not in selected]
            lasting_pending = [path for path in _BATCH_LASTING_DIRS if path in selected]
            if lasting_pending:
                claimed = set(lasting_pending)
                _BATCH_LASTING_DIRS[:] = [p for p in _BATCH_LASTING_DIRS if p not in claimed]
    pending.extend(lasting_pending)
    remaining: list[Path] = []
    remaining_lasting: list[Path] = []
    for path in pending:
        try:
            remove_temp_dir(path)
        except OSError as exc:
            logging.getLogger(__name__).debug(
                "temp dir %s still busy on cleanup pass, re-queued: %s", path, exc
            )
            remaining.append(path)
    if remaining:
        # A peer sweep may have removed a claimed dir while this sweep's
        # remove was still failing busy (duplicate tracking across sweeps):
        # re-appending it would resurrect a deleted dir in the retry queue.
        remaining = [p for p in remaining if p.exists()]
        # Set membership: the filtered passes below re-test every remaining
        # dir (up to the queue bound per pass); a list scan made each pass
        # O(n^2) in the busy-dir count.  Paths are hashable and the set is
        # built once per sweep, not per item.
        lasting_set = set(lasting_pending)
        remaining_lasting = [p for p in remaining if p in lasting_set]
        if remaining and len(remaining) > _BATCH_OBJ_DIRS_MAX:
            logging.getLogger(__name__).debug(
                "%d temp dirs still busy, keeping the newest %d for a later pass",
                len(remaining),
                _BATCH_OBJ_DIRS_MAX,
            )
            remaining = remaining[-_BATCH_OBJ_DIRS_MAX:]
            remaining_lasting = [p for p in remaining if p in lasting_set]
        with _BATCH_OBJ_DIRS_LOCK:
            lasting_now = set(remaining_lasting)
            _BATCH_OBJ_DIRS.extend(p for p in remaining if p not in lasting_now)
            if remaining_lasting:
                _BATCH_LASTING_DIRS.extend(remaining_lasting)


def _cleanup_at_exit() -> None:
    """Atexit sweep: no worker can still be extracting, so claim lasting roots too."""
    with _BATCH_OBJ_DIRS_LOCK:
        lasting = list(_BATCH_LASTING_DIRS)
    cleanup_batch_obj_dirs()
    if lasting:
        cleanup_batch_obj_dirs(only=lasting)


def _register_batch_obj_atexit() -> None:
    """Register the atexit sweep once per process."""
    global _BATCH_ATEXIT_REGISTERED
    with _BATCH_OBJ_DIRS_LOCK:
        if not _BATCH_ATEXIT_REGISTERED:
            try:
                atexit.register(_cleanup_at_exit)
            except BaseException as exc:
                # Interpreter shutting down: leave the flag clear so the next
                # tracked dir retries, and let the caller proceed — the dirs
                # stay in the capped registry and its overflow drain below
                # must not be skipped by a registration failure.
                logging.getLogger(__name__).warning(
                    "could not register batch-dir cleanup at exit (%s: %s)",
                    type(exc).__name__,
                    exc,
                )
                return
            _BATCH_ATEXIT_REGISTERED = True


def _track_delphi_build(sandbox: Path, lasting: list[Path] | None) -> None:
    """Hand a Delphi batch sandbox to the batch-dir cleanup registry.

    A default-base sandbox subdir is swept from its parent only after
    :data:`rebrew.compiler.delphi16._SANDBOX_KEEP` newer builds, so a
    long-lived verify loop leaks one tree per program until then (and
    forever across distinct programs; only the 24 h stale sweep reclaims
    it). Registering the sandbox as a lasting root bounds it by the same
    scoped cleanup and atexit sweep that own batch ``.obj`` dirs.
    """
    with _BATCH_OBJ_DIRS_LOCK:
        _BATCH_LASTING_DIRS.append(sandbox)
        # Bound the lasting list too: overflow releases the oldest tracked
        # roots to the stale sweep (never this run's sandbox, appended
        # last) rather than deleting them under a peer run.
        while len(_BATCH_LASTING_DIRS) > _BATCH_OBJ_DIRS_MAX:
            _BATCH_LASTING_DIRS.pop(0)
        overflow = len(_BATCH_OBJ_DIRS) > _BATCH_OBJ_DIRS_MAX
    if lasting is not None:
        lasting.append(sandbox)
    _register_batch_obj_atexit()
    if overflow:
        cleanup_batch_obj_dirs()


def _precompile_delphi(
    cfg: ProjectConfig, entries: list[Any], lasting: list[Path] | None = None
) -> dict[int, str]:
    """Build each Delphi program once and hand its NE to every entry whose unit it contains.

    A failed build leaves its entries absent, so the per-entry path reports the compile error.
    The failure is cached per key, so entries sharing a broken program do
    not each retry the same build before falling back.
    """
    from rebrew.compiler.delphi_compare import program_source
    from rebrew.compiler.overrides import resolve_compile_overrides

    log = logging.getLogger(__name__)
    builds: dict[tuple[Path, str], str | None] = {}
    out: dict[int, str] = {}
    roots = source_roots(cfg)
    for e in entries:
        cfile = contained_path(roots, e.filepath)
        if cfile is None or not cfile.is_file():
            continue
        toolchain, cflags = resolve_compile_overrides(
            cfg,
            cfile.parent,
            getattr(e, "toolchain", ""),
            getattr(e, "cflags", ""),
            getattr(e, "module", ""),
        )
        if not is_delphi(cfg, toolchain):
            continue
        try:
            key = (program_source(cfile), cflags)
        except (Delphi16Error, OSError) as exc:
            log.warning("Delphi batch build skipped for %s: %s", cfile.name, exc)
            continue
        if key in builds:
            if (built := builds[key]) is not None:
                out[id(e)] = built
            continue
        try:
            built = str(build_program(cfg, cfile, safe_shlex_split(cflags)))
        except (Delphi16Error, OSError) as exc:
            builds[key] = None
            log.warning("Delphi batch build skipped for %s: %s", cfile.name, exc)
            continue
        _track_delphi_build(Path(built).parent, lasting)
        builds[key] = built
        out[id(e)] = built
    return out


def precompile_batch(
    cfg: ProjectConfig,
    entries: list[Any],
    *,
    jobs: int | None = None,
    cache: CacheBackend | None = None,
    context: CompileContext | None = None,
    lasting: list[Path] | None = None,
    image_receipts: dict[str, str] | None = None,
) -> dict[int, str]:
    """Compile many entries' sources with one container run per flag group.

    Groups cache-miss entries by (toolchain, cflags), stages their sources
    into a shared workdir, and calls :func:`compile_batch_objs` once per
    group.  Returns ``{id(entry): obj_path}`` for batch-built objects;
    entries that can't batch (cache hits, context-merged units, recompile
    backend, exotic arg styles, groups of one) are absent; their callers
    compile individually as before.  Never raises (batch is an
    optimization): failures return what succeeded, the rest fall back.

    *jobs* controls chunking and pool size. When omitted, use the project default.

    Published ``.obj`` paths live under a lasting temp dir (not the staged
    source tree).  A caller that passes *lasting* gets that dir appended, so
    :func:`cleanup_batch_obj_dirs` can sweep only the dirs its own run
    created instead of another run's in-flight ones.  Call it after
    extracting symbol bytes so the lasting dir does not accumulate across
    verify runs in a long-lived process; an atexit hook is the backstop.
    """
    from rebrew.compiler.cache import include_cache_scope
    from rebrew.compiler.overrides import (
        batch_override_scope,
        resolve_compile_overrides_cached,
    )

    log = logging.getLogger(__name__)
    if len(entries) < 2 or recompile_url(cfg) is not None:
        return {}
    if is_delphi(cfg):
        return _precompile_delphi(cfg, entries, lasting)
    try:
        spec_profile = getattr(cfg, "compiler_profile", "")
        base_spec = toolchain_registry.TOOLCHAINS.get(spec_profile) if spec_profile else None
    except Exception:
        # Batch is an optimization; degrade to the per-function path, but
        # log the broken profile lookup.
        log.warning("batch precompile skipped: toolchain lookup failed", exc_info=True)
        return {}
    if base_spec is not None and base_spec.effective_arg_style not in ("posix", "msvc"):
        return {}

    from rebrew.compiler.temp_dirs import writable_temp_dir

    out: dict[int, str] = {}
    lasting_root: Path | None = None
    groups: dict[tuple[str, str, Path], list[Any]] = {}
    # One admitted image id per tag for this batch.  The cache probe, the
    # container run, and publish share it.  The first admission wins, including
    # a failed inspect, so a later success cannot split the batch across two ids.
    pins: dict[str, str | None] = {}
    pins_lock = threading.Lock()

    def _admit_image(batch_spec: Any) -> str | None:
        image = getattr(batch_spec, "image", None)
        if not isinstance(image, str) or not image:
            return None
        with pins_lock:
            if image in pins:
                return pins[image]
        runtime = getattr(cfg, "execution_backend", "")
        if runtime == "unshare":
            admitted = unshare_image_id(image) or None
        elif runtime == "host":
            admitted = host_image_id(image) or None
        else:
            options = {"runtime": runtime} if runtime else {}
            admitted = cached_image_digest(image, **options, refresh=True) or None
        with pins_lock:
            return pins.setdefault(image, admitted)

    # Multi-function .c files share one source body: read once per path for
    # the cache-key probe instead of once per annotation.
    _text_by_path: dict[Path, str] = {}
    _cache_probe_by_key: dict[tuple[Path, str, str], bool] = {}
    _resolved_by_entry: dict[int, tuple[Path, str | None, str]] = {}
    roots = source_roots(cfg)
    with batch_override_scope(), include_cache_scope():
        for e in entries:
            try:
                cfile = contained_path(roots, e.filepath)
                if cfile is None or not cfile.is_file():
                    # A ``file`` escaping the source trees is read below for the
                    # cache key and staged for the build; refuse the group.
                    continue
                src_parent = resolved_path(cfile).parent
                toolchain, cflags = resolve_compile_overrides_cached(
                    cfg,
                    cfile.parent,
                    getattr(e, "toolchain", ""),
                    getattr(e, "cflags", ""),
                    getattr(e, "module", ""),
                )
                # Per-function toolchain override with an exotic style can't
                # join the batch; leave it for the individual path.
                if toolchain:
                    override = toolchain_registry.TOOLCHAINS.get(toolchain)
                    if override is None or override.effective_arg_style not in ("posix", "msvc"):
                        continue
                if context is not None:
                    continue  # merged units differ per file; not batchable
                tc_key, flags_key = _batch_group_key(toolchain or "", cflags)
                if cache is not None:
                    # Skip cache hits: the individual path serves them without
                    # compiling.  Key inputs mirror compile_to_obj exactly.
                    probe_key = (cfile, tc_key, flags_key)
                    is_hit = _cache_probe_by_key.get(probe_key)
                    if is_hit is None:
                        spec = (
                            toolchain_registry.TOOLCHAINS.get(toolchain) if toolchain else base_spec
                        )
                        try:
                            text = _text_by_path.get(cfile)
                            if text is None:
                                text = cfile.read_bytes().decode("utf-8", errors="surrogateescape")
                                _text_by_path[cfile] = text
                            flags = effective_compile_flags(cfg, spec, cflags, src_parent)
                            key = _cache_key_for(
                                cfg,
                                spec,
                                text,
                                _cache_src_name(cfile.name),
                                flags,
                                src_parent,
                                None,
                                cfile.suffix or ".c",
                                image_id=_admit_image(spec),
                            )
                            is_hit = key is not None and (
                                cache.get(key) is not None or cache.get(_batch_key(key)) is not None
                            )
                            _cache_probe_by_key[probe_key] = is_hit
                        except Exception as exc:
                            log.warning(
                                "batch cache check failed for %s (%s); compiling live",
                                getattr(e, "name", "?"),
                                exc,
                                exc_info=True,
                            )
                            is_hit = False
                    if is_hit:
                        continue
                _resolved_by_entry[id(e)] = (cfile, toolchain, cflags)
                groups.setdefault((tc_key, flags_key, src_parent), []).append(e)
            except Exception as exc:
                log.warning(
                    "batch grouping failed for %s (%s); leaving it to the per-file path",
                    getattr(e, "name", "?"),
                    exc,
                    exc_info=True,
                )

    _skip_stage_exts = frozenset({".c", ".cc", ".cpp", ".cxx", ".s", ".asm", ".o", ".obj", ".pdb"})
    rev_resolved = Path(cfg.reversed_dir).resolve()
    root_dir = getattr(cfg, "root", None)
    root_p: Path | None = None
    if root_dir is not None:
        _cand_root = Path(root_dir).resolve()
        if _cand_root.exists():
            root_p = _cand_root
    header_children_by_dir: dict[Path, list[Path] | OSError] = {}

    def _compile_group(
        toolchain: str, group_flags: str, src_dir: Path, members: list[Any]
    ) -> dict[int, str]:
        """Compile one flag/directory group; returns ``{id(entry): obj_path}``."""
        group_out: dict[int, str] = {}
        workdir: Path | None = None
        try:
            spec = toolchain_registry.TOOLCHAINS.get(toolchain) if toolchain else base_spec
            if spec is None:
                return group_out
            admitted = _admit_image(spec)
            workdir = writable_temp_dir("rebrew_batch_")
            staged: dict[str, list[Any]] = {}
            member_includes: list[str] = []
            member_cflags: dict[int, str] = {}

            def _paths_snapshot(paths: list[Path]) -> dict[str, tuple[int, int, int, int]]:
                # Change time catches an in-place rewrite that restores the
                # old mtime and keeps the inode, so files edited between
                # staging and compile are not compiled or published.
                return {
                    str(path): (st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)
                    for path in paths
                    for st in (path.lstat(),)
                }

            # Stage only the group's member sources flat into ``workdir``.
            # Headers stay in place and resolve through ``/I<src_dir>``, as in
            # the single-file path: a staged copy is opened under a second
            # spelling, and MSVC6 then emits different code for the same tokens.
            # The headers in ``src_dir`` are still watched for edits.
            watched_paths: list[Path] = []
            cached_headers = header_children_by_dir.get(src_dir)
            if isinstance(cached_headers, OSError):
                raise CompareResultError(
                    f"failed to snapshot headers in {src_dir}: {cached_headers}"
                ) from cached_headers
            try:
                if cached_headers is not None:
                    watched_paths.extend(cached_headers)
                else:
                    header_children: list[Path] = []
                    with os.scandir(src_dir) as it:
                        for dirent in it:
                            if dirent.is_symlink() or dirent.is_dir():
                                continue
                            p = Path(dirent.path)
                            if p.suffix.lower() in _skip_stage_exts:
                                continue
                            header_children.append(p)
                    header_children.sort(key=str)
                    watched_paths.extend(header_children)
                staged_snapshot = _paths_snapshot(watched_paths)
            except OSError as exc:
                # A hole in the staged headers is worse than no compile: a
                # header reached only through a conditional #ifdef produces
                # a successful but wrong .obj, which would then be promoted
                # as the function's verification result.
                raise CompareResultError(f"failed to snapshot headers in {src_dir}: {exc}") from exc
            for e in members:
                # Every member in this group shares ``src_dir`` so flat staging
                # preserves basename ``__FILE__`` (VC6 register allocation) with
                # no collisions.  Several functions can share one file: stage
                # once and fan out the built object to every entry.
                resolved_info = _resolved_by_entry.get(id(e))
                if resolved_info is not None:
                    contained, _, own_cflags = resolved_info
                else:
                    contained = contained_path(roots, e.filepath)
                    if contained is None:
                        # ``file`` comes from the metadata TOML: a value escaping
                        # the source trees would stage outside the workdir (and
                        # outside the container mount) instead of compiling.
                        continue
                    _, own_cflags = resolve_compile_overrides_cached(
                        cfg,
                        contained.parent,
                        getattr(e, "toolchain", ""),
                        getattr(e, "cflags", ""),
                        getattr(e, "module", ""),
                    )
                source = contained
                if not source.is_relative_to(rev_resolved):
                    continue
                staged_name = source.name
                target = workdir / staged_name
                if staged_name in staged:
                    staged[staged_name].append(e)
                else:
                    try:
                        # Unlink first: target may already exist if a file had
                        # an unusual suffix copied above.
                        if target.is_symlink() or target.exists():
                            target.unlink()
                        target.write_bytes(source.read_bytes())
                        watched_paths.append(source)
                        st = source.lstat()
                        staged_snapshot[str(source)] = (
                            st.st_mtime_ns,
                            st.st_size,
                            st.st_ino,
                            st.st_ctime_ns,
                        )
                    except OSError as exc:
                        log.warning("could not stage %s into %s: %s", source, workdir, exc)
                        continue
                    staged[staged_name] = [e]
                # Collect this member's own /I flags for the union below.
                member_cflags[id(e)] = own_cflags
                member_includes.extend(
                    f
                    for f in _merged_include_tokens(safe_shlex_split(own_cflags))
                    if f.startswith(("/I", "-I"))
                )
            if len(staged) < 2:
                return group_out
            # Every member has the same ordered flags, including include dirs.
            flags = (
                safe_shlex_split(group_flags) if isinstance(group_flags, str) else list(group_flags)
            )
            # Set membership: ``f not in flags`` rescanned the flag list per
            # include token (O(includes x flags)); the set is built once.
            _flag_set = set(flags)
            flags += [f for f in dict.fromkeys(member_includes) if f not in _flag_set]
            # Single-file parity: every member sits in ``src_dir``, so its flags
            # are the single-file ones for that directory: base_cflags first,
            # then the group + unioned dirs, relative /I resolved against
            # ``src_dir``, then the root.
            flags = effective_compile_flags(cfg, spec, flags, src_dir)
            # Same search order as the single-file path (local_include_order):
            # the source directory, the flags' directories, then
            # [compiler] includes, as MSVC searches INCLUDE after every /I.
            inc_prefix = "/I" if spec.flags_style == "msvc" else "-I"
            lead, tail = local_include_order(cfg, src_dir, flags, None, spec=spec)
            flags = [inc_prefix + d for d in lead] + flags + [inc_prefix + d for d in tail]
            # Same container setup as the single-file path: project root
            # same-path mounted (relative ../../ includes resolve), the
            # include dirs rewritten for the container.
            batch_mounts: list[tuple[str, str]] = []
            allowed: list[Path] = [workdir]
            if root_p is not None:
                batch_mounts.append((str(root_p), str(root_p)))
                allowed.append(root_p)
            flags, extra_mounts = _docker_include_rewrite(flags, workdir, allowed_roots=allowed)
            batch_mounts += extra_mounts

            # The spec guard above returned on a missing toolchain and the
            # tempdir is created before any other work, so the workdir is
            # set for everything below.
            assert workdir is not None
            stage_dir = workdir

            staged_texts: dict[str, str] = {}

            def _staged_text(staged_name: str) -> str:
                # The staging sweep above is done writing, so the bytes are
                # fixed for the group; read each file once, not once per member.
                text = staged_texts.get(staged_name)
                if text is None:
                    text = (
                        (stage_dir / staged_name)
                        .read_bytes()
                        .decode("utf-8", errors="surrogateescape")
                    )
                    staged_texts[staged_name] = text
                return text

            def _staged_cache_key(entry: Any, staged_name: str) -> str | None:
                src = src_dir / staged_name
                member_flags = effective_compile_flags(cfg, spec, member_cflags[id(entry)], src_dir)
                staged_text = _staged_text(staged_name)
                return _cache_key_for(
                    cfg,
                    spec,
                    staged_text,
                    _cache_src_name(src.name),
                    member_flags,
                    src_dir,
                    None,
                    src.suffix or ".c",
                    image_id=admitted,
                )

            # Key before the compiler runs.  A header edit during the batch
            # changes the post-compile key; publishing under either key would
            # pin the object to a fingerprint it was not built against.
            pre_keys: dict[int, str] = {}
            if cache is not None:
                pre_key_by_file_flags: dict[tuple[str, str], str | None] = {}
                for staged_name, group_entries in staged.items():
                    for entry in group_entries:
                        pair = (staged_name, member_cflags[id(entry)])
                        if pair in pre_key_by_file_flags:
                            staged_key = pre_key_by_file_flags[pair]
                        else:
                            staged_key = None
                            with contextlib.suppress(OSError, ValueError):
                                staged_key = _staged_cache_key(entry, staged_name)
                            pre_key_by_file_flags[pair] = staged_key
                        if staged_key is not None:
                            pre_keys[id(entry)] = staged_key
            if _paths_snapshot(watched_paths) != staged_snapshot:
                return group_out
            # Faulty TUs may emit no object. Discard copies of old outputs
            # from this private staging tree before collecting partial results.
            ext = getattr(spec, "obj_ext", "") or (
                ".o" if spec.effective_arg_style == "posix" else ".obj"
            )
            output_names = {fold_ident(Path(name).stem + ext) for name in staged}
            for path in workdir.iterdir():
                if fold_ident(path.name) in output_names and path.is_file():
                    path.unlink()
            group_receipts: list[str] = []
            options: dict[str, Any] = {}
            if image_receipts is not None:
                options["image_receipts"] = group_receipts
            if getattr(cfg, "execution_backend", ""):
                options["execution_backend"] = cfg.execution_backend
            if spec.image is None and getattr(cfg, "root", None) is not None:
                options["project_root"] = cfg.root
            if getattr(cfg, "gust_guest_root", False):
                options["gust_project_root"] = cfg.root
            objs, err = compile_batch_objs(
                spec,
                sorted(staged),
                flags,
                workdir,
                batch_mounts,
                cfg.compile_timeout,
                image_id=admitted,
                **options,
            )
            if _paths_snapshot(watched_paths) != staged_snapshot:
                return group_out
            if err and not objs:
                log.debug("batch group failed, falling back per file: %s", truncate_text(err, 120))
                return group_out
            if err:
                # Partial group: keep the good objects, fall back per file
                # for the rest (their errors are in the log).
                log.debug(
                    "batch group partial (%d/%d): %s",
                    len(objs),
                    len(staged),
                    truncate_text(err, 120),
                )
            # Defend cache publication if a member's flags changed during staging.
            union_includes = set(member_includes)
            includes_by_cflags: dict[str, set[str]] = {}
            with fresh_include_scope():
                for name, obj in objs.items():
                    # Promote the .obj out of the staged tree before the workdir
                    # is removed: callers (verify) keep these paths until they
                    # extract symbol bytes.  lasting_root is created once before
                    # the pool starts (see below).
                    assert lasting_root is not None
                    obj_path = Path(obj)
                    lasting = lasting_root / f"{uuid.uuid4().hex[:12]}{obj_path.suffix}"
                    obj_bytes: bytes | None = None
                    try:
                        obj_path.replace(lasting)
                    except OSError:
                        obj_bytes = obj_path.read_bytes()
                        # Atomic publish fallback when workdir and lasting_root span devices.
                        atomic_write_bytes(lasting, obj_bytes, durable=False)
                    lasting_path = str(lasting)
                    if image_receipts is not None and group_receipts:
                        # Concurrent group workers each write disjoint
                        # ``lasting_path`` keys, but a plain dict's store is
                        # not atomic compound state on a free-threaded
                        # interpreter: two workers resizing the dict at once
                        # can lose one entry.  Serialize the merge only;
                        # the compile above already ran outside any lock.
                        with _BATCH_RECEIPTS_LOCK:
                            image_receipts[lasting_path] = group_receipts[0]
                    published_keys: set[str] = set()
                    fresh_key_by_file_flags: dict[tuple[str, str], str | None] = {}
                    for e in staged[name]:
                        group_out[id(e)] = lasting_path
                        if cache is None or (group_receipts and group_receipts[0] != admitted):
                            continue
                        with contextlib.suppress(OSError, ValueError):
                            own_cflags = member_cflags[id(e)]
                            own_includes = includes_by_cflags.get(own_cflags)
                            if own_includes is None:
                                own_includes = {
                                    f
                                    for f in safe_shlex_split(own_cflags)
                                    if f.startswith(("/I", "-I"))
                                }
                                includes_by_cflags[own_cflags] = own_includes
                            if own_includes != union_includes:
                                continue
                            pre_key = pre_keys.get(id(e))
                            if pre_key is None or pre_key in published_keys:
                                continue
                            # Re-key the staged bytes (not a fresh read of a
                            # source rewritten since staging).  Publish only
                            # when that key still matches the pre-compile one.
                            # The admitted image id is the one the batch ran.
                            fk = (name, own_cflags)
                            if fk in fresh_key_by_file_flags:
                                fresh_key = fresh_key_by_file_flags[fk]
                            else:
                                fresh_key = _staged_cache_key(e, name)
                                fresh_key_by_file_flags[fk] = fresh_key
                            if fresh_key is None:
                                continue
                            if obj_bytes is None:
                                obj_bytes = lasting.read_bytes()
                            publish_obj_cache(
                                cache,
                                _batch_key(pre_key),
                                obj_bytes,
                                fresh_key=_batch_key(fresh_key),
                            )
                            published_keys.add(pre_key)
            return group_out
        except Exception as exc:
            log.warning(
                "batch group %s (%d files) aborted (%s); falling back to the per-file path",
                toolchain or "(default)",
                len(members),
                exc,
                exc_info=True,
            )
            return group_out
        finally:
            if workdir is not None:
                discard_temp_dir(workdir)

    # Groups are independent workdirs; compile them in parallel (each is a
    # ~1s container spawn; serial was the whole --no-cache budget on real
    # projects).  Workers default to the project's job count.
    batchable = {k: ms for k, ms in groups.items() if len(ms) >= 2}
    if not batchable:
        return out
    # Lasting home for published .obj files: each group workdir is removed as
    # soon as the compile finishes, so survivors are copied here (small).
    # Swept by :func:`cleanup_batch_obj_dirs` (verify calls it after
    # extracting) and by atexit as a backstop.  Guarded like every other step
    # here: batch is an optimization, so a temp dir this process cannot create
    # falls back to per-file compiles rather than raising out of a function
    # documented never to raise.
    try:
        lasting_root = writable_temp_dir("rebrew_batch_objs_")
    except OSError as exc:
        log.warning("batch obj dir unavailable, falling back to per-file compile: %s", exc)
        return out
    with _BATCH_OBJ_DIRS_LOCK:
        _BATCH_LASTING_DIRS.append(lasting_root)
        # Bound the lasting list too: a long-lived caller that never passes
        # ``lasting=`` (and gets no scoped cleanup) would otherwise grow it
        # (and the on-disk roots it tracks) for the process lifetime.
        # Overflow releases the oldest tracked roots to the stale sweep
        # (never this run's root, appended last) rather than deleting them
        # under a peer run that may still be extracting.
        while len(_BATCH_LASTING_DIRS) > _BATCH_OBJ_DIRS_MAX:
            _BATCH_LASTING_DIRS.pop(0)
        overflow = len(_BATCH_OBJ_DIRS) > _BATCH_OBJ_DIRS_MAX
    if lasting is not None:
        lasting.append(lasting_root)
    _register_batch_obj_atexit()
    if overflow:
        # Drain the busy queue (never lasting roots: this run is about to
        # publish into its own root, and a peer run may be extracting).
        cleanup_batch_obj_dirs()
    max_workers = max(1, jobs if jobs is not None else (getattr(cfg, "default_jobs", 4) or 4))
    batch_chunks = _plan_batch_chunks(batchable, max_workers=max_workers)
    for _, _, sd, _ in batch_chunks:
        if sd not in header_children_by_dir:
            try:
                children: list[Path] = []
                with os.scandir(sd) as it:
                    for dirent in it:
                        if dirent.is_symlink() or dirent.is_dir():
                            continue
                        p = Path(dirent.path)
                        if p.suffix.lower() in _skip_stage_exts:
                            continue
                        children.append(p)
                children.sort(key=str)
                header_children_by_dir[sd] = children
            except OSError as exc:
                header_children_by_dir[sd] = exc
    batch_jobs = max(1, min(max_workers, len(batch_chunks)))
    session_ctx: Any
    if getattr(cfg, "execution_backend", "") == "unshare":
        from rebrew.compiler.unshare import warm_session_scope

        session_ctx = warm_session_scope(workers=batch_jobs)
    else:
        session_ctx = contextlib.nullcontext()
    with (
        batch_override_scope(),
        include_cache_scope(),
        session_ctx,
        interruptible_pool(batch_jobs) as pool,
    ):
        future_map = {
            pool.submit(_compile_group, tc, gf, sd, ms): (tc, gf) for tc, gf, sd, ms in batch_chunks
        }
        # Collect in submission (group) order, not completion order: the
        # insertion order of *out* is observable -- verify reads
        # ``_batch_objs.get(id(entry))`` per entry, but a replayed run's
        # dict order (and any dump of it) must not be a function of thread
        # timing.  ``future.result()`` still blocks per future, so the
        # waits overlap; only the merge order is pinned.
        for future, (group_tc, group_flags) in future_map.items():
            try:
                out.update(future.result())
            except Exception as exc:
                log.warning(
                    "batch group %s (%s) aborted (%s); falling back to the per-file path",
                    group_tc or "(default)",
                    group_flags,
                    exc,
                    exc_info=True,
                )
    return out


#: Bounds on unique source files per compile. Keep a batch large enough
#: to amortize tool startup when splitting a workload that cannot fill the pool.
_BATCH_CHUNK_MAX = 64
_BATCH_CHUNK_MIN_SPLIT = 8


def _plan_batch_chunks(
    groups: Mapping[tuple[str, str, Path], list[Any]], *, max_workers: int
) -> list[tuple[str, str, Path, list[Any]]]:
    """Split only enough of the largest batches to fill the shared worker pool."""
    group_keys = list(groups)
    chunks: dict[tuple[int, int], list[list[Any]]] = {}
    for index, members in enumerate(groups.values()):
        by_file: dict[str, list[Any]] = {}
        for entry in members:
            by_file.setdefault(str(getattr(entry, "filepath", "")), []).append(entry)
        files = list(by_file.values())
        if len(files) < 2:
            continue
        slices = [files[i : i + _BATCH_CHUNK_MAX] for i in range(0, len(files), _BATCH_CHUNK_MAX)]
        # Keep a final singleton in the batch by borrowing from its predecessor.
        if len(slices) > 1 and len(slices[-1]) == 1:
            slices[-1].insert(0, slices[-2].pop())
        offset = 0
        for chunk in slices:
            chunks[index, offset] = chunk
            offset += len(chunk)

    if len(chunks) < max_workers:
        # Largest first; ties follow group and source order.
        candidates = [
            (-len(chunk), *key)
            for key, chunk in chunks.items()
            if len(chunk) >= 2 * _BATCH_CHUNK_MIN_SPLIT
        ]
        heapq.heapify(candidates)
        while candidates and len(chunks) < max_workers:
            negative_size, index, offset = heapq.heappop(candidates)
            chunk = chunks[index, offset]
            middle = (1 - negative_size) // 2
            right_offset = offset + middle
            for part_offset, part in ((offset, chunk[:middle]), (right_offset, chunk[middle:])):
                chunks[index, part_offset] = part
                if len(part) >= 2 * _BATCH_CHUNK_MIN_SPLIT:
                    heapq.heappush(candidates, (-len(part), index, part_offset))

    return [
        (*group_keys[index], [entry for entries in chunks[index, offset] for entry in entries])
        for index, offset in sorted(chunks)
    ]


def _batch_group_key(toolchain: str, cflags: str | list[str]) -> tuple[str, str]:
    """Group only flags with the same order and include search paths."""
    raw = safe_shlex_split(cflags) if isinstance(cflags, str) else list(cflags)
    return toolchain, shlex.join(_merged_include_tokens(raw))


def _symbol_spellings(symbol: str) -> list[str]:
    """Undecorated COFF spellings to try when *symbol* is absent from an object.

    ``_foo@8`` (stdcall) and ``_foo`` (cdecl) name the same C function; a stored
    symbol can keep one while the compiled definition has the other.
    """
    base = symbol.split("@", 1)[0]
    out: list[str] = []
    for candidate in (base, "_" + base.lstrip("_"), base.lstrip("_")):
        if candidate and candidate != symbol and candidate not in out:
            out.append(candidate)
    return out


def _extract_and_compare(
    obj_path: str,
    symbol: str,
    target_bytes: bytes,
    *,
    name_to_va: dict[str, int] | None = None,
    section_va: int | None = None,
    iat_region: frozenset[int] | None = None,
    check_known_bindings: bool = False,
    compute_referents: bool = True,
    cfg: ProjectConfig | None = None,
    toolchain: str | None = None,
) -> CompareResult:
    """Extract *symbol* from a compiled .obj and compare against *target_bytes*.

    Post-compile stage of :func:`compile_and_compare`, isolated so a failure
    here is labeled EXTRACT_ERROR instead of masquerading as a compile error.
    """
    # Single LIEF parse for both the symbol bytes and the typed relocs.
    matched_symbol = symbol
    obj_bytes, reloc_dict, full_relocs = parse_obj_symbol_and_relocs(obj_path, symbol)
    if obj_bytes is None:
        # A stored COFF symbol may carry a calling-convention decoration the
        # compiled source does not (a stdcall spelling recorded from a linker
        # error while the reconstruction is a cdecl/naked definition). The
        # body bytes are still comparable, so retry the undecorated spellings
        # before declaring the symbol absent.
        for fallback in _symbol_spellings(symbol):
            obj_bytes, reloc_dict, full_relocs = parse_obj_symbol_and_relocs(obj_path, fallback)
            if obj_bytes is not None:
                matched_symbol = fallback
                break
    if obj_bytes is None:
        # Calling convention can change the decoration family entirely (a
        # stored cdecl ``_foo`` against a compiled ``@foo@4`` fastcall body).
        # Compare C names and take the object symbol that spells the same one.
        from rebrew.matcher.parsers import alternate_obj_symbols

        for candidate in alternate_obj_symbols(obj_path, symbol):
            obj_bytes, reloc_dict, full_relocs = parse_obj_symbol_and_relocs(obj_path, candidate)
            if obj_bytes is not None:
                matched_symbol = candidate
                break
    if obj_bytes is None:
        # Post-compile extraction failure: the .obj compiled fine but the
        # symbol is absent (wrong --symbol, optimized-away function).  Must
        # NOT masquerade as COMPILE_ERROR - downstream (rebrew test, verify)
        # would blame the .c source and hard-exit with EXIT_ERROR.
        return classify_compare_result(
            False, f"EXTRACT_ERROR: Symbol '{symbol}' not found in .obj", target_bytes, None, None
        )

    if any(rec.format == "elf-xtensa" for rec in full_relocs):
        if section_va is None:
            return classify_compare_result(
                False,
                "EXTRACT_ERROR: Xtensa relocation needs the function VA",
                target_bytes,
                None,
                None,
            )
        try:
            if cfg is not None and cfg.arch == "xtensa":
                from rebrew.compiler.xtensa import link_xtensa_function

                obj_bytes = link_xtensa_function(
                    cfg, obj_path, matched_symbol, section_va, name_to_va, toolchain
                )
            else:
                obj_bytes = apply_coff_relocations(
                    obj_bytes,
                    full_relocs,
                    lambda name: (name_to_va or {}).get(name),
                    section_va=section_va,
                )
        except (UnresolvedSymbolError, ValueError, NotImplementedError) as exc:
            return classify_compare_result(
                False, f"EXTRACT_ERROR: Xtensa relocation: {exc}", target_bytes, None, None
            )
        full_relocs, reloc_dict = [], {}

    coff_relocs = full_relocs if full_relocs else reloc_dict
    bindings = (
        relocation_binding_evidence(
            obj_bytes,
            target_bytes,
            coff_relocs,
            name_to_va,
            section_va=section_va,
            iat_region=iat_region,
        )
        if check_known_bindings or getattr(cfg, "arch", "") in {"mips32", "mips64"}
        else None
    )
    if bindings is not None:
        referents = relocation_referents(bindings, section_va)
    elif compute_referents and name_to_va:
        referents = relocation_referents(
            relocation_binding_evidence(
                obj_bytes,
                target_bytes,
                coff_relocs,
                name_to_va,
                section_va=section_va,
                iat_region=iat_region,
            ),
            section_va,
        )
    else:
        referents = {}

    size_mismatch = len(obj_bytes) != len(target_bytes)
    orig_obj_len = len(obj_bytes)
    orig_obj_bytes = obj_bytes  # full bytes - the truncated view loses the tail
    orig_tgt_len = len(target_bytes)
    if size_mismatch:
        # Truncate longer side so smart_reloc_compare can still
        # compute a reloc-aware match% over the common prefix.
        if len(obj_bytes) > len(target_bytes):
            obj_bytes = obj_bytes[: len(target_bytes)]
        else:
            target_bytes = target_bytes[: len(obj_bytes)]

    matched, _match_count, _total, relocs, inv_relocs = smart_reloc_compare(
        obj_bytes,
        target_bytes,
        coff_relocs,
        name_to_va=name_to_va,
        section_va=section_va,
        iat_region=iat_region,
        check_known_bindings=check_known_bindings,
    )
    if size_mismatch:
        # Length differs even if the common prefix matches - never EXACT/RELOC.
        result = classify_compare_result(
            False,
            (
                f"SIZE_MISMATCH: Built {byte_size(orig_obj_len)}, target "
                f"{byte_size(orig_tgt_len)}; {bytes_differ(_total - _match_count)} "
                f"in the first {byte_size(_total)}"
            ),
            target_bytes,
            obj_bytes,
            relocs,
            inv_relocs,
            size_mismatch=True,
            size_delta=abs(orig_obj_len - orig_tgt_len),
            full_obj_size=orig_obj_len,
            full_obj_bytes=orig_obj_bytes,
            full_target_size=orig_tgt_len,
        )
        result.relocation_bindings = bindings
        result.self_relocations = self_relocations(full_relocs)
        result.reloc_symbols = dict(reloc_dict or {})
        result.reloc_referents = referents
        result.object_relocation_sha256 = object_relocation_digest(full_relocs)
        return result
    msg = (
        f"RELOC-NORM MATCH ({len(relocs)} relocs)"
        if (matched and relocs)
        else (
            "EXACT MATCH"
            if matched
            else f"{UNCLASSIFIED_DIFF}: {bytes_differ(_total - _match_count)}"
        )
    )
    result = classify_compare_result(matched, msg, target_bytes, obj_bytes, relocs, inv_relocs)
    result.relocation_bindings = bindings
    result.self_relocations = self_relocations(full_relocs)
    result.reloc_symbols = dict(reloc_dict or {})
    result.reloc_referents = referents
    result.object_relocation_sha256 = object_relocation_digest(full_relocs)
    return result


#: Held while a file is compiled alone after a batch object did not match.
_ALONE_LOCKS = tuple(threading.Lock() for _ in range(64))


def compile_and_compare(
    cfg: ProjectConfig,
    source_path: str | Path,
    symbol: str,
    target_bytes: bytes | bytearray | memoryview,
    cflags: str | list[str],
    *,
    cache: CacheBackend | None = None,
    use_cache: bool = True,
    name_to_va: dict[str, int] | None = None,
    section_va: int | None = None,
    toolchain: str | None = None,
    context: CompileContext | None = None,
    extra_include_dirs: list[str] | None = None,
    _precompiled_obj: str | None = None,
    _precompiled_image: str = "",
    image_receipts: list[str] | None = None,
    _accept_batch: bool = True,
) -> CompareResult:
    """Compile source, extract an object symbol, and compare against target bytes.

    This is the shared compile→extract→compare flow used by both ``rebrew test``
    and ``rebrew verify``.  Timeout is taken from ``cfg.compile_timeout``.

    Returns a :class:`CompareResult` dataclass.  Use :func:`classify_compare_result`
    if you already have raw ``(matched, msg, obj_bytes, reloc_offsets)`` values.

    VC6 can emit other code for a file in a batch than alone. An object from a
    batch, handed in or cached, therefore decides a match only. For anything
    else the file is compiled alone, and that object gives the result.

    Args:
        cfg: ProjectConfig with compiler settings.
        source_path: Path to the .c source file.
        symbol: Object symbol name to extract (for example, ``_my_func`` in COFF
            or ``my_func`` in ELF).
        target_bytes: Expected bytes from the target binary (bytes, bytearray, or memoryview).
        cflags: Compiler flags (string or list).
        cache: Optional explicit CompileCache instance.
        use_cache: If True, check and populate the compile cache.
        name_to_va: Optional symbol → VA map for DIR32 absolute validation
            (same catalog used by ``rebrew test``).
        section_va: Optional function start VA for precise REL32 validation.
        toolchain: Per-function toolchain override, passed through to
            :func:`compile_to_obj`.
        context: Project-supplied declarations to compile with the source
            (:class:`rebrew.compiler.context.CompileContext`); the resulting
            ``CompareResult.context_hash`` records the digest the verdict was
            earned under.
        extra_include_dirs: Original source directories for staged candidates,
            passed through to :func:`compile_to_obj` and its cache key.
        _precompiled_obj: Path to an already-built ``.obj`` (verify's batch
            precompile hands one back here), skipping both the compile and the
            per-call workdir.  Ignored when the path is not an existing file.
        _precompiled_image: Image ID of the batch compile that produced
            ``_precompiled_obj``.  Appended to ``image_receipts`` alongside
            the object (only when both are set); empty for untracked builds.
        image_receipts: Optional sink for the actual image ID of the compile
            producing the selected object.
        _accept_batch: False ignores cached batch objects and takes
            ``_precompiled_obj`` as an object of the file compiled alone.

    Returns:
        :class:`CompareResult` with status, metrics, and byte data.  A failed
        remote compile leaves the structured :class:`rebrew.errors.RebrewError`
        on ``result.error`` (see the ``error`` attribute).

    """
    target_bytes = bytes(target_bytes)
    cflags_list = safe_shlex_split(cflags) if isinstance(cflags, str) else list(cflags)
    context_hash = context.sha256 if context is not None else None

    def _pin(result: CompareResult) -> CompareResult:
        result.context_hash = context_hash
        result.remote_compile = remote_compiles[-1] if remote_compiles else None
        if result.relocation_bindings is not None:
            summary = binding_summary(result.relocation_bindings)
            if summary:
                result.message = f"{result.message}; {summary}"
        return result

    workdir: Path | None = None
    backend_errors: list[RebrewError] = []
    remote_compiles: list[dict[str, Any]] = []
    batch_objects: list[str] = []
    receipts_before = len(image_receipts) if image_receipts is not None else 0
    try:
        if is_delphi(cfg, toolchain):
            # DCC links the whole program; the verdict compares the function's NE span.
            if section_va is None:
                return _pin(
                    classify_compare_result(
                        False,
                        "EXTRACT_ERROR: Delphi compare needs the function VA",
                        None,
                        None,
                        None,
                    )
                )
            if recompile_url(cfg) is not None:
                # shortcut: the recompile client returns one object, not a linked program; send
                # the program build there once the service offers it.
                refused = ToolchainError(
                    "a Delphi verdict compares a linked program, which the recompile service "
                    "does not return: nothing was compiled",
                    kind="validation",
                    name=toolchain or "delphi-1.0",
                )
                return _pin(
                    classify_compare_result(
                        False, f"COMPILE_ERROR: {refused}", target_bytes, None, None, error=refused
                    )
                )
            if _precompiled_obj is not None and Path(_precompiled_obj).is_file():
                built = Path(_precompiled_obj)
            else:
                from rebrew.compiler.temp_dirs import writable_temp_dir

                workdir = writable_temp_dir("rebrew_cmp_")
                try:
                    built = build_program(cfg, Path(source_path), cflags_list, workdir)
                except Delphi16Error as exc:
                    # A toolchain that could not run (no runtime, no image) is no verdict
                    # on the source; DCC rejecting it is.
                    cause = exc.__cause__
                    return _pin(
                        classify_compare_result(
                            False,
                            f"COMPILE_ERROR: {exc}",
                            target_bytes,
                            None,
                            None,
                            error=cause if isinstance(cause, ToolchainError) else None,
                        )
                    )
            return _pin(
                compare_ne_function(
                    built.read_bytes(),
                    Path(cfg.target_binary).read_bytes(),
                    section_va,
                    len(target_bytes),
                )
            )
        obj_path: str | None
        if _precompiled_obj is not None and Path(_precompiled_obj).is_file():
            # Batch precompile already produced the .obj; skip the
            # mkdir/rmtree tax that dominated verify after ADR-021 batching.
            obj_path, err = _precompiled_obj, ""
            if _accept_batch:
                batch_objects.append(obj_path)
            if image_receipts is not None and _precompiled_image:
                image_receipts.append(_precompiled_image)
        else:
            # A real-disk, container-visible workdir (writable_temp_dir) - the
            # docker runner mounts it at /work, so a system-temp sandbox
            # (tmpfs / docker-invisible under sandboxed environments) would
            # compile an empty dir.  Cleaned up in finally.
            from rebrew.compiler.temp_dirs import writable_temp_dir

            workdir = writable_temp_dir("rebrew_cmp_")
            options: dict[str, Any] = (
                {"image_receipts": image_receipts} if image_receipts is not None else {}
            )
            obj_path, err = compile_to_obj(
                cfg,
                source_path,
                cflags_list,
                workdir,
                cache=cache,
                use_cache=use_cache,
                toolchain=toolchain,
                context=context,
                extra_include_dirs=extra_include_dirs,
                backend_errors=backend_errors,
                remote_compiles=remote_compiles,
                batch_objects=batch_objects if _accept_batch else None,
                **options,
            )
        if obj_path is None:
            return _pin(
                classify_compare_result(
                    False,
                    f"COMPILE_ERROR: {compiler_error_excerpt(err)}",
                    target_bytes,
                    None,
                    None,
                    error=backend_errors[0] if backend_errors else None,
                )
            )

        try:
            result = _extract_and_compare(
                obj_path,
                symbol,
                target_bytes,
                name_to_va=name_to_va,
                section_va=section_va,
                check_known_bindings=getattr(cfg, "check_known_bindings", False),
                iat_region=build_iat_region(cfg),
                cfg=cfg,
                toolchain=toolchain,
            )
        except (ValueError, OSError) as exc:
            # Post-compile object extraction/compare failure - the source
            # compiled fine, so this is NOT a COMPILE_ERROR.  Label the
            # stage so downstream (todo, verify, GA) does not blame the
            # .c file for a malformed .obj / toolchain issue.
            result = classify_compare_result(
                False, f"EXTRACT_ERROR: {exc}", target_bytes, None, None
            )
        if result.matched or not batch_objects:
            return _pin(result)
        if image_receipts is not None:
            del image_receipts[receipts_before:]
        # Functions of one file wait here, so that one compile serves them all.
        lock = _ALONE_LOCKS[hash((str(source_path), *cflags_list)) % len(_ALONE_LOCKS)]
        with lock:
            alone = compile_and_compare(
                cfg,
                source_path,
                symbol,
                target_bytes,
                cflags_list,
                cache=cache,
                use_cache=use_cache,
                name_to_va=name_to_va,
                section_va=section_va,
                toolchain=toolchain,
                context=context,
                extra_include_dirs=extra_include_dirs,
                image_receipts=image_receipts,
                _accept_batch=False,
            )
        if alone.obj_bytes and alone.obj_bytes != result.obj_bytes:
            logging.getLogger(__name__).warning(
                "%s in %s: a batch compile gave other code than a compile of the file alone; "
                "using the latter",
                symbol,
                Path(source_path).name,
            )
        return alone
    except (subprocess.TimeoutExpired, OSError, ValueError) as exc:
        # The compile could not run: no verdict on the source (see _not_run).
        not_run = ToolchainError(
            str(exc),
            kind="invocation",
            name=toolchain or str(getattr(cfg, "compiler_profile", "") or ""),
        )
        return _pin(
            classify_compare_result(
                False, f"COMPILE_ERROR: {exc}", target_bytes, None, None, error=not_run
            )
        )
    finally:
        if workdir is not None:
            # Retry-removes absorb the docker mount-unmount race (a busy
            # mountpoint leaves an empty dir behind); a dir that stays busy
            # is re-queued rather than dropped.
            discard_temp_dir(workdir)


__all__ = [
    "ATTRIBUTION_ENV",
    "CALL_DEADLINE_ENV",
    "CALL_REMAINING_ENV",
    "LISTING_TIMEOUT_SECONDS",
    "NEAR_MATCH_DEN",
    "NEAR_MATCH_NUM",
    "NEAR_MATCH_THRESHOLD",
    "REMOTE_COMPILES_ENV",
    "CompareResult",
    "CompareResultError",
    "CompareStatus",
    "RemoteBundle",
    "RemoteCompiles",
    "RemoteOutcome",
    "build_linked_link_cmd",
    "call_deadline",
    "classify_compare_result",
    "classify_match_status",
    "cleanup_batch_obj_dirs",
    "clears_blocker",
    "comparison_counts",
    "compile_and_compare",
    "compile_and_compare_linked",
    "compile_batch_objs",
    "compile_to_obj",
    "compiler_error_excerpt",
    "compiler_not_offered",
    "contextualized_source",
    "counting_remote_compiles",
    "current_remote_compiles",
    "discard_temp_dir",
    "effective_compile_flags",
    "extract_include_dirs",
    "extract_linked_slice",
    "filter_wine_stderr",
    "is_matched",
    "linked_pad_size",
    "linked_shell_source",
    "local_include_order",
    "matched_byte_count",
    "maybe_headless_wine",
    "native_binary_id",
    "precompile_batch",
    "preprocess_source",
    "publish_obj_cache",
    "recompile_url",
    "recompile_url_from_project",
    "remote_bundles_supported",
    "remote_include_bundle",
    "remote_installed_compilers",
    "resolve_cl_command",
    "resolve_compiler_env",
    "resolve_include_flags",
    "service_unavailable",
]
