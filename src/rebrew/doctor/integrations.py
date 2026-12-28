"""Optional tooling, integration checks, orchestration, and rendering for doctor."""

import logging
from datetime import UTC, datetime, timedelta
lazy import contextvars
lazy import socket
lazy import sys
lazy from concurrent.futures import ThreadPoolExecutor
lazy from pathlib import Path
lazy from typing import Any
lazy from urllib.parse import urlsplit

lazy from rich.text import Text

from rebrew import __version__
from rebrew.doctor.checks import (
    FAIL,
    OK,
    SKIP,
    WARN,
    CheckResult,
    DoctorReport,
    LibIndexUnavailable,
    check_arch_format,
    check_backup_readiness,
    check_bin_dir,
    check_cache_backend,
    check_compiler,
    check_config_parse,
    check_external_libs,
    check_function_bindings,
    check_function_list,
    check_includes,
    check_layout_package,
    check_libs,
    check_metadata_files,
    check_objconv,
    check_runner,
    check_shared_sources,
    check_source_files,
    check_target_binary,
    check_toolchain_alignment,
    check_toolchain_backed,
    detect_toolchain_cached,
    image_availability_cache,
    resolve_pkg_hook,
    toolchain_detection_cache,
)
lazy import rebrew.doctor.checks as checks_mod
lazy from rebrew.cli import console as console
lazy from rebrew.config import ProjectConfig
lazy from rebrew.source.discovery import is_folded_suffix
lazy from rebrew.utils import (
    TerminalTable,
    counted,
    error_text,
    md5_file,
    plural,
    read_json_text,
    try_parse_int,
    untrusted_ident,
)

logger = logging.getLogger(__name__)

#: BinSync state dir with no commit for longer than this is reported stale.
_BINSYNC_STALE_AFTER = timedelta(days=14)

#: A last-commit instant further ahead than this is a skewed/future stamp,
#: not a fresh relay: without the bound it silences the staleness check for
#: the whole future interval.
_BINSYNC_FUTURE_TOLERANCE = timedelta(days=1)

_STATUS_WORDS = {OK: "pass", FAIL: "fail", WARN: "warn", SKIP: "skip"}

_STATUS_STYLES = {
    OK: "",
    FAIL: "red",
    WARN: "yellow",
    SKIP: "dim",
}


# ---------------------------------------------------------------------------
# Integration and toolchain-fingerprint checks
# ---------------------------------------------------------------------------


def _prove_install_fix(
    *,
    optional: bool,
    checkout_install: str = "uv tool install --reinstall --editable '/path/to/rebrew[prove]'",
    tool_install: str = (
        "uv tool install --reinstall 'rebrew[prove] @ "
        f"git+https://github.com/maci0/rebrew.git@v{__version__}'"
    ),
) -> str:
    """Install hint for the environment ``rebrew doctor`` actually imports."""
    prefix = "Optional: " if optional else "Install the prove extra: "
    return (
        f"{prefix}{tool_install}. "
        f"From a checkout: {checkout_install}. "
        "Doctor probes the environment of the rebrew command."
    )


def check_optional_tools(
    *,
    angr_available_fn: Any = None,
    checkout_install: str = "uv tool install --reinstall --editable '/path/to/rebrew[prove]'",
    tool_install: str = (
        "uv tool install --reinstall 'rebrew[prove] @ "
        f"git+https://github.com/maci0/rebrew.git@v{__version__}'"
    ),
) -> CheckResult:
    """Check angr and its bundled Claripy solver for symbolic proving.

    Import the solver to catch missing or broken optional installations.
    """
    has_angr = bool(angr_available_fn()) if angr_available_fn is not None else False
    claripy_available = False
    angr_logger = logging.getLogger("angr")
    previous_level = angr_logger.level
    angr_logger.setLevel(logging.CRITICAL)  # optional unicorn import logs an irrelevant error
    try:
        import sys

        if "angr" in sys.modules:
            from angr import claripy  # ruff: ignore[unused-import] -- presence probe; name unused

            claripy_available = True
        else:
            import importlib.util

            spec = importlib.util.find_spec("angr")
            if spec is not None and spec.submodule_search_locations:
                claripy_available = any(
                    (Path(loc) / "claripy").is_dir() or (Path(loc) / "claripy.py").is_file()
                    for loc in spec.submodule_search_locations
                )
    except ImportError, ValueError:
        pass
    finally:
        angr_logger.setLevel(previous_level)

    if has_angr and claripy_available:
        return CheckResult(
            name="Optional tools",
            status=OK,
            message="angr + claripy available (for 'rebrew prove')",
        )
    if has_angr:
        return CheckResult(
            name="Optional tools",
            status=WARN,
            message="angr installed but claripy is missing; prove will crash",
            fix=_prove_install_fix(
                optional=False, checkout_install=checkout_install, tool_install=tool_install
            ),
        )
    return CheckResult(
        name="Optional tools",
        status=WARN,
        message="angr + claripy missing (for 'rebrew prove')",
        fix=_prove_install_fix(
            optional=True, checkout_install=checkout_install, tool_install=tool_install
        ),
    )


def check_decompilers(*, arch: str | None = None) -> CheckResult:
    """Which packaged decompiler backends can run here (``rebrew.decompiler.cli_backend_state``).

    The same states ``rebrew.vocabulary`` reports for the engine; Ghidra is
    probed at the configured endpoint, else the default every ``--endpoint`` offers.
    """
    from rebrew.decompiler import PACKAGED_BACKEND_MAP, REASON_TEXT, cli_backend_state

    x86 = arch in {"x86_16", "x86_32", "x86_64"}
    states = []
    for name in PACKAGED_BACKEND_MAP:
        if name == "m2c" and x86:
            continue
        if name == "ghidra" and "httpx" not in sys.modules:
            from rebrew.decompiler import BackendState, configured_ghidra_endpoint
            from rebrew.ghidra import DEFAULT_MCP_ENDPOINT

            endpoint = configured_ghidra_endpoint() or DEFAULT_MCP_ENDPOINT
            parsed = urlsplit(endpoint)
            if parsed.hostname and parsed.port:
                try:
                    with socket.create_connection((parsed.hostname, parsed.port), timeout=1.0):
                        pass
                except OSError:
                    states.append(
                        BackendState(
                            name="ghidra", state="unreachable", reason="endpoint-unreachable"
                        )
                    )
                    continue
        states.append(cli_backend_state(name))
    available = [state.name for state in states if state.reason is None]
    missing = [f"{state.name} ({REASON_TEXT[state.reason]})" for state in states if state.reason]
    message = f"available: {', '.join(available) or 'none'}"
    if missing:
        message += f"; not available: {'; '.join(missing)}"
    return CheckResult(
        name="Decompilers",
        status=OK if available else WARN,
        message=message,
        fix=""
        if available
        else "Install kuna or rizin with rz-ghidra, or configure Ghidra "
        "(REBREW_GHIDRA_MCP_ENDPOINT). See the rebrew repo's docs/GETTING_STARTED.md#optional-tool-setup.",
    )


def _flirt_problem_fix(problems: list[str]) -> str:
    """Tell empty pattern files apart from files that fail to parse.

    A ``---``-only ``.pat`` has no patterns. Import libraries produce that
    result, and deleting the file is the repair. A parse error is the file
    to regenerate.
    """
    empty = [item for item in problems if "(0 signatures)" in item]
    corrupt = [item for item in problems if item not in empty]
    parts: list[str] = []
    if empty:
        parts.append(
            "Remove signature files with 0 signatures "
            "(import libraries have no code to sign): " + "; ".join(empty)
        )
    if corrupt:
        parts.append(
            "Regenerate corrupt .pat files with 'rebrew library signatures': " + "; ".join(corrupt)
        )
    return " ".join(parts)


def check_flirt_sigs(cfg: ProjectConfig, *, parse_signature_fn: Any = None) -> CheckResult:
    """Check the ``flirt_sigs/`` directory: present, non-empty, and every
    ``.pat``/``.sig`` file actually parses via python-flirt — the exact reader
    ``rebrew library scan-signatures`` uses.

    A directory full of corrupt or legacy signatures silently yields zero
    matches; this check surfaces that before the user wastes a scan.
    """
    sig_dir = cfg.root / "flirt_sigs"
    if not sig_dir.exists():
        return CheckResult(
            name="FLIRT signatures",
            status=WARN,
            message="flirt_sigs/ directory not found",
            fix=(
                "Run 'rebrew library init-signatures --matched-only' for the linkage-matched "
                "set, or generate from a compiler .lib with "
                "'rebrew library signatures /path/to/msvcrt.lib "
                "--output flirt_sigs/msvcrt_vc6.pat'."
            ),
        )

    # rglob is case-sensitive on POSIX: a `FOO.PAT` from a case-insensitive
    # volume must count like `foo.pat` (discovery elsewhere casefolds suffixes).
    sig_files = sorted(
        p for p in sig_dir.rglob("*") if p.is_file() and is_folded_suffix(p, ".pat", ".sig")
    )
    if not sig_files:
        return CheckResult(
            name="FLIRT signatures",
            status=WARN,
            message="flirt_sigs/ exists but contains no .pat/.sig files",
            fix="Add signatures as described above.",
        )

    try:
        import flirt  # ruff: ignore[unused-import] -- presence probe; the parse goes through rebrew.library.flirt
    except ImportError:
        return CheckResult(
            name="FLIRT signatures",
            status=SKIP,
            message=f"{counted(len(sig_files), 'sig file')} found, but python-flirt is not installed",
            fix=(
                "Reinstall rebrew so its pinned python-flirt archive builds "
                f"(uv tool install --reinstall rebrew @ git+https://github.com/maci0/rebrew.git@v{__version__}); "
                "the PyPI namesake is a different package, do not 'uv add python-flirt'."
            ),
        )
    if parse_signature_fn is None:
        return CheckResult(
            name="FLIRT signatures",
            status=SKIP,
            message="FLIRT signature parser not configured",
        )

    # Resolve the content-aware call once: a parser predating the kwarg
    # (tests' stand-ins) is called plainly, never per file.
    try:
        import inspect

        accepts_content = "content" in inspect.signature(parse_signature_fn).parameters
    except TypeError, ValueError:
        accepts_content = False
    total = 0
    problems: list[str] = []
    for filepath in sig_files:
        try:
            raw: bytes | None = None
            if is_folded_suffix(filepath, ".pat"):
                # Strict: rebrew writes .pat as UTF-8, so an undecodable
                # byte is corruption (the scan paths would show it as U+FFFD).
                # Reuse the bytes for the parse instead of re-reading the file.
                raw = filepath.read_bytes()
                raw.decode("utf-8")
            parsed = (
                parse_signature_fn(filepath, content=raw)
                if accepts_content
                else parse_signature_fn(filepath)
            )
            total += len(parsed)
            if not parsed:
                problems.append(f"{filepath.name} (0 signatures)")
        except (OSError, ValueError) as e:  # SignatureFileError and UnicodeDecodeError among them
            problems.append(f"{filepath.name} (corrupt: {e})")

    if problems:
        return CheckResult(
            name="FLIRT signatures",
            status=WARN,
            message=f"{counted(len(sig_files), 'file')}, {total} sigs load; {counted(len(problems), 'problem file')}",
            fix=_flirt_problem_fix(problems),
        )
    return CheckResult(
        name="FLIRT signatures",
        status=OK,
        message=f"{counted(len(sig_files), 'file')}, {total} signatures load",
    )


def check_ghidra_sync(cfg: ProjectConfig) -> CheckResult:
    """Check the Ghidra sync setup: backend config, program path, and (for
    the ghidra-cli backend) the binary's presence."""
    backend = getattr(cfg, "ghidra_backend", "reva")
    program_path = getattr(cfg, "ghidra_program_path", "")

    if backend == "cli":
        from rebrew.ghidra import resolve_ghidra_cli

        found = resolve_ghidra_cli(cfg)
        if found is None:
            return CheckResult(
                name="Ghidra sync",
                status=WARN,
                message="ghidra_backend = 'cli' but no ghidra-cli binary found",
                fix=(
                    "Install the pinned ghidra-cli 0.2.1 "
                    "(cargo install ghidra-cli --version 0.2.1 --locked) or place the "
                    "binary at tools/ghidra-cli."
                ),
            )
        missing_msg = f"ghidra-cli found ({found}), but ghidra_program_path is not set"
        ready_msg = f"ghidra-cli backend ready ({found})"
    else:
        missing_msg = "ghidra_program_path is not set; sync may target the wrong program"
        ready_msg = f"ReVa backend ready (program: {program_path})"

    if not program_path:
        return CheckResult(
            name="Ghidra sync",
            status=WARN,
            message=missing_msg,
            fix="Set targets.<name>.ghidra_program_path in rebrew-project.toml.",
        )
    return CheckResult(name="Ghidra sync", status=OK, message=ready_msg)


def check_binsync_state(cfg: ProjectConfig, now: datetime | None = None) -> CheckResult:
    """Check the BinSync field-sync state dir (the Ghidra relay health).

    Field sync goes through the shared BinSync state dir; the BinSync
    Ghidra plugin relays it to/from Ghidra.  This surfaces the "state was
    exported but Ghidra never sees it" failure mode: a missing dir, a
    non-git dir (the plugin workflow expects a git-versioned state), or a
    stale dir (nothing committed recently — the plugin is not relaying).

    *now* is the instant the staleness age is measured from (default: the
    wall clock, honoring ``SOURCE_DATE_EPOCH`` like every other stamp
    writer), so a replayed run judges the same last commit the same way.
    A zone-less *now* is read as UTC.
    """
    state = getattr(cfg, "binsync_state_dir", "") or ""
    if not state:
        return CheckResult(
            name="BinSync sync",
            status=WARN,
            message="no BinSync state dir configured; field sync requires "
            "--state-dir or targets.<name>.binsync_state_dir",
            fix="Set targets.<name>.binsync_state_dir in rebrew-project.toml "
            "(or pass --state-dir to rebrew sync push).",
        )
    from rebrew.binsync.serial import declib_available

    if not declib_available():
        return CheckResult(
            name="BinSync sync",
            status=FAIL,
            message="BinSync state dir configured but declib (the binsync extra) is not "
            "installed: every sync push/pull/summary exits before writing",
            fix=(
                "Install the binsync extra: "
                f"uv tool install --reinstall 'rebrew[binsync] @ git+https://github.com/maci0/rebrew.git@v{__version__}' "
                "(or from a checkout: uv sync --extra binsync)."
            ),
        )
    state_path = Path(state).expanduser()
    if not state_path.exists():
        return CheckResult(
            name="BinSync sync",
            status=WARN,
            message=f"configured BinSync state dir not found: {state}",
            fix="Export it once with 'rebrew sync push --state-dir <dir>'.",
        )
    if not state_path.is_dir():
        return CheckResult(
            name="BinSync sync",
            status=WARN,
            message=f"configured BinSync state path is not a directory: {state}",
            fix="Point binsync_state_dir at the state directory.",
        )
    # A BinSync-authored state dir records the MD5 of the binary it belongs to
    # at its root (``binary_hash``).  When that disagrees with this target's
    # binary, every address in the state names a different binary, so the relay
    # would bind another binary's symbols to this target's VAs.
    hash_file = state_path / "binary_hash"
    binary = getattr(cfg, "target_binary", None)
    if hash_file.exists() and binary is not None and Path(binary).exists():
        try:
            stored = hash_file.read_text(encoding="utf-8-sig").strip()
        except OSError as exc:
            # Present but unreadable is not the same as absent: reading it as
            # "" would short-circuit the comparison below and fall through to
            # PASS, hiding a state dir whose addresses may name another binary.
            return CheckResult(
                name="BinSync sync",
                status=WARN,
                message=f"could not read {hash_file} in BinSync state dir {state}: {exc}",
                fix="Fix the file's permissions, or point binsync_state_dir at a "
                "readable state dir for this target.",
            )
        if stored and stored.lower() != md5_file(Path(binary)):
            return CheckResult(
                name="BinSync sync",
                status=WARN,
                message=f"BinSync state dir {state} belongs to a different binary "
                "(binary_hash mismatch): its addresses do not name this target",
                fix="Point binsync_state_dir at this target's state dir, or export "
                "a fresh one for this binary.",
            )
    # The BinSync workflow expects a git-versioned shared state (the plugin
    # commits/rebase-pulls it).  Without git, the relay cannot sync back.
    git_dir = state_path / ".git"
    if not git_dir.exists():
        return CheckResult(
            name="BinSync sync",
            status=WARN,
            message=f"BinSync state dir {state} is not a git repository; the "
            "plugin workflow expects a versioned shared state",
            fix="Run 'git init' in the state directory, or clone the team's state repository.",
        )
    # Staleness: if nothing has been committed recently, the plugin (or a
    # collaborator) is not relaying; Ghidra will never see the export.
    last: datetime | None = None
    try:
        from rebrew.binsync.git import run_git

        proc = run_git(state_path, "log", "-1", "--format=%ct", timeout=10)
        if proc.returncode == 0 and proc.stdout.strip():
            # try_parse_int, not int(): int() reads "1_0" and non-ASCII
            # digits, spellings %ct never emits.
            parsed_ts = try_parse_int(proc.stdout.strip())
            if parsed_ts is not None:
                last = datetime.fromtimestamp(parsed_ts, tz=UTC)
    # OSError, not ValueError: a %ct outside the platform's range raises
    # [Errno 75] on Windows and musl.  A commit stamped years ahead (a
    # clock-skewed CI commit, GIT_COMMITTER_DATE set forward) reaches that.
    except OSError, ValueError, OverflowError:
        last = None
    if last is not None:
        # Absolute elapsed time between UTC instants: DST on the host cannot
        # shrink or stretch the threshold.
        if now is None:
            from rebrew.utils import wall_clock

            present = wall_clock()
        else:
            present = now.replace(tzinfo=UTC) if now.tzinfo is None else now.astimezone(UTC)
        age = present - last
        if age < -_BINSYNC_FUTURE_TOLERANCE:
            return CheckResult(
                name="BinSync sync",
                status=WARN,
                message=f"BinSync state dir {state} has a future-dated last commit "
                f"({last.date().isoformat()}): clock skew or a forged "
                "GIT_COMMITTER_DATE; staleness cannot be judged from it",
                fix="Check the committing host's clock, or make a fresh "
                "commit with a correct date.",
            )
        if age > _BINSYNC_STALE_AFTER:
            # Fractional days floored to 0.1 like every progress figure:
            # nearest rounding states a 14.04-day lag as "14.0 days" past
            # the stale bound, and ``age.days`` would flat-truncate it.
            from rebrew.utils import floor_places

            return CheckResult(
                name="BinSync sync",
                status=WARN,
                message=f"BinSync state dir {state} has not been committed in "
                f"{floor_places(age.total_seconds() / 86400, 1):.1f} days; the BinSync Ghidra plugin may not be "
                "relaying (Ghidra will not see exports)",
                fix="Check that the BinSync Ghidra plugin is installed and "
                "watching this state dir.",
            )
    else:
        # No commit timestamp (empty repo, unreadable history): the relay
        # state is unchecked; never report it as ready.
        return CheckResult(
            name="BinSync sync",
            status=WARN,
            message=f"BinSync state dir {state} has no commits yet; sync state "
            "is unchecked (Ghidra may not see exports)",
            fix="Export once with 'rebrew sync push --state-dir <dir>' and "
            "confirm the BinSync Ghidra plugin is watching this state dir.",
        )
    return CheckResult(
        name="BinSync sync",
        status=OK,
        message=f"BinSync state dir ready ({state})",
    )


def check_crt_linkage(cfg: ProjectConfig) -> CheckResult:
    """Check the configured runtime mode against the import evidence."""
    binary = getattr(cfg, "target_binary", None)
    if binary is None or not Path(binary).exists():
        return CheckResult(name="CRT linkage", status=SKIP, message="binary not available")
    profile = getattr(cfg, "compiler_profile", "") or ""
    if not profile.startswith("msvc"):
        return CheckResult(name="CRT linkage", status=SKIP, message="non-msvc profile")

    try:
        info = detect_toolchain_cached(binary)
    except Exception as exc:  # doctor must survive detector failure
        return CheckResult(name="CRT linkage", status=SKIP, message=f"detection failed: {exc}")
    base_cflags = getattr(cfg, "base_cflags", "") or ""
    if info.crt_linkage == "static" and not info.base_cflags:
        return CheckResult(
            name="CRT linkage",
            status=SKIP,
            message="no CRT DLL import; cannot distinguish static LIBC from LIBCMT",
        )
    if not info.base_cflags:
        return CheckResult(
            name="CRT linkage",
            status=SKIP,
            message=f"{info.crt} ({info.crt_linkage}): the binary is not from MSVC"
            if info.crt
            else "CRT linkage not identifiable",
        )

    detected = info.base_cflags
    # Match whole tokens so release and debug runtime flags stay distinct.
    if detected in base_cflags.replace("/", " /").split():
        return CheckResult(
            name="CRT linkage",
            status=OK,
            message=f"{info.crt} ({info.crt_linkage}): base_cflags matches ({detected})",
        )
    return CheckResult(
        name="CRT linkage",
        status=WARN,
        message=f"{info.crt} ({info.crt_linkage}) needs base_cflags {detected}, "
        f"project has '{base_cflags or '(unset)'}'",
        fix=f'Set base_cflags = "/nologo /c {detected}" in rebrew-project.toml.',
    )


def inventory_spans(cfg: Any) -> list[tuple[int, int]]:
    """``(va, size)`` rows from the target inventory, or none when it is absent."""

    from rebrew.config import inventory_path_for

    reversed_dir = getattr(cfg, "reversed_dir", "") or ""
    path = inventory_path_for(reversed_dir, cfg) if reversed_dir else Path()
    if not path.is_file():
        raw = str(getattr(cfg, "inventory_file", "") or "").strip()
        root = getattr(cfg, "root", None)
        if raw and root:
            path = Path(root) / raw
    if not path.is_file():
        return []
    try:
        import msgspec

        rows = msgspec.json.decode(read_json_text(path))
    except (OSError, ValueError) as exc:
        # Present-but-unreadable inventory: spans unknown, not empty.
        # Log so doctor's gap analysis is visibly degraded, not clean.
        logger.warning("cannot read inventory at %s (spans unknown): %s", path, exc)
        return []
    spans: list[tuple[int, int]] = []
    if not isinstance(rows, list):
        return []
    for row in rows:
        if not isinstance(row, dict):
            continue
        start = try_parse_int(row.get("va"))
        size = try_parse_int(row.get("size"))
        if start is not None and size is not None and size > 0:
            spans.append((start, size))
    spans.sort()
    return spans


def _span_at(
    spans: list[tuple[int, int]], va: int, *, starts: list[int] | None = None
) -> tuple[int, int] | None:
    from bisect import bisect_right

    keys = starts if starts is not None else [s for s, _ in spans]
    idx = bisect_right(keys, va) - 1
    if idx >= 0:
        start, size = spans[idx]
        if start <= va < start + size:
            return start, size
    return None


def libcmt_index(cfg: Any, *, match_helpers: tuple[Any, ...] | None = None) -> Any:
    """Indexed stock LIBCMT.

    ``None`` when no archive applies (no profile, or the container runtime
    that could extract one is absent), which is a skip.  An archive that is
    there and unreadable is an error: :class:`LibIndexUnavailable` for a read
    failure, and whatever ``index_library`` raises for a parse failure, so the
    caller reports the cause instead of judging the flag on unrefined data.
    """
    if match_helpers is None:
        return None
    ensure_stock_lib, index_library, stock_lib_cache = match_helpers[:3]

    name = "LIBCMT.LIB"
    profile = str(getattr(cfg, "compiler_profile", "") or "")
    cached = stock_lib_cache(Path(cfg.root), name, profile)
    try:
        if not profile or not ensure_stock_lib(cached, profile=profile, name=name):
            return None
        return index_library(cached)
    except (OSError, ValueError) as exc:
        raise LibIndexUnavailable(f"cannot read {cached}: {exc}") from exc


def library_site_counts(
    cfg: Any, info: Any, *, match_helpers: tuple[Any, ...] | None = None
) -> tuple[int, int] | None:
    """How many of *info*'s wrapper sites sit in a stock LIBCMT body.

    None when the archive does not apply or the inventory is unavailable, so
    the caller keeps the whole-image reading.  Raises
    :class:`LibIndexUnavailable` when an archive is present but unreadable.
    """
    if match_helpers is None:
        return None
    from rebrew.formats.binary_loader import extract_bytes_many

    prefix_bytes, match_bytes, match_leading_body = match_helpers[3:6]

    spans = inventory_spans(cfg)
    sites = list(getattr(info, "o2_wrapper_sites", ()) or ()) + list(
        getattr(info, "o1_wrapper_sites", ()) or ()
    )
    if not spans or not sites:
        return None
    index = libcmt_index(cfg, match_helpers=match_helpers)
    if not index:
        return None
    binary = Path(cfg.target_binary)
    matched: dict[int, bool] = {}
    span_starts = [s for s, _ in spans]

    # Resolve each distinct span holding a site once, then batch the reads:
    # extract_raw_bytes re-enters the binary loader cache per span, while
    # extract_bytes_many loads the image once for the whole batch. Span
    # sizes are positive by construction (inventory_spans filters size > 0),
    # so the batch never raises on a negative size.
    needed: dict[int, int] = {}
    for va in sites:
        span = _span_at(spans, va, starts=span_starts)
        if span is not None:
            needed[span[0]] = span[1]
    if needed:
        starts = sorted(needed)
        try:
            bodies = extract_bytes_many(binary, [(start, needed[start]) for start in starts])
        except OSError, ValueError:
            bodies = None
        if bodies is None:
            matched.update(dict.fromkeys(starts, False))
        else:
            for start, data in zip(starts, bodies, strict=True):
                size = needed[start]
                hit = match_bytes(index, data)
                if not hit and size > prefix_bytes:
                    hit = match_bytes(index, data[:prefix_bytes])
                if not hit:
                    hit = match_leading_body(index, data)
                matched[start] = bool(hit)

    def in_library(va: int) -> bool:
        span = _span_at(spans, va, starts=span_starts)
        return span is not None and matched.get(span[0], False)

    lib_o2 = sum(1 for va in info.o2_wrapper_sites if in_library(va))
    lib_o1 = sum(1 for va in info.o1_wrapper_sites if in_library(va))
    return lib_o2, lib_o1


_DEFAULT_LIBRARY_SITE_COUNTS = library_site_counts


def check_opt_level(cfg: ProjectConfig, *, exclude_ranges_fn: Any = None) -> CheckResult:
    """Check the project's optimization flag against the binary's detected one.

    MSVC /O1 vs /O2 produce different argument-passing codegen for wrapper
    functions (push-[mem] + pop ecx vs load-first + add esp), so compiling
    with the wrong level silently breaks byte-matching at every wrapper call
    site.  The detection fingerprint (see toolchain_detect) reports the
    dominant level — or "mixed" when the binary was built with per-file /O
    overrides, in which case a project-wide flag cannot be right and the
    user should flag-sweep per function.

    A statically linked LIBCMT keeps the /O it was built with. Those sites
    are removed before the project flag is judged, so a /O2 program linked
    to an /O1 CRT is not reported as a mixed compile.
    """
    binary = getattr(cfg, "target_binary", None)
    if binary is None or not Path(binary).exists():
        return CheckResult(name="Optimization level", status=SKIP, message="binary not available")
    profile = getattr(cfg, "compiler_profile", "") or ""
    if not profile.startswith("msvc"):
        return CheckResult(name="Optimization level", status=SKIP, message="non-msvc profile")

    from rebrew.toolchain_detect import opt_level_without_library

    try:
        excluded = exclude_ranges_fn(cfg) if exclude_ranges_fn is not None else []
        info = detect_toolchain_cached(binary, exclude_ranges=excluded)
    except Exception as exc:  # doctor must survive detector failure
        return CheckResult(
            name="Optimization level", status=SKIP, message=f"detection failed: {exc}"
        )
    cflags = getattr(cfg, "cflags", "") or ""
    crt_note = ""
    libcmt = getattr(cfg, "external_libs", {}).get("LIBCMT")
    opt_level = info.opt_level
    if (
        opt_level
        and (opt_level.startswith("mixed") or opt_level not in cflags.split())
        and libcmt
        and getattr(info, "crt_linkage", "") == "static"
    ):
        site_counts_fn = resolve_pkg_hook(
            "library_site_counts", library_site_counts, _DEFAULT_LIBRARY_SITE_COUNTS
        )
        try:
            counts = site_counts_fn(cfg, info)
        except LibIndexUnavailable as exc:
            return CheckResult(
                name="Optimization level", status=SKIP, message=f"stock LIBCMT unusable: {exc}"
            )
        if counts is not None:
            refined = opt_level_without_library(
                len(info.o2_wrapper_sites), len(info.o1_wrapper_sites), counts[0], counts[1]
            )
            if refined is not None and not refined.startswith("mixed"):
                opt_level = refined or None
                crt_note = " (static LIBCMT carries the other wrapper style)"
    if not opt_level:
        message = "codegen fingerprint inconclusive (no wrapper-style evidence)"
        if crt_note:
            message = f"no program wrapper sites{crt_note}"
        return CheckResult(
            name="Optimization level",
            status=SKIP,
            message=message,
        )

    if opt_level.startswith("mixed"):
        # Mixed build: no single project flag is right.  Only flag when the
        # project pins one level (a hint, not an error: the user may be
        # mid-sweep).
        if "/O1" in cflags or "/O2" in cflags:
            return CheckResult(
                name="Optimization level",
                status=WARN,
                message=f"binary shows {opt_level} wrapper styles; project cflags "
                f"'{cflags}' can only match one half; use per-function flag sweeps",
                fix="Run 'rebrew match flags <file>'.",
            )
        # No pinned project flag is not evidence of per-function flags: an
        # unset ``cflags`` still compiles every function with resolve_cflags'
        # implicit ``/O2 /Gd`` fallback, which cannot match both halves.
        # Without per-function evidence this verdict is inconclusive, not a
        # pass.
        return CheckResult(
            name="Optimization level",
            status=SKIP,
            message=f"{opt_level} detected; no pinned project flag, "
            "and no per-function flag evidence checked",
        )

    detected = opt_level  # "/O1" or "/O2"
    if detected in cflags:
        return CheckResult(
            name="Optimization level",
            status=OK,
            message=f"binary fingerprint shows {detected}{crt_note}; cflags matches",
        )
    return CheckResult(
        name="Optimization level",
        status=WARN,
        message=f"binary fingerprint shows {detected}, project cflags is '{cflags or '(unset)'}'",
        fix=f'Set compiler cflags to "{detected}" in rebrew-project.toml (or per-function metadata).',
    )


# ---------------------------------------------------------------------------
# Main diagnostic runner and renderer
# ---------------------------------------------------------------------------


_DEFAULT_CORE_CHECKS: dict[str, Any] = {
    "check_config_parse": check_config_parse,
    "check_target_binary": check_target_binary,
    "check_arch_format": check_arch_format,
    "check_toolchain_alignment": check_toolchain_alignment,
    "check_cache_backend": check_cache_backend,
    "check_objconv": check_objconv,
    "check_toolchain_backed": check_toolchain_backed,
    "check_compiler": check_compiler,
    "check_runner": check_runner,
    "check_includes": check_includes,
    "check_libs": check_libs,
    "check_function_list": check_function_list,
    "check_source_files": check_source_files,
    "check_bin_dir": check_bin_dir,
    "check_metadata_files": check_metadata_files,
    "check_function_bindings": check_function_bindings,
    "check_shared_sources": check_shared_sources,
    "check_external_libs": check_external_libs,
    "check_layout_package": check_layout_package,
    "check_backup_readiness": check_backup_readiness,
}

_DEFAULT_INTEGRATION_CHECKS: dict[str, Any] = {
    "check_crt_linkage": check_crt_linkage,
    "check_opt_level": check_opt_level,
    "check_optional_tools": check_optional_tools,
    "check_decompilers": check_decompilers,
    "check_flirt_sigs": check_flirt_sigs,
    "check_ghidra_sync": check_ghidra_sync,
    "check_binsync_state": check_binsync_state,
}


def _resolve_check(name: str) -> Any:
    if name in _DEFAULT_CORE_CHECKS:
        return resolve_pkg_hook(name, getattr(checks_mod, name), _DEFAULT_CORE_CHECKS[name])
    return resolve_pkg_hook(name, globals()[name], _DEFAULT_INTEGRATION_CHECKS[name])


# What the report names while no project configuration could be read.
_NO_TARGET = "(unknown)"


def run_doctor(target: str | None = None) -> DoctorReport:
    """Run all diagnostic checks and return a report."""
    report = DoctorReport()

    config_result, cfg = _resolve_check("check_config_parse")(target=target)
    report.checks.append(config_result)
    if cfg is None:
        report.target = target or _NO_TARGET
        return report

    report.target = cfg.target_name

    # One tree walk for the two source-inventory checks.
    from rebrew.source.discovery import scan_files

    source_tree = scan_files(cfg.reversed_dir) if cfg.reversed_dir.exists() else None
    source_files_check = _resolve_check("check_source_files")
    function_bindings_check = _resolve_check("check_function_bindings")
    optional_tools_check = _resolve_check("check_optional_tools")
    decompilers_check = _resolve_check("check_decompilers")

    with (
        image_availability_cache(),
        toolchain_detection_cache(),
        ThreadPoolExecutor(max_workers=4) as pool,
    ):
        # Overlap the three slowest independent checks (angr/claripy import,
        # full source binding scan, and decompiler/MCP probes) with the rest
        # of the checks while preserving exact report.checks ordering.
        opt_future = pool.submit(contextvars.copy_context().run, optional_tools_check)
        bindings_future = pool.submit(
            contextvars.copy_context().run,
            (
                (lambda: function_bindings_check(cfg, scanned=source_tree))
                if function_bindings_check is check_function_bindings
                else (lambda: function_bindings_check(cfg))
            ),
        )
        decompilers_future = pool.submit(
            contextvars.copy_context().run,
            lambda: decompilers_check(arch=getattr(cfg, "arch", None)),
        )

        # Project-level config vs binary fingerprints: CRT linkage + opt-level
        # are kept in doctor because they diagnose "you configured the wrong
        # toolchain shape" before any corpus exists.  Per-function metadata
        # checks (e.g. redundant cflags) live in `rebrew lint` (W029).
        r_target_binary = _resolve_check("check_target_binary")(cfg)
        r_arch_format = _resolve_check("check_arch_format")(cfg)
        r_toolchain_alignment = _resolve_check("check_toolchain_alignment")(cfg)
        r_cache_backend = _resolve_check("check_cache_backend")(cfg)
        r_crt_linkage = _resolve_check("check_crt_linkage")(cfg)
        r_opt_level = _resolve_check("check_opt_level")(cfg)
        r_objconv = _resolve_check("check_objconv")()
        r_toolchain_backed = _resolve_check("check_toolchain_backed")(cfg)
        r_compiler = _resolve_check("check_compiler")(cfg)
        r_runner = _resolve_check("check_runner")(cfg)
        r_includes = _resolve_check("check_includes")(cfg)
        r_libs = _resolve_check("check_libs")(cfg)
        r_function_list = _resolve_check("check_function_list")(cfg)
        r_source_files = (
            source_files_check(cfg, scanned=source_tree)
            if source_files_check is check_source_files
            else source_files_check(cfg)
        )
        r_bin_dir = _resolve_check("check_bin_dir")(cfg)
        r_metadata_files = _resolve_check("check_metadata_files")(cfg)
        r_shared_sources = _resolve_check("check_shared_sources")(cfg)
        r_external_libs = _resolve_check("check_external_libs")(cfg)
        r_layout_package = _resolve_check("check_layout_package")(cfg)
        r_flirt_sigs = _resolve_check("check_flirt_sigs")(cfg)
        r_ghidra_sync = _resolve_check("check_ghidra_sync")(cfg)
        r_binsync_state = _resolve_check("check_binsync_state")(cfg)
        r_backup_readiness = _resolve_check("check_backup_readiness")(cfg)

        r_function_bindings = bindings_future.result()
        r_optional_tools = opt_future.result()
        r_decompilers = decompilers_future.result()

    report.checks.extend(
        [
            r_target_binary,
            r_arch_format,
            r_toolchain_alignment,
            r_cache_backend,
            r_crt_linkage,
            r_opt_level,
            r_objconv,
            r_toolchain_backed,
            r_compiler,
            r_runner,
            r_includes,
            r_libs,
            r_function_list,
            r_source_files,
            r_bin_dir,
            r_metadata_files,
            r_function_bindings,
            r_shared_sources,
            r_external_libs,
            r_layout_package,
            r_optional_tools,
            r_decompilers,
            r_flirt_sigs,
            r_ghidra_sync,
            r_binsync_state,
            r_backup_readiness,
        ]
    )
    return report


def render_doctor(report: DoctorReport) -> None:
    """Print one row per check, each fix under its finding, and the counts last."""
    from rebrew.cli import console as _cli_console

    out = resolve_pkg_hook("console", console, _cli_console)
    table = TerminalTable(
        title=f"Doctor: {untrusted_ident(report.target)}"
        if report.target not in ("", _NO_TARGET)
        else "Doctor",
        show_header=False,
    )
    table.add_column("Result", no_wrap=True)
    table.add_column("Check", no_wrap=True)
    table.add_column("Finding", ratio=1)

    for check in report.checks:
        style = _STATUS_STYLES.get(check.status, "")
        finding = Text(error_text(check.message))
        if check.fix:
            finding.append(f"\nfix: {check.fix}", style="dim")
        table.add_row(
            Text(_STATUS_WORDS.get(check.status, check.status), style=f"bold {style}".strip()),
            Text(check.name),
            finding,
        )

    out.print(table)
    counts = [
        f"[{style}]{count} {word}[/{style}]"
        for count, word, style in (
            (report.pass_count, "passed", "none"),
            (report.fail_count, "failed", "red"),
            (report.warn_count, plural(report.warn_count, "warning"), "yellow"),
            (report.skip_count, "skipped", "dim"),
        )
        if count
    ]
    out.print(f"\n{', '.join(counts) or 'no checks ran'}")
    if not report.passed:
        out.print("Fix the failures above, then run rebrew doctor again.")
