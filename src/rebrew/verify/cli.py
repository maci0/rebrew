"""Batch compile-and-compare for eligible function bindings in the selected scope.

Reuse eligible cached verdicts and compile the remaining bound sources.
:class:`~rebrew.compiler.result.CompareResult` supplies byte-comparison
verdicts. Setup and compilation can report failures before comparison.

Record STATUS through :func:`~rebrew.metadata.functions.update_statuses_batch`
unless ``--dry-run`` or ``--no-promote`` is set. Source files are unchanged.
A byte verdict replaces ``PROVEN``. ``COMPILE_ERROR``, ``EXTRACT_ERROR``,
``MISSING_FILE``, ``INVALID_VA``, ``INTERNAL_ERROR``, ``NOT_RUN`` and
``MISSING_SIZE`` preserve it.

With ``--compare``, compare against the last good baseline
(``.rebrew/verify_baseline.toml``, or the per-target file under
``.rebrew/targets/``). Exit 1 on regressions or new entries at
``COMPILE_ERROR`` severity or worse. Without a usable baseline, any failed
function fails the gate. Requested ``--text``, ``--data`` and
``--whole-binary`` checks also fail the gate when they detect differences.
"""

from __future__ import annotations

import functools
import logging
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
lazy import concurrent.futures
lazy import contextlib
lazy import copy
lazy import json
lazy import math
lazy import os
lazy import re
lazy from collections.abc import Iterator, Mapping
lazy from collections.abc import Set as AbstractSet
lazy from datetime import UTC, datetime
lazy from pathlib import Path
lazy from types import MappingProxyType

lazy from rebrew.compiler.toolchain import (
    batch_image_admission,
    include_cache_scope,
    warm_session_scope,
)
lazy from rebrew.metadata.storage import metadata_store

if TYPE_CHECKING:
    from rebrew.compiler.cache import CacheBackend
    from rebrew.compiler.compile import CompareResult, CompareStatus
    from rebrew.compiler.context import CompileContext

import typer
lazy from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn
lazy from rich.text import Text

from rebrew.cli import (
    BUILT_IMAGE_HELP,
    DIR_HELP,
    EXIT_ERROR,
    EXIT_MISMATCH,
    GRADED_HELP,
    JOBS_HELP,
    MODULE_HELP,
    NO_CACHE_HELP,
    TTY_REQUIRED_KIND,
    WATCH_TREE_HELP,
    AllTargetsOption,
    RootOption,
    SourceTargetsOption,
    TargetOption,
    all_targets_run,
    console,
    ensure_watch_terminal,
    error_exit,
    error_text,
    json_print,
    option_default,
    require_config,
    source_targets_run,
)
lazy from rebrew.binary.analysis import is_function_opener
lazy from rebrew.buildsys.linked_exact import linked_image_current
lazy from rebrew.call_progress import ProgressReporter
lazy from rebrew.catalog import (
    build_function_registry,
    cached_function_list,
    count_inventory,
    scan_reversed_dir,
    scan_summary,
)
lazy from rebrew.compiler.cache import include_closure_cache
lazy from rebrew.compiler.compile import (
    clears_blocker,
    comparison_counts,
)
lazy from rebrew.compiler.overrides import resolve_compile_overrides_cached
lazy from rebrew.compiler.result import not_run_cause
lazy from rebrew.config import ProjectConfig, inventory_path_for, target_module
lazy from rebrew.formats.binary_loader import cache_pe_layouts, iat_slot_vas
lazy from rebrew.matching.semantics import EFFECTIVE_MATCH_NOTE, is_effective_match
lazy from rebrew.metadata.bindings import SourceBinding, min_valid_va_for, read_source_bindings
lazy from rebrew.metadata.document import canonical_va_key
lazy from rebrew.metadata.functions import canonical_status, should_promote_status
lazy from rebrew.present import address_table
lazy from rebrew.source.discovery import contained_path, source_roots
lazy from rebrew.status_style import DISPLAY_STATUSES, STATUS_COLORS, ordered_statuses
lazy from rebrew.utils import (
    TerminalTable,
    agree,
    atomic_write_text,
    byte_size,
    counted,
    files_equal,
    floor_pct,
    interruptible_pool,
    library_module_keys,
    preset_module_key,
    read_json_text,
    resolved_path,
    try_parse_int,
    untrusted_ident,
)
lazy from rebrew.verify.cache import (
    COUNT_FIELDS,
    VerifyCacheEntry,
    binary_id,
    cache_path_for,
    catalog_hash,
    load_verify_cache,
    order_result_row,
    save_verify_cache,
)
lazy from rebrew.verify.hash import expected_text_functions
lazy from rebrew.workspace.status import EARNED_STATUSES, INFRASTRUCTURE_STATUSES

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------


def _failed_result(status: CompareStatus, message: str = "") -> CompareResult:
    """Create a failed CompareResult with default zero values."""
    from rebrew.compiler.compile import CompareResult

    return CompareResult(
        matched=False,
        status=status,
        match_percent=0.0,
        delta=0,
        obj_bytes=None,
        reloc_offsets=None,
        message=message or status,
        match_count=0,
    )


def _comparison_fields(result: CompareResult, size: int) -> dict[str, int | None]:
    """A row's byte counts, as ``rebrew test --json`` reports them; null without compiled bytes.

    ``match_count``, ``total`` and ``obj_size`` come from
    :func:`~rebrew.compiler.result.comparison_counts` against the annotated
    *size*; ``reloc_count`` is the number of masked relocation slots.
    """
    if result.obj_bytes is None:
        return dict.fromkeys(COUNT_FIELDS)
    obj_size, total, match_count = comparison_counts(result, size)
    return {
        "match_count": match_count,
        "total": total,
        "obj_size": obj_size,
        "reloc_count": len(result.reloc_offsets or []),
    }


def _project_source(cfg: Any, source: Path | None) -> str | None:
    """A row's compiled source relative to the project root, the path coverage binds a verdict to.

    *source* is the binding's file as :func:`~rebrew.source.discovery.contained_path`
    resolved it, ``None`` when it escapes the source roots; the result is
    ``None`` too for a file outside the root (a ``shared_dir`` elsewhere).
    Taken at report time, never cached: the binding's ``filepath`` is relative
    to ``reversed_dir``, which a config change can move under a cached entry.
    """
    root = getattr(cfg, "root", None)
    if source is None or root is None:
        return None
    resolved_root = resolved_path(Path(root))
    if os.sep == "/":
        # Both paths are resolved, so a string prefix is a component prefix;
        # pathlib's relative_to costs more per row than the rest of this.
        root_str, source_str = str(resolved_root), str(source)
        if source_str == root_str:
            return "."
        prefix = root_str if root_str.endswith("/") else root_str + "/"
        return source_str[len(prefix) :] if source_str.startswith(prefix) else None
    return (
        source.relative_to(resolved_root).as_posix()
        if source.is_relative_to(resolved_root)
        else None
    )


@functools.lru_cache(maxsize=256)
def _fenced_naked_note_cached(
    path_key: str, _mtime_ns: int, _size: int, _ino: int, _ctime_ns: int, _digest: str = ""
) -> str:
    """Fence probe keyed by (path, mtime, size, inode, ctime) for multi-function TUs.

    Path alone would keep a stale "fenced" / "unfenced" answer after an
    in-process edit (verify --watch, test→verify loops).  The stat key matches
    :func:`rebrew.utils.read_source_text`'s memo so the note tracks the file,
    including an in-place rewrite that restores the old mtime.  Inside the
    racily-clean window the stat identity cannot tell a same-size rewrite
    apart, so a content digest joins the key (the ``binary_fingerprint``
    rule); a digest minted fresh differs from its aged form, which is a
    miss, never a wrong hit.
    """
    try:
        from rebrew.utils import read_source_text

        text, _ = read_source_text(Path(path_key))
    except OSError:
        return ""
    if "#ifdef REBREW_ALLOW_NAKED" not in text:
        return ""
    return (
        "source is fenced naked (#ifdef REBREW_ALLOW_NAKED). "
        "Use 'rebrew build round-trip --allow-naked' to check the assembly branch."
    )


def _fenced_naked_note(cfile: Path) -> str:
    """Return an explanatory note when *cfile* guards its body behind the
    ``REBREW_ALLOW_NAKED`` fence.

    Direct the caller to the round-trip build that enables the assembly branch.
    """
    try:
        st = cfile.stat()
    except OSError:
        return ""
    from rebrew.utils import is_racy_stat, sha256_file

    try:
        path_key = str(resolved_path(cfile))
    except OSError:
        path_key = str(cfile)

    digest = ""
    if is_racy_stat(st.st_mtime_ns):
        try:
            digest = sha256_file(cfile)
        except OSError:
            digest = ""
    return _fenced_naked_note_cached(
        path_key, st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns, digest
    )


def _entry_symbol(entry: Any) -> str:
    """COFF symbol for *entry*, synthesizing it for entries without a stored COFF symbol.

    A stored symbol is kept. An empty symbol uses the prototype when that
    is vectorcall (``hook@@4``), fastcall (``@keeps@4``), or stdcall
    (``_bar@4``). Cdecl stays ``_name``. A name that already starts with
    ``_`` is not given a second one.
    """
    if entry.symbol:
        return str(entry.symbol)
    name = str(entry.name or "")
    proto = str(getattr(entry, "prototype", "") or "")
    if name and proto:
        from rebrew.metadata.bindings import derive_c_symbol

        derived = derive_c_symbol(name, proto)
        # ``derive_c_symbol`` adds one cdecl ``_``. That would turn a legacy
        # name ``_foo`` into ``__foo``. A real decoration differs from that.
        if derived and derived != f"_{name}":
            return derived
    if name and not name.startswith("_"):
        return "_" + name
    return name or str(entry.symbol or "")


def verify_entry(
    entry: SourceBinding,
    cfg: ProjectConfig,
    cache: CacheBackend | None = None,
    *,
    name_to_va: dict[str, int] | None = None,
    context: CompileContext | None = None,
    instructions: bool = False,
    _precompiled_obj: str | None = None,
    _precompiled_image: str = "",
    _reference_id: str | None = None,
) -> CompareResult:
    """Compile a .c file and compare output bytes against DLL.

    Delegates to ``compile_and_compare`` for the compile→extract→compare flow.
    When *cache* is provided, compilation results are reused across calls
    for the same source content + flags — critical for multi-function files
    where the same .c is compiled once and multiple symbols extracted.
    *_precompiled_obj* (batch path) skips the compile when the batch already
    produced this entry's object; ``None`` compiles as before.

    *name_to_va* is the shared data-catalog map used for DIR32 absolute
    validation, same source as ``rebrew test``.  *context* is the project's
    compile context (``rebrew export context`` output), merged into the compile unit
    and recorded on the result as its digest.
    """
    from rebrew.compiler.compile import compile_and_compare

    batch_inputs = entry.comparison_inputs if _precompiled_obj is not None else None
    entry.comparison_inputs = None
    cfile = contained_path(source_roots(cfg), entry.filepath)
    if cfile is None:
        # ``file`` is metadata-supplied: an absolute or ``..`` value would
        # compile a path outside the project's source trees.
        return _failed_result(
            "MISSING_FILE", f"MISSING_FILE: {entry.filepath} escapes the source trees"
        )
    if not cfile.exists():
        return _failed_result("MISSING_FILE", f"MISSING_FILE: {cfile}")

    if entry.va < min_valid_va_for(cfg):
        # A VA below the floor is an annotation problem (a data-range VA past
        # the module filter), not a compile failure; COMPILE_ERROR would blame
        # the source in the summary and CI gate. The floor is arch-aware:
        # 16-bit DOS code starts at segment 0 (MZ VAs may be 0).
        return _failed_result("INVALID_VA", "INVALID_VA: VA too low")
    if entry.size <= 0:
        return _failed_result("MISSING_SIZE", "MISSING_SIZE: No positive size in metadata")

    # Shared fallback chain (per-function metadata → per-library
    # rebrew-libraries.toml → preset → compiler.cflags) so verify compiles
    # every function of a library with the same toolchain + flags as
    # match/diff/test.
    toolchain, cflags = resolve_compile_overrides_cached(
        cfg,
        cfile.parent,
        getattr(entry, "toolchain", ""),
        getattr(entry, "cflags", ""),
        getattr(entry, "module", ""),
    )
    symbol = _entry_symbol(entry)

    from rebrew.formats.binary_loader import extract_raw_bytes

    # The batch caller measures the reference once; a lone entry measures
    # its own (a changed binary mid-batch keeps its per-entry check below).
    reference_id = binary_id(cfg) if _reference_id is None else _reference_id
    target_bytes = extract_raw_bytes(cfg.target_binary, entry.va, entry.size)
    if not target_bytes:
        # Extraction failure is a binary/tooling problem: EXTRACT_ERROR (the
        # compiler/compile.py post-compile stage label), so the summary and CI
        # gate don't blame the .c file. A VA absent from an available function
        # list most likely means a stale annotation (binary updated since
        # binding); say so.
        hint = ""
        try:
            from rebrew.catalog.loaders import cached_function_vas

            vas = cached_function_vas(cfg)
            if vas and entry.va not in vas:
                hint = (
                    f" (annotation VA 0x{entry.va:x} is not a function in the "
                    "current function list: stale annotation? re-run "
                    "'rebrew intake' or correct the metadata binding VA)"
                )
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            # Best-effort hint: narrow the catch so a broken cache or config
            # parse surfaces as a real error instead of silently swallowing
            # the diagnostic worse than no hint at all.
            log.debug("verify hint lookup failed: %s", exc)
        return _failed_result("EXTRACT_ERROR", "Cannot extract DLL bytes" + hint)
    if len(target_bytes) != entry.size:
        return _failed_result(
            "EXTRACT_ERROR",
            f"Incomplete reference at 0x{entry.va:x}: requested {entry.size} bytes, "
            f"read {len(target_bytes)}",
        )

    from rebrew.verify.hash import comparison_inputs

    entry.comparison_inputs = comparison_inputs(
        cfg,
        cfile,
        target_bytes,
        toolchain=toolchain,
        cflags=cflags,
        module=entry.module,
        va=entry.va,
        context_hash=context.sha256 if context is not None else "",
    )
    # Keep the measured identity even if ``comparison_inputs_current`` finds
    # the source moved during compile; the writer refuses verdicts under an
    # unmeasured source/header state. A batch object's identity is the inputs
    # captured before the batch.
    measured_inputs: dict[str, Any] = (
        (batch_inputs or {}) if _precompiled_obj is not None else (entry.comparison_inputs or {})
    )
    entry.verify_snapshot = (
        {
            "source_hash": measured_inputs["source_hash"],
            "headers_hash": measured_inputs["headers_hash"],
            "toolchain": measured_inputs["toolchain"],
            "cflags": measured_inputs["cflags"],
            "defines": measured_inputs["defines"],
            "compiler_hash": measured_inputs["compiler_hash"],
            "context_hash": context.sha256 if context is not None else None,
            "size": entry.size,
            "module": getattr(entry, "module", ""),
            "binary_id": reference_id,
        }
        if measured_inputs
        else {}
    )
    if _precompiled_obj is not None and (
        not batch_inputs
        or not entry.comparison_inputs
        or any(
            batch_inputs[field] != entry.comparison_inputs[field]
            for field in (
                "source_hash",
                "headers_hash",
                "compiler_hash",
                "toolchain",
                "cflags",
                "defines",
            )
        )
    ):
        entry.comparison_inputs = None
    image_receipts: list[str] = []
    result = compile_and_compare(
        cfg,
        cfile,
        symbol,
        target_bytes,
        cflags,
        cache=cache,
        name_to_va=name_to_va,
        section_va=entry.va,
        toolchain=toolchain,
        context=context,
        _precompiled_obj=_precompiled_obj,
        _precompiled_image=_precompiled_image,
        image_receipts=image_receipts,
    )
    if entry.verify_snapshot and image_receipts:
        entry.verify_snapshot["image_id"] = image_receipts[0]
    from rebrew.verify.hash import comparison_inputs_current

    if not comparison_inputs_current(cfg, cfile, entry.comparison_inputs) or (
        isinstance(entry.verify_snapshot, dict)
        and entry.verify_snapshot.get("binary_id") != reference_id
    ):
        entry.comparison_inputs = None
    if result.status == "RELOC":
        from rebrew.buildsys.linked_exact import LINKED_MESSAGE, linked_exact_holds

        kept = linked_exact_holds(cfg, entry.verification, entry.comparison_inputs)
        if kept is not None:
            result.status = "EXACT"
            result.message = LINKED_MESSAGE
            entry.comparison_inputs = kept
    if not result.matched:
        # A fenced naked source compiled without REBREW_ALLOW_NAKED produces
        # its empty #else fallback — the mismatch is the build matrix, not
        # the decompilation.  Name it instead of leaving a bare byte diff.
        note = _fenced_naked_note(cfile)
        if note:
            result.message = f"{result.message} {note}".strip()
    if not result.matched and result.obj_bytes:
        # Coverage export includes diff_lines for unmatched functions.
        # Leave it unset if disassembly fails.
        try:
            from rebrew.formats.binary_loader import capstone_target_config
            from rebrew.matcher import diff_functions

            cs_arch, cs_mode = capstone_target_config(cfg)
            d = diff_functions(
                target_bytes,
                result.obj_bytes,
                result.reloc_offsets,
                as_dict=True,
                # Counts only — verify reads summary.structural / summary.reg.
                # Full per-instruction rows would rebuild hex/disasm for every
                # mismatch in a batch (often hundreds of functions).
                summary_only=True,
                # Register-encoding diffs are classified separately (RR) so a
                # register-only delta is distinguishable from real structural
                # churn.  Register masking is x86-32 specific; other arches
                # fall back to the plain structural diff.
                register_aware=getattr(cfg, "arch", "") == "x86_32",
                # Same arch wiring as rebrew.compare.diff / rebrew.matching.sweep: 16-bit targets
                # need cs_mode + 2-byte reloc slots, not the 32-bit defaults,
                # and a non-x86 arch needs its own CS_ARCH/CS_MODE or the counts
                # come from a mis-decode.
                cs_arch=cs_arch,
                cs_mode=cs_mode,
                pointer_size=getattr(cfg, "pointer_size", 4),
            )
            if d is not None:
                result.diff_lines = int(d["summary"]["structural"])
                result.reg_delta = int(d["summary"]["reg"])
                # Coverage export carries effective_match from this result row.
                # diagnose near uses the same register-allocation classification.
                if is_effective_match(
                    structural=int(d["summary"]["structural"]), register=int(d["summary"]["reg"])
                ):
                    result.effective_match = True
                    result.message = f"{result.message} {EFFECTIVE_MATCH_NOTE}".strip()
        except Exception as exc:  # diff_lines is best-effort
            # Keep diagnostic logging best-effort so it cannot discard a compare result.
            with contextlib.suppress(Exception):
                log.debug("diff_lines failed for 0x%x: %s", entry.va, exc)
            result.diff_lines = None
    from rebrew.compare.alignment import record_alignment

    record_alignment(cfg, result, target_bytes, entry.va, entry.comparison_inputs)
    if instructions:
        from rebrew.compare.instruction_diff import record_instructions

        record_instructions(cfg, result, target_bytes, entry.va)
    return result


app = typer.Typer(
    help="Compile every function and compare its bytes with the binary.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew verify  # Verify all .c files\n\n"
        "  rebrew verify --json\n\n"
        "  rebrew verify --output report.json  # Export the JSON report to a file\n\n"
        "  rebrew verify --jobs 8  # Use 8 parallel compile jobs\n\n"
        "  rebrew verify --target mygame  # Verify a specific target\n\n"
        "  rebrew verify --compare  # Compare against the saved baseline\n\n"
        "  rebrew verify --no-cache --jobs 8  # Recheck every selected function\n\n"
        "  rebrew verify --summary  # Show detailed STATUS breakdown table\n\n"
        "  # Promote RELOC to EXACT where the raw link is byte-identical\n"
        "  rebrew verify --text --raw-link\n\n"
        "Verdicts: EXACT, RELOC (match after relocation masking), NEAR_MATCHING, STUB, SIZE_MISMATCH, COMPILE_ERROR, EXTRACT_ERROR, or NOT_RUN. A RELOC function whose bytes in the raw link equal the reference is EXACT (recorded by --text --raw-link, kept until the inputs or the image change).\n\n"
        "Exit codes: 0 all checks passed; 1 failures or regressions; 2 usage, config or build error; 130 interrupted; 141 output pipe closed."
    ),
)


_STATUS_RANK: dict[str, int] = {
    # Verify never emits PROVEN (a metadata status from `rebrew prove`); a
    # PROVEN row in an older baseline ranks below RELOC, not a byte match.
    "EXACT": 0,
    "RELOC": 1,
    "PROVEN": 2,
    "STUB": 2,
    "NEAR_MATCHING": 2,
    "SIZE_MISMATCH": 2,
    # SKIP is a user parking classification ("don't touch"), not a verdict —
    # it neither passes nor fails the gate (ranked with the neutral band so
    # a newly-SKIPped entry is not a "new failure").
    "SKIP": 2,
    "COMPILE_ERROR": 3,
    "EXTRACT_ERROR": 3,
    "MISSING_FILE": 4,
    "MISSING_SIZE": 4,
    # Pre-compile annotation failure (VA outside the image / below the valid
    # floor) — a metadata problem, not a compile failure.  Ranked with the
    # other MISSING_* annotation problems so it never shows up as a bogus
    # "compile error" in the summary or the CI gate.
    "INVALID_VA": 4,
    # A tooling failure that fails the gate in both modes (fail closed): a
    # worker crash on a previously-EXACT function must fail CI, not pass
    # silently.  See diff_reports, which reports it as a regression.
    "INTERNAL_ERROR": 6,
    # A remote compile the service never ran fails closed the same way.
    "NOT_RUN": 6,
    "FAIL": 5,
}

# Fine-grained status ordering WITHIN the _STATUS_RANK bands, so same-rank
# changes (NEAR_MATCHING → STUB, both rank 2) are still detected as
# regressions/improvements by the --compare gate.
_STATUS_ORDER: dict[str, int] = {
    "EXACT": 0,
    "RELOC": 1,
    # Baseline rows only (see _STATUS_RANK): below RELOC, above the
    # unmatched statuses.
    "PROVEN": 2,
    "NEAR_MATCHING": 3,
    "SIZE_MISMATCH": 4,
    "STUB": 5,
    # SKIP shares STUB's order: parking/unparking work is status-equal, so a
    # STUB → SKIP transition is not a regression and SKIP → STUB is not an
    # "improvement" — the gate stays silent either way.
    "SKIP": 5,
    "COMPILE_ERROR": 6,
    "EXTRACT_ERROR": 6,
    "MISSING_FILE": 7,
    "MISSING_SIZE": 7,
    "INVALID_VA": 7,
    "INTERNAL_ERROR": 9,
    "NOT_RUN": 9,
    "FAIL": 8,
}

#: Statuses that rank with SKIP in ``_STATUS_RANK``: a verdict the user has not
#: reached yet.  Parking or unparking one of them is status-equal, so neither
#: direction reads as a regression or an improvement.
_NEUTRAL_BAND: frozenset[str] = frozenset({"PROVEN", "STUB", "NEAR_MATCHING", "SIZE_MISMATCH"})


def _parking_equal(previous_status: str, current_status: str) -> bool:
    """True when the only change is SKIP entering or leaving the neutral band."""
    if previous_status == current_status:
        return False
    if "SKIP" not in (previous_status, current_status):
        return False
    return current_status in _NEUTRAL_BAND or previous_status in _NEUTRAL_BAND


def _pct_dropped(previous: float, current: float) -> bool:
    """Whether *current* percent dropped past the regression threshold.

    Compare in the input type first: ``float(huge_int)`` raises
    ``OverflowError``, and ``_COMPARE_DROP_PCT`` is a small finite shift, so
    an int past float range is decided by the comparison alone (a huge
    previous percent against a finite current one is a drop).
    ``bool`` is an ``int`` subclass (``True - False == 1``); reject it so a
    corrupt JSON ``true`` percent is not a 1% reading.
    """
    if isinstance(previous, bool) or isinstance(current, bool):
        return False
    if isinstance(previous, int) and isinstance(current, int):
        return previous - current > _COMPARE_DROP_PCT
    # Compare as decimals: ``float(previous) - 5.0`` lifts an exact 5.0
    # drop (5.2 -> 0.2) one ulp above current, reading a threshold-equal
    # wobble as a regression. Shortest-repr decimals match floor_pct.
    if (isinstance(previous, float) and not math.isfinite(previous)) or (
        isinstance(current, float) and not math.isfinite(current)
    ):
        return False
    try:
        from decimal import Decimal

        return Decimal(repr(float(current))) < (
            Decimal(repr(float(previous))) - Decimal(repr(_COMPARE_DROP_PCT))
        )
    except OverflowError, ValueError:
        # A huge int past float range: positive dwarfs any finite percent,
        # negative sits below every finite percent minus the threshold.
        huge = previous if isinstance(previous, int) else current
        return huge > 0 if huge is previous else huge < 0


def _report_int(value: Any) -> int:
    """A report ``delta`` as an int; unusable values read as 0.

    ``int(float("nan"))`` raises and ``int(12.9)`` silently truncates a
    corrupt float delta; a hand-edited baseline must neither crash
    ``--compare`` nor invent a byte count. Finite integral floats (``12.0``
    from JSON that always uses doubles) keep their value; non-integral and
    non-finite floats stay 0. Huge ints pass through exact.
    """
    if isinstance(value, bool) or not isinstance(value, int | float):
        return 0
    if isinstance(value, float):
        # Past 2**53 a float cannot name every integer (``int(float(2**60 + 1))``
        # invents ``2**60``), like ``utils.try_parse_int``; a corrupt float
        # delta there reads as 0 rather than inventing a byte count.
        if not math.isfinite(value) or not value.is_integer() or abs(value) > 2**53:
            return 0
        return int(value)
    return value


def _va_display(key: Any) -> str:
    """Render a canonical VA key back to a readable string."""
    # Reject bool: True is an int subclass and would render as 0x00000001.
    if isinstance(key, int) and not isinstance(key, bool) and key >= 0:
        return f"0x{key:08x}"
    return str(key)


def diff_reports(
    previous: dict[str, Any],
    current: dict[str, Any],
    scope: set[str] | None = None,
) -> dict[str, Any]:
    """Compare two JSON verify reports and highlight changes in status or match percentage.

    Args:
        previous: The previous run's full JSON results dict.
        current: The newly generated full JSON results dict.
        scope: Display-form VA keys (``0x%08x``) the run covered.  A scoped run
            leaves the baseline whole-project, so every out-of-scope entry is
            absent from ``current`` and would otherwise be reported as
            ``removed``.  ``None`` compares the whole corpus.

    Returns:
        A dict with 'regressions', 'improvements', 'new', and 'removed' lists
        plus an 'unchanged_count'.

    """
    previous_results = {
        canonical_va_key(r["va"]): r
        for r in previous.get("results", [])
        if isinstance(r, dict) and "va" in r
    }
    current_results = {
        canonical_va_key(r["va"]): r
        for r in current.get("results", [])
        if isinstance(r, dict) and "va" in r
    }

    regressions: list[dict[str, Any]] = []
    improvements: list[dict[str, Any]] = []
    new_items: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    unchanged_count = 0

    unknown_order = max(_STATUS_ORDER.values()) + 1

    def _sort_key(k: Any) -> tuple[bool, Any]:
        # Mixed int/str canonical keys must sort without TypeError.
        return (isinstance(k, str), k)

    # Sort each result set once; the removed-scan below reuses this order
    # instead of re-sorting the previous keys.
    sorted_current = sorted(current_results, key=_sort_key)
    sorted_previous = sorted(previous_results, key=_sort_key)

    for va in sorted_current:
        current_item = current_results[va]
        current_status = str(current_item.get("status", "FAIL"))

        def _change_row(
            prev_item: Mapping[str, Any],
            prev_status: str,
            _va: Any = va,
            _curr: Mapping[str, Any] = current_item,
            _curr_status: str = current_status,
            **extra: Any,
        ) -> dict[str, Any]:
            return {
                "va": _va_display(_va),
                "name": str(_curr.get("name") or prev_item.get("name", "")),
                "previous_status": prev_status,
                "current_status": _curr_status,
                "delta": _report_int(_curr.get("delta", 0)),
                **extra,
            }

        # A tooling crash on a previously-passing function IS a regression:
        # fail closed in --compare too (plain verify already exits 1 via the
        # failed total).  INTERNAL_ERROR now lands in fail_details, so the
        # only rows not counted here are ones that also failed before.
        if current_status in ("INTERNAL_ERROR", "NOT_RUN"):
            prev_item = previous_results.get(va, {})
            previous_status = str(prev_item.get("status", "FAIL"))
            if va not in previous_results or previous_status != current_status:
                regressions.append(_change_row(prev_item, previous_status))
            else:
                unchanged_count += 1
            continue

        current_order = _STATUS_ORDER.get(current_status, unknown_order)

        if va not in previous_results:
            new_items.append(
                {
                    "va": _va_display(va),
                    "name": str(current_item.get("name", "")),
                    "status": current_status,
                }
            )
            continue

        previous_item = previous_results[va]
        previous_status = str(previous_item.get("status", "FAIL"))
        previous_order = _STATUS_ORDER.get(previous_status, unknown_order)

        if _parking_equal(previous_status, current_status):
            unchanged_count += 1
            continue

        if current_order == previous_order:
            # Same fine-grained status: only a match-percentage drop beyond
            # _COMPARE_DROP_PCT is a regression (e.g. NEAR_MATCHING 95% → 40%).
            prev_pct = previous_item.get("match_percent")
            curr_pct = current_item.get("match_percent")
            if (
                isinstance(prev_pct, (int, float))
                and not isinstance(prev_pct, bool)
                and isinstance(curr_pct, (int, float))
                and not isinstance(curr_pct, bool)
                and (not isinstance(prev_pct, float) or math.isfinite(prev_pct))
                and (not isinstance(curr_pct, float) or math.isfinite(curr_pct))
                and _pct_dropped(prev_pct, curr_pct)
            ):
                regressions.append(
                    _change_row(
                        previous_item,
                        previous_status,
                        previous_match_percent=floor_pct(prev_pct, 100, 1),
                        current_match_percent=floor_pct(curr_pct, 100, 1),
                    )
                )
                continue
            unchanged_count += 1
            continue
        change = _change_row(previous_item, previous_status)
        if current_order < previous_order:
            improvements.append(change)
        else:
            regressions.append(change)

    for va in sorted_previous:
        if va in current_results:
            continue
        if scope is not None and _va_display(va) not in scope:
            continue
        previous_item = previous_results[va]
        removed.append(
            {
                "va": _va_display(va),
                "name": str(previous_item.get("name", "")),
                "status": str(previous_item.get("status", "FAIL")),
            }
        )

    return {
        "regressions": regressions,
        "improvements": improvements,
        "new": new_items,
        "removed": removed,
        "unchanged_count": unchanged_count,
    }


# Same-rank match-percentage drop that counts as a --compare regression
# (e.g. NEAR_MATCHING 95% → 40%).  Smaller wobbles are measurement noise.
_COMPARE_DROP_PCT = 5.0

# How many rows a display list shows before it stops printing; the JSON
# report always carries every row.
_DISPLAY_ROWS_MAX = 15

# How many unwritten STATUS updates one warning names before it defers to a
# count; a run with hundreds of orphans would drown the log.
_ORPHAN_REPORT_LIMIT = 10


def _require_built_path(cfg: ProjectConfig, built: Path | None, *, json_output: bool) -> Path:
    """Resolve *built* (defaulting to ``build/<target>``) or exit if missing."""
    built_path = built or (cfg.root / "build" / cfg.target_name)
    if not built_path.exists():
        error_exit(
            f"{built_path} not found; build the project first (or pass --built <path>)",
            json_mode=json_output,
        )
    return built_path


@app.callback(invoke_without_command=True)
def main(
    file: str | None = typer.Argument(
        None,
        help="Restrict to one source file (e.g. src/x/foo.c) for per-file CI gating",
    ),
    root: Path | None = RootOption,
    jobs: int | None = typer.Option(
        None,
        "--jobs",
        "-j",
        help=JOBS_HELP,
    ),
    compile_timeout: int | None = typer.Option(
        None,
        "--compile-timeout",
        min=1,
        metavar="SECONDS",
        help="Override the compile subprocess timeout in seconds for this invocation",
    ),
    output_path: str | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Write the JSON report to a file (explicit export; the --compare "
        "baseline lives in .rebrew/ and needs no flag)",
        metavar="<path>",
    ),
    summary: bool = typer.Option(
        False,
        "--summary",
        "-s",
        help="Show summary table with STATUS breakdown and match percentages",
    ),
    diff_mode: bool = typer.Option(
        False,
        "--compare",
        help="Compare against the saved baseline and detect regressions",
    ),
    full: bool = typer.Option(
        False,
        "--no-cache",
        help=NO_CACHE_HELP,
    ),
    fix_sizes: bool = typer.Option(
        False,
        "--fix-sizes",
        help="Write the size found in the binary to every row with a wrong or missing SIZE",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    batch_dir: str | None = typer.Option(
        None,
        "--dir",
        help=DIR_HELP,
        metavar="<path>",
    ),
    origin: str | None = typer.Option(None, "--module", help=MODULE_HELP),
    no_promote: bool = typer.Option(
        False,
        "--no-promote",
        help="Measure only: write NOTHING to rebrew-functions.toml (report + cache still save)",
    ),
    watch: bool = typer.Option(
        False,
        "--watch",
        help=WATCH_TREE_HELP,
    ),
    skip_libraries: bool = typer.Option(
        False,
        "--skip-libraries",
        help="Exclude library-origin functions from verification. "
        "Game code only: source-built and statically linked library rows "
        "are left out of the compile and the count",
    ),
    prune_orphans: bool = typer.Option(
        False,
        "--prune-orphans",
        help="Prune orphaned metadata rows (earned results are preserved) "
        "before verifying, same scan as `rebrew orphans prune`",
    ),
    data: bool = typer.Option(
        False,
        "--data",
        help="Compare built .data/.rdata without compiling functions; add --functions "
        "to run both checks",
    ),
    functions: bool = typer.Option(
        False,
        "--functions",
        help="Also compile/verify functions with --data or --whole-binary "
        "(the default when no image-only check is selected)",
    ),
    built: Path | None = typer.Option(
        None,
        "--built",
        help=BUILT_IMAGE_HELP,
    ),
    raw_link: bool = typer.Option(
        False,
        "--raw-link",
        help="Confirm --built is an unmodified raw link. Required for --data DRIFT writes "
        "and --text linked EXACT promotion unless --built matches configured raw_link. "
        "Postlink byte copies cannot establish these verdicts",
    ),
    link_map: Path | None = typer.Option(
        None,
        "--link-map",
        help="MSVC link map of --built for --data and --text placement (default: the built "
        "image's .map beside it). Data symbols the map puts at their reference VA become EXACT, "
        "others DISPLACED; --text promotes only functions the map places at their VA",
    ),
    text: bool = typer.Option(
        False,
        "--text",
        help="Check .text function placement against metadata addresses (position-alignment gate). "
        "With an acknowledged raw link, a RELOC function placed at its VA whose linked "
        "bytes equal the reference becomes EXACT (linked EXACT)",
    ),
    whole_binary: bool = typer.Option(
        False,
        "--whole-binary",
        help="Compare built binary sections, exports, imports, resources and headers "
        "without compiling functions; add --functions to run both checks",
    ),
    context: Path | None = typer.Option(
        None,
        "--context",
        help=(
            "C declarations to compile with every source (e.g. 'rebrew export context' output); "
            "each result records the context hash it was earned under"
        ),
    ),
    experimental_unshare: bool = typer.Option(
        False,
        "--experimental-unshare",
        help="Experimental Linux namespace runner for 32-bit MSVC or Borland Wine; no Docker fallback",
        rich_help_panel="Compilation",
    ),
    instructions: bool = typer.Option(
        False,
        "--instructions",
        help=(
            "With --json, add to each function compiled in this run whose rebuild is not EXACT "
            "its instruction-level comparison (as rebrew test --instructions)"
        ),
    ),
    graded: bool = typer.Option(
        False,
        "--graded",
        help=GRADED_HELP,
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
    all_targets: bool = AllTargetsOption,
    source_targets: bool = SourceTargetsOption,
) -> None:
    """Compile every function and compare its bytes with the binary."""
    if option_default(watch, False) and option_default(json_output, False):
        error_exit("--watch is terminal-only; omit --json", json_mode=True, kind=TTY_REQUIRED_KIND)
    instructions = option_default(instructions, False)
    if instructions and not option_default(json_output, False):
        error_exit("--instructions requires --json", json_mode=False, code=EXIT_ERROR)
    graded = option_default(graded, False)
    if graded and not option_default(json_output, False):
        error_exit("--graded requires --json", json_mode=False, code=EXIT_ERROR)
    if option_default(watch, False):
        ensure_watch_terminal(json_mode=option_default(json_output, False))
    all_targets = option_default(all_targets, False)
    source_targets = option_default(source_targets, False)
    # An OptionInfo reaching the jobs bound is truthy, so a direct callback
    # call from a test would feed min(jobs, fresh_count) an object.
    jobs = option_default(jobs, None)
    compile_timeout = option_default(compile_timeout, None)
    experimental_unshare = option_default(experimental_unshare, False)
    functions = option_default(functions, False)
    check_functions = bool(
        functions
        or text
        or file
        or batch_dir
        or origin
        or context
        or fix_sizes
        or not (data or whole_binary)
    )
    if all_targets:
        # Per-target artifacts would collide: one watch loop blocks the
        # sweep, one --output file is overwritten by every target, one
        # --built binary cannot be every target's build output.
        for clash, why in (
            (watch, "--watch"),
            (output_path, "--output"),
            (built, "--built"),
            (link_map, "--link-map"),
        ):
            if clash:
                error_exit(
                    f"--all-targets and {why} are mutually exclusive (each target needs its own)",
                    json_mode=json_output,
                )
    if source_targets:
        for clash, flag in (
            (batch_dir, "--dir"),
            (origin, "--module"),
            (watch, "--watch"),
            (output_path, "--output"),
            (built, "--built"),
            (link_map, "--link-map"),
            (data, "--data"),
            (text, "--text"),
            (whole_binary, "--whole-binary"),
            (prune_orphans, "--prune-orphans"),
            (raw_link, "--raw-link"),
        ):
            if option_default(clash, None):
                error_exit(
                    f"--source-targets and {flag} are mutually exclusive", json_mode=json_output
                )

    if source_targets and file is not None:
        file = str(Path(file).resolve())

    def _invoke_main(**overrides: Any) -> None:
        kwargs: dict[str, Any] = {
            "file": file,
            "root": root,
            "jobs": jobs,
            "compile_timeout": compile_timeout,
            "output_path": output_path,
            "summary": summary,
            "diff_mode": diff_mode,
            "full": full,
            "fix_sizes": fix_sizes,
            "dry_run": dry_run,
            "batch_dir": batch_dir,
            "origin": origin,
            "no_promote": no_promote,
            "watch": False,
            "skip_libraries": skip_libraries,
            "prune_orphans": prune_orphans,
            "data": data,
            "functions": functions,
            "built": built,
            "raw_link": raw_link,
            "link_map": link_map,
            "text": text,
            "whole_binary": whole_binary,
            "context": context,
            "experimental_unshare": experimental_unshare,
            "instructions": instructions,
            "graded": graded,
            "json_output": json_output,
            "target": target,
            "all_targets": False,
            "source_targets": False,
        }
        kwargs.update(overrides)
        main(**kwargs)

    def run_one(n: str) -> None:
        _invoke_main(output_path=None, built=None, link_map=None, target=n)

    if source_targets_run(
        file,
        enabled=source_targets,
        target=target,
        all_targets=all_targets,
        json_mode=json_output,
        run_one=run_one,
        root=root,
    ):
        return
    if all_targets_run(
        target=target,
        all_targets=all_targets,
        json_mode=json_output,
        run_one=run_one,
        root=root,
    ):
        return
    cfg = require_config(target=target, json_mode=json_output, root=root)
    if check_functions and (
        experimental_unshare or getattr(cfg, "execution_backend", "") == "unshare"
    ):
        from rebrew.compiler.compile import recompile_url
        from rebrew.compiler.toolchain import (
            TOOLCHAINS,
            ToolchainError,
            check_experimental_unshare,
        )

        if recompile_url(cfg):
            error_exit(
                "--experimental-unshare cannot be combined with the remote recompile backend",
                json_mode=json_output,
                kind="usage",
            )
        spec = TOOLCHAINS.get(cfg.compiler_profile)
        if spec is None:
            error_exit("unknown experimental compiler profile", json_mode=json_output)
        try:
            check_experimental_unshare(spec)
        except (ToolchainError, OSError) as exc:
            error_exit(str(exc), json_mode=json_output)
        cfg = copy.copy(cfg)
        cfg.execution_backend = "unshare"
    if compile_timeout is not None:
        cfg = copy.copy(cfg)
        cfg.compile_timeout = compile_timeout
    if jobs is None:
        jobs = cfg.default_jobs

    # The configured raw linker output carries its acknowledgement even when
    # explicitly selected with --built. Other paths still require --raw-link.
    cfg_raw_link: Path | None = getattr(cfg, "raw_link", None)
    if cfg_raw_link is not None:
        if built is None:
            built = cfg_raw_link
        if built.resolve() == cfg_raw_link.resolve():
            raw_link = True

    # The optional compile context (see `rebrew test --context`).  It is a
    # compile input: merged into every compile unit and hashed into each
    # result; the cache identity records the digest, so a cached verdict is
    # only served to a run pinned to the same context.
    from rebrew.compiler.context import load_compile_context

    try:
        compile_context = load_compile_context(context)
    except (OSError, UnicodeDecodeError) as exc:
        error_exit(f"--context {context}: {exc}", json_mode=json_output)

    if compile_context is not None and not json_output:
        console.print(
            "[dim]--context: verdicts are cached per context digest, so a "
            "changed context re-compiles them[/dim]"
        )

    # 16-bit NE compare walks per-function OMF objects (omf16): needs a bits=16
    # profile with .obj/.o objects (MSVC 1.x, Borland 2.0/3.1, Watcom wcc, or a
    # plugin). Delphi 1.0 links a whole NE and compares each function's span
    # (compiler.delphi_compare). A 32/64-bit profile short-circuits instead of
    # failing every compile.
    from rebrew.formats.binary_loader import is_ne

    if check_functions and getattr(cfg, "target_binary", None) and is_ne(cfg.target_binary):
        from rebrew.compiler.delphi_compare import is_delphi
        from rebrew.compiler.toolchain import TOOLCHAINS
        from rebrew.toolchain_detect import bitness16_profiles

        profile = getattr(cfg, "compiler_profile", "") or "msvc-6.0"
        spec = TOOLCHAINS.get(profile)
        object_profiles = tuple(
            name for name in bitness16_profiles() if TOOLCHAINS[name].obj_ext in {".obj", ".o"}
        )
        emits_object = is_delphi(cfg) or (
            spec is not None and spec.bits == 16 and spec.obj_ext in {".obj", ".o"}
        )
        if not emits_object:
            known = ", ".join(object_profiles) or "msvc-1.52"
            if spec is not None and spec.bits == 16:
                msg = (
                    "verify: 16-bit NE compare needs a per-function object; "
                    f"profile {profile!r} emits {spec.obj_ext!r}. "
                    f"Object profiles: {known}. "
                    "Skipping the compile/compare loop."
                )
            else:
                msg = (
                    "verify: 16-bit NE targets need a bits=16 profile that "
                    f"emits an object ({known}); "
                    f"current profile is {profile!r}. Skipping the compile/compare loop."
                )
            if json_output:
                json_print({"skipped": True, "reason": msg, "arch": "x86_16"})
            else:
                console.print(f"[yellow]warning:[/yellow] {error_text(untrusted_ident(msg))}")
            # A skip that verifies zero functions must not read as success —
            # CI would green on skipped work.  EXIT_ERROR (2): the project
            # cannot verify this target as configured (usage/config error),
            # not "code needs work" (1).
            raise typer.Exit(code=EXIT_ERROR)

    if watch:
        from rebrew.source.discovery import iter_sources
        from rebrew.utils import watch_files

        def _sources() -> list[Path]:
            # Refresh the watched paths so newly created sources are picked up.
            return list(iter_sources(cfg.reversed_dir, cfg))

        watch_files(_sources(), _invoke_main, path_provider=_sources)
        return

    previous_report: dict[str, Any] | None = None
    diff_warning: str | None = None
    if diff_mode:
        from rebrew.verify.cache import load_baseline

        previous_report, diff_warning = load_baseline(cfg)
        if diff_warning and not json_output:
            console.print(f"[yellow]warning:[/yellow] {error_text(untrusted_ident(diff_warning))}")

    orphans_pruned = 0
    # The prune block's store snapshot, reused by the text block below so
    # --prune-orphans --text loads rebrew-functions.toml once, not twice.
    _verify_fn_entries: dict[tuple[str, int], dict[str, Any]] | None = None
    if prune_orphans:
        from rebrew.metadata.data import load_data_metadata
        from rebrew.metadata.functions import load_metadata
        from rebrew.orphans import (
            OrphanInventoryError,
            find_orphans,
            orphan_dicts,
            split_prunable,
        )

        try:
            # One snapshot serves classification and the status lookups in
            # split_prunable; without it orphan_dicts re-read both stores.
            fn_entries = load_metadata(cfg.metadata_dir, deepcopy=False)
            _verify_fn_entries = fn_entries
            data_entries = load_data_metadata(cfg.metadata_dir, deepcopy=False)
            fn_orphans, data_orphans = find_orphans(
                cfg, fn_entries=fn_entries, data_entries=data_entries
            )
            orphans = split_prunable(
                cfg,
                fn_orphans,
                data_orphans,
                orphan_rows=orphan_dicts(
                    cfg,
                    fn_orphans,
                    data_orphans,
                    fn_entries=fn_entries,
                    data_entries=data_entries,
                ),
            )
        except OrphanInventoryError as exc:
            error_exit(str(exc), json_mode=json_output)
        # --no-promote is measure-only for rebrew-functions.toml (same as
        # STATUS / SIZE): preview prune counts, never delete blocks.
        if dry_run or no_promote:
            orphans_pruned = len(orphans)
            if not json_output and orphans:
                console.print(
                    f"{'Dry run' if dry_run else '--no-promote'}: "
                    f"{counted(orphans_pruned, 'orphaned metadata block')} would be deleted; "
                    "rebrew orphans list names them"
                )
        elif orphans:
            from rebrew.metadata.data import delete_data_entries_batch
            from rebrew.metadata.functions import delete_entries_batch
            from rebrew.orphans import snapshot_prune_targets

            snapshot_prune_targets(cfg, [o["store"] for o in orphans])
            orphans_pruned = delete_entries_batch(
                cfg.metadata_dir,
                [
                    (o["module"], int(o["va"], 16))
                    for o in orphans
                    if o["store"] == "rebrew-functions.toml"
                ],
            )
            orphans_pruned += delete_data_entries_batch(
                cfg.metadata_dir,
                [
                    (o["module"], int(o["va"], 16))
                    for o in orphans
                    if o["store"] == "rebrew-data.toml"
                ],
            )
            if not json_output:
                console.print(f"Deleted {counted(orphans_pruned, 'orphaned metadata block')}")
        if not orphans and not json_output:
            kept = len(fn_orphans) + len(data_orphans)
            console.print(
                f"Kept {counted(kept, 'orphaned metadata block')} with an EXACT, RELOC or PROVEN status"
                if kept
                else "No orphaned metadata blocks."
            )

    data_report: dict[str, Any] | None = None
    # Shared link-map rows for the data and text blocks below; defined here
    # so a text-only run (no data block) does not hit an unbound name.
    # ``_map_rows`` holds the include_imports parse; ``_map_path`` its source.
    _map_rows: Any = None
    _map_path: Path | None = None
    map_path: Path | None = None
    if data:
        from rebrew.data.verify import (
            section_symbol_bytes,
            verify_data_bytes,
        )

        built_path = _require_built_path(cfg, built, json_output=json_output)
        metadata_path = cfg.metadata_dir / "rebrew-data.toml"
        if not metadata_store(metadata_path).exists():
            error_exit(f"data metadata not found: {metadata_path}", json_mode=json_output)
        ref_bytes, ref_sizes = section_symbol_bytes(
            metadata_path=metadata_path,
            binary_path=cfg.target_binary,
            cfg=cfg,
        )
        built_bytes, built_sizes = section_symbol_bytes(
            metadata_path=metadata_path, binary_path=built_path, cfg=cfg
        )
        map_path = link_map or built_path.with_suffix(".map")
        built_symbols = None
        if map_path.is_file():
            from rebrew.data.ownership import cached_parse_link_map
            from rebrew.data.verify import link_map_symbols

            # One parse serves both consumers: link_map_symbols keeps imports
            # (include_imports=True), private_data_symbols drops them via its
            # member/object filters, so the import-inclusive rows are safe to share.
            _map_rows = cached_parse_link_map(map_path, include_imports=True, image=built_path)[0]
            _map_path = map_path
            built_symbols = link_map_symbols(rows=_map_rows)
            if getattr(cfg, "arch", "x86_32") == "x86_32":
                from rebrew.data.placement import private_data_symbols

                for name, address in private_data_symbols(cfg, built_path, rows=_map_rows).items():
                    built_symbols.setdefault(name, address)
        elif link_map is not None:
            error_exit(f"link map not found: {link_map}", json_mode=json_output)
        from rebrew.data.placement import span_data_placements

        data_report = verify_data_bytes(
            metadata_path=metadata_path,
            expected=ref_bytes,
            actual=built_bytes,
            sizes={va: ref_sizes.get(va, built_sizes.get(va, 0)) for va in ref_sizes | built_sizes},
            cfg=cfg,
            built_symbols=built_symbols,
            span_placements=span_data_placements(cfg, built_path),
            # Only the acknowledged raw link counts: a postlinked image that copied sections
            # from the reference would place every record by construction.
            image_identical=bool(raw_link) and files_equal(built_path, Path(cfg.target_binary)),
        )
        data_report["link_map"] = str(map_path) if built_symbols is not None else None
        # Library statics are placed from cached stock archives only (a scan never extracts).
        # An archive that is configured but not cached leaves its records unplaced, so name it
        # instead of letting the EXACT count drop without a reason.
        from rebrew.data.ownership import cached_data_archives, library_key

        cached = cached_data_archives(cfg)
        uncached = sorted(
            spec
            for spec in (getattr(cfg, "external_libs", None) or {}).values()
            if spec and library_key(spec) not in cached
        )
        data_report["uncached_archives"] = uncached
        if uncached and data_report.get("unplaced") and not json_output:
            console.print(
                f"[yellow]warning:[/yellow] {counted(data_report['unplaced'], 'verified record')} {agree(data_report['unplaced'], 'is', 'are')} "
                f"unplaced, and library archives are not cached: {', '.join(uncached)}. Run "
                f"'rebrew library inspect <name>' to extract one so its statics can be placed."
            )
        # A postlinked binary is not evidence: a postlink step copying whole
        # reference sections (rebrew's `data` fixer does) matches by
        # construction. A *perfect* score on a section the build does not yet
        # produce is the tell; report it, not a vacuous pass.
        _dsec = None
        try:
            from rebrew.formats.binary_loader import load_binary

            _rb = load_binary(cfg.target_binary)
            _bb = load_binary(built_path)
            for _sname in (".data", ".rdata"):
                _rs, _bs = _rb.sections.get(_sname), _bb.sections.get(_sname)
                if _rs is None or _bs is None or _rs.raw_size != _bs.raw_size:
                    continue
                # Slice compare: ``bytes(slice)`` would copy each section again
                # after the slice already materializes the window.
                _r = _rb.data[_rs.file_offset : _rs.file_offset + _rs.raw_size]
                _b = _bb.data[_bs.file_offset : _bs.file_offset + _bs.raw_size]
                if _r == _b and _rs.raw_size:
                    _dsec = _sname
                    break
        except OSError, ValueError, KeyError, AttributeError:
            _dsec = None
        if _dsec and not raw_link and not json_output:
            console.print(
                f"[yellow]warning:[/yellow] {untrusted_ident(built_path.name)}'s "
                f"{untrusted_ident(_dsec)} is byte-identical to the "
                f"reference. If the build copies that section in from the reference, this "
                f"result proves nothing: name the raw link with --built."
            )
        if _dsec and not raw_link:
            data_report["section_copied_warning"] = _dsec
        if not (dry_run or no_promote):
            from rebrew.metadata.data import (
                DATA_STATUS_UNCHECKED,
                load_data_metadata,
                set_data_fields_batch,
            )

            entries = load_data_metadata(cfg.metadata_dir, deepcopy=False)
            status_updates: list[dict[str, Any]] = []
            for row in data_report["results"]:
                module, va, status = row["module"], int(row["va"], 16), row["status"]
                entry = entries.get((module, va))
                # A row with a reason was measured: it replaces a verdict from before.
                if entry is not None and (status != DATA_STATUS_UNCHECKED or "reason" in row):
                    status_updates.append(
                        {
                            "module": module,
                            "va": va,
                            "fields": {"status": status},
                            "verification": {
                                "status": status,
                                "writer": "verify",
                                "input_hash": row["input_hash"],
                                "definition_hash": row["definition_hash"],
                                **{k: row[k] for k in ("built_va", "placement_method") if k in row},
                            },
                            # Provenance: this is the measurement, so the row
                            # names the tool and the time it was taken.  The
                            # coverage document's verify_results[] mirror is
                            # derived; this stamp is the canonical record.
                            "updated_by": "verify",
                        }
                    )
            if status_updates:
                if raw_link:
                    set_data_fields_batch(cfg.metadata_dir, status_updates)
                else:
                    # A raw link's .data divergence is postlink-supplied by
                    # design (AMBIGUOUS).  Without an explicit --raw-link ack we
                    # cannot tell DRIFT from the shipped deliverable, so writing
                    # DRIFT (or VERIFIED) statuses would corrupt the tool-owned
                    # rebrew-data.toml.  Suppress the write-back and say so.
                    data_report["raw_link_status_suppressed"] = True
                    if not json_output:
                        console.print(
                            "[yellow]warning:[/yellow] --built looks like a raw link; "
                            "status write-back suppressed (pass --raw-link to write DRIFT/VERIFIED)"
                        )
        if not json_output:
            from rebrew.present import ratio_bar

            if built_symbols is not None:
                console.print(
                    f"Data placement: {data_report['exact']} exact, "
                    f"{len(data_report['displaced'])} displaced, "
                    f"{data_report['unplaced']} not in the link map"
                )
            else:
                console.print(
                    "[yellow]warning:[/yellow] data placement is not checked, because the built image has no "
                    "link map beside it. --link-map names one."
                )
            console.print(
                "Data: no symbol to compare"
                if not data_report["total"]
                else f"Data: {data_report['matched']} matched, "
                f"{len(data_report['mismatched'])} mismatched, "
                f"{len(data_report['missing'])} missing "
                f"({data_report['compared']} of {data_report['total']} symbols compared)"
            )
            if data_report["total"]:
                # The bar is symbols that had bytes to compare. The matched
                # count is the sentence above; this percentage is not that.
                console.print(
                    f"  {floor_pct(data_report['compared'], data_report['total'])}% "
                    "of symbols compared"
                )
                console.print(ratio_bar(data_report["compared"], data_report["total"]))
            if data_report["not_comparable"]:
                console.print(
                    f"  [dim]{counted(data_report['not_comparable'], 'symbol')} not comparable: no file bytes "
                    f"(zero-fill tail), outside .data/.rdata, or not in the link map of an image with "
                    f"displaced data. The counts above leave them out[/dim]"
                )
            for m in data_report["mismatched"][:_DISPLAY_ROWS_MAX]:
                console.print(
                    f"  [red]FAIL[/red] {untrusted_ident(m['name'])} ({m['va']}): "
                    f"first diff at +{m['first_diff']}"
                )
            displaced_names = {row["name"]: row for row in data_report["displaced"]}
            for name in data_report["missing"][:_DISPLAY_ROWS_MAX]:
                if name in displaced_names:
                    row = displaced_names[name]
                    console.print(
                        f"  [yellow]DISPLACED[/yellow] {untrusted_ident(name)} "
                        f"({row['va']} → {row['built_va']}; no bytes at reference VA)"
                    )
                else:
                    console.print(
                        f"  [yellow]MISSING[/yellow] {untrusted_ident(name)} "
                        "(no built bytes at reference VA)"
                    )

    text_report: dict[str, Any] | None = None
    text_built: Path | None = None
    placement_source = ""
    text_mapped: set[tuple[str, int]] | None = None
    placed_vas: set[int] = set()
    if text:
        from rebrew.text_audit import audit_text, collect_actual_vas, map_function_vas

        built_path = _require_built_path(cfg, built, json_output=json_output)
        text_built = built_path
        # Slim store for the inventory walk: load once here (the prune
        # snapshot above is a full deepcopy=False load of the same store;
        # either satisfies iter_source_bindings, slim just skips evidence
        # cloning the VA-only inventory never reads).
        if _verify_fn_entries is None:
            from rebrew.metadata.functions import load_metadata as _lm

            _verify_fn_entries = _lm(cfg.metadata_dir, deepcopy=False, slim=True)
        from rebrew.source.discovery import scan_files as _scan_files

        expected = expected_text_functions(
            cfg,
            scanned=_scan_files(cfg.reversed_dir),
            function_entries=_verify_fn_entries,
        )
        # Linked-EXACT placement: the link map names the symbol the linker put
        # at each address, so prefer it over the object walk, which assumes
        # plain concatenation in link order.
        text_map = link_map or built_path.with_suffix(".map")
        if text_map.is_file():
            from rebrew.data.ownership import cached_parse_link_map

            if _map_rows is not None and text_map == _map_path:
                # Data block already parsed this map (import-inclusive rows
                # carry the same functions); reuse, no second read+parse.
                symbols = _map_rows
            else:
                symbols = cached_parse_link_map(text_map, image=built_path)[0]
                _map_rows = symbols
                _map_path = text_map
                map_path = text_map
            text_mapped = {(s.name, s.va) for s in symbols if s.is_function}
            actual = map_function_vas(symbols)
            placement_source = str(text_map)
        elif link_map is not None:
            error_exit(f"link map not found: {link_map}", json_mode=json_output)
        else:
            try:
                actual = collect_actual_vas(cfg.root, built_path)
            except (RuntimeError, OSError, ValueError) as exc:
                error_exit(f"cannot inventory build objects: {exc}", json_mode=json_output)
            placement_source = "objects"
        rows, n_ok, n_bad, n_missing = audit_text(expected, actual)
        if text_mapped is None:
            placed_vas = {int(r["expected"], 16) for r in rows if r["status"] == "OK"}
        text_report = {
            "functions": len(expected),
            "found": n_ok + n_bad,
            "correct": n_ok,
            "misplaced": n_bad,
            "missing": n_missing,
            "misplaced_list": [r for r in rows if r["status"] != "OK"][:_DISPLAY_ROWS_MAX],
        }
        if not json_output:
            console.print(
                f"{counted(len(expected), 'function')}: {n_ok} at the reference address, "
                f"{n_bad} at another, {n_missing} missing"
            )
            if text_report["misplaced_list"]:
                console.print(address_table(text_report["misplaced_list"]))

    whole_report: dict[str, Any] | None = None
    if whole_binary:
        from rebrew.binary.gate import (
            check_layout_freshness,
            compare_snapshots,
            snapshot_binary,
        )

        built_path = _require_built_path(cfg, built, json_output=json_output)
        whole_report = compare_snapshots(
            snapshot_binary(cfg.target_binary), snapshot_binary(built_path)
        )
        whole_report["layout"] = check_layout_freshness(
            cfg.root / "layout" / cfg.target_name, cfg.target_binary
        )
        whole_report["match"] = bool(whole_report["match"] and whole_report["layout"]["match"])
        if not json_output:
            if whole_report["match"]:
                console.print("[green]The whole binary is identical.[/green]")
            else:
                console.print("[red]The whole binary differs.[/red]")
                for err in whole_report["errors"]:
                    console.print(f"  [red]error[/red]: {untrusted_ident(err)}")
                for area in (
                    "file",
                    "sections",
                    "exports",
                    "imports",
                    "relocations",
                    "rsrc",
                    "headers",
                ):
                    part = whole_report[area]
                    if not part["match"]:
                        if area == "relocations":
                            console.print(
                                f"  [yellow]relocations[/yellow]: "
                                f"{len(part['missing'])} missing, {len(part['added'])} extra"
                            )
                            for side in ("expected", "actual"):
                                layout = part[f"{side}_layout"]
                                if layout:
                                    console.print(
                                        f"    {side}: {layout['block_bytes']} block bytes, "
                                        f"{layout['section_bytes']} section bytes, "
                                        f"{layout['directory_bytes']} directory bytes"
                                    )
                        else:
                            for line in _drift(area, part):
                                console.print(f"  [yellow]{area}[/yellow]: {untrusted_ident(line)}")
                layout = whole_report["layout"]
                if not layout["match"]:
                    if layout["status"] == "unreadable":
                        console.print(
                            f"  [yellow]layout[/yellow]: {untrusted_ident(layout['error'])}"
                        )
                    else:
                        console.print(
                            f"  [yellow]layout[/yellow]: {untrusted_ident(layout['status'])}: "
                            "regenerate with rebrew build layout"
                        )

    # A raw-link promotion rewrites RELOC rows as EXACT; holding the batch's own
    # verdicts until then writes each row once instead of RELOC, then EXACT.
    linked_write = (text_report is not None and text_built is not None and raw_link) and not (
        dry_run or no_promote
    )
    if check_functions:
        with include_closure_cache(cfg.root / ".rebrew" / "include-closures.json"):
            target_binary = getattr(cfg, "target_binary", None)
            if target_binary and Path(target_binary).is_file():
                # Workers read the per-process memo; fill it here, where the
                # persisted PE cache applies, so no worker scans with LIEF.
                with cache_pe_layouts():
                    iat_slot_vas(target_binary)
            batch = run_batch(
                cfg,
                full=full,
                json_output=json_output,
                jobs=jobs,
                dry_run=dry_run,
                batch_dir=batch_dir,
                origin_filter=origin,
                batch_file=file,
                skip_libraries=skip_libraries,
                no_promote=no_promote,
                context=compile_context,
                instructions=instructions,
                graded=graded,
                defer_status=linked_write,
            )
    else:
        batch = BatchResult(
            entries=[],
            total=0,
            passed=0,
            failed=0,
            fail_details=[],
            results=[],
            deferred=[],
            size_divergences=[],
            missing_sizes=[],
            duplicate_vas=[],
            library_excluded=0,
            excluded_keys=set(),
        )
    if text_report is not None and text_built is not None:
        if text_mapped is not None:
            # Every verified function, bound library sources included: the map
            # row names the COFF symbol the linker put at the address.
            placed_vas = {e.va for e in batch.entries if (_entry_symbol(e), e.va) in text_mapped}
        try:
            text_report["linked"] = _promote_linked(
                cfg,
                batch,
                text_built,
                placed_vas,
                context_hash=compile_context.sha256 if compile_context is not None else "",
                write=raw_link and not (dry_run or no_promote),
                raw_link=raw_link,
                json_output=json_output,
            )
        except BaseException:
            if linked_write:
                _apply_or_preview_status(batch.deferred, cfg, False)
            raise
        text_report["linked"]["placement"] = placement_source
        if linked_write:
            promoted = set(text_report["linked"].get("promoted_vas", ()))
            _apply_or_preview_status(
                [fix for fix in batch.deferred if int(fix[0].va) not in promoted], cfg, False
            )
    _save_report(
        cfg,
        batch,
        data_report=data_report,
        text_report=text_report,
        whole_report=whole_report,
        previous_report=previous_report,
        diff_warning=diff_warning,
        diff_mode=diff_mode,
        summary=summary,
        output_path=output_path,
        dry_run=dry_run,
        no_promote=no_promote,
        json_output=json_output,
        compile_context=compile_context,
        fix_sizes=fix_sizes,
        orphans_pruned=orphans_pruned,
        functions_checked=check_functions,
        scoped=bool(file or batch_dir or origin or skip_libraries),
    )


def _promote_linked(
    cfg: Any,
    batch: BatchResult,
    built: Path,
    placed_vas: set[int],
    *,
    context_hash: str,
    write: bool,
    raw_link: bool,
    json_output: bool,
) -> dict[str, Any]:
    """``--text`` linked-image promotion: RELOC rows with identical linked bytes become EXACT.

    Writes only for an acknowledged raw link outside ``--dry-run`` /
    ``--no-promote``; a postlinked image can carry bytes copied from the
    reference, so its agreement is not evidence.
    """
    from rebrew.buildsys.linked_exact import promote_linked_exact

    try:
        report = promote_linked_exact(
            cfg,
            batch.entries,
            batch.results,
            built,
            placed_vas,
            context_hash=context_hash,
            write=write,
        )
    except OSError as exc:
        error_exit(f"cannot read the built image {built}: {exc}", json_mode=json_output)
    if not raw_link:
        report["raw_link_status_suppressed"] = True
    if not json_output:
        console.print(
            f"Linked image: {report['identical']} of "
            f"{counted(report['candidates'], 'RELOC function')} with identical bytes in "
            f"{untrusted_ident(report['image'])}; {report['promoted']} promoted to EXACT"
            if report["candidates"]
            else f"Linked image: no RELOC function to compare in {untrusted_ident(report['image'])}"
        )
        if not raw_link and report["identical"]:
            console.print(
                "[yellow]warning:[/yellow] no EXACT is written, because --built may not be the raw "
                "link. --raw-link says that it is."
            )
        for kept in report["kept_reloc"][:_DISPLAY_ROWS_MAX]:
            console.print(
                f"  [dim]RELOC[/dim] {untrusted_ident(kept['name'])} ({kept['va']}): "
                f"{untrusted_ident(kept['reason'])}"
            )
    return report


@dataclass(slots=True)
class BatchResult:
    """Verdict bundle from the shared batch pipeline (no display, no files)."""

    entries: list[SourceBinding]
    total: int
    passed: int
    failed: int
    fail_details: list[tuple[SourceBinding, str]]
    results: list[dict[str, Any]]
    deferred: list[tuple[SourceBinding, str, int]]
    size_divergences: list[dict[str, Any]]
    missing_sizes: list[dict[str, Any]]
    duplicate_vas: list[dict[str, str]]
    library_excluded: int
    excluded_keys: set[str]
    #: Functions named by the discovery inventory (function_structure.json) —
    #: the denominator "how much is not yet reversed" for the report summary.
    inventory_count: int = 0
    #: VAs `rebrew status` counts as library code (see :func:`_library_vas`).
    library_vas: frozenset[int] = frozenset()
    #: Library ancestry is independent of a compiled or prebuilt provider.
    library_providers: list[dict[str, Any]] = field(default_factory=list)


def run_batch(
    cfg: Any,
    *,
    full: bool,
    json_output: bool,
    jobs: int,
    dry_run: bool = False,
    batch_dir: str | None = None,
    origin_filter: str | None = None,
    batch_file: str | None = None,
    skip_libraries: bool = False,
    no_promote: bool = False,
    context: CompileContext | None = None,
    instructions: bool = False,
    graded: bool = False,
    defer_status: bool = False,
) -> BatchResult:
    """Prepare, scope and verify a batch, then synchronize STATUS.

    Return the verdict bundle. Each caller emits its own shape
    (``test --all`` prints a compact summary, ``verify`` saves the full
    report + baseline + gate).  *full* ignores saved verification verdicts
    (``--no-cache``); the compile-object cache may still be reused.
    *no_promote* (test's measure-only mode) previews STATUS writes while the
    results still compute. *graded* adds the graded scores to each row, which
    saved verdicts do not hold, so it implies *full*. *defer_status* leaves the STATUS sync to the caller
    (``BatchResult.deferred``), so a later linked promotion writes one verdict.
    """
    full = full or graded
    single_only_files: set[str] | None = None
    if batch_file and not origin_filter and not batch_dir:
        bf_path = Path(batch_file)
        candidates: set[str] = {str(batch_file).replace("\\", "/")}
        roots = source_roots(cfg)
        resolved_bf = (
            bf_path.resolve()
            if bf_path.is_absolute()
            else contained_path(roots, batch_file) or (Path(cfg.root) / bf_path).resolve()
        )
        candidates.add(str(resolved_bf))
        meta_root = Path(cfg.metadata_dir).resolve()
        with contextlib.suppress(ValueError):
            candidates.add(resolved_bf.relative_to(meta_root).as_posix())
        with contextlib.suppress(ValueError):
            candidates.add(resolved_bf.relative_to(Path(cfg.root).resolve()).as_posix())
        single_only_files = candidates
    (
        unique_entries,
        passed,
        failed,
        fail_details,
        results,
        cached_count,
        size_divergences,
        missing_sizes,
        duplicate_vas,
        name_to_va,
        inventory_count,
    ) = (
        _prepare_entries(cfg, full, json_output, context=context, only_files=single_only_files)
        if single_only_files is not None and prepare_entries is _DEFAULT_PREPARE_ENTRIES
        else prepare_entries(cfg, full, json_output, context=context)
    )
    library_vas = frozenset(_library_vas(cfg, unique_entries))
    from rebrew.function_providers import resolve_library_providers

    library_providers = resolve_library_providers(
        cfg, unique_entries, _library_header_rows(cfg), library_vas
    )
    (
        unique_entries,
        total,
        passed,
        failed,
        fail_details,
        results,
        cached_count,
        size_divergences,
        missing_sizes,
        library_excluded,
        excluded_keys,
    ) = scope_entries(
        unique_entries,
        (passed, failed, fail_details, results, cached_count),
        (size_divergences, missing_sizes),
        skip_libraries=skip_libraries,
        batch_dir=batch_dir,
        origin_filter=origin_filter,
        batch_file=batch_file,
        cfg=cfg,
        json_output=json_output,
    )

    cached_vas = {r["va"] for r in results}
    if unique_entries:
        v_passed, v_failed, v_fail_details, v_results, deferred = run_verification(
            [e for e in unique_entries if f"0x{e.va:08x}" not in cached_vas],
            cfg,
            jobs,
            total,
            cached_count,
            json_output,
            context,
            name_to_va=name_to_va,
            instructions=instructions,
            graded=graded,
        )
    else:
        v_passed, v_failed, v_fail_details, v_results, deferred = 0, 0, [], [], []
    passed += v_passed
    failed += v_failed
    fail_details.extend(v_fail_details)
    results.extend(v_results)

    # Promote/demote STATUS metadata unless --dry-run / --no-promote
    if not defer_status:
        previewed = _apply_or_preview_status(deferred, cfg, dry_run or no_promote)
        if dry_run and not previewed and not json_output:
            console.print("Dry run: no STATUS would change")

    results.sort(key=lambda r: r["va"])

    return BatchResult(
        entries=unique_entries,
        total=total,
        passed=passed,
        failed=failed,
        fail_details=fail_details,
        results=results,
        deferred=deferred,
        size_divergences=size_divergences,
        missing_sizes=missing_sizes,
        duplicate_vas=duplicate_vas,
        library_excluded=library_excluded,
        excluded_keys=excluded_keys,
        inventory_count=inventory_count,
        library_vas=library_vas,
        library_providers=library_providers,
    )


#: Report schema version.  2 = the ``test --all`` and ``verify`` JSON
#: payloads share one shape (same top-level keys, same result rows —
#: ``rebrew.verify.cache.RESULT_FIELDS``); the writer records which command
#: produced the report in ``provenance``.
REPORT_SCHEMA_VERSION = 2


def build_report(
    cfg: Any,
    results: list[dict[str, Any]],
    passed: int,
    failed: int,
    total: int,
    size_divergences: list[dict[str, Any]],
    missing_sizes: list[dict[str, Any]],
    duplicate_vas: list[dict[str, str]],
    *,
    dry_run: bool,
    compile_context: CompileContext | None,
    provenance: str,
    library_excluded: int = 0,
    orphans_pruned: int = 0,
    library_passed: int = 0,
    library_total: int = 0,
    library_providers: list[dict[str, Any]] | None = None,
    data_report: dict[str, Any] | None = None,
    text_report: dict[str, Any] | None = None,
    whole_report: dict[str, Any] | None = None,
    inventory_count: int = 0,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Assemble the batch report — one shape for ``verify`` and ``test --all``.

    Both commands emit the same top-level keys and the same result rows;
    verify-only extras (``data``/``text``/``whole_binary``) are null on the
    test path, and ``files``/``functions`` stay test-``--dry-run``-only
    (a candidate listing, not a verdict report).

    The UTC ``timestamp`` uses *now* when supplied, otherwise
    ``SOURCE_DATE_EPOCH`` when set, then the current time.
    """
    if now is None:
        from rebrew.config import source_date_epoch
        from rebrew.utils import wall_clock

        epoch = source_date_epoch()
        _now = datetime.fromtimestamp(int(epoch), UTC) if epoch is not None else wall_clock()
    else:
        _now = now
    _now = _now.replace(tzinfo=UTC) if _now.tzinfo is None else _now.astimezone(UTC)
    timestamp = _now.isoformat()
    # Single-pass status counting instead of 7 separate iterations.
    _status_counts: dict[str, int] = {}
    for _r in results:
        _s = _r["status"]
        _status_counts[_s] = _status_counts.get(_s, 0) + 1
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "provenance": provenance,
        "timestamp": timestamp,
        "target": getattr(cfg, "target_name", ""),
        "binary": str(getattr(cfg, "target_binary", "")),
        # SHA-256 of the compile context every verdict in this run was
        # earned under; null when the run compiled without one.
        "context_hash": compile_context.sha256 if compile_context is not None else None,
        "dry_run": dry_run,
        "summary": {
            "total": total,
            "passed": passed,
            "failed": failed,
            "exact": _status_counts.get("EXACT", 0),
            "reloc": _status_counts.get("RELOC", 0),
            "stub": _status_counts.get("STUB", 0),
            "matching": _status_counts.get("NEAR_MATCHING", 0),
            "size_mismatch": _status_counts.get("SIZE_MISMATCH", 0),
            "compile_error": _status_counts.get("COMPILE_ERROR", 0),
            # Remote compiles the service never ran: no verdict, not a compile error.
            "not_run": _status_counts.get("NOT_RUN", 0),
            "missing_file": _status_counts.get("MISSING_FILE", 0),
            "byte_matched": _status_counts.get("EXACT", 0) + _status_counts.get("RELOC", 0),
            # Passes on functions `rebrew status` counts as library code, not progress.
            "library_passed": library_passed,
            "library_total": library_total,
            "library_providers": {
                kind: sum(row["provider"] == kind for row in (library_providers or []))
                for kind in ("compiled", "prebuilt", "unresolved")
            },
            "library_excluded": library_excluded,
            "orphans_pruned": orphans_pruned,
            # Not-yet-reversed denominator: functions the inventory names but
            # no reversed source covers yet (0 when no inventory file exists).
            "inventory_count": inventory_count,
        },
        "size_divergences": size_divergences,
        "missing_sizes": missing_sizes,
        "duplicate_vas": duplicate_vas,
        "results": results,
        "libraries": library_providers or [],
        "data": data_report,
        "text": text_report,
        "whole_binary": whole_report,
    }


def _save_report(
    cfg: Any,
    batch: BatchResult,
    *,
    data_report: dict[str, Any] | None,
    text_report: dict[str, Any] | None,
    whole_report: dict[str, Any] | None,
    previous_report: dict[str, Any] | None,
    diff_warning: str | None,
    diff_mode: bool,
    summary: bool,
    output_path: str | None,
    dry_run: bool,
    json_output: bool,
    compile_context: CompileContext | None,
    fix_sizes: bool,
    orphans_pruned: int,
    functions_checked: bool = True,
    no_promote: bool = False,
    scoped: bool = False,
) -> None:
    """Assemble the verify report, save cache + baseline, print, gate."""
    results = batch.results
    library_results = [r for r in results if int(r["va"], 16) in batch.library_vas]
    library_total = len(library_results)
    library_passed = sum(1 for r in library_results if r["passed"])
    passed, failed, total = batch.passed, batch.failed, batch.total
    size_divergences, missing_sizes = batch.size_divergences, batch.missing_sizes
    earned_sizes = {
        (
            canonical_va_key(row["va"]),
            preset_module_key(row.get("module") or cfg.module),
            row.get("size"),
        ): row["status"]
        for row in results
        if row.get("status") in EARNED_STATUSES
    }
    size_divergences = [
        {
            **row,
            "status": earned_sizes.get(
                (
                    canonical_va_key(row["va"]),
                    preset_module_key(row.get("module") or cfg.module),
                    row["annotation_size"],
                ),
                row.get("status", ""),
            ),
        }
        for row in size_divergences
    ]
    report = build_report(
        cfg,
        results,
        passed,
        failed,
        total,
        size_divergences,
        missing_sizes,
        batch.duplicate_vas,
        dry_run=dry_run,
        compile_context=compile_context,
        provenance="verify",
        library_excluded=batch.library_excluded,
        orphans_pruned=orphans_pruned,
        data_report=data_report,
        text_report=text_report,
        whole_report=whole_report,
        inventory_count=batch.inventory_count,
        library_passed=library_passed,
        library_total=library_total,
        library_providers=batch.library_providers,
    )
    report["functions_checked"] = functions_checked

    # Report only sizes that --fix-sizes can change. An earned verdict is
    # evidence for keeping the size.
    _appl_div, _prot_div = _partition_size_fixes(size_divergences)
    if _appl_div and not json_output:
        _kept = f" ({len(_prot_div)} kept as EXACT/RELOC evidence)" if _prot_div else ""
        console.print(
            f"[yellow]warning:[/yellow] {counted(len(_appl_div), 'function')} have annotation "
            f"SIZE differing from the binary-derived size{_kept}; run with --json for details"
        )

    sizes_fixed = 0
    if fix_sizes:
        from rebrew.metadata.functions import clear_answered_missing_sizes

        # Library declarations are never compared, so no verdict replaces theirs.
        preview = dry_run or no_promote
        cleared = clear_answered_missing_sizes(
            cfg.metadata_dir, target_module(cfg), dry_run=preview
        )
        if cleared:
            console.print(
                f"{'Would remove' if preview else 'Removed'} the status MISSING_SIZE of "
                f"{counted(cleared, 'row')} with a recorded size"
            )
    if fix_sizes and not (size_divergences or missing_sizes) and not json_output:
        console.print("No SIZE to fix: each recorded size is the one read from the binary.")
    if fix_sizes and (size_divergences or missing_sizes):
        all_size_fixes = size_divergences + missing_sizes
        # Never rewrite a size that is already producing a byte match.
        all_size_fixes, protected_fixes = _partition_size_fixes(all_size_fixes)
        report["sizes_protected"] = protected_fixes
        if protected_fixes and not json_output:
            console.print(
                f"Kept {counted(len(protected_fixes), 'annotation size')}: already "
                f"EXACT/RELOC at that size, so the annotation is evidence and the "
                f"canonical size is the unreliable side."
            )
            for d in protected_fixes:
                console.print(
                    f"  [dim]kept {d['va']} SIZE {d['annotation_size']} "
                    f"(canonical {d['binary_size']}) {untrusted_ident(d['name'])}[/dim]"
                )
        # --no-promote writes nothing to rebrew-functions.toml (SIZE included).
        preview_sizes = dry_run or no_promote
        sizes_fixed = _apply_size_fixes(cfg, all_size_fixes, preview_sizes)
        if not json_output:
            for d in all_size_fixes:
                action = "would set" if preview_sizes else "set"
                console.print(
                    f"  {action} SIZE of {d['va']} from {d['annotation_size']} to "
                    f"{d['binary_size']} ({untrusted_ident(d['name'])})"
                )
            if preview_sizes and all_size_fixes:
                flag = "--dry-run" if dry_run else "--no-promote"
                console.print(
                    f"Dry run: without {flag} this writes "
                    f"{counted(len(all_size_fixes), 'size')} to the metadata"
                )
        report["sizes_fixed"] = sizes_fixed
        if not preview_sizes and sizes_fixed:
            # The report was assembled from the pre-fix scan; strip the
            # just-fixed VAs so the same-run payload is not self-contradictory
            # ("sizes_fixed: N" next to the same entries still listed as
            # missing/stale).  Their cached results reflect the pre-fix state
            # and re-evaluate on the next run.
            fixed_vas = {d["va"] for d in all_size_fixes}
            size_divergences = [d for d in size_divergences if d["va"] not in fixed_vas]
            missing_sizes = [d for d in missing_sizes if d["va"] not in fixed_vas]
            report["size_divergences"] = size_divergences
            report["missing_sizes"] = missing_sizes

    # A failed --compare gate preserves the baseline and skips the cache write.
    # Metadata promotion and size fixes can already have been applied.
    diff_result: dict[str, Any] | None = None
    if diff_mode and previous_report is not None:
        # A scope flag leaves the baseline whole-project, so without this the
        # out-of-scope entries read as `removed`.
        scope = None
        if not functions_checked:
            scope = set()
        elif scoped:
            scope = {_va_display(canonical_va_key(r["va"])) for r in results}
        diff_result = diff_reports(previous_report, report, scope=scope)
    data_failed = 0
    if data_report is not None:
        data_failed = len(data_report.get("mismatched") or ()) + len(
            data_report.get("missing") or ()
        )
    whole_failed = bool(whole_report is not None and not whole_report.get("match"))
    text_failures = text_report["misplaced"] + text_report["missing"] if text_report else 0
    gate_failed = _gate_fails(
        diff_result,
        failed,
        text_failed=text_failures,
        data_failed=data_failed,
        whole_failed=whole_failed,
    )

    # Context-scoped runs save like bare runs: each entry carries the
    # context digest it was earned under, and the hit check serves a row
    # only when the supplied context matches exactly (prepare_entries).
    # --no-promote still saves the cache/baseline/report; it only skips
    # rebrew-functions.toml (STATUS, SIZE, orphan prune).
    if functions_checked and not dry_run and not (diff_mode and gate_failed):
        cache_path = cache_path_for(cfg)
        try:
            save_verify_cache(
                cache_path,
                cfg,
                results,
                batch.entries,
                preserve_keys=batch.excluded_keys,
            )
        except (OSError, TypeError) as exc:
            # Warn on stderr regardless of json mode — silent cache-I/O
            # failures degrade performance invisibly.
            log.warning("Could not write verify cache to %s: %s", cache_path, exc)

    # The baseline is local run state next to the cache. A full plain verify
    # advances it. In compare mode only a passing full run advances it.
    # A scoped run keeps the whole-project baseline intact.
    if (
        functions_checked
        and not dry_run
        and not scoped
        and not (diff_mode and gate_failed)
        and not batch.excluded_keys
    ):
        from rebrew.verify.cache import save_baseline

        reference_id = binary_id(cfg)
        if any(
            isinstance(entry.verify_snapshot, dict)
            and entry.verify_snapshot.get("binary_id") != reference_id
            for entry in batch.entries
        ):
            log.warning(
                "Keeping the verify baseline because the reference changed during verification"
            )
        else:
            try:
                save_baseline(cfg, report, reference_id=reference_id)
            except (OSError, TypeError, ValueError) as exc:
                log.warning("Could not write verify baseline: %s", exc)

    # An explicit report export is independent of baseline updates.
    report_note = ""
    if not dry_run and output_path:
        out_file = Path(output_path)
        try:
            out_file.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_text(out_file, json.dumps(report, indent=2), encoding="utf-8")
        except OSError as exc:
            log.warning("Could not write verify report to %s: %s", out_file, exc)
        else:
            report_note = f"Report written to {untrusted_ident(out_file)}"

    if json_output:
        if diff_mode:
            payload: dict[str, Any] = {"report": report, "diff": diff_result}
            if diff_warning:
                payload["warning"] = diff_warning
            json_print(payload)
        else:
            json_print(report)

        _raise_if_regression(gate_failed)
        return

    if not functions_checked:
        console.print("[dim]Function verification skipped (image-only check).[/dim]")
        if report_note:
            console.print(report_note)
        _raise_if_regression(gate_failed)
        return

    merge_count = 0
    under = [
        d
        for d in size_divergences
        if d.get("annotation_size")
        and d.get("binary_size")
        and d["annotation_size"] < d["binary_size"]
    ]
    if under:
        # Reuse the cached parse verify already made of the target binary
        # (sections + lazy bytes) instead of a second whole-file read and a
        # fresh PE header decode on this path.
        try:
            from rebrew.formats.binary_loader import load_binary
            from rebrew.formats.binary_model import section_at_va

            _info = load_binary(Path(cfg.target_binary))
            _bin = _info.data
        except OSError, ValueError, KeyError, AttributeError:
            _bin = b""
            _info = None
        if _bin and _info is not None:
            for d in under:
                _va = try_parse_int(d.get("va"), base=16)
                if _va is None:
                    continue
                _sec = section_at_va(_info, _va)
                # Containment uses raw_size (file-backed), not virtual size:
                # the merge probe reads file bytes at the section's file offset.
                if (
                    _sec is None
                    or _sec.raw_size <= 0
                    or not (_sec.va <= _va < _sec.va + _sec.raw_size)
                ):
                    continue
                if _looks_like_inventory_merge(
                    _bin,
                    _sec.file_offset + (_va - _sec.va),
                    d["annotation_size"],
                    d["binary_size"],
                ):
                    merge_count += 1

    _print_results(
        results,
        batch.fail_details,
        diff_result,
        diff_warning,
        diff_mode,
        summary,
        total,
        passed,
        failed,
        library_passed=library_passed,
        library_total=library_total,
        size_divergences=size_divergences,
        merge_count=merge_count,
        library_providers=batch.library_providers,
    )
    if report_note:
        console.print(report_note)

    _raise_if_regression(gate_failed)


def _drift(area: str, part: dict[str, Any]) -> Iterator[str]:
    """What differs in one *area* of a :func:`compare_snapshots` report, one sentence a line."""
    if area == "sections":
        for diff in part["diffs"]:
            sizes = [
                "absent" if size is None else f"{size:,} B"
                for size in (diff["expected"], diff["actual"])
            ]
            yield f"{diff['section']} is {sizes[1]}, the reference {sizes[0]}"
    elif area in ("exports", "imports"):
        for side, names in (("missing", part["missing"]), ("extra", part["added"])):
            if names:
                more = f", and {len(names) - 10:,} more" if len(names) > 10 else ""
                yield f"{len(names):,} {side}: {', '.join(names[:10])}{more}"
    elif area == "headers":
        base = [part[side]["image_base"] for side in ("actual", "expected")]
        yield f"image base 0x{base[0]:08x}, the reference 0x{base[1]:08x}"
    elif part["first_diff"] is None:
        yield "only one of the two images has resources"
    else:
        yield f"first difference at offset 0x{part['first_diff']:x}"


def _apply_size_fixes(cfg: Any, size_divergences: list[dict[str, Any]], dry_run: bool) -> int:
    """Correct annotation SIZE from the binary-derived size for each divergence.

    Returns the number of sizes written (0 in dry-run).  The binary-derived
    canonical size comes from the function registry (disassembly-derived),
    so a stale annotation size (a false SIZE_MISMATCH / truncated byte
    extraction) is replaced with the real one.
    """
    from rebrew.metadata.functions import set_fields_batch

    updates: list[dict[str, Any]] = []
    for d in size_divergences:
        va = int(d["va"], 16)
        module = d.get("module") or cfg.module
        updates.append({"module": module, "va": va, "fields": {"size": d["binary_size"]}})
    if not dry_run and updates:
        # Apply the entire size repair in one metadata transaction.
        set_fields_batch(cfg.metadata_dir, updates)
        return len(updates)
    return 0


def _gate_fails(
    diff_result: dict[str, Any] | None,
    failed: int,
    *,
    text_failed: int = 0,
    data_failed: int = 0,
    whole_failed: bool = False,
) -> bool:
    """True when the CI regression gate must fail this run.

    With a baseline (*diff_result*), only regressions and newly-broken
    entries fail the run — pre-existing failures are the baseline's
    business.  Without a baseline, any failed function fails the run.
    A missing or misplaced ``--text`` function fails the gate in both modes: placement
    drift means the link no longer reproduces the reference layout, which no
    byte-level verdict covers.  The same applies to ``--data`` symbol
    mismatches/missing entries and a failed ``--whole-binary`` compare —
    auxiliary gates that were requested must fail the command when they
    detect drift (exit-code contract: "Failures or regressions detected").
    """
    if text_failed or data_failed or whole_failed:
        return True
    if diff_result is not None:
        if diff_result["regressions"]:
            return True

        # A case dropped or renamed between baseline and candidate must not
        # pass silently (``diff_reports`` already omits out-of-scope rows
        # for scoped runs, so any row here is an in-scope disappearance).
        # Fewer results than cases is a refused run, not a pass. Only a
        # previously-unmatched row (ranked at FAIL or worse, or unknown)
        # may vanish without failing: it was never a passing verdict.

        def _was_passing(item: dict[str, Any]) -> bool:
            status = str(item.get("status", "FAIL"))
            return _STATUS_RANK.get(status, _STATUS_RANK["FAIL"]) < _STATUS_RANK["FAIL"]

        if any(_was_passing(i) for i in diff_result.get("removed", [])):
            return True
        # Unknown statuses rank worse than any known failure (fail closed):
        # they never read as "no worse than FAIL".
        unknown_rank = max(_STATUS_RANK.values()) + 1
        return any(
            _STATUS_RANK.get(str(i.get("status", "FAIL")), unknown_rank)
            >= _STATUS_RANK["COMPILE_ERROR"]
            for i in diff_result.get("new", [])
        )
    return failed > 0


def _raise_if_regression(gate_failed: bool) -> None:
    """Raise ``typer.Exit(EXIT_MISMATCH)`` per the CI regression gate.

    Takes the verdict :func:`_gate_fails` already produced for this run, so
    the gate is evaluated once rather than re-scanned at every raise site.
    """
    if gate_failed:
        raise typer.Exit(code=EXIT_MISMATCH)


# ---------------------------------------------------------------------------
# Phase helpers
# ---------------------------------------------------------------------------


#: Functions start on a 16-byte boundary, so the canonical size is the
#: annotation length rounded up to the next multiple of this.
_FUNCTION_ALIGNMENT = 16


def _alignment_padding(ann_size: int, canonical: int) -> bool:
    """Whether the canonical size is just the annotation rounded up to the
    next 16-byte function-alignment boundary (functions start 16-aligned, so
    the function-list extent includes the trailing pad). The annotation is the
    true code length and the two agree on the code; this is not a divergence."""
    if ann_size >= canonical:
        return False  # only a trailing pad counts, never a shorter annotation
    pad = canonical - ann_size
    return pad < _FUNCTION_ALIGNMENT and canonical % _FUNCTION_ALIGNMENT == 0


def _skip_validated_overcount(ann_size: int, canonical: int, status: str | None) -> bool:
    """Whether an over-counted annotation (ann > canonical) is proven correct.

    A function whose bytes EXACT/RELOC-matched — or that earned PROVEN — at
    the annotation size has exercised exactly that many real bytes: the
    canonical side (a Ghidra fragment or a stale list entry) is the
    unreliable one, and flagging it as an annotation bug is noise.
    Under-counts (ann < canonical) are never skipped: a truncated annotation
    can false-EXACT on a prefix.  PROVEN is included for the same reason
    :func:`_partition_size_fixes` protects it.
    """
    return ann_size > canonical and status in EARNED_STATUSES


def _partition_size_fixes(
    fixes: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split size fixes into ``(appliable, protected)``.

    A function that already reports EXACT/RELOC has compiled and compared
    byte-for-byte at its annotated size: that size is *evidence*, and the
    canonical side — heuristic discovery, which merges adjacent functions when
    the only boundary is ``ret`` plus padding, and which counts trailing jump
    tables the body excludes — is the unreliable one.  Rewriting those sizes
    demotes real matches: on guild-rebrew a single ``--fix-sizes`` run rewrote
    13 sizes and dropped byte-matched functions from 264 to 252.

    ``_skip_validated_overcount`` already protects over-counts, but an
    *under*-count on a byte-matched entry is exactly the jump-table case and
    was being applied automatically.  Protect both directions and report them
    instead.

    PROVEN counts here too.  It is not a byte match, but earning it requires
    compiling and comparing at the annotated size, and the under-count case is
    precisely a body size the canonical figure inflates with trailing jump
    tables: ``vfs_OpenStream`` is body 667 against a canonical 704 that
    includes a 5-entry jump table and a 13-byte case map, and 667 is the
    correct value.
    """
    protected = [f for f in fixes if str(f.get("status", "")).upper() in EARNED_STATUSES]
    if not protected:
        return fixes, []
    protected_vas = {f["va"] for f in protected}
    return [f for f in fixes if f["va"] not in protected_vas], protected


def _size_divergence_action(ann_size: int, canonical: int, status: str | None) -> str:
    """Classify an annotation-vs-canonical size difference.

    Returns 'skip' (padding or a validated over-count), 'warn', or 'ok'."""
    if canonical <= 0 or ann_size <= 0 or abs(canonical - ann_size) <= 1:
        return "ok"
    if _alignment_padding(ann_size, canonical):
        return "skip"
    if _skip_validated_overcount(ann_size, canonical, status):
        return "skip"
    return "warn"


def patch_cache_from_results(
    cfg: Any,
    v_results: list[dict[str, Any]],
    entries: list[SourceBinding] | None = None,
) -> None:
    """Sync the verify cache from batch results (one read + one write).

    Used by ``rebrew test --all`` so promoted statuses show up in status/todo
    immediately.  A worker crash (INTERNAL_ERROR) is not a verdict and is
    never patched, nor is a row whose remote compile the service could not
    run (it carries ``error``). *entries* supplies the inputs each comparison
    measured; a result without current inputs invalidates its old cached row.
    """
    from rebrew.verify.cache import patch_verify_cache_entries

    inputs_by_va = {
        int(entry.va): entry.comparison_inputs
        for entry in (entries or ())
        if getattr(entry, "comparison_inputs", None) is not None
    }
    patches: list[dict[str, Any]] = []
    for r in v_results:
        va_int = try_parse_int(r.get("va"), base=16)
        if va_int is None:
            log.warning("verify-cache patch skipped for malformed result %r", r.get("va"))
            continue
        if r.get("status") == "INTERNAL_ERROR" or r.get("error") is not None:
            continue
        # No byte counts: the row carries only a percent, and a percent-scale
        # total would turn a percentage into a byte delta for todo ranking.
        # Omit an absent percent so the writer preserves the last measurement.
        patch: dict[str, Any] = {
            "va": va_int,
            "status": r.get("status", ""),
            "delta": r.get("delta"),
            # Cache identity: the row's own context digest, so a patch never
            # leaves the entry pointing at the context of an earlier run.
            "context_hash": r.get("context_hash"),
            "inputs": inputs_by_va.get(va_int, r.get("inputs")),
            "size": r.get("size"),
        }
        pct = r.get("match_percent")
        if pct is not None:
            patch["match_percent"] = pct
        patches.append(patch)
    try:
        patch_verify_cache_entries(cfg, patches)
    except Exception:  # cache is best-effort; STATUS already persisted
        # Sibling callers (test single-file, prove, GA) warn and continue:
        # STATUS is the persisted verdict, the cache is a derived view a
        # later verify rebuilds. Propagating would crash `test --all`
        # after promotion and lose its JSON report and exit-code contract.
        log.warning(
            "Verify-cache patch failed for %d entries (status may be stale)",
            len(patches),
            exc_info=True,
        )


def scope_entries(
    unique_entries: list[SourceBinding],
    cached: tuple[int, int, list[tuple[SourceBinding, str]], list[dict[str, Any]], int],
    size_audits: tuple[list[dict[str, Any]], list[dict[str, Any]]],
    *,
    skip_libraries: bool = False,
    batch_dir: str | None = None,
    origin_filter: str | None = None,
    batch_file: str | None = None,
    cfg: Any,
    json_output: bool = False,
) -> tuple[
    list[SourceBinding],
    int,
    int,
    int,
    list[tuple[SourceBinding, str]],
    list[dict[str, Any]],
    int,
    list[dict[str, Any]],
    list[dict[str, Any]],
    int,
    set[str],
]:
    """Filter the batch by --skip-libraries, --dir, --module, or source FILE.

    Both ``rebrew verify`` and ``rebrew test --all`` use these filters.
    Absolute directory paths are used directly. Relative paths are resolved
    from the project root first, with ``cfg.reversed_dir`` as fallback.
    *origin_filter* matches the binding's module.

    Returns ``(entries, total, passed, failed, fail_details, results,
    cached_count, size_divergences, missing_sizes, library_excluded,
    excluded_keys)`` — the filtered work list plus the filtered
    pre-compile state.  Cached rows for excluded entries stay in the cache
    file; only the run scope shrinks.
    """
    passed, failed, fail_details, results, cached_count = cached
    size_divergences, missing_sizes = size_audits
    library_excluded = 0
    excluded_keys: set[str] = set()
    all_keys = {f"0x{e.va:08x}" for e in unique_entries}
    if origin_filter:
        want = preset_module_key(origin_filter)
        unique_entries = [e for e in unique_entries if preset_module_key(e.module or "") == want]
    if batch_dir:
        raw_dir = Path(batch_dir)
        if raw_dir.is_absolute():
            batch_root = raw_dir.resolve()
        else:
            # Project-relative first (src/shared), then relative to the
            # reversed dir (Units/vfs) — shared sources live outside
            # reversed_dir, so a reversed-only resolution can never scope
            # them.
            root_hit = (Path(cfg.root) / raw_dir).resolve()
            batch_root = (
                root_hit if root_hit.is_dir() else (Path(cfg.reversed_dir) / raw_dir).resolve()
            )
        # Path-aware containment on resolved paths (a string prefix matched
        # `game_dll_extra` under `game_dll` and broke on `..`). Resolve the base
        # once and memoize per unique filepath: 100k entries share ~10k files.
        reversed_root = Path(cfg.reversed_dir).resolve()
        dir_ok: dict[str, bool] = {}
        filtered_dir: list[SourceBinding] = []
        for e in unique_entries:
            fp = e.filepath
            ok = dir_ok.get(fp)
            if ok is None:
                ok = resolved_path(reversed_root / fp).is_relative_to(batch_root)
                dir_ok[fp] = ok
            if ok:
                filtered_dir.append(e)
        unique_entries = filtered_dir
    if batch_file:
        raw = Path(batch_file)
        if raw.is_absolute():
            target = raw.resolve()
        else:
            # Project-relative first (src/x/foo.c), then relative to the
            # reversed dir (foo.c) — whichever names an existing file.
            root_hit = (Path(cfg.root) / raw).resolve()
            target = root_hit if root_hit.is_file() else (Path(cfg.reversed_dir) / raw).resolve()
        reversed_root = Path(cfg.reversed_dir).resolve()
        file_ok: dict[str, bool] = {}
        filtered_file: list[SourceBinding] = []
        for e in unique_entries:
            fp = e.filepath
            ok = file_ok.get(fp)
            if ok is None:
                ok = resolved_path(reversed_root / fp) == target
                file_ok[fp] = ok
            if ok:
                filtered_file.append(e)
        unique_entries = filtered_file
    # Exclude library functions from compilation, cached results, and size audits
    # after narrowing to the requested file/dir/module scope.
    if skip_libraries and unique_entries:
        lib_vas = _library_vas(cfg, unique_entries) & {e.va for e in unique_entries}
        if lib_vas:
            unique_entries = [e for e in unique_entries if e.va not in lib_vas]
            library_excluded = len(lib_vas)
    if not unique_entries and (batch_dir or origin_filter or batch_file):
        # A scope filter that matched nothing (a mistyped --dir or --module)
        # would otherwise verify zero functions and exit green.  --skip-libraries is
        # not in this set: emptying the work list that way is the point.
        from rebrew.cli import error_exit

        scope = batch_file or batch_dir or origin_filter
        error_exit(
            f"no annotations found for {scope}, so nothing was verified",
            json_mode=json_output,
        )
    if library_excluded or batch_dir or origin_filter or batch_file:
        keep = {f"0x{e.va:08x}" for e in unique_entries}
        # Every scope flag narrows the run, so every dropped entry must be
        # preserved in the cache file: --skip-libraries, --dir, --module and the
        # positional FILE all erase the rows they exclude otherwise, and the
        # next unscoped run recompiles the whole corpus.
        excluded_keys = all_keys - keep
        results = [r for r in results if r.get("va") in keep]
        # Key on va, like the result/size filters beside it: a list scan with
        # dataclass equality is O(failures x entries) field-by-field.
        fail_details = [(e, m) for e, m in fail_details if f"0x{e.va:08x}" in keep]
        size_divergences = [d for d in size_divergences if d.get("va") in keep]
        missing_sizes = [d for d in missing_sizes if d.get("va") in keep]
        # Recompute the pre-compile counts from the filtered structures —
        # the cached rows that were dropped are no longer "results".
        passed = sum(1 for r in results if r.get("passed", False))
        failed = len(fail_details)
        cached_count = len(results)
        if not json_output:
            scope = (
                f"--skip-libraries excluded {counted(library_excluded, 'function')}"
                if skip_libraries and library_excluded
                else f"Limited to {counted(len(unique_entries), 'function')}"
            )
            console.print(f"[dim]{scope}[/dim]")
    total = len(unique_entries)
    return (
        unique_entries,
        total,
        passed,
        failed,
        fail_details,
        results,
        cached_count,
        size_divergences,
        missing_sizes,
        library_excluded,
        excluded_keys,
    )


def _inventory_count(cfg: ProjectConfig, reversed_dir: Path) -> int:
    """Number of functions in the discovery inventory (0 when unavailable).

    Per-target override aware (ADR: ``inventory_file``); a missing or
    corrupt file is a 0, not a scan failure — the count is reporting
    context, not a gate.
    """
    import json as _json

    import msgspec

    path = inventory_path_for(reversed_dir, cfg)
    try:
        text = read_json_text(path)
        try:
            data = msgspec.json.decode(text)
        except msgspec.DecodeError:
            # Whatever msgspec rejects, the stdlib parser decides as before.
            data = _json.loads(text)
        return len(data) if isinstance(data, list) else 0
    except (OSError, ValueError) as exc:
        log.debug("inventory count unavailable for %s (%s); reporting 0", path, exc)
        return 0


def _library_header_rows(cfg: Any) -> Mapping[int, Mapping[str, str]]:
    """Rows the ``library_*.h`` headers of this target contribute, cached.

    Keyed on the target's source root, the header paths and their
    ``(mtime_ns, size, ino, ctime_ns)``, and the metadata fingerprint, so
    an edited header re-parses and ``verify --watch`` still sees the change
    while two calls in one run (the library set and the ``--skip-libraries``
    filter) parse the tree once.  The size and inode are what catch a same-size
    rename-over inside one mtime tick (an editor's atomic save, a ``cp -p``
    restore, a coarse-timestamp filesystem), which mtime alone cannot see;
    change time catches an in-place rewrite that restores the old mtime.

    The parse runs outside the lock and the publish inside it, so two
    workers racing on the same key both parse but only one entry survives.
    The published value is a :class:`~types.MappingProxyType` of
    per-row proxies: the cache hands the same object to concurrent
    ``verify -j`` readers, so a caller cannot drop a VA (or rewrite a
    row) another worker is iterating.
    """
    from rebrew.function_providers import compiled_source_annotations
    from rebrew.metadata.bindings import library_bindings_for_file, library_inventory_bindings
    from rebrew.metadata.functions import METADATA_FILENAME, load_metadata
    from rebrew.source.discovery import iter_library_headers

    target_module_name = preset_module_key(target_module(cfg))
    headers = list(iter_library_headers(cfg.reversed_dir, cfg))
    metadata_dir = getattr(cfg, "metadata_dir", None)
    metadata_path = Path(metadata_dir) / METADATA_FILENAME if metadata_dir else None
    key = (
        target_module_name,
        str(metadata_dir) if metadata_dir is not None else None,
        str(getattr(cfg, "root", "")),
        # Rows also depend on which stored ``library_*.h`` identities exist
        # under this target's source root (``library_inventory_bindings``),
        # and compiled-source rows resolve ``file`` against ``root`` /
        # ``metadata_dir``. Key on both bases: configs sharing headers,
        # reversed_dir and metadata fingerprint but not roots must not share rows.
        str(cfg.reversed_dir),
        tuple((str(h), *_stat_identity(h)) for h in headers),
        metadata_store(metadata_path).fingerprint() if metadata_path else None,
    )
    with _LIBRARY_HEADER_CACHE_LOCK:
        cached = _LIBRARY_HEADER_CACHE.get(key)
        if cached is not None:
            # Promote inside the lock, like the insert below.  Releasing it
            # first lets a peer's eviction drop the key, and the orphaned
            # move_to_end then raises KeyError instead of returning the rows.
            _LIBRARY_HEADER_CACHE.move_to_end(key)
    if cached is not None:
        return cached
    function_entries = (
        load_metadata(Path(metadata_dir), deepcopy=False, slim=True)
        if metadata_dir is not None
        else None
    )
    rows: dict[int, dict[str, str]] = {}
    for header in headers:
        for e in library_bindings_for_file(
            header,
            metadata_dir=metadata_dir,
            function_entries=function_entries,
            inventory_only=True,
        ):
            if preset_module_key(e.module or "") in ("", target_module_name):
                rows[e.va] = {
                    "kind": e.kind or "LIBRARY",
                    "module": e.module or "",
                    "name": e.name,
                    "symbol": e.symbol,
                }
    if metadata_dir is not None:
        for e in library_inventory_bindings(
            metadata_dir, cfg.reversed_dir, function_entries=function_entries
        ):
            if e.va not in rows and preset_module_key(e.module or "") in ("", target_module_name):
                rows[e.va] = {
                    "kind": "LIBRARY",
                    "module": e.module or "",
                    "name": e.name,
                    "symbol": e.symbol,
                }
    for entry in compiled_source_annotations(
        cfg,
        metadata=function_entries,
        include_evidence=False,
        kinds=frozenset({"LIBRARY"}),
    ):
        rows[entry.va] = {
            "kind": "LIBRARY",
            "module": entry.module,
            "name": entry.name,
            "symbol": entry.symbol,
        }
    # Freeze the row set and each row: a plain dict of MappingProxyType
    # rows still lets one worker ``del``/``clear`` the VA map another is
    # iterating under ``verify -j``.
    frozen: Mapping[int, Mapping[str, str]] = MappingProxyType(
        {va: MappingProxyType(row) for va, row in rows.items()}
    )
    # Bounded LRU, not clear-on-miss: ``verify --all-targets`` walks one
    # target per iteration in this process, and a single slot re-parsed the
    # whole ``library_*.h`` tree on every target's turn. Adopt a peer's
    # publish when two workers miss together so every caller shares one
    # MappingProxyType identity (same discipline as the coverage / headers
    # singleflight caches).
    with _LIBRARY_HEADER_CACHE_LOCK:
        raced = _LIBRARY_HEADER_CACHE.get(key)
        if raced is not None:
            _LIBRARY_HEADER_CACHE.move_to_end(key)
            return raced
        _LIBRARY_HEADER_CACHE[key] = frozen
        _LIBRARY_HEADER_CACHE.move_to_end(key)
        while len(_LIBRARY_HEADER_CACHE) > _LIBRARY_HEADER_CACHE_MAX:
            del _LIBRARY_HEADER_CACHE[next(iter(_LIBRARY_HEADER_CACHE))]
    return frozen


_LIBRARY_HEADER_CACHE: OrderedDict[Any, Mapping[int, Mapping[str, str]]] = OrderedDict()
_LIBRARY_HEADER_CACHE_MAX = 8
# Guarded: verify -j N resolves library VAs from worker threads.
_LIBRARY_HEADER_CACHE_LOCK = threading.Lock()


def clear_library_header_cache() -> None:
    """Drop every retained library-header row map.

    Callers that need an empty cache (tests, forced refresh) must go through
    this helper: an unlocked ``_LIBRARY_HEADER_CACHE.clear()`` races the hit
    path's ``move_to_end`` under :data:`_LIBRARY_HEADER_CACHE_LOCK`
    (``KeyError``, or a torn dict under free-threading).
    """
    with _LIBRARY_HEADER_CACHE_LOCK:
        _LIBRARY_HEADER_CACHE.clear()


def _stat_identity(path: Path) -> tuple[int, int, int, int]:
    from rebrew.utils import stat_identity

    mtime_ns, ctime_ns, size, ino = stat_identity(path)
    return (mtime_ns, size, ino, ctime_ns)


def _library_vas(cfg: Any, entries: list[SourceBinding]) -> set[int]:
    """VAs of this target that are library code, by `rebrew status`'s rule.

    A compiled FUNCTION entry is library code when a ``library_*.h`` header of
    this target attributes its VA (the header row wins, as in
    :func:`rebrew.naming.load_data`) or its module is in ``external_libs``
    (:func:`rebrew.naming.external_vas`).  Headers of other targets are ignored.
    """
    from rebrew.naming import external_vas

    ext_libs = getattr(cfg, "external_libs", None)
    ext_keys = {key for name in (ext_libs or ()) for key in library_module_keys(name)}
    mod_cache: dict[str, bool] = {"": False}
    rows: dict[int, Mapping[str, str]] = {}
    for e in entries:
        kind = getattr(e, "kind", "") or ""
        mod = getattr(e, "module", "") or ""
        if kind == "LIBRARY":
            rows[e.va] = {"kind": kind, "module": mod}
        elif ext_keys:
            is_ext = mod_cache.get(mod)
            if is_ext is None:
                is_ext = not ext_keys.isdisjoint(library_module_keys(mod))
                mod_cache[mod] = is_ext
            if is_ext:
                rows[e.va] = {"kind": kind, "module": mod}
    rows.update(_library_header_rows(cfg))
    return external_vas(rows, ext_libs)


def _recompile_keeps_verdict(
    cfg: ProjectConfig,
    entry: SourceBinding,
    status: str,
    context: CompileContext | None,
    *,
    fp: Any = None,
    compiler_hash: str | None = None,
    context_hash: str | None = None,
    roots: Any = None,
) -> bool:
    """Whether recompiling *entry* would report its cached non-EXACT *status* again.

    The caller has matched every compile input, so a recompile yields the
    same object verdict; only RELOC can then become a linked EXACT, through
    :func:`~rebrew.buildsys.linked_exact.linked_exact_holds` on the inputs
    :func:`verify_entry` measures. Stale linked evidence otherwise recompiled
    the function on every run (274 guild ``server.dll`` functions).
    """
    if status != "RELOC":
        return True
    from rebrew.buildsys.linked_exact import linked_exact_holds
    from rebrew.formats.binary_loader import extract_raw_bytes
    from rebrew.verify.hash import (
        DEFAULT_TOOLCHAIN,
        comparison_inputs,
        compiler_config_hash,
    )

    ctx_hash = (
        context_hash
        if context_hash is not None
        else (context.sha256 if context is not None else "")
    )
    if fp is not None:
        import hashlib

        target_bytes = extract_raw_bytes(cfg.target_binary, entry.va, entry.size)
        if not target_bytes or len(target_bytes) != entry.size:
            return False
        try:
            comp_hash = compiler_hash if compiler_hash is not None else compiler_config_hash(cfg)
            measured: dict[str, str] | None = {
                "source_hash": fp.source_hash,
                "reference_hash": hashlib.sha256(target_bytes).hexdigest(),
                "reference_size": str(len(target_bytes)),
                "headers_hash": fp.headers_fp,
                "compiler_hash": comp_hash,
                "toolchain": fp.toolchain or DEFAULT_TOOLCHAIN,
                "cflags": fp.cflags,
                "module": entry.module,
                "va": f"0x{entry.va:x}",
                "context_hash": ctx_hash,
                "defines": fp.defines,
            }
            measured["input_hash"] = hashlib.sha256(
                json.dumps(measured, sort_keys=True, ensure_ascii=True).encode()
            ).hexdigest()
        except OSError, AttributeError, TypeError, ValueError:
            measured = None
        return (
            measured is not None and linked_exact_holds(cfg, entry.verification, measured) is None
        )

    source = contained_path(roots if roots is not None else source_roots(cfg), entry.filepath)
    if source is None:
        return False
    toolchain, cflags = resolve_compile_overrides_cached(
        cfg, source.parent, entry.toolchain, entry.cflags, entry.module
    )
    target_bytes = extract_raw_bytes(cfg.target_binary, entry.va, entry.size)
    if not target_bytes or len(target_bytes) != entry.size:
        return False
    measured = comparison_inputs(
        cfg,
        source,
        target_bytes,
        toolchain=toolchain,
        cflags=cflags,
        module=entry.module,
        va=entry.va,
        context_hash=ctx_hash,
    )
    return measured is not None and linked_exact_holds(cfg, entry.verification, measured) is None


def prepare_entries(
    cfg: ProjectConfig,
    full: bool,
    json_output: bool,
    context: CompileContext | None = None,
) -> tuple[
    list[SourceBinding],
    int,
    int,
    list[tuple[SourceBinding, str]],
    list[dict[str, Any]],
    int,
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, str]],
    dict[str, int],
    int,
]:
    """Scan reversed_dir, deduplicate entries, and check the verify cache.

    Returns (unique_entries, passed, failed, fail_details, results,
    cached_count, size_divergences, missing_sizes, duplicate_vas, name_to_va,
    inventory_count).  ``inventory_count`` is the number of functions named
    by the discovery inventory (0 when the file is missing/corrupt) — the
    report summary's denominator for not-yet-reversed functions.
    ``duplicate_vas`` names the dropped sources: ``{"va", "kept", "dropped"}``
    per duplicate-VA annotation. A managed source binding wins; otherwise
    the first compilable source wins. Dropped definitions never compile.
    ``name_to_va`` is the symbol catalog built from the same scan (plus
    globals/metadata) so ``run_verification`` does not re-parse the tree.

    With *context* set the cache is still consulted, but only entries whose
    stored ``context_hash`` equals the supplied digest hit: a cached verdict
    was earned under one specific set of declarations, and a changed digest
    is a different compile input, not a still-valid match.
    """
    return _prepare_entries(cfg, full, json_output, context=context)


_DEFAULT_PREPARE_ENTRIES = prepare_entries


def _prepare_entries(
    cfg: ProjectConfig,
    full: bool,
    json_output: bool,
    context: CompileContext | None = None,
    *,
    only_files: AbstractSet[str] | None = None,
) -> tuple[
    list[SourceBinding],
    int,
    int,
    list[tuple[SourceBinding, str]],
    list[dict[str, Any]],
    int,
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, str]],
    dict[str, int],
    int,
]:
    reversed_dir = cfg.reversed_dir

    console.print(f"Scanning {untrusted_ident(reversed_dir)}", style="dim")
    # Verify measures similarity itself; the stored-score check is unused here.
    entries = scan_reversed_dir(
        reversed_dir,
        cfg=cfg,
        inventory_only=True,
        check_sources=False,
        similarity=False,
        only_files=only_files,
    )
    funcs = cached_function_list(cfg)
    registry = build_function_registry(funcs, cfg, cfg.target_binary)

    unique_vas = {e.va for e in entries}
    inventory_count, thunk_count = count_inventory(registry)
    console.print(
        scan_summary(len(entries), len(unique_vas), inventory_count, thunk_count), style="dim"
    )

    if not cfg.target_binary.exists():
        error_exit(f"{cfg.target_binary} not found", json_mode=json_output)

    unique_entries: list[SourceBinding] = []
    data_count = 0
    library_header_count = 0
    from rebrew.function_providers import select_source_bindings

    selected, duplicate_vas = select_source_bindings(cfg, entries)
    # Identity -> declaration per file.  Mapping the file's declarations once
    # keeps each lookup to one probe; scanning the binding list per entry is
    # quadratic in a file's function count.
    prototypes: dict[str, dict[tuple[str, int, str], SourceBinding]] = {}
    metadata_dir = cfg.metadata_dir
    target = target_module(cfg)
    project_root = getattr(cfg, "root", None)
    # Loaded lazily only when an entry has neither symbol nor prototype.
    function_entries: dict[tuple[str, int], dict[str, Any]] | None = None
    roots = source_roots(cfg)
    for entry in selected:
        if entry.is_data or entry.symbol or entry.prototype:
            continue
        cfile = contained_path(roots, entry.filepath)
        if cfile is None or not cfile.is_file():
            continue
        cfile_key = str(cfile)
        # Incomplete identities still need the declaration's calling convention.
        if cfile_key not in prototypes:
            if function_entries is None:
                from rebrew.metadata.functions import load_metadata

                function_entries = load_metadata(metadata_dir, deepcopy=False)
            by_identity: dict[tuple[str, int, str], SourceBinding] = {}
            for declaration in read_source_bindings(
                cfile,
                target_name=target,
                metadata_dir=metadata_dir,
                project_root=project_root,
                function_entries=function_entries,
            ):
                # First declaration wins, matching the former linear scan.
                by_identity.setdefault(
                    (declaration.module, declaration.va, declaration.name), declaration
                )
            prototypes[cfile_key] = by_identity
        binding = prototypes[cfile_key].get((entry.module, entry.va, entry.name))
        if binding is not None:
            entry.prototype = binding.prototype
    for entry in selected:
        if entry.is_data:
            data_count += 1
        elif entry.filepath.casefold().endswith(".h"):
            # String end: avoid Path() per selected row on large verify batches.
            library_header_count += 1
        else:
            unique_entries.append(entry)
    # Only selected identities enter the call catalog. Stale duplicates must
    # not introduce additional names or count a managed library as game code.
    from rebrew.compare.coff_reloc import (
        CatalogScanError,
        binding_evidence_current,
        build_name_to_va,
        load_cached_name_map,
    )

    try:
        name_to_va = (
            load_cached_name_map(cfg)
            if only_files is not None
            else build_name_to_va(
                cfg,
                annotations=selected,
            )
        )
    except CatalogScanError as exc:
        error_exit(str(exc), json_mode=json_output)
    if duplicate_vas:
        for va, kept_fp, dropped_fp in duplicate_vas:
            msg = (
                f"duplicate VA 0x{va:08x}: keeping {kept_fp or '<unknown>'}; "
                f"dropping {dropped_fp or '<unknown>'} from this run"
            )
            log.warning("prepare_entries: %s", msg)
            console.print(f"[yellow]warning:[/yellow] {error_text(untrusted_ident(msg))}")
        if json_output:
            console.print(
                "[yellow]warning:[/yellow] "
                f"{counted(len(duplicate_vas), 'duplicate VA')} dropped "
                "(see 'duplicate_vas' in the report JSON)"
            )
    if data_count and not json_output:
        console.print(f"Skipped {counted(data_count, 'DATA/GLOBAL entry')} (not compilable)")
    if library_header_count and not json_output:
        console.print(
            f"Skipped {counted(library_header_count, 'library declaration')} (no source binding)"
        )

    passed = 0
    failed = 0
    fail_details: list[tuple[SourceBinding, str]] = []
    results: list[dict[str, Any]] = []

    cache_path = cache_path_for(cfg)
    # --no-cache remeasures everything. check_known_bindings admits a row only
    # when its recorded bound_va values match name_to_va; otherwise the row's
    # catalog_hash must equal the current catalog's.
    verify_cache_obj = None if full else load_verify_cache(cache_path, cfg)
    current_catalog = catalog_hash(name_to_va)
    entries_cache: dict[str, VerifyCacheEntry] = (
        verify_cache_obj.entries if verify_cache_obj else {}
    )
    from rebrew.verify.hash import compiler_config_hash, current_compiler_image

    snapshot_compiler_hash = (
        compiler_config_hash(cfg)
        if all(
            hasattr(cfg, field)
            for field in (
                "compiler_command",
                "base_cflags",
                "compiler_includes",
                "compiler_libs",
            )
        )
        else getattr(verify_cache_obj, "compiler_hash", "")
    )
    cached_count = 0
    images_by_toolchain: dict[str, str] = {}
    from rebrew.compiler.overrides import batch_override_scope
    from rebrew.verify.hash import (
        EntryFingerprint,
        cflags_equivalent,
        entry_fingerprint,
        share_entry_fingerprint,
    )

    expected_context_hash = context.sha256 if context is not None else None
    check_known = bool(getattr(cfg, "check_known_bindings", False))
    is_mips = getattr(cfg, "arch", "") in {"mips32", "mips64"}
    # Multi-function TUs share source bytes, resolved overrides, and header closure.
    # Reuse the TU fingerprint while the file's stat identity still matches.
    tu_fps: dict[
        tuple[str, str, str, str], tuple[EntryFingerprint, tuple[int, int, int, int], Any]
    ] = {}

    with batch_override_scope(), include_cache_scope():
        for entry in unique_entries:
            va_key = f"0x{entry.va:08x}"
            cached_entry = entries_cache.get(va_key)
            if cached_entry is None:
                continue

            # The cache holds byte verdicts only.  A PROVEN row is not one (an
            # older rebrew cached it as a pass); re-verify it once.
            if cached_entry.status == "PROVEN":
                continue

            entry_filepath = getattr(entry, "filepath", "") or ""
            if cached_entry.filepath != entry_filepath:
                continue
            if cached_entry.symbol != _entry_symbol(entry):
                continue

            # Same VA re-annotated under another module is a different function
            # for STATUS purposes — a stale verdict earned under the old module
            # must not be served (legacy rows without a module still hit).
            # preset_module_key, like every other module comparison in this file:
            # byte equality made a spelling difference re-verify the whole target.
            entry_module = getattr(entry, "module", "") or ""
            if cached_entry.module and preset_module_key(cached_entry.module) != preset_module_key(
                entry_module
            ):
                continue

            # Reject cheap identity mismatches before running entry_fingerprint.
            entry_size = getattr(entry, "size", 0) or 0
            if (
                not cached_entry.toolchain
                or not cached_entry.image_id
                or not cached_entry.defines
                or not cached_entry.headers_fp
                or cached_entry.size != entry_size
                or cached_entry.context_hash != expected_context_hash
            ):
                continue

            # One shared identity check (see rebrew.verify.hash.entry_fingerprint):
            # resolved toolchain/cflags, defines, size, per-entry header closure,
            # and source hash.  Legacy entries ("" / -1 fields) are re-verified
            # once.  Cosmetic-only CFLAGS differences (reorder, dedup) still hit.
            tu_key = (
                entry_filepath,
                getattr(entry, "toolchain", "") or "",
                getattr(entry, "cflags", "") or "",
                entry_module,
            )
            fp: EntryFingerprint | None = None
            cached_tu = tu_fps.get(tu_key)
            if cached_tu is not None:
                base_fp, base_stat, base_entry = cached_tu
                try:
                    st = Path(base_fp.path).stat()
                except OSError:
                    tu_fps.pop(tu_key, None)
                    continue
                if (st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns) == base_stat:
                    fp = EntryFingerprint(
                        toolchain=base_fp.toolchain,
                        cflags=base_fp.cflags,
                        defines=base_fp.defines,
                        size=entry_size,
                        headers_fp=base_fp.headers_fp,
                        source_hash=base_fp.source_hash,
                        mtime_ns=base_fp.mtime_ns,
                        path=base_fp.path,
                    )
                    share_entry_fingerprint(base_entry, entry, fp)
                else:
                    tu_fps.pop(tu_key, None)
            if fp is None:
                fp = entry_fingerprint(cfg, entry)
                if fp is None:
                    continue
                try:
                    # The fingerprint just resolved this path. Stat it again so a
                    # delete in between is a miss, without resolving the roots twice.
                    st = Path(fp.path).stat()
                except OSError:
                    continue
                tu_fps[tu_key] = (
                    fp,
                    (st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns),
                    entry,
                )
            if cached_entry.toolchain != fp.toolchain:
                continue
            if fp.toolchain not in images_by_toolchain:
                images_by_toolchain[fp.toolchain] = current_compiler_image(cfg, fp.toolchain)
            if cached_entry.image_id != images_by_toolchain[fp.toolchain]:
                continue
            if cached_entry.defines != fp.defines:
                continue
            if not cflags_equivalent(cached_entry.cflags, fp.cflags):
                continue
            if cached_entry.headers_fp != fp.headers_fp:
                continue
            if fp.source_hash != cached_entry.source_hash:
                continue
            # Known-binding mode refuses a row whose operand proof is missing or
            # whose catalog VA moved. Conflicts stay cached while bound_va is the
            # same value. Masked rows have no bound_va and miss.
            bindings = cached_entry.relocation_bindings
            if (check_known or is_mips) and not binding_evidence_current(bindings, name_to_va):
                continue
            if not check_known and cached_entry.catalog_hash != current_catalog:
                continue
            # A function with linked EXACT evidence is served from the cache only
            # as EXACT over the same image; otherwise recompile so the object
            # verdict and the evidence are rechecked together.
            verification = getattr(entry, "verification", None) or {}
            if verification.get("linked_image_hash") and not (
                linked_image_current(cfg, verification)
                if cached_entry.status == "EXACT"
                else _recompile_keeps_verdict(
                    cfg,
                    entry,
                    cached_entry.status,
                    context,
                    fp=fp,
                    compiler_hash=snapshot_compiler_hash,
                    context_hash=expected_context_hash or "",
                    roots=roots,
                )
            ):
                continue

            entry.verify_snapshot = {
                "source_hash": fp.source_hash,
                "headers_hash": fp.headers_fp,
                "toolchain": fp.toolchain,
                "cflags": fp.cflags,
                "defines": fp.defines,
                "compiler_hash": snapshot_compiler_hash,
                "context_hash": expected_context_hash,
                "size": entry.size,
                "module": entry_module,
                "binary_id": getattr(verify_cache_obj, "binary_id", ""),
                "image_id": cached_entry.image_id,
                "catalog_hash": current_catalog,
            }
            # A cached row ran no compile in this run: no compile record.
            results.append(
                {
                    **cached_entry.result_row(),
                    "source": _project_source(cfg, Path(fp.path)),
                    "compile": None,
                }
            )
            if cached_entry.passed:
                passed += 1
            else:
                failed += 1
                fail_details.append((entry, str(cached_entry.message)))
            cached_count += 1

    if verify_cache_obj is not None and not json_output:
        fresh_count = len(unique_entries) - cached_count
        console.print(
            f"Incremental: {cached_count} cached, {fresh_count} to verify (use --no-cache to recheck)"
        )

    # Detect annotation SIZE vs binary-derived canonical size divergence.
    # A stale annotation size makes byte extraction slice the binary at the
    # wrong length (false EXACT on truncated functions, or a misleading
    # SIZE_MISMATCH). Report-only: the stored size stays authoritative.
    size_divergences: list[dict[str, Any]] = []
    # MISSING_SIZE: a 0-byte compare is vacuous
    # and rebrew test refuses the entry.  --fix-sizes backfills the canonical
    # size so documented stubs become testable.  Tracked separately so the
    # divergence warning above stays accurate (these don't "differ", they're
    # absent).
    missing_sizes: list[dict[str, Any]] = []
    for entry in unique_entries:
        reg = registry.get(entry.va)
        if not reg:
            continue
        canonical = reg.get("canonical_size") or 0
        ann_size = entry.size or 0
        stored = str(getattr(entry, "status", "") or "")
        if _size_divergence_action(ann_size, canonical, stored) == "warn":
            size_divergences.append(
                {
                    "va": f"0x{entry.va:08x}",
                    "annotation_size": ann_size,
                    "binary_size": canonical,
                    "name": entry.name or entry.symbol or "",
                    "module": getattr(entry, "module", ""),
                    # Needed by --fix-sizes: a byte-matched entry's size is
                    # evidence, not a defect (see _partition_size_fixes).
                    "status": stored,
                }
            )
        elif canonical > 0 and ann_size == 0:
            missing_sizes.append(
                {
                    "va": f"0x{entry.va:08x}",
                    "annotation_size": 0,
                    "binary_size": canonical,
                    "name": entry.name or entry.symbol or "",
                    "module": getattr(entry, "module", ""),
                }
            )
    size_divergences.sort(key=lambda d: d["va"])
    missing_sizes.sort(key=lambda d: d["va"])

    duplicate_rows = [
        {"va": f"0x{va:08x}", "kept": kept, "dropped": dropped}
        for va, kept, dropped in duplicate_vas
    ]
    return (
        unique_entries,
        passed,
        failed,
        fail_details,
        results,
        cached_count,
        size_divergences,
        missing_sizes,
        duplicate_rows,
        name_to_va,
        _inventory_count(cfg, reversed_dir),
    )


def run_verification(
    entries_to_verify: list[SourceBinding],
    cfg: Any,
    jobs: int,
    total: int,
    cached_count: int,
    json_output: bool,
    context: CompileContext | None = None,
    name_to_va: dict[str, int] | None = None,
    instructions: bool = False,
    graded: bool = False,
) -> tuple[
    int,
    int,
    list[tuple[SourceBinding, str]],
    list[dict[str, Any]],
    list[tuple[SourceBinding, str, int]],
]:
    """Run parallel verification and classify results.

    Returns (passed, failed, fail_details, results, deferred_fixes).
    *context* is threaded to every ``verify_entry`` so each result carries
    the digest of the context it was compiled under.
    *name_to_va* is the shared symbol catalog from ``prepare_entries``; when
    omitted the catalog is built here (standalone callers / tests).
    """
    passed = 0
    failed = 0
    internal_errors = 0
    fail_details: list[tuple[SourceBinding, str]] = []
    results: list[dict[str, Any]] = []
    deferred_fixes: list[tuple[SourceBinding, str, int]] = []

    fresh_count = len(entries_to_verify)
    # The parent's progress (the op worker's call), counted like the bar below:
    # the total is known before the first compile, cached verdicts are done.
    reporter = ProgressReporter.from_environment()
    reporter.report(cached_count, total)
    settled = 0
    # The CLI --jobs flag bypasses config's positive_int validation — clamp
    # here so `--jobs 0` (or negative) cannot crash ThreadPoolExecutor.
    effective_jobs = max(1, min(jobs, fresh_count)) if fresh_count else 1
    # Set only after every worker has stopped.  ``interruptible_pool`` leaves
    # in-flight workers running on an exception, and those workers read the
    # batch-published .obj files; the cleanup below must not delete their
    # staging dirs while they are still compiling.
    workers_stopped = False

    try:
        from rebrew.compiler.cache import get_project_cache

        compile_cache = get_project_cache(cfg)
    except ImportError, OSError:
        compile_cache = None

    # Shared once for the whole batch — same catalog `rebrew test` uses.
    # Fail closed: a VA-map scan failure aborts the run instead of masking
    # relocs against an empty map (false RELOC).
    if name_to_va is None:
        from rebrew.compare.coff_reloc import CatalogScanError, build_name_to_va

        try:
            name_to_va = build_name_to_va(cfg)
        except CatalogScanError as exc:
            error_exit(str(exc), json_mode=json_output)

    # Hashed once per batch, not per entry: every compare reads this map.
    measured_catalog = catalog_hash(name_to_va)
    # Same for the reference binary identity: binary_id stats (and hashes
    # while racy) the target per call, so a batch measures it once.
    measured_reference_id = binary_id(cfg)

    def _verify(
        e: SourceBinding,
    ) -> tuple[SourceBinding, CompareResult]:
        precompiled = _batch_objs.get(id(e)) if _batch_objs else None
        result = verify_entry(
            e,
            cfg,
            cache=compile_cache,
            name_to_va=name_to_va,
            context=context,
            instructions=instructions,
            _precompiled_obj=precompiled,
            _precompiled_image=batch_images.get(precompiled, "") if precompiled else "",
            _reference_id=measured_reference_id,
        )
        if e.verify_snapshot:
            e.verify_snapshot["catalog_hash"] = measured_catalog
        return e, result

    # Batch pre-compile (ADR-021): one container invocation per (toolchain,
    # cflags) group of cache misses. Unbatchable entries (context-merged units,
    # recompile backend, exotic arg styles) compile in verify_entry;
    # _batch_objs holds only batch output. *batch_dirs* names this pass's
    # lasting dirs so a later pass's cleanup spares interrupted workers.
    _batch_objs: dict[int, str] = {}
    batch_images: dict[str, str] = {}
    batch_dirs: list[Path] = []
    with batch_image_admission(), warm_session_scope(workers=effective_jobs), include_cache_scope():
        try:
            from rebrew.compiler.compile import precompile_batch
            from rebrew.compiler.overrides import batch_override_scope
            from rebrew.verify.hash import comparison_inputs

            with batch_override_scope():
                roots = source_roots(cfg)
                inputs_by_tu: dict[tuple[Path, str, str], dict[str, str] | None] = {}
                ctx_hash = context.sha256 if context is not None else ""
                for entry in entries_to_verify:
                    source = contained_path(roots, entry.filepath)
                    if source is None:
                        continue
                    toolchain, flags = resolve_compile_overrides_cached(
                        cfg, source.parent, entry.toolchain, entry.cflags, entry.module
                    )
                    tu_key = (source, toolchain or "", flags)
                    if tu_key not in inputs_by_tu:
                        inputs_by_tu[tu_key] = comparison_inputs(
                            cfg,
                            source,
                            b"",
                            toolchain=toolchain,
                            cflags=flags,
                            module=entry.module,
                            va=entry.va,
                            context_hash=ctx_hash,
                        )
                    base_inputs = inputs_by_tu[tu_key]
                    if base_inputs is not None:
                        entry.comparison_inputs = {
                            **base_inputs,
                            "module": entry.module,
                            "va": f"0x{entry.va:x}",
                        }
                    else:
                        entry.comparison_inputs = None

            # The batch run is the long silent stretch before the Verifying
            # bar opens below; name the phase so a TTY user is not staring at
            # a frozen prompt while containers compile. Skipped for JSON
            # (like the bar) and single-entry runs (precompile_batch no-ops).
            if json_output or len(entries_to_verify) < 2:
                _batch_objs = precompile_batch(
                    cfg,
                    entries_to_verify,
                    jobs=effective_jobs,
                    cache=compile_cache,
                    context=context,
                    lasting=batch_dirs,
                    image_receipts=batch_images,
                )
            else:
                with console.status("Batch precompiling…"):
                    _batch_objs = precompile_batch(
                        cfg,
                        entries_to_verify,
                        jobs=effective_jobs,
                        cache=compile_cache,
                        context=context,
                        lasting=batch_dirs,
                        image_receipts=batch_images,
                    )
        except Exception as exc:  # batch is an optimization; never fail the run
            # An abort can leave this pass's group workers (and their lasting
            # dirs) running; leave those dirs to the atexit sweep rather than
            # deleting them under a worker that still reads them.
            batch_dirs.clear()
            # Warning, not debug: pre-compile was asked for, and its absence
            # changes wall time (per-function fallback).  A debug-only line
            # leaves a slow run with no trace of why the optimization vanished.
            log.warning("batch pre-compile skipped: %s", exc)

        try:
            with Progress(
                TextColumn("[bold]Verifying"),
                BarColumn(complete_style="none", finished_style="none"),
                MofNCompleteColumn(),
                TextColumn("[dim]{task.description}"),
                console=console,
                # Rich redraws in place; on a pipe or dumb terminal that is a
                # stream of control bytes a screen reader cannot follow.
                disable=json_output or not console.is_terminal or console.is_dumb_terminal,
                # The report below has the total; a full bar would stay above it.
                transient=True,
            ) as progress:
                task = progress.add_task("functions", total=total)
                if cached_count > 0:
                    progress.update(task, advance=cached_count, description="cached")

                with interruptible_pool(effective_jobs) as pool:
                    # Bounded submission (as flag_sweep in matcher/compiler.py):
                    # effective_jobs in flight, refilled on completion, so memory
                    # scales with workers, not thousands of queued Futures.
                    futures: dict[concurrent.futures.Future[Any], SourceBinding] = {}
                    entry_iter = iter(entries_to_verify)
                    for _ in range(effective_jobs):
                        with contextlib.suppress(StopIteration):
                            e = next(entry_iter)
                            futures[pool.submit(_verify, e)] = e
                    # Drain-and-refill: wait with FIRST_COMPLETED so refilled pool slots
                    # are re-evaluated immediately instead of stalling idle workers
                    # behind an as_completed snapshot barrier.
                    while futures:
                        done, _ = concurrent.futures.wait(
                            futures, return_when=concurrent.futures.FIRST_COMPLETED
                        )
                        for future in done:
                            entry = futures.pop(future)
                            is_internal_error = False
                            try:
                                _entry, result = future.result()
                            except Exception as exc:
                                is_internal_error = True
                                internal_errors += 1
                                log.warning(
                                    "Internal error verifying %s",
                                    getattr(entry, "name", "?"),
                                    exc_info=True,
                                )
                                if internal_errors <= 5:
                                    console.print(
                                        f"[yellow]warning:[/yellow] internal error verifying "
                                        f"{untrusted_ident(getattr(entry, 'name', '?'))}: "
                                        f"{error_text(untrusted_ident(exc))}"
                                    )
                                result = _failed_result("INTERNAL_ERROR", f"INTERNAL_ERROR: {exc}")
                            with contextlib.suppress(StopIteration):
                                e = next(entry_iter)
                                futures[pool.submit(_verify, e)] = e

                            name = entry.name
                            progress.update(task, advance=1, description=name)
                            settled += 1
                            reporter.report(cached_count + settled, total)

                            if result.matched:
                                passed += 1
                            else:
                                failed += 1
                                # A tooling crash fails the gate in BOTH modes: plain
                                # verify counts it in the failed total (exit 1 below),
                                # and --compare must not skip it either (fail closed —
                                # a crashed worker on a previously-EXACT function is a
                                # gate failure, not a silent pass).
                                fail_details.append((entry, result.message))

                            # An INTERNAL_ERROR is a tooling failure, not a verification
                            # verdict — never let it overwrite the function's real STATUS
                            # in rebrew-functions.toml (an EXACT/NEAR_MATCHING function would
                            # be permanently demoted to COMPILE_ERROR).  Neither is a
                            # compile that could not run, remote or local (``result.error``).
                            if not is_internal_error and result.error is None:
                                deferred_fixes.append((entry, result.status, result.delta))

                            row = order_result_row(
                                {
                                    "va": f"0x{entry.va:08x}",
                                    "name": name,
                                    "symbol": _entry_symbol(entry),
                                    "module": getattr(entry, "module", ""),
                                    "filepath": getattr(entry, "filepath", ""),
                                    "size": getattr(entry, "size", 0),
                                    "status": result.status,
                                    "message": result.message,
                                    "passed": result.matched,
                                    "match_percent": result.match_percent,
                                    "delta": result.delta,
                                    **_comparison_fields(result, getattr(entry, "size", 0)),
                                    "diff_lines": result.diff_lines,
                                    "similarity": result.similarity,
                                    "reg_delta": result.reg_delta,
                                    "effective_match": result.effective_match,
                                    "context_hash": result.context_hash,
                                    **(
                                        {"relocation_bindings": result.relocation_bindings}
                                        if result.relocation_bindings is not None
                                        else {}
                                    ),
                                }
                            )
                            row["source"] = _project_source(
                                cfg,
                                contained_path(source_roots(cfg), getattr(entry, "filepath", "")),
                            )
                            # What this run's remote compile ran with (flags, the
                            # service's execution provenance), as rebrew test reports
                            # it; null for a local compile.  Never cached.
                            row["compile"] = result.remote_compile
                            if result.instructions is not None:
                                # --instructions' comparison; never cached either.
                                row["instructions"] = result.instructions
                            if graded and result.graded_similarity is not None:
                                # Never cached: the cache writers keep RESULT_FIELDS only.
                                alignment = result.alignment or {}
                                row["graded_similarity"] = result.graded_similarity
                                row["graded"] = result.graded
                                for key in ("target_instructions", "candidate_instructions"):
                                    row[key] = alignment.get(key)
                            if result.error is not None:
                                # The structured backend failure; the cache writers
                                # skip a row that carries one.
                                row["error"] = result.error.to_dict()
                            results.append(row)
            workers_stopped = True
        finally:
            # Drop this pass's batch .obj dirs so long-lived processes don't
            # accumulate one per --no-cache run. Only once the pool drained (else
            # the atexit sweep owns them), and only *batch_dirs*: other passes'
            # interrupted workers may still read theirs.
            if workers_stopped:
                try:
                    from rebrew.compiler.compile import cleanup_batch_obj_dirs

                    cleanup_batch_obj_dirs(only=batch_dirs)
                except Exception as exc:
                    # Warning, not debug: the dirs leak for the process lifetime
                    # when cleanup fails, and a debug-only line leaves a long-run
                    # verify with no trace of why disk filled (same rule as the
                    # batch pre-compile skip above).
                    logging.getLogger(__name__).warning(
                        "verify cleanup of batch obj dirs %s failed: %s", batch_dirs, exc
                    )

    if internal_errors > 0 and not json_output:
        console.print(
            f"[yellow]warning:[/yellow] {counted(internal_errors, 'function')} could not be checked "
            "because of an internal error, and count as failed"
        )

    # The pool drains in completion order, and `done` is a set of futures, so
    # these three lists would otherwise be a function of thread timing.  The
    # STATUS batch creates any missing metadata entry as it walks them, so an
    # unordered walk writes rebrew-functions.toml in a different section order
    # on every run of the same corpus.  Sort on the entry's own identity.
    def _entry_order(item: tuple[Any, ...]) -> tuple[str, int, str]:
        entry = item[0]
        return (
            getattr(entry, "module", "") or "",
            int(getattr(entry, "va", 0) or 0),
            getattr(entry, "name", "") or "",
        )

    fail_details.sort(key=_entry_order)
    deferred_fixes.sort(key=_entry_order)
    # The JSON payload is read in the same order by anyone diffing two runs
    # (or replaying one under an injected clock), so it gets the same sort:
    # in completion order it is a diff of thread timing, not of the corpus.
    results.sort(
        key=lambda row: (
            str(row.get("module", "")),
            int(str(row.get("va", "0")), 16),
            str(row.get("name", "")),
        )
    )

    return passed, failed, fail_details, results, deferred_fixes


def _apply_or_preview_status(
    deferred_fixes: list[tuple[SourceBinding, str, int]], cfg: Any, dry_run: bool
) -> int:
    """Apply STATUS metadata updates, or preview them for ``--dry-run`` / ``--no-promote``.

    Returns how many updates the preview named.
    """
    if not deferred_fixes:
        return 0
    if dry_run:
        previewed = 0
        for entry, status, _delta in deferred_fixes:
            module: str = getattr(entry, "module", "") or ""
            # Mirror apply_status_updates' promotion decision so the preview
            # only claims updates a real run would actually write: parked SKIP
            # never moves and a STUB with no target size stays one.  The path
            # guards are the writer's alone — a preview names what the run
            # decided, not what it will find.
            if not should_promote_status(getattr(entry, "status", ""), status):
                continue
            previewed += 1
            console.print(
                f"Dry run: would set STATUS of 0x{entry.va:08x} ({untrusted_ident(module)}) "
                f"to {untrusted_ident(status)}"
            )
        return previewed
    apply_status_updates(deferred_fixes, cfg)
    return 0


def _status_store_label(cfg: Any) -> str:
    """Name the metadata store, the way the orphaned-branch warning above does."""
    return getattr(cfg, "metadata_dir", "the metadata store")


def _warn_unwritten_statuses(
    updates: list[dict[str, Any]], exc: BaseException, store: str, *, exc_info: bool = False
) -> None:
    """Report a failed batch STATUS write with the count of verdicts it dropped.

    The run still reports its compile-and-compare results, so the loss is only
    visible here.  A bare "could not update" reads as housekeeping; the count
    and the staleness note are what tell the operator that ``rebrew status``
    will show the pre-run STATUS until something writes it back.
    """
    if not updates:
        return
    log.warning(
        "Could not update STATUS metadata: %s. %s were not "
        "written to %s; their stored status is now stale: %s",
        exc,
        counted(len(updates), "verified STATUS update"),
        store,
        "; ".join(
            f"0x{int(u['va']):x} ({u.get('module') or '?'}) -> {u['new_status']}"
            for u in updates[:_ORPHAN_REPORT_LIMIT]
        ),
        exc_info=exc_info,
    )
    if len(updates) > _ORPHAN_REPORT_LIMIT:
        log.warning("... and %d more unwritten STATUS updates", len(updates) - _ORPHAN_REPORT_LIMIT)


def _verification_still_current(cfg: Any, entry: SourceBinding) -> bool:
    from rebrew.verify.hash import comparison_inputs_current

    source = contained_path(source_roots(cfg), entry.filepath)
    if (
        source is not None
        and entry.verify_snapshot is not None
        and entry.verify_snapshot.get("binary_id") == binary_id(cfg)
        and comparison_inputs_current(cfg, source, entry.comparison_inputs)
    ):
        return True
    log.warning(
        "kept stored status for %s 0x%x: verification inputs changed", entry.module, entry.va
    )
    return False


def apply_status_updates(
    deferred_fixes: list[tuple[SourceBinding, str, int]],
    cfg: Any,
) -> None:
    """Apply eligible verification verdicts when promotion is enabled.

    Promotion respects parked and protected statuses. Blockers are cleared
    only on a byte match.
    """
    from functools import partial

    updates: list[dict[str, Any]] = []
    orphaned: list[str] = []
    kept_earned: list[str] = []
    roots = source_roots(cfg)
    path_cache: dict[str, Path | None] = {}
    for entry, status, _delta in deferred_fixes:
        raw_fp = getattr(entry, "filepath", "")
        if raw_fp in path_cache:
            fp = path_cache[raw_fp]
        else:
            cand = contained_path(roots, raw_fp)
            fp = cand if cand is not None and cand.exists() else None
            path_cache[raw_fp] = fp
        if fp is None:
            # Dropping the verdict silently left the stored STATUS stale while
            # the run reported the result as authoritative; name the losers.
            orphaned.append(
                f"0x{entry.va:x} ({getattr(entry, 'module', '') or '?'})"
                f" -> {status}: source {raw_fp!r} not found"
            )
            continue
        module: str = getattr(entry, "module", "") or ""
        if not module:
            orphaned.append(f"0x{entry.va:x} -> {status}: annotation names no module")
            continue
        current_status = getattr(entry, "status", "")
        # Parked SKIP never moves; unchanged status is a no-op.  All decided by
        # should_promote_status.  A tooling failure must not replace an earned
        # byte match; the failure stays in this run's report.
        if current_status != status and not should_promote_status(current_status, status):
            if (
                canonical_status(str(current_status)) in EARNED_STATUSES
                and canonical_status(str(status)) in INFRASTRUCTURE_STATUSES
            ):
                kept_earned.append(
                    f"0x{entry.va:08x} {getattr(entry, 'name', '') or '?'} "
                    f"({canonical_status(str(current_status))} kept, {canonical_status(str(status))} ignored)"
                )
            continue
        updates.append(
            {
                "module": module,
                "va": entry.va,
                "new_status": status,
                "clear_blockers": clears_blocker(status, fp),
                "updated_by": "verify",
                **(
                    {"publish_if": partial(_verification_still_current, cfg, entry)}
                    if getattr(entry, "verify_snapshot", None) is not None
                    else {}
                ),
                **(
                    {
                        "verification": {
                            **(entry.comparison_inputs or {}),
                            "writer": "verify",
                            "status": status,
                        }
                    }
                    if getattr(entry, "comparison_inputs", None)
                    else {}
                ),
            }
        )

    if orphaned:
        log.warning(
            "%d of %d verified STATUS updates were not written to %s; "
            "their stored status is now stale: %s",
            len(orphaned),
            len(deferred_fixes),
            getattr(cfg, "metadata_dir", "the metadata store"),
            "; ".join(orphaned[:_ORPHAN_REPORT_LIMIT]),
        )
        if len(orphaned) > _ORPHAN_REPORT_LIMIT:
            log.warning(
                "... and %d more unwritten STATUS updates",
                len(orphaned) - _ORPHAN_REPORT_LIMIT,
            )
    if kept_earned:
        log.warning(
            "kept earned STATUS for %s; a tooling failure is not a byte verdict: %s",
            counted(len(kept_earned), "function"),
            "; ".join(kept_earned[:_ORPHAN_REPORT_LIMIT]),
        )
        if len(kept_earned) > _ORPHAN_REPORT_LIMIT:
            log.warning(
                "... and %d more kept earned STATUS values", len(kept_earned) - _ORPHAN_REPORT_LIMIT
            )

    try:
        # Batch all STATUS writes into one TOML read-modify-write
        # (per-entry RMW was ~9s at 260 entries, minutes at
        # thousands).
        from rebrew.metadata.functions import update_statuses_batch

        update_statuses_batch(cfg.metadata_dir, updates)
    except OSError as exc:
        # An unwritable store must not discard the verify report. As in the
        # orphaned branch, warn that the store is stale and count dropped
        # verdicts so an incomplete sync cannot look like a clean no-op.
        _warn_unwritten_statuses(updates, exc, _status_store_label(cfg))
    except Exception as exc:
        # Unexpected failures (parse bugs, lock races) must not wipe the
        # report either, but they are not routine I/O — keep the traceback.
        _warn_unwritten_statuses(updates, exc, _status_store_label(cfg), exc_info=True)


def _looks_like_inventory_merge(binary: bytes, start_off: int, ann_size: int, span: int) -> bool:
    """Whether ``[start_off+ann_size, start_off+span)`` opens with a new function.

    An under-count has two causes and they need opposite responses: a TRUNCATED
    annotation is work to reverse, while an INVENTORY MERGE is a discovery defect
    and reversing it is wasted.  The distinguisher is cheap -- a function ends in
    a `ret` and the next one opens with a stack-frame prologue -- so it needs no
    disassembler, only the bytes.

    `cm_ExTransferCurrencyNoKill` was annotated at 144 against a 2,208-byte
    inventory entry, and the bytes at +144 were `c3 90 90` then
    `81 ec 28 02 00 00`: the annotation was right and the inventory was two
    functions.
    """
    # The annotation is rounded up to the next 16-byte function boundary, so the
    # function's own `ret` can sit up to that much BEFORE the annotation's size --
    # cm_ExTransferCurrencyNoKill's ret is at +141 against an annotated 144.  Start
    # the scan below the annotation size or every merge is missed.
    lo, hi = start_off + max(0, ann_size - 16), start_off + span

    def opens_at(j: int) -> bool:
        """Whether *j* opens a function (shared opener shapes, raw window).

        ``is_function_opener`` reads at most six bytes (``FUNCTION_OPENERS`` /
        ``mov eax, imm32; ret``), so pass a bounded window rather than
        ``binary[j:]`` — a full remaining-image copy per probe.
        """
        return is_function_opener(binary[j : j + 6])

    n = len(binary)
    for i in range(lo, min(hi, n) - 8):
        if binary[i] != 0xC3:  # ret
            continue
        for j in range(i + 1, min(i + 13, n - 4)):
            if binary[j] == 0x90:  # skip the alignment nops
                continue
            if opens_at(j):
                return True
            break
    # Case the loop cannot reach: the annotation's own end opens a function.
    # A `switch` jump table follows `ret`: at cm_DispatchProduction `ret` is at
    # +113, the annotation ends at +144 (116 code bytes, 28-byte .text table),
    # 31 bytes before the 16-byte back-scan, and the next function starts at
    # +144 (`8b 44 24 04`). One comparison, no window.
    end = start_off + ann_size
    if end + 4 <= n:
        j = end
        while j < n and binary[j] in (0x90, 0xCC):
            j += 1
        if opens_at(j):
            return True
    return False


#: This many functions failing for one reason are listed under it, not row by row.
_SHARED_REASON = 3
#: How many functions of one shared reason are named.
_NAMED_SHARED = 12
#: Without an object there is no size difference; a stored row of these says 0.
_NOT_COMPARED = ("COMPILE_ERROR", "EXTRACT_ERROR", "NOT_RUN")
#: Compared with the binary, and different from it. Every other status that is no match
#: is an error before the comparison.
_UNMATCHED = ("STUB", "NEAR_MATCHING", "SIZE_MISMATCH")


def _print_results(
    results: list[dict[str, Any]],
    fail_details: list[tuple[SourceBinding, str]],
    diff_result: dict[str, Any] | None,
    diff_warning: str | None,
    diff_mode: bool,
    show_summary: bool,
    total: int,
    passed: int,
    failed: int,
    library_passed: int = 0,
    library_total: int = 0,
    size_divergences: list[dict[str, Any]] | None = None,
    merge_count: int = 0,
    library_providers: list[dict[str, Any]] | None = None,
) -> None:
    """Print diff report, summary table, and failure details.

    ``size_divergences`` is reported here because an annotation SHORTER than
    the binary's function is the one size problem that cannot show up as a
    failure: the compiler emits the annotation's bytes, the comparison sees
    exactly those bytes match, and the verdict is EXACT or RELOC on a prefix.
    The divergence reached only the JSON and `rebrew status`, so a run could
    print "262/262 passed" while a function was thousands of bytes truncated
    -- guild-rebrew had cm_ExTransferCurrencyNoKill annotated at 144 bytes
    against a 2,208-byte binary, and nothing on screen said so.
    """
    if diff_mode and diff_result is not None:
        regressions = diff_result["regressions"]
        improvements = diff_result["improvements"]
        new_items = diff_result["new"]
        removed = diff_result["removed"]

        console.print()
        console.print(
            "[bold]Since the last run:[/bold] "
            f"{counted(len(regressions), 'regression')}, "
            f"{counted(len(improvements), 'improvement')}, "
            f"{len(new_items):,} new, {len(removed):,} removed"
        )
        changes = TerminalTable()
        changes.add_column("Change", no_wrap=True)
        changes.add_column("Function")
        changes.add_column("Before", no_wrap=True)
        changes.add_column("Now", no_wrap=True)
        changes.add_column("Delta", justify="right", no_wrap=True)
        for item in regressions:
            changes.add_row(
                "[bold red]regressed[/bold red]",
                untrusted_ident(item["name"]),
                _status_markup(item["previous_status"]),
                _status_markup(item["current_status"]),
                byte_size(item["delta"]) if item.get("delta") is not None else "-",
            )
        for item in improvements:
            changes.add_row(
                "improved",
                untrusted_ident(item["name"]),
                _status_markup(item["previous_status"]),
                _status_markup(item["current_status"]),
                "-",
            )
        for item in new_items:
            changes.add_row(
                "new", untrusted_ident(item["name"]), "-", _status_markup(item["status"]), "-"
            )
        for item in removed:
            changes.add_row(
                "removed", untrusted_ident(item["name"]), _status_markup(item["status"]), "-", "-"
            )
        if changes.row_count:
            console.print(changes)

        if diff_warning:
            console.print()
            console.print(f"[yellow]warning:[/yellow] {error_text(untrusted_ident(diff_warning))}")

        if regressions:
            console.print()
            console.print(
                f"[bold]Next:[/bold] rebrew diff {untrusted_ident(str(regressions[0].get('va') or '<va>'))}"
                " [dim]shows the bytes of a regressed function[/dim]"
            )

    if show_summary:
        render_verify_summary(results)

    if fail_details:
        _print_failures(fail_details, {int(r["va"], 16): r for r in results})

    errors = sum(not r.get("passed") and r["status"] not in _UNMATCHED for r in results)
    not_compared = min(failed, errors)
    unmatched = failed - not_compared
    result_text = Text()
    # The headline uses the progress bar and JSON report's combined total.
    # Separate game and library results below it to keep reversing progress clear.
    if results and all(r["status"] == "NOT_RUN" for r in results):
        result_text.append(f"\n{counted(total, 'function')} not run", style="bold")
    else:
        result_text.append(f"\n{passed:,} of {counted(total, 'function')} matched", style="bold")
        if unmatched:
            result_text.append(f", {unmatched:,} unmatched")
        if not_compared:
            result_text.append(", ")
            result_text.append(f"{not_compared:,} not compared", style="red")
        if library_total:
            result_text.append(
                f"\n  Functions: {passed - library_passed:,} of {total - library_total:,} matched"
                f"\n  Compiled libraries: {library_passed:,} of {library_total:,} matched"
            )
    console.print(result_text)
    if library_providers:
        prebuilt = sum(row["provider"] == "prebuilt" for row in library_providers)
        unresolved = sum(row["provider"] == "unresolved" for row in library_providers)
        console.print(
            f"[dim]Library providers: {prebuilt} prebuilt (not compiled), "
            f"{unresolved} unresolved[/dim]"
        )
    under = [
        d
        for d in (size_divergences or [])
        if d.get("annotation_size")
        and d.get("binary_size")
        and d["annotation_size"] < d["binary_size"]
    ]
    if under:
        short = sum(d["binary_size"] - d["annotation_size"] for d in under)
        worst = max(under, key=lambda d: d["binary_size"] - d["annotation_size"])
        console.print()
        console.print(
            f"[yellow]warning:[/yellow] {counted(len(under), 'function')} "
            f"{agree(len(under), 'is', 'are')} annotated shorter than in the binary, "
            f"so {byte_size(short)} were not compared."
        )
        console.print(
            f"[dim]Largest: {untrusted_ident(worst.get('name') or '')} at "
            f"{untrusted_ident(str(worst.get('va')))}, "
            f"{worst['annotation_size']:,} of {byte_size(worst['binary_size'])} annotated. "
            "EXACT and RELOC here cover the annotated bytes only. "
            "rebrew verify --json lists every case under size_divergences.[/dim]"
        )
        if merge_count:
            console.print(
                f"[dim]In {merge_count:,} of them a new function starts before the listed size: "
                "the function list merged several functions. Fix the list, not the source.[/dim]"
            )
        else:
            console.print(
                "[dim]Either the annotation is cut short or the function list merged several "
                "functions. Look at the disassembly before you write more source.[/dim]"
            )
    if any(r["status"] == "MISSING_SIZE" for r in results):
        n = sum(1 for r in results if r["status"] == "MISSING_SIZE")
        console.print(
            f"[bold]hint:[/bold] {counted(n, 'function')} {agree(n, 'has', 'have')} no SIZE. "
            "Fill it from the function list with rebrew verify --fix-sizes."
        )


def _status_markup(status: object) -> str:
    """A status word in its shared color."""
    color = STATUS_COLORS.get(str(status), "red")
    return f"[{color}]{untrusted_ident(str(status))}[/{color}]"


def _percent(value: object) -> str:
    """A stored ratio floored at one place, or ``-`` when none was measured."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return "-"
    if isinstance(value, float) and not math.isfinite(value):
        return "-"
    return f"{floor_pct(value, 100):.1f}%"


def _reason(status: str, message: str) -> str:
    """The cause without the status word beside it; compiler output as its first error."""
    text = message.strip().removeprefix(f"{status}:").strip()
    if status == "NOT_RUN":
        text = not_run_cause(text)
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) < 2:
        return text
    errors = [line for line in lines if re.search(r"\berror\b", line, re.IGNORECASE)]
    if not errors:
        return lines[0]
    more = f" ({counted(len(errors) - 1, 'more error')})" if len(errors) > 1 else ""
    return errors[0] + more


def _print_failures(
    fail_details: list[tuple[SourceBinding, str]], rows: dict[int, dict[str, Any]]
) -> None:
    """One row per function without a match, furthest from a match first.

    A function that no comparison reached stands under its own heading. A reason
    several functions share is printed once, above their names: a missing toolchain
    stops every function with the same text.
    """
    ordered = sorted(
        fail_details, key=lambda item: (_row_match_pct(rows.get(item[0].va)), item[0].va)
    )
    groups: dict[tuple[str, str], list[SourceBinding]] = {}
    reasons: list[tuple[SourceBinding, str, str]] = []
    for entry, msg in ordered:
        row = rows.get(entry.va)
        status = str(row["status"]) if row else "FAIL"
        reason = _reason(status, msg)
        groups.setdefault((status, reason), []).append(entry)
        reasons.append((entry, status, reason))

    tables = 0
    for title, compared in (("Not matched", True), ("Not compared", False)):
        part = [item for item in reasons if (item[1] in _UNMATCHED) is compared]
        shared = {
            key: entries
            for key, entries in groups.items()
            if (key[0] in _UNMATCHED) is compared and len(entries) >= _SHARED_REASON
        }
        table = _failure_table(title, [r for r in part if (r[1], r[2]) not in shared], rows)
        if table.row_count:
            tables += 1
            console.print()
            console.print(table)
        elif shared:
            console.print()
            console.print(f"[bold]{title}[/bold]")
        for index, ((status, msg), entries) in enumerate(shared.items()):
            if index or table.row_count:
                console.print()
            console.print(f"{_status_markup(status)} in {counted(len(entries), 'function')}")
            console.print(untrusted_ident(msg))
            names = ", ".join(
                f"{untrusted_ident(e.name)} 0x{e.va:08x}" for e in entries[:_NAMED_SHARED]
            )
            if len(entries) > _NAMED_SHARED:
                names += f", and {len(entries) - _NAMED_SHARED:,} more (verify --json names all)"
            console.print(f"[dim]{names}[/dim]")
    if tables:
        console.print("\n[dim]rebrew diff VA shows the bytes or the whole compiler output.[/dim]")


def _failure_table(
    title: str, reasons: list[tuple[SourceBinding, str, str]], rows: dict[int, dict[str, Any]]
) -> TerminalTable:
    """The functions of one heading, each with its own reason."""
    table = TerminalTable(title=title)
    table.add_column("VA", no_wrap=True)
    table.add_column("Symbol")
    table.add_column("Status", no_wrap=True)
    table.add_column("Match", justify="right", no_wrap=True)
    table.add_column("Similarity", justify="right", no_wrap=True)
    table.add_column("Reason")
    table.add_column("Source", style="dim")
    for entry, status, msg in reasons:
        row = rows.get(entry.va) or {}
        compared = status in ("STUB", "NEAR_MATCHING")
        path, line = getattr(entry, "filepath", ""), getattr(entry, "line", 0)
        table.add_row(
            f"0x{entry.va:08x}",
            untrusted_ident(entry.name),
            _status_markup(status),
            _percent(_row_match_pct(row)) if compared else "-",
            _percent(row.get("similarity")),
            untrusted_ident(msg),
            untrusted_ident(f"{path}:{line}" if path and line else path),
        )
    return table


def _row_match_pct(row: dict[str, Any] | None) -> float:
    """Match percent of a report row, 0.0 when absent.

    A cache-served row carries no percent when no real measurement ever
    recorded one (``VerifyCacheEntry.match_percent`` is ``float | None``).
    Out-of-range and huge-int values clamp into ``[0.0, 100.0]`` so a
    hand-edited report with ``match_percent: 250`` neither sorts past every
    real score nor prints ``250.0% match``.
    """
    if row is None:
        return 0.0
    pct = row.get("match_percent")
    if isinstance(pct, bool) or not isinstance(pct, (int, float)):
        return 0.0
    if isinstance(pct, float) and not math.isfinite(pct):
        return 0.0
    try:
        if pct <= 0:
            return 0.0
        if pct >= 100:
            return 100.0
    except OverflowError:
        return 100.0 if isinstance(pct, int) and pct > 0 else 0.0
    try:
        return float(pct)
    except OverflowError:
        return 100.0 if isinstance(pct, int) and pct > 0 else 0.0


def render_verify_summary(results: list[dict[str, Any]]) -> None:
    """Print the verification summary tables.

    The breakdown lists every status in the run, so its counts add up to the
    row count. The four byte-comparison statuses stay visible at zero. Match is
    that function's own ratio, and only for STUB and NEAR_MATCHING.
    """
    console.print()
    table = TerminalTable(title="Verification summary")
    table.add_column("VA", no_wrap=True)
    table.add_column("Symbol")
    table.add_column("Size", justify="right", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Match", justify="right", no_wrap=True)
    table.add_column("Delta", justify="right", no_wrap=True)
    table.add_column("Similarity", justify="right", no_wrap=True)
    for r in results:
        # ``delta`` is ``int | None`` on a cache-served row and the key is
        # always present, so ``.get(..., 0)`` never substitutes.
        delta = r.get("delta")
        measured = (
            isinstance(delta, (int, float))
            and not isinstance(delta, bool)
            and r["status"] not in _NOT_COMPARED
        )
        if isinstance(delta, float) and not math.isfinite(delta):
            measured = False
        table.add_row(
            r["va"],
            untrusted_ident(r["name"]),
            byte_size(r["size"]),
            _status_markup(r["status"]),
            _percent(_row_match_pct(r)) if r["status"] in ("STUB", "NEAR_MATCHING") else "-",
            byte_size(delta) if measured else "-",
            _percent(r.get("similarity")),
        )
    console.print(table)

    counts: dict[str, int] = {}
    for row in results:
        status = str(row["status"])
        counts[status] = counts.get(status, 0) + 1
    breakdown = TerminalTable(title="Status breakdown")
    breakdown.add_column("Status", no_wrap=True)
    breakdown.add_column("Functions", justify="right", no_wrap=True)
    for status in ordered_statuses({*DISPLAY_STATUSES, *counts}):
        if status == "PROVEN" and not counts.get(status):
            continue
        breakdown.add_row(_status_markup(status), f"{counts.get(status, 0):,}")
    console.print()
    console.print(breakdown)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
