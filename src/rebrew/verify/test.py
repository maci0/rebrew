"""Compile-and-compare for reversed functions (single and batch modes).

By default, the command records STATUS and SIZE when promotion is allowed.
It can also save explicit --cflags and --toolchain overrides for later runs,
subject to CMake per-file pins. Pass --no-promote to try candidate settings
without writing metadata.

A repeated single-file run reuses that target's name-to-VA map from
`.rebrew/name_to_va_cache.json` when the sources, metadata, and target binary
are unchanged. One changed source reuses the other files' parsed facts.
`rebrew test --all` rechecks every selected file without saved verdicts;
compiler objects may still come from the compile cache.

Usage:
    rebrew test <source.c> [--symbol NAME] [--va 0xHEX --size N] [--cflags ...]
    rebrew test <source.c> --no-promote   # skip STATUS update
    rebrew test --all                     # batch: verify's engine, no saved verdicts
    rebrew test --all --module GAME       # batch mode, filter by module
    rebrew test --all --dir src/game_dll/ # batch mode, restrict to subdir
"""

from __future__ import annotations

import threading
lazy import copy
lazy import hashlib
lazy import json
lazy import logging
lazy from collections.abc import Callable
lazy from dataclasses import replace
lazy from pathlib import Path
lazy from typing import Any, TypeGuard

import typer
lazy import capstone
lazy import msgspec

from rebrew.cli import (
    CFLAGS_HELP,
    DIR_HELP,
    EXIT_ERROR,
    EXIT_MISMATCH,
    GRADED_HELP,
    JOBS_HELP,
    MODULE_HELP,
    SIZE_HELP,
    SOURCE_HELP,
    TOOLCHAIN_REJECTED_KIND,
    TTY_REQUIRED_KIND,
    WATCH_FILE_HELP,
    AllTargetsOption,
    SourceTargetsOption,
    TargetOption,
    all_items_option,
    all_targets_run,
    console,
    ensure_watch_terminal,
    error_exit,
    error_text,
    in_json_target_sweep,
    json_print,
    option_default,
    parse_va,
    require_config,
    require_source_arg,
    source_targets_run,
)
from rebrew.errors import RebrewError  # base class: definition-time use
lazy from rebrew.compare.coff_reloc import (
    CatalogScanError,
    binding_summary,
    build_iat_region,
    build_name_to_va,
    known_bindings_match,
    object_relocation_digest,
    refresh_binding_evidence,
    relocation_binding_evidence,
    relocation_referents,
    smart_reloc_compare,
)
lazy from rebrew.compiler.compile import (
    UNCLASSIFIED_DIFF,
    CompareResult,
    classify_compare_result,
    clears_blocker,
    comparison_counts,
    compile_and_compare,
    compile_to_obj,
    is_matched,
    matched_byte_count,
    service_unavailable,
)
lazy from rebrew.compiler.context import CompileContext
lazy from rebrew.compiler.overrides import batch_override_scope
lazy from rebrew.compiler.result import not_run_cause
lazy from rebrew.compiler.toolchain import (
    batch_image_admission,
    include_cache_scope,
    warm_session_scope,
)
lazy from rebrew.config import ProjectConfig, target_module
lazy from rebrew.formats.binary_loader import PADDING_BYTES, extract_raw_bytes
lazy from rebrew.matcher.parsers import parse_obj_symbol_and_relocs
lazy from rebrew.metadata.bindings import (
    SourceBinding,
    min_valid_va_for,
    read_source_bindings,
)
lazy from rebrew.metadata.functions import (
    is_status_parked,
    set_fields_batch,
    should_promote_status,
    update_field,
    update_source_status,
    update_statuses_batch,
)
lazy from rebrew.present import BAR_WIDTH, bar_plain
lazy from rebrew.status_style import STATUS_COLORS, ordered_statuses
lazy from rebrew.utils import (
    TerminalTable,
    agree,
    byte_size,
    bytes_differ,
    counted,
    floor_pct,
    is_json_int,
    resolved_path,
    truncate_text,
    untrusted_ident,
)
lazy from rebrew.verify.hash import comparison_inputs, comparison_inputs_current

log = logging.getLogger(__name__)

# In multi-function output, show NEAR_MATCHING in bold yellow at this ratio.
# Exact fraction, cross-multiplied below: ``match_count / total`` in float
# rounds a just-below-97% share (97*10**15-1 / 10**17) up onto 0.97.
_NEAR_MATCHING_BOLD_NUM = 97
_NEAR_MATCHING_BOLD_DEN = 100

# Single-file `rebrew test` is one process per invocation. The name map and
# each file's parse facts are remembered here and under the project `.rebrew`
# directory. An unchanged tree returns the stored map. One changed source
# reuses the other files' facts. `build_name_to_va` itself stays uncached: a
# failed scan must not become a stored empty map, and a read-only caller must
# not grow a file in the project.
_NAME_MAP_CACHE_VERSION = 4
_NAME_MAP_CACHE_MAX = 4
_NAME_MAP_CACHE_FILENAME = "name_to_va_cache.json"
_name_map_cache: dict[str, dict[str, int]] = {}
_name_map_cache_lock = threading.Lock()


def _cmake_pin_for(source: str | Path, cfg: ProjectConfig) -> tuple[str | None, str]:
    """The CMake per-file toolchain + flags pin for *source*, if any.

    ``test``/``verify`` normally resolve toolchain/flags from metadata →
    libraries → project defaults, never reading the generated CMake build
    tree.  But the shipped link compiles a CMake-pinned file with
    ``/REBREW_TOOLCHAIN:...`` + ``COMPILE_FLAGS``, so a per-function number
    describing the default compile does not describe the shipped bytes.
    Returns ``(toolchain, flags)`` from the selected target's build tree, both
    empty/None when the file is not pinned or there is no configured build tree.
    """
    try:
        from rebrew.buildsys.check import target_file_pin
    except ImportError:
        return None, ""
    return target_file_pin(Path(source), cfg)


def _pin_overrides_metadata(pin_flags: str, metadata_flags: str) -> bool:
    """True when the build compiles the file with flags the metadata did not produce.

    ``rebrew build cmake-flags`` writes the metadata's per-file flags into the CMake
    build, so a pin equal to the metadata-resolved flags is the metadata's own
    value and a new ``--cflags`` reaches the build on the next configure.
    Defines are compared out: ``cmake-flags`` drops them from the flags it
    writes, so a metadata ``/D`` never appears in the pin.
    """

    def flags(s: str) -> set[str]:
        return {t for t in s.split() if not t.startswith(("/D", "-D"))}

    return bool(pin_flags) and flags(pin_flags) != flags(metadata_flags)


def _expand_reloc_offsets(relocs: list[int], limit: int) -> set[int]:
    """Expand 4-byte relocation start offsets into a set of individual byte offsets."""
    return {r + j for r in relocs for j in range(4) if r + j < limit}


def _patch_verify_cache(
    cfg: ProjectConfig,
    va: int,
    new_status: str,
    match_count: int,
    total: int,
    *,
    delta: int | None = None,
    match_percent: float | None = None,
    context_hash: str | None = None,
    measured_inputs: dict[str, str] | None = None,
    size: int | None = None,
    pending: list[dict[str, object]] | None = None,
) -> None:
    """Update the verify cache entry for *va* so status/todo stay in sync.

    When ``rebrew test`` promotes a function's metadata status, the
    verify cache (read by ``rebrew status`` and ``rebrew todo``) may
    still hold a stale result from a previous ``rebrew verify`` run.
    This helper patches the relevant entry in-place so that all tools
    agree on the current status immediately after a test.

    *delta* overrides the recomputed ``total - match_count`` when the
    caller has a real byte delta (the batch path gets one from verify;
    recomputing from match_percent would store a percent-scale number).

    *match_percent* is the CompareResult percent (target-length denominator);
    when omitted the cache recomputes from ``match_count / total``, which
    drifts on SIZE_MISMATCH / truncated compares.

    *context_hash* is the digest the verdict was earned under (None = bare
    source) and is part of the cache row's identity, so the patched entry
    records it rather than inheriting the previous run's.

    *measured_inputs* identifies the source, headers and compiler inputs the
    comparison measured. If they no longer match, the shared writer drops the
    stale cache row instead of attaching this verdict to newer bytes.

    *pending* collects the patch instead of writing it.  One write costs a
    full read, TOML decode, identity check, re-serialize and locked rewrite
    of a document that grows with the function count, so a per-function loop
    hands each patch to this list and applies the whole batch once via
    :func:`rebrew.verify.cache.patch_verify_cache_entries`.

    Thin local wrapper over the single shared implementation
    :func:`rebrew.verify.cache.patch_verify_cache_entries` (identity check +
    cross-process lock included).
    """
    from rebrew.verify.cache import patch_verify_cache_entries

    patch: dict[str, object] = {
        "va": va,
        "status": new_status,
        "match_count": match_count,
        "total": total,
        "delta": delta,
        "context_hash": context_hash,
        "inputs": measured_inputs,
    }
    if size is not None:
        patch["size"] = size
    if match_percent is not None:
        patch["match_percent"] = match_percent
    if pending is not None:
        pending.append(patch)
        return
    patch_verify_cache_entries(cfg, [patch])


_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  rebrew test src/game/my_func.c\n\n"
    "  rebrew test src/game/my_func.c --no-promote --json\n\n"
    "  rebrew test --all --dry-run\n\n"
    "  rebrew test --all --dir src/game/\n\n"
    "Resolves identity, SIZE, and CFLAGS from the C definition and dedicated metadata/configuration. By default, records the byte verdict in STATUS. On EXACT/RELOC, clears BLOCKER when the source is readable and has no inline assembly. --no-promote measures without metadata writes; files outside the project are not promoted.\n\n"
    "  rebrew test --all  # Recheck all, ignoring saved verdicts\n\n"
    "Exit codes: 0 byte match; 1 byte mismatch; 2 usage, config or build error; 130 interrupted; 141 output pipe closed."
)

app = typer.Typer(
    help="Compile a function, compare its bytes with the binary and record the verdict.",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)


def _watch_loop(source_path: Path, retest: Callable[[], None]) -> None:
    """Poll source_path and re-run ``retest()`` on every file change.

    Thin wrapper over the shared :func:`rebrew.utils.watch_files` (which
    handles missing files, swallows ``typer.Exit`` from failed runs, and
    stops on Ctrl+C).
    """
    from rebrew.utils import watch_files

    watch_files([source_path], retest)


def _select_annotation_for_va(
    lint_annos: list[SourceBinding], va: str, json_output: bool
) -> SourceBinding | None:
    """The annotation whose VA matches *va*, or None if none does.

    Shared selection for the single-function path: an explicit ``--va`` on a
    multi-function file must target the function AT that VA, not the file's
    first annotation (which silently tested the wrong function before this
    helper — e.g. ``rebrew test multi.c --va 0x2000`` tested the first
    function's symbol at 0x2000).  Mirrors diff, prove, and diagnose near.
    """
    want_va = parse_va(va, json_mode=json_output)
    return next((a for a in lint_annos if a.va == want_va), None)


@app.callback(invoke_without_command=True)
def main(
    source: str | None = typer.Argument(None, help=SOURCE_HELP + " (omit with --all)"),
    va: str | None = typer.Option(
        None, "--va", help="Target VA in hex (default: from metadata). Excludes --all."
    ),
    symbol: str | None = typer.Option(
        None,
        "--symbol",
        help="Compiled symbol name (default: from metadata or source definition). Excludes --all.",
    ),
    target_bin: str | None = typer.Option(
        None,
        "--target-bin",
        help="Raw function byte slice to compare against. Excludes --all.",
        metavar="<path>",
    ),
    size: int | None = typer.Option(None, "--size", help=f"{SIZE_HELP}. Excludes --all."),
    cflags: str | None = typer.Option(None, "--cflags", help=f"{CFLAGS_HELP}. Excludes --all."),
    toolchain: str | None = typer.Option(
        None,
        "--toolchain",
        help="Compiler profile (e.g. msvc-5.0); overrides the project default. Excludes --all.",
    ),
    compile_timeout: int | None = typer.Option(
        None,
        "--compile-timeout",
        min=1,
        metavar="SECONDS",
        help="Override the compile subprocess timeout in seconds for this invocation",
        rich_help_panel="Compilation",
    ),
    all_sources: bool = all_items_option("reversed .c file"),
    batch_dir: str | None = typer.Option(
        None,
        "--dir",
        help=f"{DIR_HELP}. Requires --all",
        metavar="<path>",
    ),
    origin: str | None = typer.Option(None, "--module", help=f"{MODULE_HELP}. Requires --all"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    jobs: int | None = typer.Option(None, "--jobs", "-j", help=f"{JOBS_HELP}. Requires --all"),
    no_promote: bool = typer.Option(
        False,
        "--no-promote",
        help=(
            "Measure without metadata writes. Use when trying candidate settings. "
            "By default, eligible verdicts are recorded and CMake per-file pins "
            "can prevent saving overrides."
        ),
    ),
    force_status: bool = typer.Option(
        False,
        "--force-status",
        help=(
            "Write the STATUS even where the promotion policy refuses it, for "
            "example to unpark a SKIP function (single-function only)"
        ),
    ),
    fix_sizes: bool = typer.Option(
        False,
        "--fix-sizes",
        help=(
            "Repair SIZE when the shared bytes match and tail or extent checks confirm "
            "the compiled size. Records the new size and reclassifies as EXACT or RELOC."
        ),
    ),
    linked: bool = typer.Option(
        False,
        "--linked",
        help=(
            "Compare linker-resolved bytes in a padded shell; requires a VA; excludes --all, --context, and --fix-sizes"
        ),
    ),
    watch: bool = typer.Option(
        False,
        "--watch",
        help=WATCH_FILE_HELP,
    ),
    context: Path | None = typer.Option(
        None,
        "--context",
        help=(
            "C declarations to compile with the source (e.g. 'rebrew export context' output); "
            "the result records the context hash it was earned under"
        ),
    ),
    instructions: bool = typer.Option(
        False,
        "--instructions",
        help=(
            "With --json, add the instruction-level comparison of a rebuild that is not "
            "EXACT: both listings, their alignment rows and operand spans (single function only)"
        ),
    ),
    graded: bool = typer.Option(
        False,
        "--graded",
        help=GRADED_HELP,
    ),
    object_evidence: bool = typer.Option(
        False, "--object-evidence", help="Include compiled function and relocation digests in JSON"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
    all_targets: bool = AllTargetsOption,
    source_targets: bool = SourceTargetsOption,
) -> None:
    """Compile and compare one source file or run a batch of function comparisons.

    ``--all`` selects eligible bindings from the target's configured source
    extensions and source roots, including shared sources. ``--dir`` and
    ``--module`` narrow the batch. Saved verdicts are bypassed. Batch
    ``--dry-run`` lists candidates without compiling. A single-file dry run
    compares the selected code without writing metadata.

    Without ``--all``, provide one source file. Explicit ``--symbol``, ``--va``
    and ``--size`` take precedence over metadata and optional ADDRESS anchors.
    Without those selectors, a multi-function file is compiled once per
    distinct toolchain and flags pair. ``--target-bin`` supplies a raw target
    byte slice. Object comparison uses relocation records where supported.
    Typical outcomes include EXACT, RELOC, NEAR_MATCHING, SIZE_MISMATCH and STUB.

    ``--no-promote`` suppresses STATUS, CFLAGS, TOOLCHAIN and SIZE writes.
    ``--force-status`` is single-function only and bypasses the promotion policy.
    ``--fix-sizes`` requires agreement on the shared bytes and additional size
    evidence. ``--linked`` needs a single function with a VA and excludes
    ``--all``, ``--context`` and ``--fix-sizes``. ``--watch`` is single-file only.

    ``--instructions`` requires ``--json`` and one function. ``--object-evidence``
    requires ``--json`` and a source file. ``--all-targets`` excludes ``--va``,
    ``--target-bin`` and ``--watch``. ``--source-targets`` repeats the run for
    each binding target and excludes ``--all``, ``--dir``, ``--module``,
    ``--va``, ``--symbol``, ``--size``, ``--target-bin``, ``--watch``,
    ``--linked``, ``--target`` and ``--all-targets``.
    """
    if option_default(watch, False) and option_default(json_output, False):
        error_exit("--watch is terminal-only; omit --json", json_mode=True, kind=TTY_REQUIRED_KIND)
    if option_default(watch, False):
        # Refuse before config/source validation (as verify/match do), so a
        # scripted `test --watch` with no source hears "needs a terminal",
        # not a misleading missing-file/config error from a path that
        # would never be reached interactively either.
        ensure_watch_terminal(json_mode=option_default(json_output, False))
    instructions = option_default(instructions, False)
    if instructions and not option_default(json_output, False):
        error_exit("--instructions requires --json", json_mode=False, code=EXIT_ERROR, kind="usage")
    graded = option_default(graded, False)
    if graded and not option_default(json_output, False):
        error_exit("--graded requires --json", json_mode=False, code=EXIT_ERROR, kind="usage")
    object_evidence = option_default(object_evidence, False)
    if object_evidence and (
        not option_default(json_output, False) or option_default(all_sources, False)
    ):
        error_exit(
            "--object-evidence requires --json and a source file",
            json_mode=json_output,
            kind="usage",
        )
    all_targets = option_default(all_targets, False)
    source_targets = option_default(source_targets, False)
    compile_timeout = option_default(compile_timeout, None)
    if all_targets:
        # --va/--target-bin pin ONE target's address space and --watch blocks
        # the sweep; none survive a multi-target run.
        for clash, why in (
            (watch, "--watch"),
            (va, "--va"),
            (target_bin, "--target-bin"),
        ):
            if clash:
                error_exit(
                    f"--all-targets and {why} are mutually exclusive "
                    "(each target resolves its own)",
                    json_mode=json_output,
                    kind="usage",
                )
    if source_targets:
        for scope_clash, flag in (
            (all_sources, "--all"),
            (batch_dir, "--dir"),
            (origin, "--module"),
            (va, "--va"),
            (symbol, "--symbol"),
            (size, "--size"),
            (target_bin, "--target-bin"),
            (watch, "--watch"),
            (linked, "--linked"),
        ):
            value = option_default(scope_clash, None)
            if value or (flag == "--size" and value is not None):
                error_exit(
                    f"--source-targets and {flag} are mutually exclusive",
                    json_mode=json_output,
                    kind="usage",
                )

    if option_default(all_sources, False):
        if instructions:
            error_exit(
                "--instructions is single-function only",
                json_mode=True,
                code=EXIT_ERROR,
                kind="usage",
            )
        for value, flag in (
            (cflags, "--cflags"),
            (toolchain, "--toolchain"),
            (size, "--size"),
            (va, "--va"),
            (symbol, "--symbol"),
            (target_bin, "--target-bin"),
        ):
            if option_default(value, None) is not None:
                error_exit(
                    f"{flag} cannot be combined with --all",
                    json_mode=option_default(json_output, False),
                    code=EXIT_ERROR,
                    kind="usage",
                )
    else:
        for unused, flag in (
            (batch_dir, "--dir"),
            (origin, "--module"),
            (jobs, "--jobs"),
            (graded or None, "--graded"),
        ):
            if option_default(unused, None) is not None:
                error_exit(
                    f"{flag} requires --all",
                    json_mode=option_default(json_output, False),
                    code=EXIT_ERROR,
                    kind="usage",
                )

    if source_targets and source is not None:
        source = str(Path(source).resolve())

    def run_one(n: str) -> None:
        main(
            source=source,
            va=None,
            symbol=symbol,
            target_bin=None,
            size=size,
            cflags=cflags,
            toolchain=toolchain,
            compile_timeout=compile_timeout,
            all_sources=all_sources,
            batch_dir=batch_dir,
            origin=origin,
            dry_run=dry_run,
            jobs=jobs,
            no_promote=no_promote,
            force_status=force_status,
            fix_sizes=fix_sizes,
            linked=linked,
            watch=False,
            context=context,
            instructions=instructions,
            graded=graded,
            object_evidence=object_evidence,
            json_output=json_output,
            target=n,
            all_targets=False,
            source_targets=False,
        )

    if source_targets or all_targets:
        with (
            batch_override_scope(),
            batch_image_admission(),
            warm_session_scope(workers=1),
            include_cache_scope(),
        ):
            if source_targets_run(
                source,
                enabled=source_targets,
                target=target,
                all_targets=all_targets,
                json_mode=json_output,
                run_one=run_one,
                root=None,
            ):
                return
            if all_targets_run(
                target=target,
                all_targets=all_targets,
                json_mode=json_output,
                run_one=run_one,
                root=None,
            ):
                return
    else:
        if source_targets_run(
            source,
            enabled=source_targets,
            target=target,
            all_targets=all_targets,
            json_mode=json_output,
            run_one=run_one,
            root=None,
        ):
            return
        if all_targets_run(
            target=target,
            all_targets=all_targets,
            json_mode=json_output,
            run_one=run_one,
            root=None,
        ):
            return
    cfg = require_config(target=target, json_mode=json_output)
    if compile_timeout is not None:
        cfg = copy.copy(cfg)
        cfg.compile_timeout = compile_timeout

    # The optional compile context: a file of types/prototypes compiled with
    # the source (typically `rebrew export context --output ctx.c`).  It is a compile
    # input (merged into the compile unit and hashed into the result), so a
    # missing file fails loud instead of silently compiling without it.
    from rebrew.compiler.context import load_compile_context

    try:
        compile_context = load_compile_context(context)
    except (OSError, UnicodeDecodeError) as exc:
        error_exit(f"--context {context}: {exc}", json_mode=json_output)

    # Accept a hex VA or symbol name in addition to a .c path, like
    # `rebrew diff`/`rebrew prove`.  An unresolvable argument exits here with
    # one wording instead of the downstream "Could not derive symbol".
    if source is not None:
        if va is None and source.lower().startswith("0x"):
            try:
                int(source, 16)
            except ValueError:
                pass
            else:
                va = source
        source = str(require_source_arg(cfg, source, json_mode=json_output))

    if watch and all_sources:
        error_exit(
            "--watch cannot be combined with --all",
            json_mode=json_output,
            code=EXIT_ERROR,
            kind="usage",
        )

    if linked and all_sources:
        error_exit(
            "--linked is single-function only",
            json_mode=json_output,
            code=EXIT_ERROR,
            kind="usage",
        )
    if linked and context is not None:
        # The linked path compiles inside a padded shell and never merges a
        # context: accepting the flag would silently drop it.
        error_exit(
            "--linked and --context are mutually exclusive; the linked compare "
            "compiles a padded shell and takes no context",
            json_mode=json_output,
            code=EXIT_ERROR,
            kind="usage",
        )
    if linked and fix_sizes:
        error_exit(
            "--linked and --fix-sizes are mutually exclusive; the linked compare "
            "has no relocation masking to reclassify",
            json_mode=json_output,
            code=EXIT_ERROR,
            kind="usage",
        )

    if source is not None:
        # Safety: disable promotion for files outside the project source tree.
        no_promote, _status_skip_reason = _status_skip_for_source(cfg, source, no_promote)
    else:
        _status_skip_reason = ""

    if all_sources:
        if force_status:
            error_exit(
                "--force-status is single-function only: use "
                "'rebrew test <file> --va <VA> --force-status'",
                json_mode=json_output,
                code=EXIT_ERROR,
                kind="usage",
            )
        if fix_sizes:
            error_exit(
                "--fix-sizes is file-scoped: batch size repair is 'rebrew verify --fix-sizes'",
                json_mode=json_output,
                code=EXIT_ERROR,
                kind="usage",
            )
        # The batch path is verify's shared pipeline (scan → scope →
        # compile → STATUS sync), emitted in test's shape:
        # rechecks every entry without saved verdicts, filterable by
        # --dir/--module, measurable via --no-promote.
        emit_test_batch(
            cfg,
            batch_dir=batch_dir,
            origin_filter=origin,
            dry_run=dry_run,
            no_promote=no_promote,
            json_output=json_output,
            jobs=jobs,
            context=compile_context,
            graded=graded,
        )
        return

    if source is None:
        # Usage error — exit 2, not "needs code work" (1).
        error_exit(
            "Provide a source file, or use --all to batch test all files.",
            json_mode=json_output,
            code=EXIT_ERROR,
            kind="usage",
        )

    if watch:
        ensure_watch_terminal(json_mode=option_default(json_output, False))

        def _retest() -> None:
            # Re-run the full single-file test path; --watch must not nest. Forward every CLI
            # param: direct main() re-entry receives a truthy OptionInfo for each omission
            # (docs/contributing/DEVELOPMENT.md).
            main(
                source=source,
                va=va,
                symbol=symbol,
                target_bin=target_bin,
                size=size,
                cflags=cflags,
                toolchain=toolchain,
                compile_timeout=compile_timeout,
                all_sources=False,
                batch_dir=None,
                origin=None,
                dry_run=dry_run,
                jobs=None,
                no_promote=no_promote,
                force_status=force_status,
                fix_sizes=fix_sizes,
                linked=linked,
                watch=False,
                context=context,
                instructions=instructions,
                json_output=json_output,
                target=target,
            )

        _watch_loop(Path(source).resolve(), _retest)
        return

    lint_annos, name_to_va = _lint_preamble(cfg, source, size=size, json_output=json_output)

    # Multi-function support: if no explicit symbol/va/size, test all annotations
    if symbol is None and va is None and size is None:
        annotations = lint_annos
        if len(annotations) > 1:
            if target_bin:
                error_exit(
                    "--target-bin needs a single function; use --va or --symbol to select one",
                    json_mode=json_output,
                    code=EXIT_ERROR,
                )
            if linked:
                error_exit(
                    "--linked needs a single annotated function; use --va to select one",
                    json_mode=json_output,
                    code=EXIT_ERROR,
                )
            if force_status:
                error_exit(
                    "--force-status is single-function only: use "
                    "'rebrew test <file> --va <VA> --force-status'",
                    json_mode=json_output,
                    code=EXIT_ERROR,
                )
            if instructions:
                error_exit(
                    "--instructions needs a single annotated function; use --va to select one",
                    json_mode=json_output,
                    code=EXIT_ERROR,
                )
            _test_multi(
                cfg,
                source,
                annotations,
                cflags,
                name_to_va=name_to_va,
                no_promote=no_promote,
                dry_run=dry_run,
                json_output=json_output,
                object_evidence=object_evidence,
                fix_sizes=fix_sizes,
                toolchain=toolchain,
                context=compile_context,
            )
            return

    result = _run_test_impl(
        cfg,
        source,
        va=va,
        symbol=symbol,
        target_bin=target_bin,
        size=size,
        cflags=cflags,
        toolchain=toolchain,
        force_status=force_status,
        fix_sizes=fix_sizes,
        linked=linked,
        compile_context=compile_context,
        dry_run=dry_run,
        no_promote=no_promote,
        json_output=json_output,
        instructions=instructions,
        object_evidence=object_evidence,
        status_skip_reason=_status_skip_reason,
        lint_annos=lint_annos,
        name_to_va=name_to_va,
    )
    if json_output:
        json_print(result)

    # Documented exit-code contract (epilog): 0 = EXACT/RELOC match,
    # 1 = needs work (NEAR_MATCHING/STUB/SIZE_MISMATCH), 2 = tooling error
    # (COMPILE_ERROR raises inside the run, except in a JSON target sweep; an
    # EXTRACT_ERROR exits 2 as well so single-file, multi-function, and batch
    # modes agree).
    if result["status"] in ("COMPILE_ERROR", "EXTRACT_ERROR", "NOT_RUN"):
        raise typer.Exit(code=EXIT_ERROR)
    if not is_matched(result["status"]):
        raise typer.Exit(code=EXIT_MISMATCH)


def build_result_dict_from_compare(
    source: str,
    symbol: str,
    va_str: str,
    size_val: int,
    cmp: CompareResult,
    target_bytes: bytes,
    *,
    include_mismatches: bool = True,
    include_object_evidence: bool = False,
) -> dict[str, Any]:
    """Build JSON from a :class:`CompareResult` (canonical status source).

    Pass ``include_mismatches=False`` when the caller will not serialize the
    result: the per-byte mismatch list is a dict plus two f-strings for every
    differing byte, which the plain terminal path discards.
    """
    relocs = cmp.reloc_offsets or []
    obj_bytes = cmp.obj_bytes or b""
    obj_len, total, match_count = comparison_counts(cmp, len(target_bytes))
    result = _result_dict_body(
        source,
        symbol,
        va_str,
        size_val,
        cmp.status,
        cmp.matched,
        match_count,
        total,
        relocs,
        obj_bytes,
        target_bytes,
        cmp.inv_reloc_offsets,
        obj_size=obj_len,
        context_hash=cmp.context_hash,
        include_mismatches=include_mismatches,
        remote_compile=cmp.remote_compile,
    )
    if cmp.alignment is not None:
        # Flatten counts/hunks, then restore the percent-scale similarity
        # ``CompareResult.similarity`` / verify rows / metadata use. Alignment's
        # own ``similarity`` is unit-interval; leaving it would make test JSON
        # report 0.857 where verify reports 85.7 and ``floor_pct(sim, 100)``
        # would print "0.8%" for an 85.7% match.
        result.update(cmp.alignment)
    if cmp.similarity is not None:
        result["similarity"] = cmp.similarity
    if cmp.graded_similarity is not None:
        result["graded_similarity"] = cmp.graded_similarity
        result["graded"] = cmp.graded
    if cmp.cfg_similarity is not None:
        result["cfg_similarity"] = cmp.cfg_similarity
    if cmp.relocation_bindings is not None:
        result["relocation_bindings"] = cmp.relocation_bindings
    if include_object_evidence and cmp.obj_bytes is not None:
        full = cmp.full_obj_bytes if cmp.full_obj_bytes is not None else cmp.obj_bytes
        result["object_evidence"] = {
            "sha256": hashlib.sha256(full).hexdigest(),
            "relocation_sha256": cmp.object_relocation_sha256,
            "relocation_offsets": sorted(relocs),
            "invalid_relocation_offsets": sorted(cmp.inv_reloc_offsets or []),
            "relocation_symbols": sorted(cmp.reloc_symbols.items()),
            "self_relocations": sorted(cmp.self_relocations.items()),
        }
    return result


def _result_dict_body(
    source: str,
    symbol: str,
    va_str: str,
    size_val: int,
    status: str,
    matched: bool,
    match_count: int,
    total: int,
    relocs: list[int],
    obj_bytes: bytes,
    target_bytes: bytes,
    invalid_relocs: list[int],
    obj_size: int | None = None,
    context_hash: str | None = None,
    include_mismatches: bool = True,
    remote_compile: dict[str, Any] | None = None,
) -> dict[str, Any]:
    mismatches: list[dict[str, str | int]] = []
    if include_mismatches and not matched and obj_bytes:
        min_len = min(len(obj_bytes), len(target_bytes))
        reloc_set = _expand_reloc_offsets(relocs or [], min_len)
        inv_reloc_set = _expand_reloc_offsets(invalid_relocs or [], min_len)
        mismatches.extend(
            {
                "offset": i,
                "target": f"0x{target_bytes[i]:02x}",
                "got": f"0x{obj_bytes[i]:02x}",
            }
            for i in range(min_len)
            if i not in reloc_set and (i in inv_reloc_set or obj_bytes[i] != target_bytes[i])
        )

    return {
        "source": source,
        "symbol": symbol,
        "va": va_str,
        "size": size_val,
        "status": status,
        "match_count": match_count,
        "total": total,
        "reloc_count": len(relocs),
        "obj_size": len(obj_bytes) if obj_size is None else obj_size,
        # SHA-256 of the compile context this verdict was earned under, or
        # null when the function was compiled without one.
        "context_hash": context_hash,
        "mismatches": mismatches,
        # The flags, execution provenance and include bundle of the remote
        # compile that made obj_bytes (CompareResult.remote_compile); null when
        # a local compile made them.
        "compile": remote_compile,
    }


def _fix_size_evidence_ok(
    cfg: ProjectConfig,
    ann_va: int,
    obj_bytes: bytes,
    target_bytes: bytes,
    reloc_offsets: list[int],
    *,
    relocation_bindings: list[dict[str, Any]] | None = None,
) -> bool:
    """True when fixing the SIZE annotation to ``len(obj_bytes)`` is safe.

    The "all shared bytes match" gate only covers the shared prefix — the
    region beyond it is unverified.  Two directions hide different hazards:

    - compiled LONGER than the annotated slice: re-extract the binary at the
      compiled size and require the newly visible bytes to match (reloc-
      masked).  A false fix here writes a size that hides unreproduced code
      (the annotated slice cut the function short but the tail differs).
    - compiled SHORTER than the annotated slice: the bytes beyond the
      compiled function must be padding (0xCC/0x90), and the compiled bytes
      must decode to exactly their length.  The object parsers trim trailing
      0xCC/0x90, which can cut the last instruction (``eb 90`` becomes
      ``eb``); the binary's "padding" is then that instruction's operand.
      If the extra bytes are real code, the annotation may cover a function
      my C only partially reproduces — shrinking the size would produce a
      false EXACT on later runs.

    Fallback for the SHORTER direction: when the padding check refuses (e.g.
    a discovery boundary merged the NEXT function into the annotation),
    consult the disassembly extent — the authoritative function end.  If it
    equals the compiled size, the compiled function IS the whole function, so
    fixing to the compiled size is safe.  The walk is conservative: a
    premature stop (loop ``jmp`` read as a tail call) yields a smaller extent
    and refuses.  The LONGER direction has no fallback: a differing tail is
    unreproduced code whatever the extent says.
    """
    if getattr(cfg, "check_known_bindings", False):
        reference = extract_raw_bytes(cfg.target_binary, ann_va, len(obj_bytes))
        if relocation_bindings is None or not known_bindings_match(
            relocation_bindings,
            reference,
            iat_region=build_iat_region(cfg),
        ):
            return False
    if len(obj_bytes) > len(target_bytes):
        ext = extract_raw_bytes(cfg.target_binary, ann_va, len(obj_bytes))
        if len(ext) != len(obj_bytes):
            # Extraction hit the section end — cannot verify the tail.
            return False
        n = len(obj_bytes)
        masked = _expand_reloc_offsets(reloc_offsets, n)
        return all(i in masked or obj_bytes[i] == ext[i] for i in range(n))
    if len(target_bytes) > len(obj_bytes):
        extra = target_bytes[len(obj_bytes) :]
        if not extra.strip(bytes(PADDING_BYTES)) and _ends_on_instruction(cfg, obj_bytes):
            return True
        # The annotation covers real code beyond the compiled function.  If
        # the disassembly extent matches the compiled size, the annotation
        # merged the next function (or trailing data) — safe to fix.
        extent = _disasm_extent(cfg, ann_va)
        return extent is not None and extent == len(obj_bytes)
    return True


def _ends_on_instruction(cfg: ProjectConfig, code: bytes) -> bool:
    """True when a linear decode of *code* from offset 0 stops exactly at its end."""
    try:
        md = capstone.Cs(
            getattr(cfg, "capstone_arch", capstone.CS_ARCH_X86),
            getattr(cfg, "capstone_mode", capstone.CS_MODE_32),
        )
    except NotImplementedError, capstone.CsError:
        return False
    decoded: int = sum(size for _addr, size, _mnemonic, _ops in md.disasm_lite(code, 0))
    return decoded == len(code)


def _disasm_extent(cfg: ProjectConfig, va: int) -> int | None:
    """Disassembly-derived function extent at *va* (best-effort)."""
    from rebrew.formats.binary_loader import function_extent_from_disasm

    try:
        return function_extent_from_disasm(cfg.target_binary, va, arch=getattr(cfg, "arch", None))
    except Exception as exc:
        logging.getLogger(__name__).debug("extent failed for 0x%x: %s", va, exc)
        return None


def _hex_rows(target: bytes, built: bytes) -> str:
    """The bytes of both sides; a terminal gets long ones wrapped under their column."""
    sizes = [byte_size(len(target)), byte_size(len(built))]
    align = max(map(len, sizes)) if console.is_terminal else 0
    rows = []
    for label, size, data in zip(("Target", "Built "), sizes, (target, built), strict=True):
        lead = f"{label}  {size:>{align}}  "
        text = data.hex()
        room = max(console.width - len(lead), 16) // 2 * 2 if console.is_terminal else len(text)
        lines = [text[at : at + room] for at in range(0, len(text), room or 1)]
        rows.append(lead + f"\n{' ' * len(lead)}".join(lines))
    return "\n".join(rows)


def _unshared_row(target: bytes, built: bytes) -> str:
    """The offsets and first bytes that only the longer of the two functions has."""
    start, longer = sorted((target, built), key=len)
    at, extra = len(start), longer[len(start) :]
    if not extra:
        return ""
    span = f"{at:#06x}" if len(extra) == 1 else f"{at:#06x} to {len(longer) - 1:#06x}"
    shown = extra[:16].hex() + ("…" if len(extra) > 16 else "")
    return f"  {span}  {'built' if longer is built else 'target'} only  {shown}"


def _print_compare_result(cmp: CompareResult, target_bytes: bytes) -> None:
    """Human-readable single-function compare output."""
    relocs = cmp.reloc_offsets or []
    inv_relocs = cmp.inv_reloc_offsets
    obj_bytes = cmp.obj_bytes or b""
    obj_len, total, match_count = comparison_counts(cmp, len(target_bytes))

    if cmp.matched:
        if cmp.status == "EXACT" and relocs:
            detail = (
                f" in the raw link, {counted(len(relocs), 'relocation')} resolved; "
                "the object alone is RELOC"
            )
        elif relocs:
            detail = f", {counted(len(relocs), 'relocation')}"
        else:
            detail = ""
        word = "RELOC" if relocs and cmp.status != "EXACT" else "EXACT"
        console.print(
            f"[{STATUS_COLORS[word]}]{word}[/{STATUS_COLORS[word]}]: {total:,} of {total:,} bytes{detail}"
        )
        return

    color = STATUS_COLORS.get(cmp.status, "red")
    shared = min(len(obj_bytes), len(target_bytes))
    counts = f"{match_count:,} of {total:,} bytes"
    if cmp.status == "SIZE_MISMATCH" and shared:
        counts = f"{match_count:,} of {counted(shared, 'shared byte')} {agree(shared, 'matches', 'match')}"
        if longer := obj_len - len(target_bytes):
            counts += f". Built {byte_size(abs(longer))} {'longer' if longer > 0 else 'shorter'}."
    console.print(f"[{color}]{untrusted_ident(cmp.status)}[/{color}]: {counts}")
    if not obj_bytes:
        if cmp.message:
            console.print(untrusted_ident(cmp.message))
        return
    # ``obj_bytes`` is cut to the shared length when the sizes differ.
    built = cmp.full_obj_bytes or obj_bytes
    console.print("\n" + _hex_rows(target_bytes, built))
    if shared:
        reloc_set = _expand_reloc_offsets(relocs, shared)
        inv_reloc_set = _expand_reloc_offsets(inv_relocs, shared)
        diff: list[str] = []
        n = shared
        # Both lanes use the same filter: byte mismatch or invalid-reloc site,
        # excluding ordinary reloc spans. The NumPy path used to skip the
        # inv_reloc leg (and the whole vector walk whenever that set was
        # non-empty); keep the predicates identical so a lane edit cannot
        # drop sites the scalar listing still shows.
        np = None
        if n >= 4096:
            from rebrew.utils import numpy_module

            np = numpy_module()
        if np is not None:
            ta = np.frombuffer(target_bytes, dtype=np.uint8, count=n)
            oa = np.frombuffer(obj_bytes, dtype=np.uint8, count=n)
            mask = ta != oa
            if inv_reloc_set or reloc_set:
                mask = mask.copy()
                for i in inv_reloc_set:
                    if 0 <= i < n:
                        mask[i] = True
                for i in reloc_set:
                    if 0 <= i < n:
                        mask[i] = False
            for idx in np.flatnonzero(mask):
                i = int(idx)
                diff.append(f"  {i:#06x}  {target_bytes[i]:02x} → {obj_bytes[i]:02x}")
                if len(diff) == 20:
                    break
        else:
            for i in range(n):
                if (target_bytes[i] != obj_bytes[i] or i in inv_reloc_set) and i not in reloc_set:
                    diff.append(f"  {i:#06x}  {target_bytes[i]:02x} → {obj_bytes[i]:02x}")
                    if len(diff) == 20:
                        break
        if diff:
            limited = ", the first 20" if len(diff) == 20 else ""
            console.print(f"\nOffset, target and built byte, without relocations{limited}:")
            for d in diff:
                console.print(d)
        if tail := _unshared_row(target_bytes, built):
            console.print(tail if diff else f"\n{tail}")
    # The count decides, not the percent: one byte of 10M still rounds to 100%.
    if cmp.status == "SIZE_MISMATCH" and shared and match_count == shared:
        console.print("\n[bold]hint:[/bold] --fix-sizes writes the compiled size.")
    elif cmp.status == "NEAR_MATCHING":
        console.print("\n[bold]hint:[/bold] 'rebrew match flags FILE' tries other compiler flags.")


def _status_skip_for_source(cfg: ProjectConfig, source: str, no_promote: bool) -> tuple[bool, str]:
    """Return ``(no_promote, reason)`` for a source path.

    Sources outside the metadata tree are promoted only when an explicit
    compiled-library identity binds them inside the project. Unbound external
    files remain measure-only, and the reason is reported in JSON.
    """
    source_path = Path(source).resolve()
    if not source_path.is_relative_to(cfg.metadata_dir.resolve()):
        bound_library = source_path.is_relative_to(cfg.root.resolve()) and any(
            entry.kind == "LIBRARY" and not entry.is_data
            for entry in read_source_bindings(
                source_path,
                target_name=target_module(cfg),
                metadata_dir=cfg.metadata_dir,
                project_root=cfg.root,
            )
        )
        if not bound_library:
            return True, "file outside project"
    return no_promote, ""


def _feed(hasher: Any, text: str) -> None:
    hasher.update(text.encode("utf-8", "surrogateescape"))
    hasher.update(b"\n")


def _name_map_identity(cfg: ProjectConfig) -> str:
    """Hash of name-map inputs other than per-file source and header stats."""
    from rebrew.config import METADATA_FILENAME
    from rebrew.metadata.data import DATA_METADATA_FILENAME
    from rebrew.metadata.storage import metadata_store
    from rebrew.source.discovery import source_exts
    from rebrew.utils import binary_fingerprint, preset_module_key

    exports = getattr(cfg, "dll_exports", None) or {}
    export_pairs = tuple(
        sorted(
            (va, name)
            for va, name in exports.items()
            # Reject bool: True is an int subclass and would hash as VA 1.
            if isinstance(name, str) and name and isinstance(va, int) and not isinstance(va, bool)
        )
    )
    raw_modules = getattr(cfg, "target_modules", None) or ()
    modules = tuple(sorted(str(module) for module in raw_modules))
    binary = getattr(cfg, "target_binary", None)
    metadata_dir = Path(cfg.metadata_dir)
    hasher = hashlib.sha256()
    _feed(hasher, f"v {_NAME_MAP_CACHE_VERSION}")
    _feed(hasher, f"module {preset_module_key(target_module(cfg))}")
    _feed(hasher, f"modules {modules!r}")
    _feed(hasher, f"exports {export_pairs!r}")
    _feed(hasher, f"exts {tuple(source_exts(cfg))!r}")
    _feed(hasher, f"root {cfg.root}")
    _feed(hasher, f"reversed {cfg.reversed_dir}")
    _feed(hasher, f"metadata {metadata_dir}")
    _feed(hasher, f"shared {getattr(cfg, 'shared_dir', '') or ''}")
    _feed(hasher, f"binary {binary_fingerprint(binary) if binary else ''}")
    _feed(hasher, f"functions {metadata_store(metadata_dir / METADATA_FILENAME).fingerprint()!r}")
    _feed(hasher, f"data {metadata_store(metadata_dir / DATA_METADATA_FILENAME).fingerprint()!r}")
    return hasher.hexdigest()


def _source_token_map(cfg: ProjectConfig) -> dict[str, list[int] | None]:
    """Resolved source and header path to ``[mtime_ns, size, ino, ctime_ns]``.

    ``None`` means the path could not be stat'ed. That path stays in the
    cache key and its parse facts are not reused. Change time catches an
    in-place rewrite that restores the old mtime, which the other three
    fields cannot see.
    """
    from rebrew.source.discovery import iter_sources_and_headers

    tokens: dict[str, list[int] | None] = {}
    for path in iter_sources_and_headers(Path(cfg.reversed_dir), cfg):
        try:
            key = str(resolved_path(path))
        except OSError:
            key = str(path)
        try:
            st = path.stat()
        except OSError:
            tokens[key] = None
        else:
            tokens[key] = [st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns]
    return tokens


def _name_map_key(identity: str, tokens: dict[str, list[int] | None]) -> str:
    hasher = hashlib.sha256()
    _feed(hasher, identity)
    for path in sorted(tokens):
        _feed(hasher, f"{path} {tokens[path]!r}")
    return hasher.hexdigest()


def _remember_name_map(key: str, mapping: dict[str, int]) -> dict[str, int]:
    stored = dict(mapping)
    with _name_map_cache_lock:
        _name_map_cache.pop(key, None)
        _name_map_cache[key] = stored
        while len(_name_map_cache) > _NAME_MAP_CACHE_MAX:
            _name_map_cache.pop(next(iter(_name_map_cache)))
    return dict(stored)


def _cached_name_map(key: str) -> dict[str, int] | None:
    with _name_map_cache_lock:
        cached = _name_map_cache.get(key)
        if cached is None:
            return None
        _name_map_cache[key] = _name_map_cache.pop(key)
        return dict(cached)


_NAME_MAP_SIDECAR_FILENAME = "name_to_va_cache.map.msgpack"


class _NameMapHead(msgspec.Struct):
    version: int = -1
    key: str = ""
    map: dict[str, int] | None = None


_NAME_MAP_HEAD_DECODER = msgspec.json.Decoder(_NameMapHead)
_NAME_MAP_SIDECAR_DECODER = msgspec.msgpack.Decoder(_NameMapHead)


def _read_name_map_sidecar(path: Path, key: str) -> dict[str, int] | None:
    """Return validated ``map`` from compact msgpack sidecar on exact key match."""
    try:
        head = _NAME_MAP_SIDECAR_DECODER.decode(path.read_bytes())
    except OSError, ValueError, TypeError, msgspec.DecodeError:
        return None
    if head.version != _NAME_MAP_CACHE_VERSION or head.key != key or head.map is None:
        return None
    return _valid_name_map(head.map)


def _write_name_map_sidecar(path: Path, key: str, mapping: dict[str, int]) -> None:
    """Best-effort atomic write of the compact ``{version, key, map}`` msgpack sidecar."""
    from rebrew.utils import atomic_write_bytes

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_bytes(
            path,
            msgspec.msgpack.encode(
                {"version": _NAME_MAP_CACHE_VERSION, "key": key, "map": mapping}
            ),
            durable=False,
        )
    except (OSError, TypeError, ValueError) as exc:
        logging.getLogger(__name__).debug("name-map sidecar write failed for %s: %s", path, exc)


def _read_name_map_head(path: Path, key: str) -> dict[str, int] | None:
    """Decode only ``version/key/map`` from the JSON cache, skipping ``files`` in C."""
    try:
        head = _NAME_MAP_HEAD_DECODER.decode(path.read_bytes())
    except OSError, ValueError, TypeError, msgspec.DecodeError:
        return None
    if head.version != _NAME_MAP_CACHE_VERSION or head.key != key or head.map is None:
        return None
    return _valid_name_map(head.map)


def _read_name_map_payload(path: Path) -> dict[str, Any] | None:
    """Current-version cache document, or ``None`` when the file is missing or older."""
    try:
        raw = msgspec.json.decode(path.read_bytes())
    except OSError, ValueError:
        return None
    if not isinstance(raw, dict) or raw.get("version") != _NAME_MAP_CACHE_VERSION:
        return None
    return raw


def _valid_name_map(mapping: object) -> dict[str, int] | None:
    """Copy *mapping* when every VA is an integer. A bool VA is a cache miss."""
    if type(mapping) is not dict:
        return None
    for name, va in mapping.items():
        if type(name) is not str or type(va) is not int:
            return None
    return dict(mapping)


def _scan_fact_ok(facts: object) -> TypeGuard[dict[str, Any]]:
    """True when *facts* is a per-file scan record safe to apply."""
    if not isinstance(facts, dict) or not isinstance(facts.get("apply"), bool):
        return False
    if not facts["apply"]:
        fname = facts.get("fname", None)
        header = facts.get("header", None)
        if "fname" in facts and not isinstance(fname, str):
            return False
        return "header" not in facts or isinstance(header, bool)
    if not isinstance(facts.get("fname"), str) or not isinstance(facts.get("header"), bool):
        return False
    bindings = facts.get("bindings")
    externs = facts.get("externs")
    if not isinstance(bindings, list) or not isinstance(externs, list):
        return False
    for row in bindings:
        if (
            not isinstance(row, dict)
            or not is_json_int(row.get("va"))
            or not is_json_int(row.get("line"))
        ):
            return False
    return all(isinstance(row, dict) for row in externs)


def _annotation_facts_ok(rows: object) -> TypeGuard[list[dict[str, Any]]]:
    """True when *rows* can be restored without reading the source again."""
    if not isinstance(rows, list):
        return False
    for row in rows:
        if not isinstance(row, dict) or not is_json_int(row.get("va")):
            return False
        line = row.get("line", 0)
        if line is None:
            line = 0
        if not is_json_int(line):
            return False
    return True


def _reusable_name_map_facts(
    payload: dict[str, Any] | None,
    identity: str,
    tokens: dict[str, list[int] | None],
) -> tuple[dict[str, dict[str, Any]], dict[str, list[dict[str, Any]]]] | None:
    """Facts whose stored stat still matches, or ``None`` when replay is unsafe.

    An identity change (module, exports, metadata, binary) and an empty fact
    table both refuse the partial path. A changed or new path is simply
    absent, so the next scan reads that file.
    """
    if payload is None or payload.get("identity") != identity:
        return None
    files = payload.get("files")
    if not isinstance(files, dict) or not files:
        return None
    scan_facts: dict[str, dict[str, Any]] = {}
    annotation_facts: dict[str, list[dict[str, Any]]] = {}
    for path, token in tokens.items():
        if token is None:
            continue
        record = files.get(path)
        if not isinstance(record, dict) or record.get("st") != token:
            continue
        scan = record.get("scan")
        if _scan_fact_ok(scan):
            scan_facts[path] = scan
        if "annotations" in record and _annotation_facts_ok(record.get("annotations")):
            annotation_facts[path] = record["annotations"]
    return scan_facts, annotation_facts


def _name_map_file_records(
    tokens: dict[str, list[int] | None],
    scan_out: dict[str, dict[str, Any]],
    annotation_out: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    """Per-file facts this scan actually produced. Unreadable paths are omitted."""
    files: dict[str, Any] = {}
    for path, token in tokens.items():
        if token is None:
            continue
        scan = scan_out.get(path)
        if not _scan_fact_ok(scan):
            continue
        record: dict[str, Any] = {"st": token, "scan": scan}
        if path in annotation_out and _annotation_facts_ok(annotation_out[path]):
            record["annotations"] = annotation_out[path]
        files[path] = record
    return files


def _store_disk_name_map(
    path: Path,
    key: str,
    identity: str,
    mapping: dict[str, int],
    files: dict[str, Any],
) -> None:
    from rebrew.utils import atomic_write_text

    payload = {
        "version": _NAME_MAP_CACHE_VERSION,
        "key": key,
        "identity": identity,
        "map": mapping,
        "files": files,
    }
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            path,
            msgspec.json.encode(payload, order="sorted").decode("utf-8"),
            encoding="utf-8",
        )
    except (OSError, UnicodeError) as exc:
        # A cache that silently fails to persist is rebuilt on every run;
        # log it so an unwritable cache dir is visible instead of a
        # mysterious always-cold test run.
        logging.getLogger(__name__).debug("test name-map cache write failed for %s: %s", path, exc)
        return
    _write_name_map_sidecar(path.parent / _NAME_MAP_SIDECAR_FILENAME, key, mapping)


def _scan_test_name_map(
    cfg: ProjectConfig,
    *,
    scan_facts: dict[str, dict[str, Any]] | None = None,
    annotation_facts: dict[str, list[dict[str, Any]]] | None = None,
) -> tuple[dict[str, int], dict[str, dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    scan_out: dict[str, dict[str, Any]] = {}
    annotation_out: dict[str, list[dict[str, Any]]] = {}
    mapping = build_name_to_va(
        cfg,
        scan_facts=scan_facts,
        scan_facts_out=scan_out,
        annotation_facts=annotation_facts,
        annotation_facts_out=annotation_out,
    )
    return mapping, scan_out, annotation_out


def _load_test_name_map(cfg: ProjectConfig) -> dict[str, int]:
    """Return the active target's name-to-VA map for a single-file test.

    An exact match returns the stored map and does not scan. The same
    identity with a changed source reuses the other files' parse facts and
    reads the file that changed. A metadata, binary, module, or export
    change scans every file. ``CatalogScanError`` is not stored. A key that
    cannot be built scans again and does not write a cache. Callers that
    must not write into the project keep calling ``build_name_to_va``
    directly.
    """
    try:
        identity = _name_map_identity(cfg)
        tokens = _source_token_map(cfg)
        key = _name_map_key(identity, tokens)
    except OSError, ValueError, KeyError, AttributeError, TypeError:
        return build_name_to_va(cfg)
    cached = _cached_name_map(key)
    if cached is not None:
        return cached
    cache_dir = Path(cfg.root) / ".rebrew"
    sidecar = cache_dir / _NAME_MAP_SIDECAR_FILENAME
    loaded = _read_name_map_sidecar(sidecar, key)
    if loaded is not None:
        return _remember_name_map(key, loaded)
    path = cache_dir / _NAME_MAP_CACHE_FILENAME
    loaded = _read_name_map_head(path, key)
    if loaded is not None:
        _write_name_map_sidecar(sidecar, key, loaded)
        return _remember_name_map(key, loaded)
    payload = _read_name_map_payload(path)
    if payload is not None and payload.get("key") == key:
        loaded = _valid_name_map(payload.get("map"))
        if loaded is not None:
            _write_name_map_sidecar(sidecar, key, loaded)
            return _remember_name_map(key, loaded)
    reused = _reusable_name_map_facts(payload, identity, tokens)
    if reused is None:
        mapping, scan_out, annotation_out = _scan_test_name_map(cfg)
    else:
        scan_facts, annotation_facts = reused
        try:
            mapping, scan_out, annotation_out = _scan_test_name_map(
                cfg,
                scan_facts=scan_facts,
                annotation_facts=annotation_facts,
            )
        except CatalogScanError, OSError, ValueError, KeyError, AttributeError, TypeError:
            mapping, scan_out, annotation_out = _scan_test_name_map(cfg)
    _store_disk_name_map(
        path,
        key,
        identity,
        mapping,
        _name_map_file_records(tokens, scan_out, annotation_out),
    )
    return _remember_name_map(key, mapping)


def _lint_preamble(
    cfg: ProjectConfig,
    source: str,
    *,
    size: int | None,
    json_output: bool,
) -> tuple[list[SourceBinding], dict[str, int]]:
    """Build the name→VA map and lint the source's annotations once.

    Shared by the callback's multi-function dispatch and by the
    single-function path (:func:`run_test` and the callback), so the lint
    warnings print exactly once per invocation.

    An explicit ``size`` is authoritative for validation, so a fresh function
    tested with ``--va/--size`` does not report "Invalid SIZE: 0". Retain the
    stored sizes for persistence decisions. ``--va`` SELECTS an annotation
    in multi-function files, so it is not applied here.

    The map is reused across single-file invocations while its inputs match.
    One changed source is read again; the other files' facts stay.
    A failed scan still exits: the relocations are not checked against an
    empty map (fail closed, never mask the relocations against an empty
    map), and the failure is not cached.
    """
    try:
        name_to_va = _load_test_name_map(cfg)
    except CatalogScanError as exc:
        error_exit(str(exc), json_mode=json_output, code=EXIT_ERROR)

    lint_annos = read_source_bindings(
        Path(source),
        target_name=target_module(cfg),
        metadata_dir=cfg.metadata_dir,
        project_root=cfg.root,
    )
    lint_annos = [anno for anno in lint_annos if not anno.is_data]
    for anno in lint_annos:
        evaluated = replace(anno, size=size) if size is not None else anno
        eval_errs, eval_warns = evaluated.validate(min_va=min_valid_va_for(cfg))
        if not json_output:
            for e in eval_errs:
                console.print(f"[red bold]error:[/red bold] {error_text(untrusted_ident(e))}")
            for w in eval_warns:
                console.print(f"[yellow]warning:[/yellow] {error_text(untrusted_ident(w))}")
    return lint_annos, name_to_va


def _inventory_size(cfg: ProjectConfig, va_str: str, json_output: bool) -> int | None:
    """The function inventory's SIZE for *va_str*, or None when absent or unreadable."""
    try:
        from rebrew.catalog import cached_function_by_va, cached_function_list
        from rebrew.utils import try_parse_int

        va_int = parse_va(va_str, json_mode=json_output)
        entry = cached_function_by_va(cfg).get(va_int)
        if entry is None:
            return None
        # try_parse_int, not int(): int(12.9) would compare against a
        # truncated extent, int(inf) raises OverflowError.
        size = try_parse_int(entry["size"]) or 0
        if size > 0:
            return size
        # The index keeps the first row, which can have an unknown extent.
        for candidate in cached_function_list(cfg):
            if candidate["va"] == va_int and (size := try_parse_int(candidate["size"]) or 0) > 0:
                return size
    except (ValueError, OSError, KeyError, TypeError) as exc:
        # The size is the only thing that turns a missing-size error into a
        # comparison or a named fix; losing it leaves a bare "no size".
        logging.getLogger(__name__).debug("inventory size lookup for VA %s failed: %s", va_str, exc)
    return None


def _run_test_impl(
    cfg: ProjectConfig,
    source: str,
    *,
    va: str | None = None,
    symbol: str | None = None,
    target_bin: str | None = None,
    size: int | None = None,
    cflags: str | None = None,
    toolchain: str | None = None,
    force_status: bool = False,
    fix_sizes: bool = False,
    linked: bool = False,
    compile_context: CompileContext | None = None,
    dry_run: bool = False,
    no_promote: bool = False,
    json_output: bool = False,
    instructions: bool = False,
    object_evidence: bool = False,
    status_skip_reason: str = "",
    lint_annos: list[SourceBinding],
    name_to_va: dict[str, int],
) -> dict[str, Any]:
    """Compile one function and return the ``rebrew test --json`` result object.

    The single-function core: resolve the symbol / VA / SIZE (CLI overrides
    first, then the source binding and metadata), compile and compare, render
    the human result when *json_output* is false, and auto-promote STATUS and
    SIZE unless *no_promote*.  The object is returned for a match and for a
    mismatch alike; a compile failure raises through ``error_exit``.

    *lint_annos* and *name_to_va* come from :func:`_lint_preamble`, so the
    source is parsed and the project's VA map scanned once per invocation.
    """
    # Select metadata by VA independently of an explicit symbol override.
    sel_ann: SourceBinding | None = None
    if va is not None:
        # An explicit --va picks its own function (as in diff, prove, diagnose
        # near): symbol and fallback size come from the matching annotation.
        # With no match, --va overrides a stale/absent VA and the first
        # annotation's symbol/size apply (diagnose-near va_from_flag).
        sel_ann = _select_annotation_for_va(lint_annos, va, json_output)
        if sel_ann is None:
            sel_ann = lint_annos[0] if lint_annos else None
    elif symbol and len(lint_annos) > 1:
        sel_ann = next((a for a in lint_annos if a.symbol == symbol), None)
        if sel_ann is None:
            error_exit(
                f"No annotation for symbol {symbol!r}; use --va to select its address",
                json_mode=json_output,
            )
    else:
        sel_ann = lint_annos[0] if lint_annos else None
    symbol_mismatch = False
    if sel_ann is not None and (sel_ann.explicit_symbol or (sel_ann.name and sel_ann.prototype)):
        from rebrew.metadata.bindings import derive_c_symbol

        derived_symbol = sel_ann.explicit_symbol or derive_c_symbol(sel_ann.name, sel_ann.prototype)
        if symbol and derived_symbol and symbol != derived_symbol:
            symbol_mismatch = True
            no_promote = True
            status_skip_reason = "explicit symbol differs from selected function"
        elif derived_symbol:
            symbol = derived_symbol
    if not symbol and sel_ann and sel_ann.symbol:
        symbol = sel_ann.symbol
    if size is None and sel_ann and sel_ann.size:
        size = sel_ann.size
    if not symbol:
        error_exit(
            "Could not derive symbol from C function definition or CLI args", json_mode=json_output
        )

    va_str = va
    if not va_str:
        va_str = f"0x{sel_ann.va:x}" if sel_ann is not None else None

    size_val = size
    from rebrew.compiler.overrides import resolve_cflags, resolve_compile_overrides

    _mod = (sel_ann or lint_annos[0]).module if lint_annos else ""
    # Shared fallback chain (per-function metadata → per-library
    # rebrew-libraries.toml → preset → compiler.cflags); an explicit
    # --toolchain / --cflags wins over the metadata value.  Prefer the
    # selected annotation's fields, already scoped to the active target.
    if sel_ann is not None:
        _ann_toolchain: str | None = sel_ann.toolchain or None
        _ann_cflags: str | None = sel_ann.cflags or None
    else:
        _ann_toolchain = None
        _ann_cflags = None
    toolchain_name, cflags_str = resolve_compile_overrides(
        cfg,
        Path(source).resolve().parent,
        toolchain or _ann_toolchain,
        cflags or _ann_cflags,
        _mod,
    )
    # Honour the CMake per-file pin when it exists and no metadata/library
    # override already named a toolchain: the real link compiles this file with
    # the pin, so a number describing the default compile does not describe the
    # shipped bytes.  (Flags follow too when the metadata was silent.)
    cm_pin_tc, cm_pin_flags = _cmake_pin_for(source, cfg)
    if cm_pin_flags and not (cflags or _ann_cflags):
        cflags_str = cm_pin_flags
    if cm_pin_tc and not toolchain_name:
        toolchain_name = cm_pin_tc

    if size_val is None and no_promote and not target_bin and va_str is not None:
        # Nothing is written back under --no-promote, so the inventory's SIZE
        # is safe to compare against; a promoting run must record a size the
        # caller or the metadata supplied.
        size_val = _inventory_size(cfg, va_str, json_output)
        if size_val is not None and not json_output:
            console.print(
                f"[dim]{va_str} has no SIZE. The function list says {byte_size(size_val)}.[/dim]"
            )
    section_va: int | None = None
    if target_bin:
        no_promote = True
        status_skip_reason = "comparison uses a raw target byte slice"
        if fix_sizes:
            error_exit(
                "--fix-sizes cannot use --target-bin; compare against the configured binary",
                json_mode=json_output,
                code=EXIT_ERROR,
            )
        if linked:
            error_exit(
                "--linked needs the target binary's section geometry; use --va/--size, "
                "not --target-bin",
                json_mode=json_output,
                code=EXIT_ERROR,
            )
        # Bounded read: a sized run only compares the prefix, so pinning the
        # whole target binary just to slice it wastes memory and I/O.
        if size_val is not None:
            with Path(target_bin).open("rb") as stream:
                target_bytes = stream.read(size_val)
        else:
            target_bytes = Path(target_bin).read_bytes()
        # --target-bin runs compare a raw byte blob with no VA — but the
        # FUNCTION binding still carries the function's VA, and REL32 callee
        # validation needs it (section_va=None masks every call as valid).
        # Resolve it from the annotation so call targets are validated.
        if section_va is None:
            if va_str is not None:
                section_va = parse_va(va_str, json_mode=json_output)
            elif sel_ann is not None and getattr(sel_ann, "va", None):
                section_va = sel_ann.va
    elif va_str is not None and size_val is not None:
        va_int = parse_va(va_str, json_mode=json_output)
        section_va = va_int
        target_bytes = extract_raw_bytes(cfg.target_binary, va_int, size_val)
    else:
        hint = ""
        inventory_size = _inventory_size(cfg, va_str, json_output) if va_str is not None else None
        if inventory_size is not None:
            hint = (
                f" (the inventory has SIZE {inventory_size} for this VA - "
                "pass '--size', or backfill with 'rebrew coverage catalog --fix-sizes')"
            )
        error_exit(
            "Specify either target_bin or (VA and SIZE) via args or source metadata" + hint,
            json_mode=json_output,
        )

    measured_inputs = comparison_inputs(
        cfg,
        Path(source),
        target_bytes,
        toolchain=toolchain_name,
        cflags=cflags_str,
        module=_mod,
        va=section_va or 0,
        context_hash=compile_context.sha256 if compile_context is not None else "",
    )
    # Shared compile→extract→compare path (same as rebrew verify), or the
    # --linked oracle: compile in a padded shell, LINK a real DLL at the
    # target base, compare linker-resolved bytes without reloc masking.
    if linked:
        assert section_va is not None  # --target-bin rejected above
        from rebrew.compiler.compile import compile_and_compare_linked

        cmp = compile_and_compare_linked(
            cfg,
            source,
            target_bytes,
            cflags_str,
            va=section_va,
            toolchain=toolchain_name,
        )
    else:
        cmp = compile_and_compare(
            cfg,
            source,
            symbol,
            target_bytes,
            cflags_str,
            name_to_va=name_to_va,
            section_va=section_va,
            toolchain=toolchain_name,
            context=compile_context,
        )
    # Reconstruct match_count/total for cache + display from CompareResult.
    # Prefer full_obj_size for total (SIZE_MISMATCH truncates obj_bytes) but
    # take match_count from CompareResult when present (avoids float round-trip).
    _obj_len, total, match_count = comparison_counts(cmp, len(target_bytes))
    if not comparison_inputs_current(cfg, Path(source), measured_inputs):
        measured_inputs = None
    if cmp.status == "RELOC" and not target_bin and not symbol_mismatch:
        # Recorded linked EXACT evidence that still describes this compare
        # (same inputs, same raw-link image) keeps the function EXACT.
        from rebrew.buildsys.linked_exact import LINKED_MESSAGE, linked_exact_holds

        _stored_ann = sel_ann if sel_ann is not None else (lint_annos[0] if lint_annos else None)
        kept = linked_exact_holds(
            cfg, _stored_ann.verification if _stored_ann else None, measured_inputs
        )
        if kept is not None:
            cmp.status = "EXACT"
            cmp.message = LINKED_MESSAGE
            measured_inputs = kept

    if cmp.status == "NOT_RUN" or (cmp.status == "COMPILE_ERROR" and in_json_target_sweep()):
        # The service never compiled the source, or one target of a sweep
        # rejected it: a result with no verdict, and nothing recorded.  The CLI
        # prints it and exits 2.
        no_verdict = build_result_dict_from_compare(
            source,
            symbol,
            va_str or "",
            size_val or 0,
            cmp,
            target_bytes,
            include_mismatches=False,
        )
        no_verdict["message"] = cmp.message
        no_verdict["error"] = cmp.error.to_dict() if cmp.error is not None else None
        if not json_output:
            reason = not_run_cause(cmp.message)
            console.print(f"[red]NOT_RUN[/red] {untrusted_ident(reason)}")
        return no_verdict
    if cmp.status == "COMPILE_ERROR":
        # No error behind it: the toolchain ran and rejected the source.  The
        # message already starts COMPILE_ERROR: and keeps one diagnostic per line.
        error_exit(
            cmp.message,
            json_mode=json_output,
            code=EXIT_ERROR,
            kind="failure" if cmp.error is not None else TOOLCHAIN_REJECTED_KIND,
        )

    kept_size = ""
    # A matching prefix makes a SIZE_MISMATCH eligible for repair. Require a
    # metadata VA and confirmation from the tail or extent before writing SIZE.
    # Integer gate: a 1e-7-relative float tolerance on match_percent admits
    # a mismatched byte in a multi-megabyte function (99.99999% of 10M).
    _common_len = min(len(cmp.obj_bytes or b""), len(target_bytes))
    if (
        fix_sizes
        and cmp.status == "SIZE_MISMATCH"
        and _common_len
        and match_count == _common_len
        and cmp.full_obj_size is not None
        and cmp.full_obj_bytes is not None
        and section_va is not None
        and _fix_size_evidence_ok(
            cfg,
            section_va,
            cmp.full_obj_bytes,
            target_bytes,
            cmp.reloc_offsets or [],
            relocation_bindings=cmp.relocation_bindings,
        )
    ):
        new_size = cmp.full_obj_size
        # The final SIZE/STATUS path persists this corrected size once.
        if (dry_run or no_promote) and not json_output:
            console.print(
                f"{'Dry run' if dry_run else '--no-promote'}: would change SIZE of 0x{section_va:08x} "
                f"from {size_val or 0} to {new_size}"
            )
        total = new_size
        match_count = new_size
        size_val = new_size
        relocs = cmp.reloc_offsets or []
        binding_evidence = cmp.relocation_bindings
        reloc_symbols = cmp.reloc_symbols
        reloc_referents = cmp.reloc_referents
        cmp = classify_compare_result(
            True,
            f"RELOC-NORM MATCH ({len(relocs)} relocs)" if relocs else "EXACT MATCH",
            target_bytes,
            cmp.obj_bytes,
            relocs,
            cmp.inv_reloc_offsets,
            full_obj_size=new_size,
            full_obj_bytes=cmp.full_obj_bytes,
        )
        cmp.relocation_bindings = binding_evidence
        cmp.reloc_symbols = reloc_symbols
        cmp.reloc_referents = reloc_referents
        # The rebuilt result drops the context digest the verdict was earned
        # under; every reader downstream (the JSON payload, the verify-cache
        # patch) takes it from here, so re-attach it like the multi-function
        # path does after its own rebuild.
        cmp.context_hash = compile_context.sha256 if compile_context is not None else None
        # The extraction at the STALE annotation size no longer reflects the
        # function — re-extract at the fixed size so JSON/display totals are
        # self-consistent (a too-big annotation would otherwise report
        # total=old-size against the new size metadata).
        target_bytes = extract_raw_bytes(cfg.target_binary, section_va, new_size)
        if cmp.relocation_bindings is not None:
            cmp.relocation_bindings = refresh_binding_evidence(
                cmp.relocation_bindings, target_bytes, iat_region=build_iat_region(cfg)
            )
        if measured_inputs:
            measured_inputs["reference_hash"] = hashlib.sha256(target_bytes).hexdigest()
            measured_inputs["reference_size"] = str(len(target_bytes))
            measured_inputs.pop("input_hash", None)
            measured_inputs["input_hash"] = hashlib.sha256(
                json.dumps(measured_inputs, sort_keys=True, ensure_ascii=True).encode()
            ).hexdigest()
    elif fix_sizes:
        if cmp.status != "SIZE_MISMATCH":
            kept_size = "the compiled size is the recorded one"
        elif match_count != _common_len:
            kept_size = f"{counted(_common_len - match_count, 'shared byte')} {agree(_common_len - match_count, 'differs', 'differ')}"
        else:
            kept_size = "the bytes after the shared part do not confirm the compiled size"

    from rebrew.compare.alignment import record_alignment

    record_alignment(cfg, cmp, target_bytes, int(va_str, 16) if va_str else 0, measured_inputs)
    result_dict = build_result_dict_from_compare(
        source,
        symbol,
        va_str or "",
        size_val or 0,
        cmp,
        target_bytes,
        # Only --json serializes the per-byte mismatch list; the terminal path
        # reads only status/status_skip_reason out of this dict, so building
        # a dict and two f-strings per differing byte there is pure waste.
        include_mismatches=json_output,
        include_object_evidence=object_evidence,
    )
    if instructions:
        from rebrew.compare.instruction_diff import record_instructions

        record_instructions(cfg, cmp, target_bytes, int(va_str, 16) if va_str else 0)
        if cmp.instructions is not None:
            result_dict["instructions"] = cmp.instructions
    if no_promote and status_skip_reason:
        # Fold the skip reason into the single JSON document so --json
        # output stays a single parseable object.
        result_dict["status_skip_reason"] = status_skip_reason
    if not json_output:
        _print_compare_result(cmp, target_bytes)
        if kept_size:
            console.print(f"[dim]SIZE kept: {kept_size}[/dim]")

    # Auto-promote: update STATUS in metadata from test result (skip with --no-promote)
    if no_promote:
        if status_skip_reason and not json_output:
            console.print(
                f"[dim]STATUS update skipped ({untrusted_ident(status_skip_reason)})[/dim]"
            )
    elif va_str:
        va_int_for_promote = parse_va(va_str, json_mode=json_output)
        # The metadata writes must target the FUNCTION ACTUALLY TESTED — with
        # `--va` on a multi-annotation file, that is the selected annotation,
        # not the file's first (writing under the first module's key created
        # a phantom (first_module, requested_va) entry while the real entry
        # stayed stale).
        promote_ann = sel_ann if sel_ann is not None else (lint_annos[0] if lint_annos else None)
        anno_module = promote_ann.module if promote_ann else ""
        if not anno_module:
            # The target filter can exclude every binding (e.g. a fresh file
            # whose module differs from the target module); fall back to the
            # file's own ADDRESS anchor for the requested VA so the SIZE /
            # STATUS writes land under the real (module, VA) key instead of
            # raising on an empty module (or worse, writing an unreadable one).
            from rebrew.metadata.bindings import module_for_va as _module_for_va

            anno_module = _module_for_va(Path(source), va_int_for_promote)
        # Persist the resolved SIZE with STATUS so diff/diagnose near read it
        # from metadata (else a fresh function stays SIZE=0 and `rebrew diff`
        # fails "Invalid SIZE: 0"). A failed write exits before the STATUS
        # promotion: EXACT against an unstored SIZE would contradict SIZE=0.
        if (
            size_val
            and not no_promote
            and not dry_run
            and (
                promote_ann is None
                or promote_ann.va != va_int_for_promote
                or promote_ann.size != size_val
            )
        ):
            try:
                update_field(
                    cfg.metadata_dir,
                    va_int_for_promote,
                    "size",
                    int(size_val),
                    anno_module,
                    updated_by="test",
                )
                console.print(f"[dim]SIZE → {int(size_val)}[/dim]")
            except Exception as exc:
                log.warning(
                    "Could not persist SIZE for 0x%x: %s; refusing to record a verdict "
                    "against an unpersisted size",
                    va_int_for_promote,
                    exc,
                )
                error_exit(
                    f"Could not persist SIZE for 0x{va_int_for_promote:x}: {exc} "
                    "(refusing to record a verdict against an unpersisted size)",
                    json_mode=json_output,
                )
        # Persist an explicit --cflags override so `rebrew verify` reuses the
        # matching flags (project defaults would demote an EXACT /O1 match to
        # NEAR_MATCHING). Refuse loudly for a CMake-pinned file: the link
        # ignores metadata, and persisting the build's own flag pair causes
        # documented C1001/C1083.
        cm_pin_tc, cm_pin_flags = _cmake_pin_for(source, cfg)
        if (
            cflags
            and _pin_overrides_metadata(cm_pin_flags, resolve_cflags(cfg, _ann_cflags, _mod))
            and not no_promote
            and not dry_run
        ):
            error_exit(
                f"{source} is CMake-pinned (flags: {cm_pin_flags!r}); --cflags"
                " would be recorded but never shipped; refuse to write it. "
                "Edit the CMakeLists.txt pin instead.",
                json_mode=json_output,
            )
        if cflags and not no_promote and not dry_run:
            try:
                update_field(
                    cfg.metadata_dir,
                    va_int_for_promote,
                    "cflags",
                    cflags_str,
                    anno_module,
                    updated_by="test",
                )
                # Say so: this is the value every other tool now resolves for the
                # function, so a measurement run changes the build's flags.
                console.print(f"[dim]CFLAGS → {untrusted_ident(cflags_str)}[/dim]")
            except Exception as exc:
                log.warning(
                    "Could not persist CFLAGS for 0x%x: %s; refusing to record a verdict "
                    "measured under flags the store never accepted",
                    va_int_for_promote,
                    exc,
                )
                error_exit(
                    f"Could not persist CFLAGS for 0x{va_int_for_promote:x}: {exc} "
                    "(refusing to record a verdict measured under flags "
                    "the store never accepted)",
                    json_mode=json_output,
                )
        # Likewise persist an explicit --toolchain: the best compiler may differ
        # from the project default (targets mix MSVC
        # 4.2/5.0/6.0 output). Guard on the CLI argument, not the resolved
        # name: `toolchain_name` folds in the CMake pin `cm_pin_tc`, which the
        # --cflags guard also refuses to persist.
        if toolchain and not no_promote and not dry_run:
            try:
                update_field(
                    cfg.metadata_dir,
                    va_int_for_promote,
                    "toolchain",
                    toolchain,
                    anno_module,
                    updated_by="test",
                )
                console.print(f"[dim]TOOLCHAIN persisted → {untrusted_ident(toolchain)}[/dim]")
            except Exception as exc:
                log.warning(
                    "Could not persist TOOLCHAIN for 0x%x: %s; refusing to record a verdict "
                    "measured under a toolchain the store never accepted",
                    va_int_for_promote,
                    exc,
                )
                error_exit(
                    f"Could not persist TOOLCHAIN for 0x{va_int_for_promote:x}: {exc} "
                    "(refusing to record a verdict measured under a toolchain "
                    "the store never accepted)",
                    json_mode=json_output,
                )
        # Single-function promotion treats an unclassified function as STUB.
        old_status = (promote_ann.status if promote_ann else "") or "STUB"
        # CompareResult.status is the one classification point, so
        # SIZE_MISMATCH / COMPILE_ERROR survive unchanged.
        new_status = cmp.status
        verification_meta = (
            {**measured_inputs, "status": new_status, "writer": "test"} if measured_inputs else None
        )

        def _patch_cache() -> None:
            # Pass the real byte delta when available: for SIZE_MISMATCH the
            # recomputed total - match_count is 0 (obj_bytes truncated to target).
            _patch_verify_cache(
                cfg,
                va_int_for_promote,
                new_status,
                match_count,
                total,
                delta=cmp.delta,
                match_percent=cmp.match_percent,
                context_hash=cmp.context_hash,
                measured_inputs=measured_inputs,
                size=size_val,
            )

        if not force_status and not should_promote_status(old_status, new_status):
            if is_status_parked(old_status) and not json_output:
                console.print(f"[dim]STATUS → skipped ({untrusted_ident(old_status)})[/dim]")
            # A refused promotion with the SAME status still carries fresh
            # metrics: status/todo rank ROI from the cache's match_percent and
            # byte delta, so a NEAR_MATCHING improved from 60% to 92% must land
            # although there is no status transition to hang the patch on
            # (the batch path patches every result for this reason).
            if not dry_run and new_status == old_status and compile_context is None:
                if verification_meta is not None:
                    update_source_status(
                        cfg.metadata_dir,
                        new_status,
                        anno_module,
                        va_int_for_promote,
                        clear_blockers=False,
                        updated_by="test",
                        verification=verification_meta,
                    )
                # A context-scoped run writes nothing to the shared verify
                # cache: the entry cannot record the digest it was earned
                # under, so a later context-free run would read a verdict it
                # never compiled (same rule as `rebrew verify --context`).
                _patch_cache()
        elif dry_run:
            # --dry-run must not write: preview the STATUS change (the compile
            # itself already ran — it is read-only). Matches verify --dry-run.
            if not json_output:
                console.print(
                    f"Dry run: would set STATUS of 0x{va_int_for_promote:08x} "
                    f"({untrusted_ident(anno_module)}) to {untrusted_ident(new_status)}"
                )
        else:
            clear = clears_blocker(new_status, Path(source))
            written = update_source_status(
                cfg.metadata_dir,
                new_status,
                anno_module,
                va_int_for_promote,
                clear_blockers=clear,
                force=force_status,
                updated_by="test",
                verification=verification_meta,
            )
            if not written:
                # The two holders of a verdict move together: the cached
                # status outranks the metadata STATUS, so patching the cache
                # with a verdict the store refused would make `rebrew status`
                # and `rebrew todo` report a status the store never accepted.
                log.warning(
                    "promotion policy refused %s for %s 0x%x: the function is "
                    "parked, so the verify cache is left alone",
                    new_status,
                    anno_module,
                    va_int_for_promote,
                )
            elif compile_context is None:
                _patch_cache()
            if written and not json_output:
                console.print(f"[dim]STATUS → {untrusted_ident(new_status)}[/dim]")
    return result_dict


class UnboundVaError(RebrewError, ValueError):
    """:func:`run_test` was asked for a VA no binding of its source has."""


def run_test(
    cfg: ProjectConfig,
    source: Path | str,
    *,
    no_promote: bool = False,
    json_output: bool = False,
    va: int | None = None,
    size: int | None = None,
) -> dict[str, Any]:
    """Compile one source file and byte-compare one of its functions to the target.

    The single-function pipeline ``rebrew test <source> --va <va> --json``
    runs: *va* selects the function bound at that address (the file's first
    binding when None), *size* overrides its SIZE, and the symbol comes from
    the source binding and the project metadata, the compile flags from the
    project's toolchain resolution.  Returns the object the CLI prints
    (``source``, ``symbol``, ``va``, ``size``, ``status``, ``match_count``,
    ``total``, ``reloc_count``, ``obj_size``, ``context_hash``,
    ``mismatches``).  A byte mismatch is a result, not an error: the object
    is returned for both match and mismatch, and *no_promote* keeps the
    engine from writing STATUS/SIZE back into the project metadata.

    An unbound *va* propagates as an error; a tooling failure (compile
    error, unextractable target bytes) exits through ``error_exit``.
    """
    resolved = str(require_source_arg(cfg, str(source), json_mode=json_output))
    no_promote, status_skip_reason = _status_skip_for_source(cfg, resolved, no_promote)
    lint_annos, name_to_va = _lint_preamble(cfg, resolved, size=size, json_output=json_output)
    if va is not None and all(binding.va != va for binding in lint_annos):
        # The CLI's --va may override a stale binding; a caller naming a function may not.
        raise UnboundVaError(f"no function of {Path(resolved).name} is bound at 0x{va:08x}")
    return _run_test_impl(
        cfg,
        resolved,
        va=None if va is None else f"0x{va:x}",
        size=size,
        no_promote=no_promote,
        json_output=json_output,
        status_skip_reason=status_skip_reason,
        lint_annos=lint_annos,
        name_to_va=name_to_va,
    )


def _test_multi(
    cfg: ProjectConfig,
    source: str,
    annotations: list[SourceBinding],
    cflags_override: str | None,
    *,
    name_to_va: dict[str, int] | None = None,
    no_promote: bool = False,
    dry_run: bool = False,
    json_output: bool = False,
    object_evidence: bool = False,
    fix_sizes: bool = False,
    toolchain: str | None = None,
    context: CompileContext | None = None,
) -> None:
    """Test all functions in a multi-function .c file.

    Compile once per distinct toolchain and flags pair, then compare each
    annotated symbol independently.
    """

    # Per-function cflags and toolchains can differ in a multi-function file;
    # one compile with the first annotation's flags mis-compiles the rest.
    # Group by effective (toolchain, cflags) via the shared fallback chain
    # (annotation → rebrew-libraries.toml → preset → project default), as
    # verify_entry and the single-function path do; explicit --toolchain /
    # --cflags win.
    # Resolved once outside both per-annotation loops: ``Path.resolve()`` is a
    # stat walk, and each loop iteration used to pay it again (plus the
    # override memo key) for every annotation of the file.
    _source_dir = Path(source).resolve().parent

    def _effective_overrides(ann: SourceBinding) -> tuple[str | None, str]:
        from rebrew.compiler.overrides import resolve_compile_overrides_cached

        return resolve_compile_overrides_cached(
            cfg,
            _source_dir,
            toolchain or getattr(ann, "toolchain", ""),
            cflags_override or getattr(ann, "cflags", ""),
            getattr(ann, "module", ""),
        )

    results_list: list[dict[str, Any]] = []
    # Tracks whether ANY function came back unmatched — the documented exit
    # contract (help: "1 NEAR_MATCHING or STUB") must hold for multi-function
    # files too, not just single-function and --all.
    any_failed = False
    # Tooling failures (extraction/obj problems) exit 2 like COMPILE_ERROR —
    # a CI script must not read them as "fix your code" (exit 1).
    any_extract_error = False

    from rebrew.compiler.temp_dirs import writable_temp_dir
    from rebrew.compiler.toolchain import TOOLCHAINS
    from rebrew.utils import safe_shlex_split

    workdir = writable_temp_dir("test_multi_")
    try:
        objs: dict[tuple[str | None, str], Any] = {}
        # Groups with no object, as (status, message, error): the remote compile
        # was refused, or one target of a JSON sweep rejected the source. Their
        # functions read that status and the run exits 2.
        no_object: dict[tuple[str | None, str], tuple[str, str, dict[str, Any] | None]] = {}
        cache_patches: list[dict[str, object]] = []
        # Fixed SIZE values batch into one metadata write after this file's
        # annotations; one TOML read-modify-write per stale size used to
        # rewrite the same store once per function.
        size_updates: list[dict[str, Any]] = []
        # STATUS writes share one metadata read-modify-write after the file's
        # comparisons. Cache patches wait for the per-row outcomes so a parked
        # SKIP can never publish a verdict the store refused.
        status_updates: list[dict[str, Any]] = []
        status_cache_patches: list[
            tuple[int | None, tuple[int, str, int, int], dict[str, Any], bool]
        ] = []
        status_promotions: list[tuple[int, str, str, int]] = []
        group_inputs: dict[tuple[str | None, str], dict[str, str] | None] = {}
        with (
            batch_override_scope(),
            batch_image_admission(),
            warm_session_scope(workers=1),
            include_cache_scope(),
        ):
            ann_overrides_list = [_effective_overrides(a) for a in annotations]
            for group_idx, (tc_name, cf) in enumerate(ann_overrides_list):
                # One compile per distinct (toolchain, cflags): every annotation
                # resolves the same override for most of a file, and a compile is a
                # container invocation, not a parse.
                if (tc_name, cf) in objs or (tc_name, cf) in no_object:
                    continue
                # A per-group object, so groups never read each other's bytes.
                # Only msvc (/Fo) and posix (-o) honor an explicit name; borland
                # and dos name the object after the source stem, so those groups
                # get their own workdir and the compiler-chosen name instead.
                spec = TOOLCHAINS.get(tc_name) if tc_name else None
                if spec is not None and spec.effective_arg_style not in ("msvc", "posix"):
                    group_workdir = workdir / f"g{group_idx}"
                    group_workdir.mkdir(parents=True, exist_ok=True)
                    obj_name = None
                else:
                    group_key = f"{tc_name or ''}\x00{cf}"
                    group_workdir = workdir
                    # surrogateescape: cflags come from an annotation read with
                    # it, so a legacy byte in an -I path arrives here as a lone
                    # surrogate, which a strict encode refuses to hash.
                    group_digest = hashlib.sha256(
                        group_key.encode("utf-8", errors="surrogateescape")
                    ).hexdigest()[:8]
                    obj_name = f"{Path(source).stem}_{group_digest}.obj"
                group_inputs[tc_name, cf] = comparison_inputs(
                    cfg,
                    Path(source),
                    b"",
                    toolchain=tc_name,
                    cflags=cf,
                    module="",
                    va=0,
                    context_hash=context.sha256 if context is not None else "",
                )
                group_errors: list[RebrewError] = []
                obj_path, err = compile_to_obj(
                    cfg,
                    source,
                    safe_shlex_split(cf),
                    group_workdir,
                    obj_name=obj_name,
                    toolchain=tc_name,
                    context=context,
                    backend_errors=group_errors,
                )
                if obj_path is None and group_errors and service_unavailable(group_errors[0]):
                    refusal = group_errors[0]
                    no_object[tc_name, cf] = (
                        "NOT_RUN",
                        f"not run (service unavailable): {refusal}",
                        refusal.to_dict(),
                    )
                    continue
                if obj_path is None:
                    message = f"COMPILE ERROR (toolchain {tc_name}, cflags {cf}):\n{err}"
                    if in_json_target_sweep():
                        no_object[tc_name, cf] = (
                            "COMPILE_ERROR",
                            message,
                            group_errors[0].to_dict() if group_errors else None,
                        )
                        continue
                    # No error behind it: the toolchain ran and rejected the source.
                    error_exit(
                        message,
                        json_mode=json_output,
                        kind="failure" if group_errors else TOOLCHAIN_REJECTED_KIND,
                    )
                objs[tc_name, cf] = obj_path

        def _record_issue(
            err_sym: str,
            err_ann: Any,
            status: str,
            err_json: Any,
            console_msg: str,
            *,
            mark_error: bool = False,
            size_override: int | None = None,
            extra: dict[str, Any] | None = None,
        ) -> None:
            nonlocal any_extract_error
            if mark_error:
                any_extract_error = True
            if json_output:
                row: dict[str, Any] = {
                    "symbol": err_sym,
                    "va": f"0x{err_ann.va:08x}",
                    "size": err_ann.size if size_override is None else size_override,
                    "status": status,
                    **(extra or {}),
                    "error": err_json,
                }
                results_list.append(row)
            else:
                console.print(console_msg)

        def _record_extract_error(err_sym: str, err_ann: Any, err_json: str, err_msg: str) -> None:
            _record_issue(
                err_sym,
                err_ann,
                "EXTRACT_ERROR",
                err_json,
                f"[red]EXTRACT_ERROR[/red] {err_msg}",
                mark_error=True,
            )

        # One IAT mask per file: build_iat_region stats the binary and rebuilds
        # the thunk tuple per call; hoist outside the per-annotation loop.
        iat_region = build_iat_region(cfg)
        for ann, ann_overrides in zip(annotations, ann_overrides_list, strict=True):
            sym = ann.symbol
            missing = no_object.get(ann_overrides)
            if missing is not None:
                status, message, error = missing
                _record_issue(
                    sym or "",
                    ann,
                    status,
                    error,
                    f"[red]{status}[/red] {untrusted_ident(sym or f'0x{ann.va:08x}')}: {untrusted_ident(message)}",
                    mark_error=True,
                    extra={"message": message},
                )
                continue

            if not sym:
                _record_issue(
                    "",
                    ann,
                    "SKIPPED",
                    "No symbol (missing C function definition)",
                    f"[yellow]SKIP[/yellow] 0x{ann.va:08x}; no symbol",
                )
                continue

            if not ann.size:
                _record_issue(
                    sym,
                    ann,
                    "SKIPPED",
                    "No SIZE annotation",
                    f"[yellow]SKIP[/yellow] {untrusted_ident(sym)}; no SIZE",
                    size_override=0,
                )
                continue

            target_bytes = extract_raw_bytes(cfg.target_binary, ann.va, ann.size)
            if not target_bytes:
                _record_extract_error(
                    sym, ann, "Cannot extract target bytes", f"{sym}; cannot extract target bytes"
                )
                continue
            try:
                obj_path = objs[ann_overrides]
                # Single LIEF parse for symbol bytes + typed relocs.
                obj_bytes, reloc_dict, full_relocs = parse_obj_symbol_and_relocs(obj_path, sym)

                if obj_bytes is None:
                    # Same failure class as a malformed .obj below: label it
                    # EXTRACT_ERROR (not "ERROR"/MISSING) so verify-cache,
                    # reports, and the exit-code contract treat all three
                    # post-compile extraction failures identically.
                    _record_extract_error(
                        sym,
                        ann,
                        "Symbol not found in .obj",
                        f"{untrusted_ident(sym)}; not found in .obj",
                    )
                    continue

                if any(rec.format == "elf-xtensa" for rec in full_relocs):
                    from rebrew.compiler.xtensa import link_xtensa_function

                    obj_bytes = link_xtensa_function(
                        cfg, obj_path, sym, ann.va, name_to_va, ann_overrides[0]
                    )
                    full_relocs, reloc_dict = [], {}

                coff_relocs = full_relocs or reloc_dict

                # Size mismatch must be computed on the ORIGINAL lengths — truncating
                # first makes an over-long obj report false EXACT (and get promoted).
                size_mismatch = len(obj_bytes) != len(target_bytes)
                orig_obj_len = len(obj_bytes)
                orig_tgt_len = len(target_bytes)
                cmp_obj = obj_bytes
                cmp_tgt = target_bytes
                if size_mismatch:
                    if len(cmp_obj) > len(cmp_tgt):
                        cmp_obj = cmp_obj[: len(cmp_tgt)]
                    else:
                        cmp_tgt = cmp_tgt[: len(cmp_obj)]

                matched, match_count, total, relocs, inv_relocs = smart_reloc_compare(
                    cmp_obj,
                    cmp_tgt,
                    coff_relocs,
                    name_to_va=name_to_va,
                    section_va=ann.va,
                    iat_region=iat_region,
                    check_known_bindings=getattr(cfg, "check_known_bindings", False),
                )
            except Exception as exc:
                # Post-compile extraction/compare failure, not COMPILE_ERROR:
                # label EXTRACT_ERROR (as compile_and_compare does). Any
                # exception aborts only this symbol (logged below); the
                # remaining annotations continue.
                _record_extract_error(
                    sym,
                    ann,
                    truncate_text(str(exc), 200),
                    f"{untrusted_ident(sym)}: {untrusted_ident(exc)}",
                )
                continue
            # A matching prefix makes the row eligible for SIZE repair. Confirm
            # the compiled size from the tail or extent before recording it.
            fixed_size = False
            if (
                size_mismatch
                and fix_sizes
                and total > 0
                and total - match_count == 0
                and _fix_size_evidence_ok(
                    cfg,
                    ann.va,
                    obj_bytes,
                    target_bytes,
                    relocs,
                    relocation_bindings=(
                        relocation_binding_evidence(
                            obj_bytes,
                            target_bytes,
                            coff_relocs,
                            name_to_va,
                            section_va=ann.va,
                            iat_region=iat_region,
                        )
                        if getattr(cfg, "check_known_bindings", False)
                        else None
                    ),
                )
            ):
                new_size = len(obj_bytes)
                if not dry_run and not no_promote:
                    size_updates.append(
                        {"module": ann.module, "va": ann.va, "fields": {"size": new_size}}
                    )
                elif not json_output:
                    console.print(
                        f"{'Dry run' if dry_run else '--no-promote'}: would change SIZE of "
                        f"0x{ann.va:08x} from {ann.size} to {new_size}"
                    )
                ann.size = new_size
                fixed_size = True
                size_mismatch = False
                matched = True
                total = new_size
                match_count = new_size
            # Same classifier as compile_and_compare / verify.
            if size_mismatch:
                size_hint = ""
                if total > 0 and total - match_count == 0:
                    # A matching prefix is a reason to check the recorded SIZE.
                    size_hint = "; all shared bytes match, --fix-sizes writes the compiled size"
                msg = (
                    f"SIZE_MISMATCH: Built {byte_size(len(obj_bytes))}, target "
                    f"{byte_size(len(target_bytes))}; {bytes_differ(total - match_count)} "
                    f"in the first {byte_size(total)}{size_hint}"
                )
            else:
                msg = (
                    f"RELOC-NORM MATCH ({len(relocs)} relocs)"
                    if matched and relocs
                    else (
                        "EXACT MATCH"
                        if matched
                        else f"{UNCLASSIFIED_DIFF}: {bytes_differ(total - match_count)}"
                    )
                )
            cmp = classify_compare_result(
                False if size_mismatch else matched,
                msg,
                cmp_tgt,
                cmp_obj,
                relocs,
                inv_relocs,
                size_mismatch=size_mismatch,
                # Same pre-truncation length diff compile_and_compare threads —
                # without it, a SIZE_MISMATCH delta misses the length diff.
                size_delta=abs(len(obj_bytes) - len(target_bytes)) if size_mismatch else 0,
                # Full (pre-truncation) lengths, like _extract_and_compare: a 20B
                # candidate against an 8B annotation is a real over-long
                # SIZE_MISMATCH, not an 8B stub body.
                full_obj_size=orig_obj_len if size_mismatch else None,
                full_obj_bytes=obj_bytes if size_mismatch else None,
                full_target_size=orig_tgt_len if size_mismatch else None,
            )
            cmp.context_hash = context.sha256 if context is not None else None
            cmp.reloc_symbols = dict(reloc_dict or {})
            cmp.object_relocation_sha256 = object_relocation_digest(full_relocs)
            if getattr(cfg, "check_known_bindings", False) or getattr(cfg, "arch", "") in {
                "mips32",
                "mips64",
            }:
                cmp.relocation_bindings = relocation_binding_evidence(
                    obj_bytes,
                    target_bytes,
                    coff_relocs,
                    name_to_va,
                    section_va=ann.va,
                    iat_region=iat_region,
                )
                summary = binding_summary(cmp.relocation_bindings)
                if summary:
                    cmp.message = f"{cmp.message}; {summary}"
            if cmp.relocation_bindings is not None or name_to_va:
                cmp.reloc_referents = relocation_referents(
                    cmp.relocation_bindings
                    if cmp.relocation_bindings is not None
                    else relocation_binding_evidence(
                        obj_bytes,
                        target_bytes,
                        coff_relocs,
                        name_to_va,
                        section_va=ann.va,
                        iat_region=iat_region,
                    ),
                    ann.va,
                )
            matched = cmp.matched
            new_status = cmp.status
            # smart_reloc_compare's total is the common (truncated) length —
            # same denominator classify used for match_percent.
            match_count = matched_byte_count(
                cmp.match_percent,
                matched=matched,
                compared_len=total,
                total=total,
                match_count=cmp.match_count,
            )
            if not matched:
                any_failed = True
            measured_inputs = group_inputs.get(ann_overrides)
            if measured_inputs and not comparison_inputs_current(
                cfg, Path(source), measured_inputs
            ):
                measured_inputs = None
            if measured_inputs:
                measured_inputs = dict(measured_inputs)
                measured_reference = (
                    extract_raw_bytes(cfg.target_binary, ann.va, ann.size)
                    if fixed_size
                    else target_bytes
                )
                measured_inputs["reference_hash"] = hashlib.sha256(measured_reference).hexdigest()
                measured_inputs["reference_size"] = str(len(measured_reference))
                measured_inputs["module"] = ann.module
                measured_inputs["va"] = f"0x{ann.va:x}"
                measured_inputs.pop("input_hash", None)
                measured_inputs["input_hash"] = hashlib.sha256(
                    json.dumps(measured_inputs, sort_keys=True, ensure_ascii=True).encode()
                ).hexdigest()
            if new_status == "RELOC":
                # Same linked-EXACT rule as the single-function path.
                from rebrew.buildsys.linked_exact import LINKED_MESSAGE, linked_exact_holds

                kept = linked_exact_holds(cfg, ann.verification, measured_inputs)
                if kept is not None:
                    cmp.status = new_status = "EXACT"
                    cmp.message = LINKED_MESSAGE
                    measured_inputs = kept

            from rebrew.compare.alignment import record_alignment

            record_alignment(cfg, cmp, target_bytes, ann.va, measured_inputs)
            if json_output:
                result_dict = build_result_dict_from_compare(
                    source,
                    sym,
                    f"0x{ann.va:08x}",
                    ann.size,
                    cmp,
                    target_bytes,
                    include_object_evidence=object_evidence,
                )
                if fixed_size:
                    # cmp.obj_bytes was truncated for the comparison — report
                    # the fixed (full) sizes so the JSON is self-consistent.
                    result_dict["status"] = new_status
                    result_dict["size"] = ann.size
                    result_dict["total"] = ann.size
                    result_dict["match_count"] = ann.size
                    result_dict["obj_size"] = ann.size
                    result_dict["mismatches"] = []
                results_list.append(result_dict)
            elif matched:
                if relocs and new_status == "RELOC":
                    console.print(
                        f"[{STATUS_COLORS['RELOC']}]RELOC[/] {untrusted_ident(sym)}: "
                        f"{total:,} of {total:,} bytes, {counted(len(relocs), 'relocation')}"
                    )
                else:
                    console.print(
                        f"[{STATUS_COLORS['EXACT']}]EXACT[/] {untrusted_ident(sym)}: "
                        f"{total:,} of {total:,} bytes"
                    )
            else:
                color = STATUS_COLORS.get(new_status, "red")
                if (
                    new_status == "NEAR_MATCHING"
                    and total > 0
                    and match_count * _NEAR_MATCHING_BOLD_DEN >= total * _NEAR_MATCHING_BOLD_NUM
                ):
                    color = "bold yellow"
                console.print(
                    f"[{color}]{untrusted_ident(new_status)}[/{color}] "
                    f"{untrusted_ident(sym)}: {match_count:,} of {total:,} bytes"
                )

            # Keep an unclassified status empty so the policy reserves the
            # MISSING_SIZE guard for rows explicitly marked STUB in this path.
            old_status = ann.status or ""

            # Auto-promote: update STATUS in metadata (mirrors single-function path)
            if not no_promote:
                cache_kwargs = {
                    "delta": cmp.delta,
                    "match_percent": cmp.match_percent,
                    "context_hash": cmp.context_hash,
                    "measured_inputs": measured_inputs,
                    "size": ann.size,
                }
                verification_meta = (
                    {**measured_inputs, "status": new_status, "writer": "test"}
                    if measured_inputs
                    else None
                )
                if not should_promote_status(old_status, new_status):
                    if is_status_parked(old_status) and not json_output:
                        console.print(
                            f"[dim]  STATUS → skipped ({untrusted_ident(old_status)})[/dim]"
                        )
                    # A refused promotion with the SAME status still carries fresh
                    # metrics: status/todo rank ROI from the cache's match_percent
                    # and byte delta (same rule as the single-file path).
                    if not dry_run and new_status == old_status and context is None:
                        status_index: int | None = None
                        if verification_meta is not None:
                            status_index = len(status_updates)
                            status_updates.append(
                                {
                                    "module": ann.module,
                                    "va": ann.va,
                                    "new_status": new_status,
                                    "clear_blockers": False,
                                    "updated_by": "test",
                                    "verification": verification_meta,
                                }
                            )
                        status_cache_patches.append(
                            (
                                status_index,
                                (ann.va, new_status, match_count, total),
                                cache_kwargs,
                                False,
                            )
                        )
                elif dry_run:
                    # --dry-run must not write: preview (compile already ran).
                    if not json_output:
                        console.print(
                            f"  Dry run: would set STATUS of 0x{ann.va:08x} "
                            f"({untrusted_ident(ann.module)}) to {untrusted_ident(new_status)}"
                        )
                else:
                    clear = clears_blocker(new_status, Path(source))
                    status_index = len(status_updates)
                    status_updates.append(
                        {
                            "module": ann.module,
                            "va": ann.va,
                            "new_status": new_status,
                            "clear_blockers": clear,
                            "updated_by": "test",
                            "verification": verification_meta,
                        }
                    )
                    status_promotions.append((status_index, new_status, ann.module, ann.va))
                    if context is None:
                        # Same rule as the single-file path: a context-scoped
                        # verdict must not be written to the shared cache.
                        status_cache_patches.append(
                            (
                                status_index,
                                (ann.va, new_status, match_count, total),
                                cache_kwargs,
                                True,
                            )
                        )

        status_outcomes: list[bool] = []
        if status_updates:
            update_statuses_batch(
                cfg.metadata_dir,
                status_updates,
                status_outcomes=status_outcomes,
            )
        for status_index, cache_args, cache_kwargs, require_write in status_cache_patches:
            if status_index is None or not require_write or status_outcomes[status_index]:
                _patch_verify_cache(cfg, *cache_args, pending=cache_patches, **cache_kwargs)
        for status_index, promotion_status, promotion_module, promotion_va in status_promotions:
            if status_outcomes[status_index]:
                if not json_output:
                    console.print(
                        f"  STATUS of 0x{promotion_va:08x} set to {untrusted_ident(promotion_status)}"
                    )
            else:
                # Same refusal rule as the single-file path: a cache entry the
                # store refused would outrank the metadata STATUS it never accepted.
                log.warning(
                    "promotion policy refused %s for %s 0x%x: the "
                    "function is parked, so the verify cache is left alone",
                    promotion_status,
                    promotion_module,
                    promotion_va,
                )

        if size_updates:
            try:
                set_fields_batch(cfg.metadata_dir, size_updates)
            except Exception as exc:
                # STATUS writes above already landed against the pre-fix
                # sizes; warn-and-continue would exit 0 on a run whose
                # recorded verdicts disagree with the .c.  STATUS above is
                # already persisted, so this exit cannot unsay it — it only
                # stops the SIZE failure from reading as a clean run.
                log.warning(
                    "Could not persist %s: %s (the .c still claims "
                    "the stale size; STATUS writes above already recorded verdicts "
                    "against it)",
                    counted(len(size_updates), "fixed SIZE value"),
                    exc,
                )
                error_exit(
                    f"Could not persist {counted(len(size_updates), 'fixed SIZE value')}: {exc} "
                    "(the .c still claims the stale size; STATUS writes above "
                    "already recorded verdicts against it)",
                    json_mode=json_output,
                )

        if cache_patches:
            from rebrew.verify.cache import patch_verify_cache_entries

            try:
                patch_verify_cache_entries(cfg, cache_patches)
            except Exception as exc:  # cache is best-effort; STATUS already persisted
                log.warning(
                    "Verify-cache patch failed for %d entries (status may be stale): %s",
                    len(cache_patches),
                    exc,
                )
                if not json_output:
                    console.print(
                        f"[yellow]warning:[/yellow] verify-cache patch failed for "
                        f"{counted(len(cache_patches), 'entry')} (status may be stale): "
                        f"{error_text(untrusted_ident(exc))}"
                    )

        if json_output:
            json_print({"source": source, "results": results_list})
    finally:
        from rebrew.compiler.temp_dirs import remove_temp_dir

        try:
            remove_temp_dir(workdir)
        except OSError as exc:
            log.warning("could not remove temp dir %s (leaving for stale sweep): %s", workdir, exc)

    # Honor the documented exit-code contract (help: "0 EXACT or RELOC
    # match; 1 NEAR_MATCHING or STUB; 2 Build error") — including under
    # --dry-run, which still compiles/compares and only skips STATUS
    # writes (mirrors the single-function path).
    if any_extract_error:
        raise typer.Exit(code=EXIT_ERROR)
    if any_failed:
        raise typer.Exit(code=EXIT_MISMATCH)


def emit_test_batch(
    cfg: ProjectConfig,
    *,
    batch_dir: str | None,
    origin_filter: str | None,
    dry_run: bool,
    no_promote: bool,
    json_output: bool,
    jobs: int | None = None,
    context: CompileContext | None = None,
    graded: bool = False,
) -> None:
    """Run the shared batch pipeline, emitted in ``test --all`` shape.

    Rechecks every selected entry without saved verdicts; compiler objects may
    still come from the compile cache.  ``--dry-run`` lists candidates without
    compiling; ``--no-promote`` measures without writing STATUS.  Raises
    typer.Exit per the exit-code contract (0 match, 1 needs-work,
    2 tooling).
    """
    from rebrew.verify.cli import build_report, patch_cache_from_results, run_batch

    if jobs is None:
        jobs = cfg.default_jobs
    # Scope preview without compiling: prepare_entries is cheap, the
    # compile is not — dry-run lists candidates straight from the scan.
    if dry_run:
        from rebrew.verify.cli import prepare_entries, scope_entries

        scanned = prepare_entries(cfg, True, json_output, context=context)
        scoped = scope_entries(
            scanned[0],
            (scanned[1], scanned[2], scanned[3], scanned[4], scanned[5]),
            (scanned[6], scanned[7]),
            batch_dir=batch_dir,
            origin_filter=origin_filter,
            cfg=cfg,
            json_output=json_output,
        )
        unique_entries, total = scoped[0], scoped[1]
        if json_output:
            json_print(
                {
                    "total": total,
                    "files": sorted({e.filepath for e in unique_entries}),
                    "functions": sorted(
                        (
                            {
                                "va": f"0x{e.va:08x}",
                                "name": getattr(e, "name", ""),
                                "filepath": getattr(e, "filepath", ""),
                                "current_status": getattr(e, "status", ""),
                            }
                            for e in unique_entries
                        ),
                        key=lambda f: f["filepath"],
                    ),
                }
            )
        else:
            if not unique_entries:
                console.print("No testable source files found")
                return
            console.print(f"Dry run: would test {counted(total, 'function')}:")
            for e in unique_entries:
                console.print(
                    f"  0x{e.va:08x} {untrusted_ident(e.name)} "
                    f"({untrusted_ident(getattr(e, 'filepath', ''))})"
                )
        return

    batch = run_batch(
        cfg,
        full=True,  # test --all has no incremental verification cache
        json_output=json_output,
        jobs=jobs,
        dry_run=False,
        batch_dir=batch_dir,
        origin_filter=origin_filter,
        no_promote=no_promote,
        context=context,
        graded=graded,
    )
    if not batch.entries:
        if json_output:
            json_print(
                build_report(
                    cfg,
                    [],
                    0,
                    0,
                    0,
                    batch.size_divergences,
                    batch.missing_sizes,
                    batch.duplicate_vas,
                    dry_run=False,
                    compile_context=context,
                    provenance="test",
                    library_providers=batch.library_providers,
                )
            )
        else:
            console.print("No testable source files found")
        return
    # Sync the verify cache so status/todo don't keep reporting stale
    # pre-batch statuses (the single-file path patches per function).
    if not no_promote:
        patch_cache_from_results(cfg, batch.results, batch.entries)
    if json_output:
        # Same shape as `rebrew verify --json` (see build_report) —
        # verify-only extras are null on this path.  ``dry_run`` is the
        # preview flag (already early-returned above); ``--no-promote``
        # is measure-only and must not flip this field.
        json_print(
            build_report(
                cfg,
                batch.results,
                batch.passed,
                batch.failed,
                batch.total,
                batch.size_divergences,
                batch.missing_sizes,
                batch.duplicate_vas,
                dry_run=False,
                compile_context=context,
                provenance="test",
                library_providers=batch.library_providers,
                library_total=sum(int(r["va"], 16) in batch.library_vas for r in batch.results),
                library_passed=sum(
                    r.get("passed", False) and int(r["va"], 16) in batch.library_vas
                    for r in batch.results
                ),
            )
        )
    else:
        print_test_summary(batch.deferred, len({e.filepath for e in batch.entries}))
    if any(r.get("status") in ("COMPILE_ERROR", "EXTRACT_ERROR", "NOT_RUN") for r in batch.results):
        raise typer.Exit(code=EXIT_ERROR)
    if batch.failed > 0:
        raise typer.Exit(code=EXIT_MISMATCH)


def print_test_summary(deferred: list[tuple[SourceBinding, str, int]], total_files: int) -> None:
    """Compact batch summary for ``rebrew test --all`` (STATUS transitions)."""
    transitions: list[tuple[str, str]] = []
    for entry, status, _delta in deferred:
        old_status = getattr(entry, "status", "") or ""
        # Mirror should_promote_status: parked SKIP never moves.
        if should_promote_status(old_status, status):
            transitions.append((old_status, status))
        else:
            transitions.append((old_status, old_status))
    if not transitions:
        console.print(f"\n{counted(total_files, 'file')} read, no function compared.")
        return
    result_counts: dict[str, int] = {}
    for _old, new in transitions:
        result_counts[new] = result_counts.get(new, 0) + 1
    transition_counts: dict[tuple[str, str], int] = {}
    for old, new in transitions:
        if old != new:
            transition_counts[old, new] = transition_counts.get((old, new), 0) + 1
    console.print(
        f"\n[bold]{counted(len(transitions), 'function')}[/bold] in {counted(total_files, 'file')}"
    )
    print_batch_status_rows(result_counts, len(transitions))
    if transition_counts:
        console.print()
        console.print("[bold]Status changes[/bold]")
        for (old, new), count in sorted(transition_counts.items(), key=lambda x: -x[1]):
            # An unclassified function (no STATUS yet) has no name to print.
            old_label = old or "NEW"
            console.print(
                f"  [{STATUS_COLORS.get(old, 'dim')}]{untrusted_ident(old_label)}"
                f"[/{STATUS_COLORS.get(old, 'dim')}] → "
                f"[{STATUS_COLORS.get(new, 'dim')}]{untrusted_ident(new)}"
                f"[/{STATUS_COLORS.get(new, 'dim')}]  {count:,}"
            )
    else:
        console.print("\nNo status changes.")


def print_batch_status_rows(result_counts: dict[str, int], total: int) -> None:
    """Print one row and one bar per status, as that status's share of *total*."""
    if total <= 0:
        return
    # Below 80 columns the bar stands under its row, indented by two.
    bar_width = max(1, min(BAR_WIDTH, console.width - 2))
    table = TerminalTable()
    table.add_column("Status", no_wrap=True)
    table.add_column("Functions", justify="right", no_wrap=True)
    table.add_column("Share", justify="right", no_wrap=True)
    table.add_column("", no_wrap=True)
    for status in ordered_statuses(result_counts):
        count = result_counts[status]
        if count == 0:
            continue
        color = STATUS_COLORS.get(status, "dim")
        table.add_row(
            f"[{color}]{untrusted_ident(status)}[/{color}]",
            f"{count:,}",
            f"{floor_pct(count, total):.1f}%",
            f"[{color}]{bar_plain(count, total, bar_width)}[/{color}]",
        )
    console.print(table)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
