"""Batch stub/near-miss discovery and source updates.

Parses function rows and source bindings into the STUB / NEAR_MATCHING /
SIZE_MISMATCH work lists and writes the resulting STATUS and CFLAGS back to
the metadata.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
lazy import shutil
lazy import tempfile
lazy from collections.abc import Callable, Sequence
lazy from datetime import datetime
lazy from operator import attrgetter
lazy from pathlib import Path
lazy from typing import Any

from rebrew.limits import NO_DELTA
lazy from rebrew.cli import console
lazy from rebrew.config import ProjectConfig, target_module
lazy from rebrew.metadata.bindings import (
    has_skip_annotation,
    iter_source_bindings,
    min_valid_va_for,
    read_source_bindings,
    resolve_symbol,
    source_bindings,
)
lazy from rebrew.metadata.functions import (
    GA_CEILING_PREFIX,
    canonical_status,
    get_entry,
    load_metadata,
    update_source_status,
)
lazy from rebrew.source.c_rename import c_name_from_symbol
lazy from rebrew.source.discovery import iter_sources
lazy from rebrew.utils import (
    atomic_write_text,
    publish_new_file,
    read_source_text,
    rel_display_path,
)

log = logging.getLogger(__name__)

#: Smaller bindings are usually size-0/unknown rows of placeholder bytes.
#: ``--min-size`` overrides either way, so genuine 5-9 byte functions are
#: reachable.
_MIN_STUB_SIZE_FLOOR = 10


@dataclass(slots=True)
class StubInfo:
    """Parsed binding fields for a STUB or near-miss NEAR_MATCHING function."""

    filepath: Path
    va: str
    size: int
    symbol: str
    cflags: str
    status: str
    module: str
    delta: int = NO_DELTA
    #: Per-function TOOLCHAIN metadata (rebrew-functions.toml), resolved like
    #: the single-function path, else libraries recompile with the default.
    toolchain: str = ""


def _parse_annotations(
    filepath: Path,
    *,
    status_filter: set[str],
    max_delta: int | None = None,
    ignored: set[str] | None = None,
    metadata_dir: Path | None = None,
    min_va: int = 0x1000,
    min_size: int = 0,
    target_name: str | None = None,
    function_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
    data_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
    entries: list[Any] | None = None,
) -> list[StubInfo]:
    """Parse annotations with configurable status and delta filters.

    *target_name* (the active target's module) keeps only that target's
    bindings: a shared source carries one anchor per target, and another
    target's row compared against this target's binary is no evidence.

    *metadata_dir* defaults to ``filepath.parent``; batch callers pass
    ``cfg.metadata_dir`` so rows stored at the project's metadata root are
    found.

    *min_size* is the caller's explicit size floor (``--min-size``); when it
    is 0 the default :data:`_MIN_STUB_SIZE_FLOOR` (10) applies.  A smaller
    explicit floor therefore selects a genuine 5-9 byte function.
    """
    meta_dir = metadata_dir if metadata_dir is not None else filepath.parent

    if entries is None:
        entries = read_source_bindings(
            filepath,
            target_name=target_name,
            metadata_dir=meta_dir,
            function_entries=function_entries,
            data_entries=data_entries,
        )
    if not entries:
        return []

    if has_skip_annotation(
        filepath, metadata_dir=meta_dir, annotations=entries, function_entries=function_entries
    ):
        return []

    size_floor = min_size if min_size > 0 else _MIN_STUB_SIZE_FLOOR
    stubs: list[StubInfo] = []
    for ann in entries:
        parsed_status = ann.status
        if parsed_status not in status_filter:
            continue

        # Leave documented register or encoding residuals eligible for proving.
        if ann.blocker.startswith(GA_CEILING_PREFIX):
            continue

        if ann.va < min_va or ann.size < size_floor:
            continue

        # Pass STUB and PROVEN directly.
        # NEAR_MATCHING functions need delta checks:
        if parsed_status == "NEAR_MATCHING":
            d = ann.blocker_delta if ann.blocker_delta is not None else NO_DELTA
            if max_delta is not None and d > max_delta:
                continue
            delta = d
        else:
            delta = NO_DELTA

        symbol = resolve_symbol(ann, filepath)
        # ``hook@@12`` is ignored as ``hook``. ``__foo`` is ``_foo``, not ``foo``.
        if ignored and (symbol in ignored or c_name_from_symbol(symbol) in ignored):
            continue

        stubs.append(
            StubInfo(
                filepath=filepath,
                va=f"0x{ann.va:x}",
                size=ann.size,
                symbol=symbol,
                cflags=ann.cflags,
                status=parsed_status,
                module=ann.module,
                delta=delta,
                toolchain=getattr(ann, "toolchain", "") or "",
            )
        )
    return stubs


def _dedup_and_sort(
    items: list[tuple[Path, list[StubInfo]]],
    reversed_dir: Path,
    sort_key: Callable[[StubInfo], Any],
    warn_duplicates: bool,
) -> list[StubInfo]:
    """Deduplicate collected stubs by ``(module, va)`` and sort."""
    results: list[StubInfo] = []
    seen: dict[tuple[str, str], str] = {}
    dup_warnings: list[str] = []

    for cfile, infos in items:
        if not infos:
            continue
        rel_name = rel_display_path(cfile, reversed_dir)
        for info in infos:
            key = (info.module, info.va)
            if key in seen:
                if warn_duplicates:
                    dup_warnings.append(
                        f"  [yellow]warning:[/yellow] Duplicate VA {info.va} found in {rel_name} "
                        f"(already in {seen[key]}), skipping"
                    )
                continue
            seen[key] = rel_name
            results.append(info)

    for w in dup_warnings:
        console.print(w)

    results.sort(key=sort_key)
    return results


def _collect_with_dedup(
    reversed_dir: Path,
    cfg: ProjectConfig | None,
    parser_fn: Callable[[Path], list[StubInfo]],
    sort_key: Callable[[StubInfo], Any],
    warn_duplicates: bool = True,
    *,
    scanned: Sequence[Path] | None = None,
) -> list[StubInfo]:
    """Collect StubInfo entries from source files, deduplicating by module and VA.

    *scanned* is a :func:`rebrew.source.discovery.scan_files` result for the
    same tree; a caller that already walked it (``match run`` collecting
    several status sets) passes it so discovery does not re-scandir per set.
    """
    if not reversed_dir.exists():
        return []

    collected = [
        (cfile, parser_fn(cfile)) for cfile in iter_sources(reversed_dir, cfg, scanned=scanned)
    ]
    return _dedup_and_sort(collected, reversed_dir, sort_key, warn_duplicates)


def _find_by_status(
    reversed_dir: Path,
    status_filter: set[str],
    sort_key: Callable[[StubInfo], Any],
    ignored: set[str] | None = None,
    cfg: ProjectConfig | None = None,
    warn_duplicates: bool = True,
    min_size: int = 0,
    max_delta: int | None = None,
    scanned: Sequence[Path] | None = None,
) -> list[StubInfo]:
    """Collect every source in *reversed_dir* whose status is in *status_filter*."""
    md = cfg.metadata_dir if cfg is not None else None
    min_va = min_valid_va_for(cfg)
    module = target_module(cfg) if cfg is not None else None
    if md is not None:
        if not reversed_dir.exists():
            return []
        function_entries = load_metadata(md, deepcopy=False, slim=True)
        sources = list(iter_sources(reversed_dir, cfg, scanned=scanned))
        if not sources:
            return []
        bound = iter_source_bindings(
            sources,
            target=module,
            metadata_dir=md,
            project_root=getattr(cfg, "root", None),
            inventory_only=True,
            function_entries=function_entries,
            include_evidence=False,
            check_sources=True,
        )
        collected = [
            (
                cfile,
                _parse_annotations(
                    cfile,
                    status_filter=status_filter,
                    max_delta=max_delta,
                    ignored=ignored,
                    metadata_dir=md,
                    min_va=min_va,
                    min_size=min_size,
                    target_name=module,
                    function_entries=function_entries,
                    entries=entries,
                ),
            )
            for cfile, entries in bound
        ]
        return _dedup_and_sort(collected, reversed_dir, sort_key, warn_duplicates)

    def parse(cfile: Path) -> list[StubInfo]:
        return _parse_annotations(
            cfile,
            status_filter=status_filter,
            max_delta=max_delta,
            ignored=ignored,
            metadata_dir=None,
            min_va=min_va,
            min_size=min_size,
            target_name=module,
        )

    return _collect_with_dedup(
        reversed_dir,
        cfg,
        parse,
        sort_key=sort_key,
        warn_duplicates=warn_duplicates,
        scanned=scanned,
    )


def find_all_stubs(
    reversed_dir: Path,
    ignored: set[str] | None = None,
    cfg: ProjectConfig | None = None,
    warn_duplicates: bool = True,
    min_size: int = 0,
    scanned: Sequence[Path] | None = None,
) -> list[StubInfo]:
    """Find all STUB files in reversed/ and return sorted by size."""
    return _find_by_status(
        reversed_dir,
        {"STUB"},
        attrgetter("size"),
        ignored=ignored,
        cfg=cfg,
        warn_duplicates=warn_duplicates,
        min_size=min_size,
        scanned=scanned,
    )


def find_near_miss(
    reversed_dir: Path,
    ignored: set[str] | None = None,
    max_delta: int = 10,
    cfg: ProjectConfig | None = None,
    warn_duplicates: bool = True,
    min_size: int = 0,
    scanned: Sequence[Path] | None = None,
) -> list[StubInfo]:
    """Find NEAR_MATCHING functions with small byte deltas, sorted by delta ascending."""
    return find_all_matching(
        reversed_dir,
        ignored=ignored,
        cfg=cfg,
        warn_duplicates=warn_duplicates,
        min_size=min_size,
        max_delta=max_delta,
        scanned=scanned,
    )


def find_all_matching(
    reversed_dir: Path,
    ignored: set[str] | None = None,
    cfg: ProjectConfig | None = None,
    warn_duplicates: bool = True,
    min_size: int = 0,
    max_delta: int | None = None,
    scanned: Sequence[Path] | None = None,
) -> list[StubInfo]:
    """Find all NEAR_MATCHING functions, sorted by byte delta then size.

    Unknown delta (``NO_DELTA``, negative) sorts last, not first.
    """
    return _find_by_status(
        reversed_dir,
        {"NEAR_MATCHING"},
        lambda s: (s.delta == NO_DELTA, s.delta, s.size),
        ignored=ignored,
        cfg=cfg,
        warn_duplicates=warn_duplicates,
        min_size=min_size,
        max_delta=max_delta,
        scanned=scanned,
    )


def find_size_mismatch(
    reversed_dir: Path,
    ignored: set[str] | None = None,
    cfg: ProjectConfig | None = None,
    warn_duplicates: bool = True,
    min_size: int = 0,
    scanned: Sequence[Path] | None = None,
) -> list[StubInfo]:
    """Find all SIZE_MISMATCH functions (bytes differ in length, not just
    content), sorted by size.  ``--all`` matches STUBs and
    ``--improve``/``--near-miss`` NEAR_MATCHING, so this set is what keeps
    SIZE_MISMATCH functions reachable by a batch mode."""
    return _find_by_status(
        reversed_dir,
        {"SIZE_MISMATCH"},
        attrgetter("size"),
        ignored=ignored,
        cfg=cfg,
        warn_duplicates=warn_duplicates,
        min_size=min_size,
        scanned=scanned,
    )


# ---------------------------------------------------------------------------
# Source update helpers
# ---------------------------------------------------------------------------


def update_cflags_annotation(
    filepath: Path,
    new_cflags: str,
    metadata_dir: Path | None = None,
    *,
    module: str | None = None,
    va: int | None = None,
    now: datetime | None = None,
) -> bool:
    """Update the ``cflags`` for a function — writes to the metadata.

    When *module* and *va* are provided they identify the function; otherwise
    *filepath* must carry exactly one function binding, which supplies the
    identity (single-function callers).  A multi-function file has no unique
    binding, so the update returns False; callers must pass the matched
    stub's identity.

    Returns True if the metadata was updated, False when the file has no
    unique function binding or the CFLAGS were already current (a successful
    no-op).  *now* fixes the ``updated_at`` stamp, so a replayed match run
    lands the same store bytes (see :func:`rebrew.metadata.functions.stamp_provenance`).
    """
    from rebrew.metadata.functions import update_field

    if module is None or va is None:
        try:
            text, _ = read_source_text(filepath)
        except OSError as exc:
            log.warning("cannot read %s to update its cflags annotation: %s", filepath, exc)
            return False

        candidates = [
            a
            for a in source_bindings(
                text, filepath, None, None, metadata_dir, with_prototypes=False
            )
            if a.is_function
            and (va is None or a.va == va)
            and (module is None or a.module == module)
        ]
        if len(candidates) != 1:
            return False
        module, va = candidates[0].module, candidates[0].va

    meta_root = metadata_dir or filepath.parent
    entry = get_entry(meta_root, va, module=module)
    if entry.get("cflags", "") == new_cflags:
        return False

    update_field(meta_root, va, "cflags", new_cflags, module=module, updated_by="match", now=now)
    return True


#: A ``#pragma`` directive line (``# pragma`` spacing included).
_PRAGMA_LINE_RE = re.compile(rb"^[ \t]*#[ \t]*pragma\b.*?[ \t]*\r?$", re.MULTILINE)


def _pragmas_outside(raw: bytes, start: int, end: int) -> list[bytes]:
    """The ``#pragma`` lines of *raw* outside the bytes ``[start, end)``, in order, stripped."""
    return [
        m.group(0).strip()
        for m in _PRAGMA_LINE_RE.finditer(raw)
        if m.end() <= start or m.start() >= end
    ]


def _publish_stub_backup(filepath: Path, bak_path: Path) -> None:
    """Publish the first stub ``.c.bak`` without replacing or tearing an existing one.

    Stages a full ``copy2`` into a sibling temp, then publishes it at
    *bak_path* without clobbering, so the backup name appears only after
    the bytes are complete (a crash mid-copy leaves no ``.c.bak``) and a
    concurrent second splice cannot overwrite the first stub backup.
    """
    import os
    import uuid

    # Fast path for retries: the publish below still serializes first create.
    if bak_path.exists():
        return
    # Unique per call: concurrent splices in one process share the pid, so a
    # pid-only name lets one caller truncate/link/unlink another's staged
    # copy (torn backup / FileNotFoundError) before it publishes.
    tmp = bak_path.with_name(f".{bak_path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    try:
        shutil.copy2(filepath, tmp)
        publish_new_file(tmp, bak_path)
    finally:
        tmp.unlink(missing_ok=True)


def update_stub_to_matched(
    filepath: Path,
    best_src: str,
    stub: StubInfo,
    metadata_dir: Path | None = None,
    *,
    now: datetime | None = None,
) -> bool:
    """Replace STUB source with matched source and update STATUS.

    Validates the transformed content before writing, then uses
    ``atomic_write_text`` with a .bak backup to prevent data loss.

    STATUS promotion happens only after the body splice succeeded AND the
    post-write parse validation passed — a failed splice or a validation
    error must not claim RELOC on a file whose body is still a stub.  A
    STATUS write that then fails restores the stub body and re-raises, so
    the file and its status never disagree.

    The ``.c.bak`` is published only when absent (temp copy then ``os.link``):
    a second splice (retry after a STATUS promotion failure, or another stub
    in the same file) must not overwrite the original stub backup with
    already-matched content, and a crash mid-copy must not leave a half-written
    ``.c.bak`` that later splices treat as the stub.

    Returns True when the splice landed, the file was rewritten, and STATUS
    was promoted; False when the stub's VA does not bind to exactly one C
    definition in the file, or the champion holds no definition of that name
    (the file is left untouched).  *now* fixes the STATUS write's
    ``updated_at`` stamp, so a replayed match lands the same store bytes.
    """
    bak_path = filepath.with_suffix(".c.bak")

    original, encoding = read_source_text(filepath)

    from rebrew.c_syntax.parser import function_definition_spans
    from rebrew.metadata.bindings import source_bindings

    candidates = [
        a
        for a in source_bindings(
            original, filepath, None, None, metadata_dir, with_prototypes=False
        )
        if a.va == int(stub.va, 16) and a.module == stub.module and a.is_function
    ]
    if len(candidates) != 1:
        return False
    selected = candidates[0]
    module, va_int = selected.module, selected.va
    raw = original.encode("utf-8", errors="surrogateescape")
    best_raw = best_src.encode("utf-8", errors="surrogateescape")
    own = [s for s in function_definition_spans(original) if s[0] == selected.name]
    # The GA's champion is the whole mutated file: take the stub's definition by name.
    # A champion of one definition is that definition, whatever it names.
    definitions = function_definition_spans(best_src)
    replacements = [s for s in definitions if s[0] == selected.name]
    if not replacements and len(definitions) == 1:
        replacements = definitions
    if len(own) != 1 or len(replacements) != 1:
        return False
    _, start, end = own[0]
    _, best_start, best_end = replacements[0]
    # The match was confirmed on the whole champion file; a ``#pragma`` added,
    # dropped or moved outside the definition does not travel with the
    # splice, so refuse.
    if _pragmas_outside(raw, start, end) != _pragmas_outside(best_raw, best_start, best_end):
        log.warning(
            "GA match for %s depends on a #pragma outside the function; not spliced", stub.symbol
        )
        return False
    updated = (raw[:start] + best_raw[best_start:best_end] + raw[end:]).decode(
        "utf-8", errors="surrogateescape"
    )
    spliced = True

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".c", dir=filepath.parent, delete_on_close=False, encoding=encoding
    ) as tmp:
        scratch = Path(tmp.name)
        try:
            tmp.write(updated)
            tmp.close()
            annos = source_bindings(
                updated, filepath, None, None, metadata_dir, with_prototypes=False
            )
            if not annos:
                raise RuntimeError(
                    f"Post-write validation failed: {filepath} would not re-parse after stub update"
                )
        finally:
            # The scratch copy is in the reversed dir: a leftover tmp*.c would
            # be found by iter_sources as a real source, one per promotion.
            scratch.unlink(missing_ok=True)

    # Fail closed: unless the stub's VA binds exactly one C definition (no
    # row, or unrecognised definition), do NOT write, back up, promote, or
    # claim a match.
    if not (spliced and module is not None and va_int is not None):
        return False

    # Promote only AFTER the splice landed, the file re-parses, AND the write
    # succeeded: a failed atomic_write_text (disk full, read-only dir) must not
    # leave rebrew-functions.toml claiming RELOC on the stub body.

    _publish_stub_backup(filepath, bak_path)
    atomic_write_text(filepath, updated, encoding=encoding)

    meta_root = metadata_dir or filepath.parent
    promoted = False
    try:
        promoted = update_source_status(
            meta_root, "RELOC", module, va_int, updated_by="match", now=now
        )
    except (OSError, ValueError) as exc:
        # A matched body under STUB would be demoted by the next test/verify,
        # blaming the source: restore the stub, since (body, STATUS) move
        # together or not at all.
        atomic_write_text(filepath, original, encoding=encoding)
        raise RuntimeError(
            f"promoted {filepath} to RELOC but the STATUS write failed ({exc}); "
            f"the source was restored to its stub — fix the metadata store "
            f"({meta_root}) and re-run"
        ) from exc
    if not promoted:
        # False means "already RELOC" (re-run) or "policy refused" (parked
        # SKIP, documented STUB); only the latter leaves a body the next
        # test/verify would demote, so only it restores the stub.
        stored = canonical_status(str(get_entry(meta_root, va_int, module).get("status", "")))
        if stored == "RELOC":
            display = rel_display_path(filepath, filepath.parent.parent)
            console.print(
                f"  [bold green]Updated[/] {display}: already RELOC (backup: {bak_path.name})"
            )
            return True
        atomic_write_text(filepath, original, encoding=encoding)
        raise RuntimeError(
            f"{filepath} now compiles to a match, but the promotion policy refused "
            f"RELOC in {meta_root} (the function is parked or classified as a "
            f"documented STUB); the source was restored to its stub — unpark it "
            f"or record STATUS by hand, then re-run"
        )

    display = rel_display_path(filepath, filepath.parent.parent)
    console.print(f"  [bold green]Updated[/] {display}: STUB → RELOC (backup: {bak_path.name})")
    return True


# ---------------------------------------------------------------------------
