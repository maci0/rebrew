"""cross_import — import matched functions from another target.

Finds functions shared between two targets in one project (the same code at
different VAs — binary versions, or a DLL+EXE pair sharing code) and imports
the already-matched source from one target into the other.

Direction: the target the command runs against is the DESTINATION; ``--from``
names the SOURCE target.  Matching is structural: the source target's matched
functions (EXACT/RELOC) and the destination's unmatched functions are
signature-compared from their **target bytes** via the ``rebrew.compare.similar``
machinery (mnemonic histogram + call/branch agreement — no compilation
needed, so matching works even where the toolchain image is absent).  The
best source match above ``--min-score``, clearly ahead of the runner-up
(``--min-gap``), is imported: the .c binding is rewritten to the destination
VA/SIZE in metadata, the source is written into the destination's ``reversed_dir``, then
the function is compiled + verified against the destination binary and
STATUS is recorded through the standard verify flow. A copied body that
fails verification is reported as ``imported-unverified`` when it made a new
file; a copy over the destination's own source is rolled back and reported
as ``skipped-unverified``, and a verified one leaves the replaced source under
``.rebrew/source-backups/``. Shared imports leave failed new bindings
unpublished.

Functions that differ between the targets, or that have no counterpart,
are left untouched and reported.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
lazy from typing import Any

lazy from rebrew.cli import (
    console,
    error_exit,
    json_print,
    parse_va,
    print_report,
    require_config,
    require_non_negative,
)
lazy from rebrew.compare.similar import disasm_signature, similarity_score, similarity_scores
lazy from rebrew.config import ProjectConfig
lazy from rebrew.cross_import import importer as _importer
lazy from rebrew.cross_import import matching as _matching
lazy from rebrew.cross_import.importer import (
    promote_to_shared,
    retarget_moved_identity,
    rewrite_address,
    source_flags,
    symbol_for_va,
)
lazy from rebrew.cross_import.matching import (
    annotations_by_va,
    disasm_sizes,
    import_size,
    interior_preview_rows,
    library_vas,
    matched_source_bytes,
    merge_sizeless_warning,
    registry,
    same_va_preview_rows,
    sizeless_dest_vas,
    sizeless_warning,
    target_bytes_by_va,
    unmatched_dest_bytes,
)
lazy from rebrew.utils import TerminalTable, floor_places, try_parse_int
lazy from rebrew.workspace.status import MATCHED_STATUSES

if TYPE_CHECKING:
    from rebrew.compiler.cache import CacheBackend
    from rebrew.compiler.compile import CompareResult
    from rebrew.metadata.bindings import SourceBinding

__all__ = [
    "MATCHED_STATUSES",
    "TerminalTable",
    "annotations_by_va",
    "console",
    "cross_match",
    "disasm_signature",
    "disasm_sizes",
    "error_exit",
    "extract_function_text",
    "floor_places",
    "import_function",
    "import_shared_function",
    "import_size",
    "interior_preview_rows",
    "json_print",
    "library_vas",
    "main_entry",
    "matched_source_bytes",
    "merge_sizeless_warning",
    "parse_va",
    "print_report",
    "promote_to_shared",
    "registry",
    "require_config",
    "require_non_negative",
    "retarget_moved_identity",
    "rewrite_address",
    "same_va_preview_rows",
    "signature_for",
    "signatures_for",
    "sizeless_dest_vas",
    "sizeless_warning",
    "source_flags",
    "symbol_for_va",
    "target_bytes_by_va",
    "try_parse_int",
    "unmatched_dest_bytes",
    "verify_import",
]

# ---------------------------------------------------------------------------
# Wrappers injecting command-layer dependencies into the library submodules
# ---------------------------------------------------------------------------


def cross_match(
    dest_sigs: dict[int, dict[str, Any]],
    src_sigs: dict[int, dict[str, Any]],
    min_score: float = 95.0,
    min_gap: float = 5.0,
) -> dict[int, tuple[int, float]]:
    """Map each destination function to its best source-target counterpart."""
    return _matching.cross_match(
        dest_sigs,
        src_sigs,
        min_score=min_score,
        min_gap=min_gap,
        similarity_score_fn=similarity_score,
        similarity_scores_fn=similarity_scores,
    )


def signature_for(
    cfg: ProjectConfig,
    code: bytes,
    va: int,
    *,
    binary_info: Any | None = None,
) -> dict[str, Any] | None:
    """Structural signature excluding proven x86 alignment padding."""
    return _matching.signature_for(
        cfg, code, va, disasm_signature_fn=disasm_signature, binary_info=binary_info
    )


def signatures_for(cfg: ProjectConfig, codes: dict[int, bytes]) -> dict[int, dict[str, Any]]:
    """Structural signatures for *codes* (see :func:`signature_for`)."""
    return _matching.signatures_for(
        cfg,
        codes,
        signature_fn=lambda c, code, va, info: signature_for(c, code, va, binary_info=info),
    )


def verify_import(
    entry: SourceBinding,
    cfg_dst: ProjectConfig,
    *,
    cache: CacheBackend | None,
    name_to_va: dict[str, int] | None,
    binary_info: Any | None = None,
) -> tuple[CompareResult, int | None]:
    """Verify *entry*, re-verifying at the body size on a merged inventory entry."""
    from rebrew.verify.cli import verify_entry

    return _importer.verify_import(
        entry,
        cfg_dst,
        cache=cache,
        name_to_va=name_to_va,
        verify_entry_fn=verify_entry,
        binary_info=binary_info,
    )


def extract_function_text(text: str, name: str) -> str | None:
    """Copy one C definition, its shared declarations and static dependencies."""
    from rebrew.source.split import shared_preamble

    return _importer.extract_function_text(text, name, shared_preamble_fn=shared_preamble)


def import_shared_function(
    cfg_dst: ProjectConfig,
    cfg_src: ProjectConfig,
    dst_va: int,
    src_va: int,
    src_file: str,
    dst_size: int,
    *,
    dst_file: str | None = None,
    dry_run: bool = False,
    cache: CacheBackend | None = None,
    name_to_va: dict[str, int] | None = None,
    require_resolved: bool = False,
    binary_info: Any | None = None,
) -> dict[str, Any]:
    """Import by recording a destination row for the SHARED source file."""
    from rebrew.verify.cli import apply_status_updates, verify_entry

    return _importer.import_shared_function(
        cfg_dst,
        cfg_src,
        dst_va,
        src_va,
        src_file,
        dst_size,
        dst_file=dst_file,
        dry_run=dry_run,
        cache=cache,
        name_to_va=name_to_va,
        require_resolved=require_resolved,
        verify_entry_fn=verify_entry,
        apply_status_updates_fn=apply_status_updates,
        binary_info=binary_info,
    )


def import_function(
    cfg_dst: ProjectConfig,
    cfg_src: ProjectConfig,
    dst_va: int,
    src_va: int,
    src_file: str,
    dst_size: int,
    *,
    dst_file: str | None = None,
    dry_run: bool = False,
    cache: CacheBackend | None = None,
    name_to_va: dict[str, int] | None = None,
    require_resolved: bool = False,
    binary_info: Any | None = None,
) -> dict[str, Any]:
    """Import the matched source function *src_file* into the destination."""
    from rebrew.source.split import shared_preamble
    from rebrew.verify.cli import apply_status_updates, verify_entry

    return _importer.import_function(
        cfg_dst,
        cfg_src,
        dst_va,
        src_va,
        src_file,
        dst_size,
        dst_file=dst_file,
        dry_run=dry_run,
        cache=cache,
        name_to_va=name_to_va,
        require_resolved=require_resolved,
        shared_preamble_fn=shared_preamble,
        verify_entry_fn=verify_entry,
        apply_status_updates_fn=apply_status_updates,
        binary_info=binary_info,
    )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cross_import.cli import main_entry as _cli_main_entry

    _cli_main_entry()
