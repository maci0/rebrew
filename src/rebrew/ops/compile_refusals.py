"""Retained-compile refusals and candidate naming shared by ops handlers and mutations."""

from __future__ import annotations

import os
lazy from collections.abc import Iterable
lazy from pathlib import Path
lazy from typing import Any

lazy from rebrew.metadata.sqlite import DATABASE_FILENAME
lazy from rebrew.ops.core import (
    APPLY_METADATA_FILE,
    CANDIDATE_NAME_TAKEN,
    REMOTE_HEADERS,
    OpsError,
    bounded,
    invalid_request,
    ops_binding,
)
lazy from rebrew.ops.staging import project_file, retained_metadata_backend
lazy from rebrew.utils import redact_log_personal_data, resolved_path

__all__ = [
    "follow_candidate_name",
    "refuse_compiler_not_offered",
    "remote_header_refusal",
    "retained_compile_refusal",
]


def refuse_compiler_not_offered(cfg: Any) -> None:
    """Refuse a compile of the project's compiler when it is not offered, before any work.

    The registry withdrew it, or the remote compile service has not installed it
    (``compiler.compile.compiler_not_offered``).  A source whose own toolchain
    override names such a compiler reads ``NOT_RUN`` with the reason instead.
    """
    from rebrew.compiler.compile import compiler_not_offered
    from rebrew.compiler.toolchain import CompilerNotOffered

    refusal = compiler_not_offered(cfg, str(getattr(cfg, "compiler_profile", "") or ""))
    if refusal is not None:
        assert isinstance(refusal, CompilerNotOffered)
        from rebrew.ops.core import FINAL_RECOMPILE_REFUSALS

        problem, detail = FINAL_RECOMPILE_REFUSALS[refusal.error_code]
        raise OpsError(detail or bounded(str(refusal)), code=problem, status=400)


def remote_header_refusal(cfg: Any, sources: Iterable[Path]) -> None:
    """Refuse a remote compile of a source whose project headers cannot ship.

    A remote compile ships the project headers a source reads as an include
    bundle (``compiler.compile.remote_include_bundle``; relumea ADR 0010,
    decision 4).  A source is refused before anything compiles when its
    bundle cannot be built (an ``#include`` a macro computes, a header outside
    the project root or not UTF-8, a DOS toolchain), or when sources need one
    and the configured recompile service does not accept bundles; that
    refusal names the first such source and the header it includes, and for
    several sources how many need one.  A service that cannot be asked is not
    a refusal: the compile reports that failure.  Local compiles pass.
    """
    override = ops_binding("remote_header_refusal", remote_header_refusal)
    if override is not remote_header_refusal:
        override(cfg, sources)
        return
    from rebrew.compiler.compile import recompile_url

    url = recompile_url(cfg)
    if url is None:
        return
    from rebrew.compiler import toolchain as toolchain_registry
    from rebrew.compiler.compile import (
        effective_compile_flags,
        remote_bundles_supported,
        remote_include_bundle,
    )
    from rebrew.compiler.recompile_client import RecompileError

    def shown(path: Path) -> str:
        return path.relative_to(cfg.root).as_posix() if path.is_relative_to(cfg.root) else path.name

    spec = toolchain_registry.TOOLCHAINS.get(getattr(cfg, "compiler_profile", "") or "")
    first = ""
    affected = total = 0
    # Base flags for an empty override depend only on the source directory:
    # sources that share a parent reuse one resolution.
    flags_by_parent: dict[Path, list[str]] = {}
    # One stat-keyed header-read memo for the whole scan: without it every
    # source re-reads (and re-hashes) the shared headers its closure reaches.
    include_read_cache: dict[
        str, tuple[tuple[int, int, int, int], tuple[int, int, int, int], bytes]
    ] = {}
    for source in sources:
        total += 1
        parent = source.resolve().parent
        flags = flags_by_parent.get(parent)
        if flags is None:
            flags = effective_compile_flags(cfg, spec, "", parent)
            flags_by_parent[parent] = flags
        try:
            bundle = remote_include_bundle(
                cfg,
                spec,
                source.read_text(encoding="utf-8", errors="surrogateescape"),
                flags,
                parent,
                read_cache=include_read_cache,
            )
        except RecompileError as exc:
            raise OpsError(
                bounded(f"{shown(source)} {exc}; compile it with a local backend"),
                code=REMOTE_HEADERS,
                status=422,
            ) from None
        if bundle is None:
            continue
        affected += 1
        if not first:
            header = min(bundle.includes)
            more = len(bundle.includes) - 1
            first = f"{shown(source)} includes the project header {header}" + (
                f" and {more} more" if more else ""
            )
    if not affected or remote_bundles_supported(cfg) is not False:
        return
    extent = f"; {affected} of {total} sources read project headers" if total > 1 else ""
    raise OpsError(
        bounded(
            f"{first}{extent}. The recompile service at {redact_log_personal_data(url)} "
            "does not accept include bundles:"
            " upgrade it, or compile with a local backend"
        ),
        code=REMOTE_HEADERS,
        status=422,
    )


def retained_compile_refusal(cfg: Any, sources: Iterable[Path]) -> None:
    """Use only the operator-configured remote compiler and confined include flags."""
    override = ops_binding("retained_compile_refusal", retained_compile_refusal)
    if override is not retained_compile_refusal:
        override(cfg, sources)
        return
    from rebrew.compiler.compile import effective_compile_flags, extract_include_dirs

    approved = os.environ.get("REBREW_RECOMPILE_URL", "").strip()
    if not approved or cfg.recompile_url != approved:
        raise OpsError("retained compilation requires the configured private recompile service")
    source_list = list(sources)
    # Flag resolution depends only on the source directory and the flag string:
    # many TUs share a parent, so resolve once per (parent, flags) pair.
    flag_sets = (cfg.cflags, *cfg.cflags_presets.values())
    dirs_by_parent_flags: dict[tuple[Path, str], tuple[str, ...]] = {}
    checked_items: set[str] = set()
    root = Path(cfg.root)
    for source in source_list:
        parent = source.parent
        for flags in flag_sets:
            key = (parent, flags)
            items = dirs_by_parent_flags.get(key)
            if items is None:
                items = tuple(
                    extract_include_dirs(effective_compile_flags(cfg, None, flags, parent))
                )
                dirs_by_parent_flags[key] = items
            for item in items:
                if item in checked_items:
                    continue
                if "\\" in item or not resolved_path(Path(item)).is_relative_to(root):
                    raise invalid_request(
                        "compiler include directory escapes the retained snapshot"
                    )
                checked_items.add(item)
    remote_header_refusal(cfg, source_list)


def follow_candidate_name(
    cfg: Any,
    root: Path,
    staged: Iterable[str],
    module: str,
    va: int,
    name: str,
    symbol: str,
    *,
    always: bool = False,
) -> tuple[str, bytes | None]:
    """Point a staged snapshot's registry entry for *va* at a candidate's *name* and *symbol*.

    rebrew refuses to scan a source whose address anchor names a function other than the
    registry does, so a candidate compiled in a private snapshot (*root*) takes its function's
    registry entry with it. Nothing happens without an anchor *module*, or when the registry
    already holds *name* unless *always* (an apply, which records the derived symbol). A name or
    symbol another function of *module* holds is refused, 409 ``candidate-name-taken``.

    Answers the registry's snapshot-relative path and its bytes after the rename, which the
    caller checks again after the run, or ``("", None)`` when nothing changed.
    """
    if not module:
        return "", None
    # One slim load serves both the registry-name check and the taken-name
    # scan; ``get_entry`` alone would resolve the store a second time.
    from rebrew.metadata.functions import load_metadata

    entries = load_metadata(cfg.metadata_dir, deepcopy=False, slim=True)
    if not always and str(entries.get((module, va), {}).get("name", "")) == name:
        return "", None
    _refuse_taken_name(entries, module, va, name, symbol)
    if cfg.metadata_dir.resolve() != root:
        raise invalid_request("the retained project keeps its function registry outside its root")
    registry = _applied_registry(root, list(staged))
    _move_identity(cfg, module, va, name, symbol)
    return registry, project_file(root, registry, "function registry").read_bytes()


def _refuse_taken_name(
    entries: dict[tuple[str, int], dict[str, Any]], module: str, va: int, name: str, symbol: str
) -> None:
    """Refuse a candidate naming its function as another function of *module* is named, or by its symbol."""
    for (other_module, other_va), entry in sorted(entries.items()):
        if other_module != module or other_va == va:
            continue
        if name == entry.get("name") or symbol == entry.get("symbol"):
            current = entries.get((module, va), {}).get("name", "")
            raise OpsError(
                f"the candidate names the function at 0x{va:08x}"
                f"{f' ({current})' if current else ''} {name!r}, "
                f"the name of the function at 0x{other_va:08x}; give it another name",
                code=CANDIDATE_NAME_TAKEN,
                status=409,
            )


def _move_identity(cfg: Any, module: str, va: int, name: str, symbol: str) -> None:
    """Point the function's registry entry at the candidate's name and symbol through rebrew's identity writer.

    rebrew refuses to test a source whose address anchor names a function other than the registry's, so this
    runs before the comparison, on the snapshot's registry only. *symbol* is the one rebrew derives from the
    candidate's prototype (``_add@8`` for a stdcall ``add``): the comparison names the same symbol, which an
    apply needs to record its STATUS.
    """
    from rebrew.metadata.functions import record_function_rows

    record_function_rows(
        cfg.metadata_dir,
        [{"module": module, "va": va, "identity": {"symbol": symbol, "name": name}, "fields": {}}],
        overwrite_name=True,
        updated_by="rename",
    )


def _applied_registry(root: Path, staged: list[str]) -> str:
    """The staged registry an apply writes: the one the config reads, never beside the other."""

    backend = retained_metadata_backend(root)
    registry, ignored = (
        (APPLY_METADATA_FILE, DATABASE_FILENAME)
        if backend == "toml"
        else (DATABASE_FILENAME, APPLY_METADATA_FILE)
    )
    if ignored in staged:
        raise invalid_request(
            f"the retained project carries {ignored}, which its {backend} metadata ignores"
        )
    if registry not in staged:
        raise invalid_request(f"the retained project carries no {registry}")
    return registry
