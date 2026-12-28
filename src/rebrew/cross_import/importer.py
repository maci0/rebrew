"""Source promotion, copying, shared-file binding, and verification helpers."""

from __future__ import annotations

from typing import TYPE_CHECKING
lazy import shutil
lazy from collections.abc import Callable
lazy from dataclasses import replace
lazy from pathlib import Path
lazy from typing import Any

lazy from rebrew.config import ProjectConfig, target_module
lazy from rebrew.source.discovery import contained_path, source_roots
lazy from rebrew.utils import (
    atomic_write_text,
    counted,
    files_equal,
    fold_ident,
    preset_module_key,
    read_source_text,
    rel_display_path,
    split_source_lines,
)

if TYPE_CHECKING:
    from rebrew.compiler.cache import CacheBackend
    from rebrew.compiler.compile import CompareResult
    from rebrew.metadata.bindings import SourceBinding

__all__ = [
    "extract_function_text",
    "import_function",
    "import_shared_function",
    "promote_to_shared",
    "retarget_moved_identity",
    "rewrite_address",
    "source_flags",
    "symbol_for_va",
    "verify_import",
]

#: Destination function start alignment; the gap before the next start is linker padding.
_FUNCTION_ALIGNMENT = 16


# ---------------------------------------------------------------------------
# Verification sizing and merged inventory recovery
# ---------------------------------------------------------------------------


def _merged_entry_body_size(
    cfg_dst: ProjectConfig,
    va: int,
    entry_size: int,
    result: CompareResult,
    *,
    binary_info: Any | None = None,
) -> int | None:
    """Compiled size when the destination inventory entry merges functions.

    Discovery joins functions separated only by ``ret`` plus alignment padding,
    so a true twin verifies as ``SIZE_MISMATCH`` (guild-rebrew GOLD 0x5510f0:
    entry 1056 bytes, function 62). Returns the compiled size when it is
    shorter than the entry, every byte matches (relocations masked), and the
    destination bytes up to the next :data:`_FUNCTION_ALIGNMENT` boundary are
    padding (none if already aligned); else ``None``.

    Pass *binary_info* (one ``load_binary`` of the destination) whenever
    sizing many imports of one target: the default re-enters the loader
    per SIZE_MISMATCH row, paying stat+realpath on the parse-cache hit.
    """
    from rebrew.formats.binary_loader import (
        PADDING_BYTES_STRIP,
        extract_bytes_at_va,
        load_binary,
    )

    body = result.full_obj_size
    if (
        result.status != "SIZE_MISMATCH"
        or body is None
        or not 0 < body < entry_size
        or result.match_count != body
    ):
        return None
    end = va + body
    gap = -end % _FUNCTION_ALIGNMENT
    if gap == 0:
        return body
    info = binary_info if binary_info is not None else load_binary(cfg_dst.target_binary)
    tail = extract_bytes_at_va(info, end, gap, trim_padding=False)
    if tail is not None and len(tail) == gap and not tail.strip(PADDING_BYTES_STRIP):
        return body
    return None


def verify_import(
    entry: SourceBinding,
    cfg_dst: ProjectConfig,
    *,
    cache: CacheBackend | None,
    name_to_va: dict[str, int] | None,
    verify_entry_fn: Callable[..., CompareResult] | None = None,
    binary_info: Any | None = None,
) -> tuple[CompareResult, int | None]:
    """Verify *entry*, re-verifying at the body size on a merged inventory entry.

    Returns the result and the body size when the entry's own size was
    replaced by :func:`_merged_entry_body_size` (``None`` otherwise).  A
    re-verify that does not match keeps the original result.  *binary_info*
    is the destination's one ``load_binary`` parse, threaded by bulk
    importers so each merged-entry retry does not re-enter the loader.
    """
    if verify_entry_fn is None:
        raise ValueError("verify_entry_fn is required")
    result = verify_entry_fn(entry, cfg_dst, cache=cache, name_to_va=name_to_va)
    body = _merged_entry_body_size(cfg_dst, entry.va, entry.size, result, binary_info=binary_info)
    if body is None:
        return result, None
    body_entry = replace(entry, size=body)
    retry = verify_entry_fn(body_entry, cfg_dst, cache=cache, name_to_va=name_to_va)
    if not retry.matched:
        return result, None
    entry.size = body
    entry.comparison_inputs = body_entry.comparison_inputs
    return retry, body


def _merged_entry_note(body: int) -> str:
    """Result message suffix for an import sized by :func:`_merged_entry_body_size`."""
    return f"(destination inventory entry merges functions: sized to the {body}-byte body)"


# ---------------------------------------------------------------------------
# Source extraction, anchor rewriting, and stub retirement
# ---------------------------------------------------------------------------


def extract_function_text(
    text: str,
    name: str,
    *,
    shared_preamble_fn: Callable[..., str] | None = None,
) -> str | None:
    """Copy one C definition, its shared declarations and static dependencies."""
    from rebrew.source.layout import source_layout, span_extent

    if shared_preamble_fn is None:
        raise ValueError("shared_preamble_fn is required")
    raw, spans = source_layout(text)
    functions = [span for span in spans if span.kind == "function"]
    selected = [span for span in functions if span.name == name]
    if not selected:
        return None
    if len(functions) == 1:
        return text
    if any(span.inside_pp for span in selected):
        raise ValueError("cannot extract a conditional definition from a multi-function file")
    copied = [
        span
        for span in spans
        if span in selected or span.kind == "storage" or (span.kind == "function" and span.static)
    ]
    extents = [span_extent(raw, span, spans) for span in copied]
    preamble = shared_preamble_fn(raw, spans, extents)
    return preamble + "\n".join(
        raw[start:end].decode("utf-8", errors="surrogateescape") for start, end in extents
    )


def rewrite_address(
    text: str, module: str, va: int, *, name: str, syntax: Any = None, source_syntax: Any = None
) -> str:
    """A copied definition receives only the destination address."""
    from rebrew.metadata.anchors import add_address_anchor, parse_address_anchors

    anchors = parse_address_anchors(text, syntax=source_syntax)
    removed = {a.line for a in anchors if a.kind == "FUNCTION" and a.name == name}
    body = "".join(
        line
        for i, line in enumerate(split_source_lines(text, keepends=True), 1)
        if i not in removed
    )
    return add_address_anchor(body, module, va, name, syntax=syntax)


def _strip_claim(block: str, claim: tuple[str, int], *, syntax: Any = None) -> str:
    """Remove one superseded address while preserving the declaration and other targets."""
    from rebrew.metadata.anchors import parse_address_anchors

    claim_module = preset_module_key(claim[0])
    removed = {
        a.line
        for a in parse_address_anchors(block, syntax=syntax)
        if preset_module_key(a.module) == claim_module and a.va == claim[1]
    }
    return "".join(
        ("\r\n" if line.endswith("\r\n") else "\n" if line.endswith("\n") else "")
        if i in removed
        else line
        for i, line in enumerate(split_source_lines(block, keepends=True), 1)
    )


def _retire_shared_stub(cfg: ProjectConfig, path: Path, claim: tuple[str, int]) -> bool:
    """Delete only an unowned single-body stub; return whether it was retired."""
    from rebrew.c_syntax.parser import find_c_function_definitions, find_variable_roles
    from rebrew.metadata.anchors import parse_address_anchors
    from rebrew.metadata.functions import load_metadata
    from rebrew.utils import SOURCE_BACKUP_DIRNAME, source_backup

    text, encoding = read_source_text(path)
    syntax = getattr(cfg, "address_comments", None)
    kept = _strip_claim(text, claim, syntax=syntax)
    indexes = parse_address_anchors(kept, syntax=syntax)
    definitions, _declarations, _uses = find_variable_roles(text)
    # Indexed file probe: the stores are cached, but a full-table scan per
    # retired stub is O(rows) per import in a batch; file_backed_by_metadata
    # uses the memoized file indexes for both stores.
    from rebrew.metadata.bindings import file_backed_by_metadata

    remaining = file_backed_by_metadata(
        path,
        cfg.metadata_dir,
        project_root=getattr(cfg, "root", None),
        function_entries=load_metadata(cfg.metadata_dir, deepcopy=False, slim=True),
    )
    if remaining or indexes or definitions or len(find_c_function_definitions(text)) != 1:
        if kept != text:
            with source_backup(
                path,
                text,
                encoding,
                Path(cfg.root) / ".rebrew" / SOURCE_BACKUP_DIRNAME,
                label="shared-import",
                keep=True,
            ):
                atomic_write_text(path, kept, encoding=encoding)
        return False
    path.unlink()
    return True


# ---------------------------------------------------------------------------
# Shared promotion and import operations
# ---------------------------------------------------------------------------


def promote_to_shared(
    cfg_src: ProjectConfig,
    src_file: str,
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Move a per-target source into ``src/shared`` preserving relative path.

    Other targets' scans see only files under the shared root. Moves
    ``<reversed_dir>/<src_file>`` to ``<shared_dir>/<src_file>`` (creating
    parents), refusing when the shared dir is disabled, the source is missing,
    or the destination exists with different bytes. ``(module, va)`` keys stay;
    rows whose ``file`` named the old path are retargeted in both metadata stores.

    Returns a dict with ``action`` ``promoted`` / ``would-promote`` /
    ``already-shared`` / ``error`` and the shared-relative ``filepath``. A
    source already shared is a successful no-op (no nested tree or
    self-overwrite); a replay after the move but before the metadata update
    finishes that update.
    """
    shared_root = getattr(cfg_src, "shared_dir", None)
    if shared_root is None:
        return {
            "action": "error",
            "status": "NO_SHARED_DIR",
            "filepath": src_file,
            "message": "shared_dir is disabled; set project.shared_dir first",
        }
    shared_path = Path(shared_root).resolve()

    def _res(action: str, message: str, status: str = "") -> dict[str, Any]:
        return {"action": action, "status": status, "filepath": src_file, "message": message}

    src_path = contained_path(source_roots(cfg_src), src_file)
    shared_candidate = contained_path(shared_path, src_file)
    if (
        (src_path is None or not src_path.is_file())
        and shared_candidate is not None
        and shared_candidate.is_file()
    ):
        # After a completed move, accept the shared copy so a retry can finish the retarget.
        src_path = shared_candidate
    if src_path is None:
        return _res("error", f"file escapes its tree: {src_file!r}", "READ_ERROR")
    if not src_path.is_file():
        return _res("error", f"source not found: {src_path}", "READ_ERROR")
    if src_path.is_relative_to(shared_path):
        if not dry_run and getattr(cfg_src, "metadata_dir", None) is not None:
            previous = Path(cfg_src.reversed_dir).resolve() / src_path.relative_to(shared_path)
            if not previous.exists():
                retarget_moved_identity(cfg_src, previous, src_path)
        return _res("already-shared", f"source is already in the shared tree: {src_path}")
    dst_path = contained_path(shared_root, src_file)
    if dst_path is None:
        return _res("error", f"file escapes its tree: {src_file!r}", "READ_ERROR")
    if dst_path.exists():
        if not dry_run:
            try:
                interrupted_copy = (
                    src_path.is_file()
                    and dst_path.is_file()
                    # Chunked equality: size shortcut + first-difference exit,
                    # instead of hashing both whole files to guess equality.
                    and files_equal(src_path, dst_path)
                )
            except OSError:
                interrupted_copy = False
            if interrupted_copy:
                # A cross-filesystem move interrupted between copy and unlink:
                # equal bytes prove the copy, so finish instead of refusing.
                try:
                    src_path.unlink()
                except OSError as exc:
                    return _res("error", str(exc), "WRITE_ERROR")
                retarget_moved_identity(cfg_src, src_path, dst_path)
                return _res("promoted", f"completed interrupted move from {src_path} to {dst_path}")
        return _res("error", f"shared destination already exists: {dst_path}", "TARGET_CONFLICT")
    if dry_run:
        return _res("would-promote", f"would move {src_path} to {dst_path}")
    try:
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        # shared_dir is config-set and may sit on another mount; rename raises EXDEV there.
        shutil.move(src_path, dst_path)
    except OSError as exc:
        return _res("error", str(exc), "WRITE_ERROR")
    retarget_moved_identity(cfg_src, src_path, dst_path)
    return _res("promoted", f"moved {src_path} to {dst_path}")


def retarget_moved_identity(cfg: Any, old_path: Path, new_path: Path) -> None:
    """Point function and data rows from *old_path* at *new_path*.

    Identity is the row's ``file``, not a binding that travels with the bytes.
    Paths the store refuses (absolute, ``..``) are left unchanged. Publication
    errors propagate so a replay can retry.
    """
    meta = getattr(cfg, "metadata_dir", None)
    if meta is None:
        return
    from rebrew.metadata.data import load_data_metadata, record_data_rows
    from rebrew.metadata.functions import (
        identity_file,
        load_metadata,
        record_function_rows,
        validate_identity_file,
    )

    try:
        old_rel = validate_identity_file(identity_file(old_path, meta))
        new_rel = validate_identity_file(identity_file(new_path, meta))
    except ValueError:
        return
    if old_rel == new_rel:
        return
    old_key = old_rel.replace("\\", "/")

    def _matches(entry: dict[str, Any]) -> bool:
        return str(entry.get("file") or "").replace("\\", "/") == old_key

    rows = [
        {"module": module, "va": va, "identity": {"file": new_rel}}
        for (module, va), entry in load_metadata(meta, deepcopy=False).items()
        if _matches(entry)
    ]
    if rows:
        record_function_rows(meta, rows)
    data_rows = [
        {"module": module, "va": va, "identity": {"file": new_rel}}
        for (module, va), entry in load_data_metadata(meta, deepcopy=False).items()
        if _matches(entry)
    ]
    if data_rows:
        record_data_rows(meta, data_rows)


def _import_result(
    dst_va: int,
    src_va: int,
    *,
    action: str,
    status: str,
    filepath: str,
    message: str,
    relocation_bindings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Per-function import result row for the CLI/JSON report.

    ``unresolved_relocations`` lists relocation operands the compare masked
    without proof; in an import they usually name a callee or global by a
    source-target spelling the destination does not define.
    """
    unresolved = _unresolved_operands(relocation_bindings)
    return {
        "dst_va": f"0x{dst_va:08x}",
        "src_va": f"0x{src_va:08x}",
        "score": None,
        "action": action,
        "status": status,
        "filepath": filepath,
        "message": message,
        **({"relocation_bindings": relocation_bindings} if relocation_bindings is not None else {}),
        **({"unresolved_relocations": unresolved} if unresolved else {}),
    }


def _import_error(
    dst_va: int, src_va: int, status: str, message: str, filepath: str
) -> dict[str, Any]:
    """An error :func:`_import_result` row for one failed import."""
    return _import_result(
        dst_va, src_va, action="error", status=status, filepath=filepath, message=message
    )


def _unresolved_operands(bindings: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """Offset, symbol and kind of each operand the destination could not bind."""
    return [
        {"offset": row["offset"], "symbol": row["symbol"], "kind": row["kind"]}
        for row in bindings or []
        if row.get("status") == "UNRESOLVED"
    ]


def _unresolved_message(result_message: str, unresolved: list[dict[str, Any]]) -> str:
    """Skip reason for an import refused because operands stay unresolved."""
    shown = ", ".join(row["symbol"] for row in unresolved[:5])
    more = f" and {len(unresolved) - 5} more" if len(unresolved) > 5 else ""
    return (
        f"{result_message} ({counted(len(unresolved), 'unresolved relocation operand')}: {shown}{more}; "
        "claim not recorded)"
    )


class _UnresolvedImport(Exception):
    """A verified import was refused for unresolved operands; the transaction rolls back."""

    def __init__(self, message: str, status: str, bindings: list[dict[str, Any]]) -> None:
        super().__init__(message)
        self.status = status
        self.bindings = bindings


class _FailedReplacement(Exception):
    """A copy over the destination's own source failed verification; the transaction rolls back."""

    def __init__(self, result: CompareResult) -> None:
        super().__init__(result.message)
        self.result = result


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
    verify_entry_fn: Callable[..., CompareResult] | None = None,
    apply_status_updates_fn: Callable[..., Any] | None = None,
    binary_info: Any | None = None,
) -> dict[str, Any]:
    """Import by recording a destination row for the SHARED source file.

    Unlike :func:`import_function` (which copies into the destination's
    ``reversed_dir``), keeps one file (shared dir if already there, else the
    source target's tree). Compiled and verified against the destination
    binary through the standard verify flow; a match records ``MODULE.0xVA``
    in the destination store, preserving existing bindings and state. The
    destination metadata records the source's flags but no include path (the
    file stays in its own tree).

    Like the copy path, a mismatch reports ``imported-unverified``, never a
    false match.

    When *dst_file* is the destination's existing stub for *dst_va* (not the
    shared file), a matched import retires it only if no other target,
    function or data owner remains; else only the superseded inline claim is
    blanked, preserving line numbers and other owners. An unverified import
    leaves the stub.
    """

    shared_root = getattr(cfg_src, "shared_dir", None)
    shared_path = contained_path(shared_root, src_file) if shared_root is not None else None
    reversed_path = contained_path(source_roots(cfg_src), src_file)
    if reversed_path is None:
        return _import_error(
            dst_va, src_va, "READ_ERROR", f"file escapes reversed_dir: {src_file!r}", src_file
        )
    target_path = (
        shared_path if shared_path is not None and shared_path.is_file() else reversed_path
    )
    try:
        text, _encoding = read_source_text(target_path)
    except OSError as exc:
        return _import_error(dst_va, src_va, "READ_ERROR", str(exc), src_file)
    module = target_module(cfg_dst) or cfg_dst.target_name

    from rebrew.metadata.bindings import (
        FUNCTION_KINDS,
        source_bindings,
        split_address_sections,
    )

    # Bindings from the already-read text; avoid re-opening the file for the
    # destination module, source module, and source_flags lookups below.
    existing = source_bindings(
        text,
        target_path,
        module,
        None,
        cfg_dst.metadata_dir,
        project_root=cfg_dst.root,
    )
    src_module = target_module(cfg_src) or cfg_src.target_name
    src_anns = source_bindings(
        text,
        target_path,
        src_module,
        None,
        getattr(cfg_src, "metadata_dir", None),
    )
    superseded = any(e.va == dst_va for e in existing)
    syntax = getattr(cfg_src, "address_comments", None)
    if syntax != getattr(cfg_dst, "address_comments", None):
        raise ValueError("shared imports require compatible address_comments settings")
    _preamble, blocks = split_address_sections(text, syntax=syntax)
    already_on_source = False
    dst_elsewhere = False
    has_src = False
    for block in blocks:
        from rebrew.metadata.anchors import parse_address_anchors

        claims = [(a.module, a.va) for a in parse_address_anchors(block, syntax=syntax)]
        if (src_module, src_va) in claims:
            has_src = True
            if (module, dst_va) in claims:
                already_on_source = True
        elif (module, dst_va) in claims:
            dst_elsewhere = True
    needs_move = dst_elsewhere and has_src
    # A VA neither in this file nor bound on the source body is a new claim; a
    # failed one must not write STATUS (the file text no longer signals it).
    new_claim = not superseded and not already_on_source

    from rebrew.metadata.functions import get_entry

    # Managed identities can bind another definition in this same file.
    name, symbol = symbol_for_va(text, src_module, src_va, target_path.stem, syntax=syntax)
    if fold_ident(name) == fold_ident(target_path.stem):
        for ann in src_anns:
            if ann.va == src_va and ann.name and ann.kind in FUNCTION_KINDS:
                name, symbol = ann.name, ann.symbol or ("_" + ann.name)
                break
    prior = get_entry(cfg_dst.metadata_dir, dst_va, module)
    from rebrew.metadata.binding_history import retired_binding

    if retired_binding(prior):
        # Refuse up front; the identity write would refuse after the size write landed.
        raise ValueError("retired source bindings require an explicit reviewed rebind")
    if prior.get("symbol") and prior["symbol"] != symbol:
        needs_move = True

    if dry_run:
        if needs_move:
            note = f"would retarget {module} 0x{dst_va:x} onto the 0x{src_va:x} body"
        elif dst_file:
            note = f"would supersede {dst_file}"
        else:
            note = f"would record {module} 0x{dst_va:x}"
        return _import_result(
            dst_va,
            src_va,
            action="would-import-shared",
            status="",
            filepath=rel_display_path(target_path, cfg_dst.reversed_dir),
            message=note,
        )

    if verify_entry_fn is None:
        raise ValueError("verify_entry_fn is required")
    if apply_status_updates_fn is None:
        raise ValueError("apply_status_updates_fn is required")

    from rebrew.metadata.bindings import SourceBinding
    from rebrew.metadata.functions import remove_field

    src_flags = source_flags(cfg_src, target_path, src_va, annotations=src_anns)
    # No source-dir /I (unlike the copy path): relative #includes resolve from
    # the file's own directory (compiler/compile.py adds src_parent). An absolute
    # ``/I<parent>`` bakes one checkout path into metadata and breaks on
    # promote or clone (guild-rebrew GOLDTL.0x004c75e0).
    cflags = src_flags.strip()
    # Record flags only when they differ from the inherited value; otherwise
    # each row is lint W029 noise (guild-rebrew: 25 imports, 25 W029 rows).
    inherited = str(getattr(cfg_dst, "cflags", "") or "").strip()
    # Relative to the destination's reversed_dir (a shared file is ``../shared/f.c``).
    rel_dst = rel_display_path(target_path, cfg_dst.reversed_dir)
    entry = SourceBinding(
        va=dst_va,
        name=name,
        symbol=symbol,
        size=dst_size,
        filepath=rel_dst,
        kind="FUNCTION",
        status="STUB",
        module=module,
        cflags=cflags,
    )
    # Removing a superseded address preserves physical lines and C semantics.
    # Compare the exact candidate bytes so the stored input hash names that source.
    candidate = _strip_claim(text, (module, dst_va), syntax=syntax) if needs_move else text
    from rebrew.utils import SOURCE_BACKUP_DIRNAME, source_backup

    with source_backup(
        target_path,
        text,
        _encoding,
        Path(cfg_dst.root) / ".rebrew" / SOURCE_BACKUP_DIRNAME,
        label="shared-import",
        keep=candidate != text,
    ):
        try:
            if candidate != text:
                atomic_write_text(target_path, candidate, encoding=_encoding)
            result, body = verify_import(
                entry,
                cfg_dst,
                cache=cache,
                name_to_va=name_to_va,
                verify_entry_fn=verify_entry_fn,
                binary_info=binary_info,
            )
        except BaseException:
            if candidate != text:
                atomic_write_text(target_path, text, encoding=_encoding)
            raise
        unresolved = _unresolved_operands(result.relocation_bindings)
        unresolved_refused = require_resolved and result.matched and bool(unresolved)
        if (not result.matched or unresolved_refused) and candidate != text:
            atomic_write_text(target_path, text, encoding=_encoding)
    if unresolved_refused:
        return _import_result(
            dst_va,
            src_va,
            action="skipped-unresolved",
            status=result.status,
            filepath=rel_dst,
            message=_unresolved_message(result.message, unresolved),
            relocation_bindings=result.relocation_bindings,
        )
    # A failed new claim or failed move must not promote STATUS; an existing
    # claim on the source body still records the verify result.
    reject = (not result.matched) and (new_claim or needs_move)
    action = "imported-shared" if result.matched else "imported-unverified"
    message = result.message
    if body is not None and not reject:
        message = f"{message} {_merged_entry_note(body)}".strip()
    if reject:
        action = "skipped-unverified"
        message = (
            f"{message} (destination already annotates this VA; claim not recorded)"
            if dst_file
            else f"{message} (claim not recorded)"
        )
    else:
        if result.matched:
            from rebrew.metadata.functions import identity_file, record_function_identity

            record_function_identity(
                cfg_dst.metadata_dir,
                module=module,
                va=dst_va,
                file=identity_file(target_path, cfg_dst.metadata_dir),
                kind="FUNCTION",
                name=name,
                symbol=symbol,
                size=body if body is not None else dst_size,
                overwrite_name=True,
            )
            if needs_move:
                message = (
                    f"{message} (retargeted {module} 0x{dst_va:x} onto the 0x{src_va:x} body)"
                ).strip()
        fields_to_set: dict[str, Any] = {}
        if body is not None and not result.matched:
            fields_to_set["size"] = body
        if cflags and cflags != inherited:
            fields_to_set["cflags"] = cflags
        if fields_to_set:
            from rebrew.metadata.functions import set_fields

            set_fields(
                cfg_dst.metadata_dir,
                dst_va,
                fields_to_set,
                module=module,
                updated_by="cross-import",
            )
        if not (cflags and cflags != inherited):
            remove_field(cfg_dst.metadata_dir, dst_va, "cflags", module)
        apply_status_updates_fn([(entry, result.status, result.delta)], cfg_dst)
    if result.matched and dst_file:
        stub_path = contained_path(source_roots(cfg_dst), dst_file)
        if stub_path is not None and stub_path != target_path and stub_path.is_file():
            try:
                retired = _retire_shared_stub(cfg_dst, stub_path, (module, dst_va))
                note = (
                    f"superseded {dst_file}"
                    if retired
                    else f"kept {dst_file}: other source owners remain"
                )
                message = f"{message} ({note})".strip()
            except OSError as exc:
                return _import_result(
                    dst_va,
                    src_va,
                    action="error",
                    status=result.status,
                    filepath=rel_dst,
                    message=f"shared import verified but stub removal failed: {exc}",
                )
    return _import_result(
        dst_va,
        src_va,
        action=action,
        status=result.status,
        filepath=rel_dst,
        message=message,
        relocation_bindings=result.relocation_bindings,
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
    shared_preamble_fn: Callable[..., str] | None = None,
    verify_entry_fn: Callable[..., CompareResult] | None = None,
    apply_status_updates_fn: Callable[..., Any] | None = None,
    binary_info: Any | None = None,
) -> dict[str, Any]:
    """Import the matched source function *src_file* into the destination.

    Writes pure C to the destination's reversed_dir (*dst_file*, else the
    source's relative path), records the ``MODULE.0xVA`` row, compiles,
    verifies and promotes STATUS via ``verify_entry`` +
    ``apply_status_updates``. Over the destination's own definition, a failing
    copy is rolled back (``skipped-unverified``) and a verified one leaves the
    replaced text in ``.rebrew/source-backups/``. Recorded flags include the
    source's directory so relative ``#include``s resolve.

    *dry_run* writes and verifies nothing; the result carries the planned action.

    Returns a per-function result dict for the CLI/JSON report.
    """

    src_path = contained_path(source_roots(cfg_src), src_file)
    if src_path is None:
        return _import_error(
            dst_va, src_va, "READ_ERROR", f"file escapes reversed_dir: {src_file!r}", src_file
        )
    try:
        text, src_encoding = read_source_text(src_path)
    except OSError as exc:
        return _import_error(dst_va, src_va, "READ_ERROR", str(exc), src_file)

    module = target_module(cfg_dst) or cfg_dst.target_name
    src_module = target_module(cfg_src) or cfg_src.target_name
    from rebrew.metadata.bindings import FUNCTION_KINDS, read_source_bindings

    donor_anns = read_source_bindings(
        src_path,
        target_name=src_module,
        metadata_dir=cfg_src.metadata_dir,
        project_root=cfg_src.root,
    )
    donor = next(
        (ann for ann in donor_anns if ann.va == src_va and ann.kind in FUNCTION_KINDS),
        None,
    )
    extracted = (
        extract_function_text(text, donor.name, shared_preamble_fn=shared_preamble_fn)
        if donor is not None
        else None
    )
    if donor is None or extracted is None:
        return _import_error(
            dst_va,
            src_va,
            "NO_DEFINITION",
            f"source {src_file} has no definition for 0x{src_va:x}",
            src_file,
        )
    copied_name = donor.name
    copied_symbol = donor.symbol or ("_" + donor.name)
    rewritten = rewrite_address(
        extracted,
        module,
        dst_va,
        name=copied_name,
        syntax=getattr(cfg_dst, "address_comments", None),
        source_syntax=getattr(cfg_src, "address_comments", None),
    )
    if dst_file is None:
        # Keep the source's relative path: one destination file per source
        # file (no bare-name collisions) at the depth its relative #includes assume.
        dst_file = src_file if not Path(src_file).is_absolute() else src_path.name
    dst_path = contained_path(source_roots(cfg_dst), dst_file)
    rel_dst = str(Path(dst_file))
    if dst_path is None:
        return _import_error(
            dst_va,
            src_va,
            "READ_ERROR",
            f"destination file escapes reversed_dir: {dst_file!r}",
            rel_dst,
        )

    from rebrew.metadata.coordinated import coordinated_inputs, coordinated_transaction

    expected = coordinated_inputs(cfg_dst.metadata_dir, [dst_path]) if not dry_run else {}

    # Refuse to clobber: the copy writes ONE function over the whole file, safe
    # only when it holds just the destination's own block. In a unified tree
    # (``shared_dir``) it is usually the SOURCE file with co-resident
    # functions, which a write would delete while duplicating the body
    # (C2084); use ``--shared``. Checked before the dry-run return so the
    # preview lists it.
    dst_encoding = src_encoding
    replaced: str | None = None
    if dst_path.exists():
        from rebrew.metadata.bindings import source_bindings
        from rebrew.source.layout import source_layout

        try:
            dst_text, dst_encoding = read_source_text(dst_path)
        except OSError as exc:
            return _import_error(dst_va, src_va, "READ_ERROR", str(exc), rel_dst)
        existing = source_bindings(
            dst_text,
            dst_path,
            None,
            None,
            cfg_dst.metadata_dir,
            project_root=cfg_dst.root,
        )
        own = [
            entry
            for entry in existing
            if entry.va == dst_va
            and preset_module_key(entry.module) == preset_module_key(module)
            and entry.kind in FUNCTION_KINDS
        ]
        other = [entry for entry in existing if entry not in own]
        src_module = target_module(cfg_src) or cfg_src.target_name
        # Reuse the already-loaded destination text (no second disk read).
        src_in_file = any(
            e.va == src_va
            for e in source_bindings(
                dst_text,
                dst_path,
                src_module,
                None,
                cfg_src.metadata_dir,
                project_root=cfg_src.root,
            )
        )
        raw, spans = source_layout(dst_text)
        definitions = [span for span in spans if span.kind in {"function", "storage"}]
        preamble = [raw[span.start : span.end] for span in spans if span.kind == "preamble"]
        preamble_changed = False
        if preamble:
            replacement, replacement_spans = source_layout(rewritten)
            preamble_changed = preamble != [
                replacement[span.start : span.end]
                for span in replacement_spans
                if span.kind == "preamble"
            ]
        if (
            src_in_file
            or other
            or len(own) != 1
            or len(definitions) != 1
            or definitions[0].kind != "function"
            or definitions[0].name != own[0].name
            or definitions[0].inside_pp
            or preamble_changed
        ):
            if src_in_file:
                why = (
                    f"the source body already lives in {rel_dst}. Recording the "
                    "destination row on it (--shared) is the shared import, not "
                    "a copy. Copying would delete the file's other functions and "
                    "duplicate this body"
                )
            elif other:
                why = (
                    f"destination {rel_dst} already annotates VA "
                    f"0x{other[0].va:x}; remove/rename it or import to a "
                    "different file"
                )
            elif not own:
                why = (
                    f"destination {rel_dst} exists without a binding for this VA "
                    "copying would overwrite a file this VA does not own"
                )
            else:
                why = (
                    f"destination {rel_dst} does not contain only the selected function definition"
                )
            return _import_result(
                dst_va,
                src_va,
                action="error",
                status="TARGET_CONFLICT",
                filepath=rel_dst,
                message=why,
            )
        replaced = dst_text

    if dry_run:
        return _import_result(
            dst_va,
            src_va,
            action="would-import",
            status="",
            filepath=rel_dst,
            message="",
        )

    if verify_entry_fn is None:
        raise ValueError("verify_entry_fn is required")
    if apply_status_updates_fn is None:
        raise ValueError("apply_status_updates_fn is required")

    # Verify and promote STATUS like `rebrew verify` (a wrong match becomes
    # NEAR_MATCHING/STUB). A failing new file stays unpromoted; a failing copy
    # over the destination's own source is rolled back.
    from rebrew.metadata.bindings import SourceBinding
    from rebrew.metadata.functions import update_field

    # The copy needs the source's flags and its directory on the include path
    # (MSVC resolves `#include "../../Units/Error/error.h"` against it), else
    # C1083 and no effective CFLAGS. The absolute path breaks on clone/move;
    # the shared path avoids that.
    src_flags = source_flags(cfg_src, src_path, src_va, annotations=donor_anns)
    include = "-I" if cfg_dst.posix_style else "/I"
    cflags = f"{src_flags} {include}{src_path.parent}".strip()
    from rebrew.metadata.functions import identity_file, record_function_identity

    entry = SourceBinding(
        va=dst_va,
        name=copied_name,
        symbol=copied_symbol,
        size=dst_size,
        filepath=rel_dst,
        kind="FUNCTION",
        status="STUB",
        module=module,
        cflags=cflags,
    )
    encoded = rewritten.encode(dst_encoding)
    published = False
    try:
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        with coordinated_transaction(
            cfg_dst.metadata_dir, [dst_path], expected_inputs=expected, allow_unconfigured=True
        ) as staged:
            staged.publish(dst_path, encoded)
            published = True
            # Verify reads the new owner row and source together.
            record_function_identity(
                cfg_dst.metadata_dir,
                module=module,
                va=dst_va,
                file=identity_file(dst_path, cfg_dst.metadata_dir),
                kind="FUNCTION",
                name=copied_name,
                symbol=copied_symbol,
                size=dst_size,
            )
            update_field(
                cfg_dst.metadata_dir, dst_va, "cflags", cflags, module, updated_by="cross-import"
            )
            result, body = verify_import(
                entry,
                cfg_dst,
                cache=cache,
                name_to_va=name_to_va,
                verify_entry_fn=verify_entry_fn,
                binary_info=binary_info,
            )
            if replaced is not None and not result.matched:
                raise _FailedReplacement(result)
            message = result.message
            if (
                require_resolved
                and result.matched
                and _unresolved_operands(result.relocation_bindings)
            ):
                raise _UnresolvedImport(
                    result.message, result.status, result.relocation_bindings or []
                )
            if replaced is not None:
                from rebrew.utils import SOURCE_BACKUP_DIRNAME, source_backup

                # Taken once the copy is kept (a rollback leaves no pre-image);
                # the original stays staged aside until the transaction ends.
                with source_backup(
                    dst_path,
                    replaced,
                    dst_encoding,
                    Path(cfg_dst.root) / ".rebrew" / SOURCE_BACKUP_DIRNAME,
                    label="cross-import",
                    keep=True,
                ) as backup:
                    pass
                if backup is not None:
                    kept_at = rel_display_path(backup, Path(cfg_dst.root))
                    message = f"{message} (replaced source kept at {kept_at})"
            if result.matched:
                record_function_identity(
                    cfg_dst.metadata_dir,
                    module=module,
                    va=dst_va,
                    file=identity_file(dst_path, cfg_dst.metadata_dir),
                    kind="FUNCTION",
                    name=copied_name,
                    symbol=copied_symbol,
                    size=body or 0,
                    overwrite_name=True,
                )
            if body is not None:
                if not result.matched:
                    update_field(
                        cfg_dst.metadata_dir,
                        dst_va,
                        "size",
                        body,
                        module,
                        updated_by="cross-import",
                    )
                message = f"{message} {_merged_entry_note(body)}".strip()
            apply_status_updates_fn([(entry, result.status, result.delta)], cfg_dst)
    except _FailedReplacement as failed:
        return _import_result(
            dst_va,
            src_va,
            action="skipped-unverified",
            status=failed.result.status,
            filepath=rel_dst,
            message=f"{failed.result.message} (the destination's own source was kept)",
            relocation_bindings=failed.result.relocation_bindings,
        )
    except _UnresolvedImport as refused:
        return _import_result(
            dst_va,
            src_va,
            action="skipped-unresolved",
            status=refused.status,
            filepath=rel_dst,
            message=_unresolved_message(str(refused), _unresolved_operands(refused.bindings)),
            relocation_bindings=refused.bindings,
        )
    except OSError as exc:
        if published:
            raise
        return _import_result(
            dst_va,
            src_va,
            action="error",
            status="WRITE_ERROR",
            filepath=rel_dst,
            message=str(exc),
        )

    action = "imported" if result.matched else "imported-unverified"
    return _import_result(
        dst_va,
        src_va,
        action=action,
        status=result.status,
        filepath=rel_dst,
        message=message,
        relocation_bindings=result.relocation_bindings,
    )


def symbol_for_va(
    text: str, module: str, va: int, fallback: str, *, syntax: Any = None
) -> tuple[str, str]:
    """The C definition attached to a target address, with native symbol decoration."""
    from rebrew.metadata.anchors import parse_address_anchors
    from rebrew.metadata.bindings import derive_c_symbol

    module_key = preset_module_key(module)
    for anchor in parse_address_anchors(text, syntax=syntax):
        if preset_module_key(anchor.module) == module_key and anchor.va == va:
            return anchor.name, derive_c_symbol(anchor.name, anchor.prototype)
    return fallback, "_" + fallback


def source_flags(
    cfg_src: ProjectConfig,
    src_path: Path,
    src_va: int,
    *,
    annotations: list[Any] | None = None,
) -> str:
    """The source entry's effective flags: stored CFLAGS, else preset, else default.

    The copy needs its source build's flags: MSVCRT built at ``/O1`` will not
    compare under the destination's ``/O2``.

    Pass *annotations* when the caller already loaded bindings for *src_path*
    so this path does not re-read the file.
    """
    from rebrew.compiler.overrides import resolve_cflags
    from rebrew.metadata.bindings import read_source_bindings

    if annotations is None:
        try:
            anns = read_source_bindings(
                src_path,
                target_name=target_module(cfg_src),
                metadata_dir=cfg_src.metadata_dir,
                project_root=cfg_src.root,
            )
        except OSError:
            anns = []
    else:
        anns = annotations
    target_key = preset_module_key(target_module(cfg_src) or "")
    for ann in anns:
        if ann.va == src_va and preset_module_key(ann.module) == target_key:
            return resolve_cflags(cfg_src, ann.cflags, ann.module)
    return resolve_cflags(cfg_src, "", "")
