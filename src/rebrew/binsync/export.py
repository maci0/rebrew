"""export.py — Export Rebrew symbols and types to a BinSync state directory.

Write function names, types, comments and global data for BinSync-aware
decompilers. The state directory contains:

- ``metadata.toml`` and ``binary_hash`` for the user and target identity
- ``functions/<hex>.toml`` for source-bound and catalog functions
- ``global_vars.toml`` for source globals and named data rows
- ``comments.toml`` for comments and provenance
- ``structs/<name>.toml``, ``enums.toml`` and ``typedefs.toml`` for types
- ``manifest.toml`` for export freshness

Rebrew keeps STATUS and CFLAGS in ``rebrew-functions.toml``.
"""

from __future__ import annotations

import logging
from contextlib import ExitStack
from dataclasses import dataclass
lazy from pathlib import Path
lazy from typing import Any

import typer
lazy import tomlkit
lazy from tomlkit.exceptions import TOMLKitError

from rebrew.binsync.repo import (
    USER_HELP,
    checkout_user_branch,
    is_binsync_repo,
    repo_git_locked,
    resolve_user,
)
from rebrew.cli import TargetOption, console, error_exit, json_print, require_config, run_standalone
from rebrew.errors import RebrewError
lazy from rebrew.binsync import serial
lazy from rebrew.binsync.git import git_failure, run_git
lazy from rebrew.binsync.state import (
    acknowledge_sync,
    artifact_hash,
    keys_by_va,
    load_sync_baseline,
    local_sync_records,
    merge_sync_record,
    remote_sync_records,
    result_count,
    result_paths,
    sync_health,
    sync_health_messages,
    type_sync_records,
)
lazy from rebrew.catalog import scan_reversed_dir
lazy from rebrew.config import ProjectConfig
lazy from rebrew.metadata.bindings import SourceBinding as _SourceBinding
lazy from rebrew.metadata.bindings import span_contains_factory
lazy from rebrew.metadata.document import stamp_now
lazy from rebrew.utils import (
    counted,
    counted_kinds,
    error_text,
    is_safe_c_ident,
    md5_file,
    parse_int_literal,
    strip_body,
    try_parse_int,
    untrusted_ident,
    warnings_filters_locked,
)

app = typer.Typer(
    help="Export Rebrew symbols and types to a BinSync state directory.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew binsync export ./binsync_state  # Export symbols and types\n\n"
        "  rebrew binsync export ./state --dry-run  # Preview without writing\n\n"
        "  rebrew binsync export ./state --json\n\n"
        "  rebrew binsync export ./state --module SERVER  # Export one module only\n\n"
        "  rebrew binsync export ./state --git  # Export + git commit\n\n"
        "[dim]Produces BinSync-compatible TOML layout: functions/, global_vars.toml, structs/. BinSync-native fields only (STATUS/CFLAGS stay in rebrew-functions.toml).[/dim]"
    ),
)

logger = logging.getLogger(__name__)


class StateCommitError(RebrewError, RuntimeError):
    """Git could not stage or commit a BinSync state directory the export wrote."""


@dataclass(frozen=True, slots=True)
class _CatalogFunction:
    """A catalog-only function, shaped like the annotation the export reads.

    Everything the export reads through ``getattr`` with a default (``symbol``,
    ``note``, ``ghidra``, ``prototype``, ``locals``, ``comments``) is absent by
    design: a discovered function has no source annotation to carry it.
    """

    va: int
    size: int
    name: str


# ---------------------------------------------------------------------------
# Global type resolution
# ---------------------------------------------------------------------------


def _as_int(value: object, *, field: str = "") -> int:
    """Best-effort int from a metadata value (accepts decimal/hex strings).

    Finite integral floats (``16.0``) are accepted; non-integral floats and
    bools are rejected (``int(True)`` would invent size 1; ``int(12.9)``
    would truncate).  An unparseable value falls back to zero and is
    logged: a silently zero size/offset exports a wrong artifact that
    looks valid downstream (silent data loss).
    """
    if value is None:
        return 0
    if isinstance(value, bool):
        logger.warning("binsync export: %s=%r is not an int; using default %d", field, value, 0)
        return 0
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if value.is_integer() and abs(value) < 1e15:
            return int(value)
        logger.warning(
            "binsync export: %s=%r is not an integral int; using default %d", field, value, 0
        )
        return 0
    try:
        return parse_int_literal(str(value))
    except ValueError:
        logger.warning("binsync export: %s=%r is not an int; using default %d", field, value, 0)
        return 0


def _as_nonneg_int(value: object, *, field: str = "") -> int:
    """Non-negative size/extent from metadata; negative values fall back to 0.

    Stack-frame offsets may be negative and use :func:`_as_int` directly.
    Function, global, and member *sizes* cannot: a negative size exported
    into BinSync TOML is read back as a real extent and shrinks or inverts
    layout (``next_offset = offset + (-3)``).
    """
    parsed = _as_int(value, field=field)
    if parsed < 0:
        logger.warning("binsync export: %s=%r is negative; using default %d", field, value, 0)
        return 0
    return parsed


def _write_function_toml(
    path: Path,
    *,
    name: str,
    va: int,
    size: int,
    prototype: str,
    locals_map: dict[int, dict[str, object]] | None = None,
) -> None:
    """Write one declib ``Function`` artifact.

    Carries the name, addr, size, prototype (body-stripped), and any stack
    variables from the LOCALS metadata.  rebrew's note/ghidra provenance and
    per-instruction comments live in ``comments.toml`` (see
    :func:`_write_comments_toml`), which is where upstream keeps them.
    """
    sig = strip_body(prototype) if prototype else ""
    func = serial.new_function(va, size, name=name or None, prototype=sig or None)
    for offset, variable in (locals_map or {}).items():
        serial.add_stack_variable(
            func,
            offset=offset,
            name=str(variable.get("name") or ""),
            type_=str(variable.get("type") or "") or None,
            size=_as_nonneg_int(variable.get("size"), field=f"{va:#x} local size") or None,
            addr=va,
        )
    serial.dump_artifact(path, func)


def _write_comments_toml(path: Path, comments: list[tuple[int, int, str]]) -> None:
    """Write declib ``Comment`` artifacts keyed by address."""
    artifacts = [
        serial.new_comment(addr, func_addr, comment)
        for addr, func_addr, comment in sorted(comments)
    ]
    serial.dump_many(path, "comment", artifacts, key="addr")


def _write_global_vars_toml(
    path: Path, globals_list: list[tuple[int, str, int, str, str | None]]
) -> None:
    """Write declib ``GlobalVariable`` artifacts keyed by address.

    Section is not part of declib's ``GlobalVariable``; import/overlay derive
    it from the binary by address instead of carrying it in the state.
    """
    artifacts = [
        serial.new_global_variable(va, name, type_ or "char", size if size > 0 else None)
        for va, name, size, type_, _section in sorted(globals_list)
    ]
    serial.dump_many(path, "global_variable", artifacts, key="addr")


# ---------------------------------------------------------------------------
# Struct field extraction
# ---------------------------------------------------------------------------


def _write_struct_toml(
    path: Path, name: str, fields: list[dict[str, Any]] | None = None, total_size: int | None = None
) -> None:
    """Write one declib ``Struct`` artifact (members keyed by byte offset).

    Missing member offsets/sizes are filled from the field order and
    :func:`rebrew.c_syntax.types.type_size`.
    """
    from rebrew.c_syntax.types import type_size

    members: dict[int, tuple[str, str | None, int | None]] = {}
    next_offset = 0
    for field in fields or []:
        member_name = str(field.get("name") or "")
        if not member_name:
            continue
        member_type = str(field.get("type") or "int")
        size = field.get("size")
        offset = field.get("offset")
        if offset is None:
            offset = next_offset
        # Untrusted remote value: bare int() truncates 12.9, accepts True as 1,
        # raises OverflowError on inf; _as_int, like every size/offset here.
        member_offset = _as_int(offset, field=f"struct {name} member {member_name} offset")
        if member_offset < 0:
            raise ValueError(
                f"struct {name}: member {member_name} has negative offset {member_offset}"
            )
        member_size = (
            _as_int(size, field=f"struct {name} member {member_name} size")
            if size is not None
            else (type_size(member_type) or 0)
        )
        if member_size < 0:
            raise ValueError(f"struct {name}: member {member_name} has negative size {member_size}")
        members[member_offset] = (member_name, member_type, member_size)
        next_offset = member_offset + member_size
    extent = max((off + (m[2] or 0) for off, m in members.items()), default=0)
    size_total = total_size if total_size is not None else extent
    if size_total < extent:
        raise ValueError(f"struct {name}: size {size_total} is smaller than member extent {extent}")
    serial.dump_artifact(path, serial.new_struct(name, size_total, members))


# ---------------------------------------------------------------------------
# Enum / typedef extraction
# ---------------------------------------------------------------------------


def _write_enums_toml(path: Path, enums: dict[str, tuple[str, dict[str, int]]]) -> None:
    """Write declib ``enums.toml`` (``Enum.dumps_many`` keyed by name).

    declib's Enum carries only the name and member values; the raw body text
    that :func:`collect_enum_definitions` collected is not representable and
    is dropped (import synthesizes a typedef from name + members).
    """
    artifacts = [serial.new_enum(name, members) for name, (_raw, members) in sorted(enums.items())]
    serial.dump_many(path, "enum", artifacts, key="name")


def _write_typedefs_toml(path: Path, typedefs: dict[str, tuple[str, str]]) -> None:
    """Write declib ``typedefs.toml`` (``Typedef.dumps_many`` keyed by name)."""
    artifacts = [
        serial.new_typedef(name, underlying)
        for name, (_raw, underlying) in sorted(typedefs.items())
    ]
    serial.dump_many(path, "typedef", artifacts, key="name")


# ---------------------------------------------------------------------------
# Validation + git helpers
# ---------------------------------------------------------------------------


def _validate_binsync_dir(
    outdir: Path,
    *,
    known_valid_funcs: set[str] | None = None,
    validated_globals: list[tuple[int, str, int, str, str | None]] | None = None,
) -> list[str]:
    """Validate a written declib BinSync state directory; return warning strings."""
    warnings: list[str] = []
    funcs_dir = outdir / serial.FUNCTIONS_DIR
    if funcs_dir.is_dir():
        for toml_path in funcs_dir.glob("*.toml"):
            if known_valid_funcs is not None and toml_path.name in known_valid_funcs:
                continue
            func = serial.load_artifact(toml_path, "function")
            if func is None:
                warnings.append(f"{toml_path.name}: unparseable Function artifact")
                continue
            if func.addr is None:
                warnings.append(f"{toml_path.name}: missing addr")
            if not func.name:
                warnings.append(f"{toml_path.name}: missing name")
    if validated_globals is not None:
        for addr, name, *_rest in validated_globals:
            if addr is None or not name:
                warnings.append("global_vars.toml: entry missing addr/name")
    else:
        gv = outdir / serial.GLOBAL_VARS_FILE
        if gv.exists():
            for gvar in serial.load_many(gv, "global_variable"):
                if gvar.addr is None or not gvar.name:
                    warnings.append("global_vars.toml: entry missing addr/name")
    return warnings


def _git_commit_state_dir(state_dir: Path, target: str) -> str | None:
    """Stage + commit the BinSync state directory.

    Returns the new commit hash, or ``None`` (with a console note) when there is
    nothing to commit or no repository or git to commit with.  Raises
    :class:`StateCommitError` when ``git add`` or ``git commit`` fails or times out.
    """
    git_dir = state_dir / ".git"
    if not git_dir.exists():
        console.print(
            f"[yellow]warning:[/yellow] {state_dir} is not a git repository, skipping git commit"
        )
        return None
    probe = run_git(state_dir, "--version", timeout=5)
    if probe.returncode == 127:
        console.print("[yellow]warning:[/yellow] git not found, skipping commit")
        return None

    result = run_git(state_dir, "add", "-A", timeout=15)
    if result.returncode != 0:
        raise StateCommitError(git_failure(f"git add for the commit of {state_dir}", result))

    status = run_git(state_dir, "status", "--porcelain", timeout=10)
    if status.returncode == 0 and not status.stdout.strip():
        console.print("[dim]No changes to commit.[/dim]")
        return None

    utc = stamp_now(None, timespec="seconds")
    msg = f"rebrew binsync export: {target} @ {utc}"
    commit = run_git(state_dir, "commit", "-m", msg, timeout=15)
    if commit.returncode != 0:
        if (
            "nothing to commit" in commit.stdout.lower()
            or "nothing to commit" in commit.stderr.lower()
        ):
            console.print("[dim]No changes to commit.[/dim]")
            return None
        raise StateCommitError(git_failure(f"git commit of {state_dir} ({msg!r})", commit))

    rev = run_git(state_dir, "rev-parse", "HEAD", timeout=10)
    commit_hash = rev.stdout.strip() if rev.returncode == 0 else None
    prefix = f"{commit_hash[:8]} " if commit_hash else ""
    console.print(f"Committed {prefix}{msg}")
    return commit_hash


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


@app.callback(invoke_without_command=True)
def main(
    outdir: Path = typer.Argument(..., help="Output directory for the BinSync state"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    module: str | None = typer.Option(
        None, "--module", help="Only export this module (e.g. SERVER)"
    ),
    git_commit: bool = typer.Option(
        False, "--git", help="Stage and commit the state directory with git"
    ),
    clean: bool = typer.Option(
        False,
        "--clean",
        help=(
            "Remove orphan function TOMLs no longer in the catalog or metadata. Refused with"
            " `--module`; skipped (`clean_skipped` in JSON) when the catalog scan fails"
        ),
    ),
    user: str | None = typer.Option(None, "--user", help=USER_HELP),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Export Rebrew symbols and types to a BinSync state directory."""
    try:
        serial.require_declib()
    except serial.DeclibUnavailable as exc:
        error_exit(str(exc), json_mode=json_output)
    if clean and module is not None:
        # The run writes one module, so every other function's TOML would read as an orphan.
        error_exit(
            "--clean removes every function TOML the export does not write, so it needs the whole"
            " target: drop --module",
            json_mode=json_output,
        )
    cfg = require_config(target=target, json_mode=json_output)

    try:
        result = export_state(
            cfg,
            outdir,
            dry_run=dry_run,
            module=module,
            git_commit=git_commit,
            clean=clean,
            user=user,
        )
    except StateCommitError as exc:
        error_exit(str(exc), json_mode=json_output)
    print_export_result(result, json_output=json_output, dry_run=dry_run)


def export_state(
    cfg: ProjectConfig,
    outdir: Path,
    *,
    dry_run: bool,
    module: str | None = None,
    git_commit: bool = False,
    clean: bool = False,
    user: str | None = None,
) -> dict[str, object]:
    """Export rebrew annotations to a BinSync state directory (programmatic).

    Returns the result dict (counts + written paths + warnings).  ``empty``
    is True when there was nothing to export — the CLI turns that into an
    error, programmatic callers decide.

    *user* (resolved by :func:`rebrew.binsync.repo.resolve_user`) is written
    as the ``metadata.toml`` user.  A real (non-dry-run) export holds
    :func:`rebrew.binsync.repo.repo_git_locked` across the remote/baseline
    snapshot, checkout (BinSync repos), artifact writes, and the optional git
    commit, so it never writes into another user's branch, never merges against
    a stale pre-lock tree, and a concurrent pull/export cannot tear the tree
    mid-write.

    Raises:
        ValueError: the user is not a valid BinSync user, the repo cannot be
            switched to the user's branch, or the sync is blocked.

    """
    user = resolve_user(cfg, outdir, user)
    entries = scan_reversed_dir(cfg.reversed_dir, cfg=cfg, similarity=False)
    # Optional module filter applies to both annotations and catalog entries
    if module is not None:
        entries = [e for e in entries if getattr(e, "module", "") == module]

    func_entries = [e for e in entries if e.is_function]
    global_entries = [e for e in entries if e.is_data]

    # Add unreversed catalog functions (no .c annotation) so collaborators see
    # the whole binary's function list with offsets and sizes.
    catalog_func_entries: list[_CatalogFunction] = []
    # Whether every catalog function was read: --clean deletes only against a whole list.
    catalog_complete = True
    try:
        import warnings

        from rebrew.catalog import build_function_registry, cached_function_list

        with warnings_filters_locked(), warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            funcs = cached_function_list(cfg)
        bin_path = cfg.target_binary
        registry = build_function_registry(funcs, cfg, bin_path)
        reversed_vas = {e.va for e in func_entries}
        # `reversed_vas` matches starts only. Skip catalog VAs inside annotated
        # spans too: heuristic discovery emits switch arms (`case.0x1000ad61.*`)
        # and split bodies there, which `sync pull` would read back and propose
        # as new functions inside EXACT/RELOC code.
        annotated_spans = sorted(
            (e.va, e.va + size)
            for e in func_entries
            if (size := try_parse_int(getattr(e, "size", 0) or 0) or 0) > 0
        )
        _inside_annotated = span_contains_factory(annotated_spans)

        for va, reg_entry in registry.items():
            if va in reversed_vas or _inside_annotated(va):
                continue
            # Skip IAT thunks; they are not user functions
            if reg_entry.get("is_thunk"):
                continue
            size = try_parse_int(reg_entry.get("canonical_size", 0) or 0) or 0
            if size <= 0:
                continue
            # Raw name, undecorated: export derives the symbol (pre-decorating
            # would double @N), and catalog-only entries have no known convention.
            raw_name = reg_entry.get("list_name") or f"func_{va:08x}"
            catalog_func_entries.append(_CatalogFunction(va=va, size=size, name=raw_name))
    except Exception as exc:
        # A failed catalog scan would silently ship an incomplete export
        # (every not-yet-reversed function missing); surface it.
        catalog_complete = False
        logger.warning("Catalog scan failed: export omits catalog-only functions", exc_info=True)
        console.print(
            f"[yellow]warning:[/] catalog scan failed ({exc.__class__.__name__}: {error_text(untrusted_ident(exc))}); "
            "export includes annotations only, no catalog-only functions"
        )

    if module is not None:
        # Catalog-only entries have no module (""), so they would bypass --module.
        catalog_func_entries = []

    # Nothing at all to export?
    if not func_entries and not catalog_func_entries and not global_entries:
        return {
            "outdir": str(outdir),
            "dry_run": dry_run,
            "functions": 0,
            "globals": 0,
            "structs": 0,
            "enums": 0,
            "typedefs": 0,
            "function_files": [],
            "global_vars_file": None,
            "struct_files": [],
            "enums_file": None,
            "typedefs_file": None,
            "comments": 0,
            "comments_file": None,
            "metadata_file": None,
            "empty": True,
        }

    # Merge annotation funcs + catalog-only funcs for export
    all_func_entries: list[_SourceBinding | _CatalogFunction] = [
        *func_entries,
        *catalog_func_entries,
    ]
    # Explicit type scan so ``local_records`` below is the projection the
    # post-write health check reuses, not a second extraction.
    shared_type_records = type_sync_records(cfg)
    local_records = local_sync_records(
        cfg, [*all_func_entries, *global_entries], type_records=shared_type_records
    )
    from rebrew.binsync.state import load_binsync_comments

    def _remote_snapshot() -> tuple[
        dict[str, dict[str, Any]],
        dict[str, Any],
        dict[str, dict[str, Any]],
        dict[int, dict[str, Any]],
    ]:
        """Remote records, health, baseline, and comments for the current working tree."""
        comments = load_binsync_comments(outdir) if outdir.exists() else {}
        remote = (
            remote_sync_records(cfg, outdir, local=local_records, comments=comments)
            if outdir.exists()
            else {}
        )
        health_doc = sync_health(cfg, outdir, local_records, remote)
        return remote, health_doc, load_sync_baseline(cfg, outdir), comments

    # Checkout + remote snapshot + writes + commit share one lock: a snapshot
    # taken before the lock (or before checkout) merged against another user's
    # branch or a concurrent export's pre-ack baseline, and releasing after
    # checkout alone let a concurrent export or peer_snapshot tear the tree.
    with ExitStack() as write_stack:
        if not dry_run:
            write_stack.enter_context(repo_git_locked(outdir))
            if is_binsync_repo(outdir):
                checkout_user_branch(outdir, user)
        remote_records, health, baseline, existing_comments = _remote_snapshot()
        if health["blocked"]:
            raise ValueError(f"sync refused: {', '.join(health['issues'])}")
        if not dry_run:
            funcs_dir = outdir / "functions"
            funcs_dir.mkdir(parents=True, exist_ok=True)

        merged_records = {
            key: merge_sync_record(key, fields, remote_records.get(key, {}), baseline)
            for key, fields in local_records.items()
            if key not in baseline or key in remote_records
        }
        globals_list: list[tuple[int, str, int, str, str | None]] = [
            (
                int(key.rsplit(".", 1)[1], 16),
                fields.get("name", ""),
                _as_nonneg_int(fields.get("size"), field=f"global {key} size"),
                fields.get("type", "char"),
                None,
            )
            for key, fields in {**remote_records, **merged_records}.items()
            if key.startswith("global.")
        ]
        written_funcs: list[str] = []
        valid_func_files: set[str] = set()
        comment_artifacts: list[tuple[int, int, str]] = []
        metadata_comments: dict[int, tuple[int, str]] = {}
        identity_warnings: list[str] = [
            f"{key}: no complete unambiguous local definition; preserving existing remote state"
            for key in remote_records
            if key.startswith(("struct.", "enum.", "typedef.")) and key not in local_records
        ]
        identity_warnings.extend(
            f"struct.{name}: annotation has no complete unambiguous local layout; no placeholder exported"
            for name in sorted({entry.struct for entry in func_entries if entry.struct})
            if f"struct.{name}" not in local_records
        )
        exported_from: dict[int, str] = {}
        function_keys = keys_by_va(local_records, "function")
        import stat as stat_mod

        for entry in all_func_entries:
            va = entry.va
            name = getattr(entry, "symbol", "") or getattr(entry, "name", "") or f"func_{va:08x}"
            origin_file = str(getattr(entry, "filepath", "") or "catalog")
            if va in exported_from:
                identity_warnings.append(
                    f"0x{va:08x} has two identities ({exported_from[va]}, {origin_file}); "
                    "the later one is exported"
                )
            exported_from[va] = origin_file

            key = function_keys.get(va, "")
            fields = merged_records.get(key) if key else None
            if fields is None:
                if not key:
                    identity_warnings.append(
                        f"0x{va:08x} has no local sync record ({origin_file}); skipped"
                    )
                continue  # remote removal needs explicit resolution; do not resurrect it
            own_name = str(getattr(entry, "name", "") or "")
            if (
                own_name
                and not is_safe_c_ident(own_name)
                and not isinstance(entry, _CatalogFunction)
            ):
                # A catalog label (``fcn.<va>``) is a placeholder by design; a row's
                # prose name (a library-header comment line) is a finding.
                identity_warnings.append(
                    f"0x{va:08x} name {own_name!r} ({origin_file}) is not a C identifier; "
                    f"exported as func_{va:08x}"
                )
            name = fields.get("name", name)
            size_val = _as_nonneg_int(fields.get("size"), field=f"function {key} size")
            proto_val = str(fields.get("prototype") or "")
            stack_vars_raw = fields.get("stack_vars") or {}
            func_path = outdir / "functions" / f"{va:08x}.toml"
            if not dry_run:
                remote_fields = remote_records.get(key)
                unchanged = False
                if (
                    remote_fields is not None
                    and remote_fields.get("name") == name
                    and (remote_fields.get("size") or 0) == size_val
                    and str(remote_fields.get("prototype") or "") == proto_val
                    and (remote_fields.get("stack_vars") or {}) == stack_vars_raw
                ):
                    try:
                        st = func_path.lstat()
                        unchanged = stat_mod.S_ISREG(st.st_mode) and bool(
                            st.st_mode & stat_mod.S_IWUSR
                        )
                    except OSError:
                        unchanged = False
                if not unchanged:
                    _write_function_toml(
                        func_path,
                        name=name,
                        va=va,
                        size=size_val,
                        prototype=proto_val,
                        locals_map={
                            _as_int(k, field=f"function {key} stack_vars offset"): v
                            for k, v in stack_vars_raw.items()
                        },
                    )
                if name:
                    valid_func_files.add(func_path.name)
            written_funcs.append(str(func_path))

            # rebrew provenance comments live in comments.toml (upstream's home
            # for them), not the function file.
            note = fields.get("note", "")
            ghidra = fields.get("ghidra", "")
            if note:
                comment_artifacts.append((va + 1, va, f"[rebrew:note] {note}"))
            if ghidra and ghidra != name:
                comment_artifacts.append((va + 2, va, f"[rebrew:ghidra] {ghidra}"))
            for addr, comment in (fields.get("comments") or {}).items():
                if isinstance(comment, dict):
                    metadata_comments[parse_int_literal(str(addr))] = (
                        va,
                        str(comment.get("comment") or ""),
                    )

        comment_artifacts.extend(
            (addr, owner, text) for addr, (owner, text) in sorted(metadata_comments.items())
        )

        emitted = {addr for addr, _owner, _text in comment_artifacts}
        merged_func_va_suffixes = {
            key.rsplit(".", 1)[-1] for key in merged_records if key.startswith("function.")
        }
        for addr, comment in existing_comments.items():
            owner = comment.get("func_addr")
            if addr in emitted or (owner is not None and f"0x{owner:x}" in merged_func_va_suffixes):
                continue
            comment_artifacts.append((addr, addr if owner is None else owner, comment["comment"]))
        written_comments = ""
        if comment_artifacts or (outdir / "comments.toml").exists():
            comments_path = outdir / "comments.toml"
            if not dry_run:
                _write_comments_toml(comments_path, comment_artifacts)
            written_comments = str(comments_path)

        written_globals = ""
        if globals_list:
            global_path = outdir / "global_vars.toml"
            if not dry_run:
                _write_global_vars_toml(global_path, globals_list)
            written_globals = str(global_path)

        written_structs: list[str] = []
        merged_types = {**remote_records, **merged_records}
        for key, record in sorted(merged_types.items()):
            if not key.startswith("struct."):
                continue
            sname = key.split(".", 1)[1]
            definition = record.get("definition") or {}
            fields_ = definition.get("members") or {}
            struct_fields = [{"name": name, **member} for name, member in fields_.items()]
            spath = outdir / "structs" / f"{serial.sanitize_name(sname)}.toml"
            if not dry_run:
                spath.parent.mkdir(parents=True, exist_ok=True)
                _write_struct_toml(
                    spath, sname, fields=struct_fields or None, total_size=definition.get("size")
                )
            written_structs.append(str(spath))

        written_enums = ""
        merged_enums = {
            key.split(".", 1)[1]: ("", record["definition"])
            for key, record in merged_types.items()
            if key.startswith("enum.")
        }
        if merged_enums:
            enum_path = outdir / "enums.toml"
            if not dry_run:
                _write_enums_toml(enum_path, merged_enums)
            written_enums = str(enum_path)

        written_typedefs = ""
        merged_typedefs = {
            key.split(".", 1)[1]: ("", record["definition"])
            for key, record in merged_types.items()
            if key.startswith("typedef.")
        }
        if merged_typedefs:
            typedef_path = outdir / "typedefs.toml"
            if not dry_run:
                _write_typedefs_toml(typedef_path, merged_typedefs)
            written_typedefs = str(typedef_path)

        # State.parse requires metadata.toml; BinSync's Client reads the user from
        # it and checks out binsync/<user>, so it is the branch's own user.
        metadata_file = ""
        if not dry_run:
            serial.write_metadata(outdir, user=user)
            metadata_file = str(outdir / serial.METADATA_FILE)

        # BinSync binds a repo to one binary by the root MD5; doctor uses it to
        # catch a state dir pointed at the wrong target.
        binary_hash = ""
        if not dry_run:
            binary_hash = _write_binary_hash(outdir, cfg)

        # --clean before manifest/git so the committed tree matches on-disk state
        # and a re-export with identical content is a no-op.
        cleaned: list[str] = []
        # A function this run did not write is an orphan only when the run saw every function.
        clean_skipped = ""
        if clean and not dry_run and module is not None:
            clean_skipped = "a --module export does not write the other modules' functions"
        elif clean and not dry_run and not catalog_complete:
            clean_skipped = "the catalog scan failed, so catalog-only functions were not written"
        if clean_skipped:
            logger.warning("--clean skipped: %s", clean_skipped)
            console.print(
                f"[yellow]warning:[/] --clean skipped: {clean_skipped}; nothing was removed"
            )
        elif clean and not dry_run:
            try:
                alive_vas = {int(e.va) for e in all_func_entries}
                funcs_dir = outdir / "functions"
                if funcs_dir.is_dir():
                    for p in funcs_dir.glob("*.toml"):
                        try:
                            va = int(p.stem, 16)
                        except ValueError:
                            continue
                        if va not in alive_vas:
                            p.unlink()
                            cleaned.append(str(p))
                    if cleaned:
                        console.print(f"[dim]Cleaned {counted(len(cleaned), 'orphan TOML')}[/dim]")
            except Exception as exc:
                # --clean was requested; failing silently hides stale TOMLs.
                logger.warning("Orphan TOML cleanup failed", exc_info=True)
                console.print(
                    f"[yellow]warning:[/] --clean failed ({exc.__class__.__name__}: {error_text(untrusted_ident(exc))}); "
                    "orphan TOMLs were left in place"
                )

        # Validation warnings (non-fatal)
        warnings_list: list[str] = list(identity_warnings)
        if not dry_run:
            warnings_list += _validate_binsync_dir(
                outdir,
                known_valid_funcs=valid_func_files,
                validated_globals=globals_list if globals_list else None,
            )
        for w in warnings_list:
            console.print(f"[yellow]warning:[/yellow] {untrusted_ident(w)}")

        # Manifest before git so an unchanged re-export leaves a clean tree. The
        # commit id goes in the CLI result / git log, not manifest.toml (re-dirties).
        manifest_hash = ""
        if not dry_run:
            manifest_hash = _write_manifest(
                outdir,
                target=getattr(cfg, "target_name", "") or "",
                binary_hash=binary_hash,
                input_hash=health["input_hash"],
            )
            # The writes above replaced the remote tree with merged_records,
            # so the post-write snapshot is the merge, not a re-read: a second
            # remote_sync_records re-parsed every function/struct/enum/
            # typedef artifact just written. Cells merge_sync_record left as
            # remote-only (key not in local) survive in their prior form;
            # local pushes that landed carry the merged value.
            shared_records = {**remote_records, **merged_records}
            acknowledge_sync(cfg, outdir, local_records, shared_records)
            # ``manifest.toml`` was just written with this hash in hand.
            health = sync_health(
                cfg, outdir, local_records, shared_records, content_hash=manifest_hash
            )

        # Optional git commit (opt-in, after all writes including manifest)
        commit_hash: str | None = None
        if git_commit and not dry_run:
            commit_hash = _git_commit_state_dir(outdir, cfg.target_name or cfg.module or "default")

        return {
            "outdir": str(outdir),
            "dry_run": dry_run,
            "functions": len(written_funcs),
            "globals": len(globals_list),
            "structs": len(written_structs),
            "enums": len(merged_enums),
            "typedefs": len(merged_typedefs),
            "function_files": written_funcs,
            "global_vars_file": written_globals or None,
            "struct_files": written_structs,
            "enums_file": written_enums or None,
            "typedefs_file": written_typedefs or None,
            "comments": len(comment_artifacts),
            "comments_file": written_comments or None,
            "metadata_file": metadata_file or None,
            "warnings": warnings_list,
            "cleaned": cleaned,
            "clean_skipped": clean_skipped,
            "commit": commit_hash,
            "manifest": manifest_hash,
            "binary_hash": binary_hash,
            "module": module,
            "user": user,
            "empty": False,
            "health": health,
        }


def _write_binary_hash(outdir: Path, cfg: ProjectConfig) -> str:
    """Write ``binary_hash`` (MD5 of the target binary) to the state root.

    Returns the digest, or "" when the target binary is unavailable (the
    check that consumes it skips rather than reporting a false mismatch).
    """
    binary = getattr(cfg, "target_binary", None)
    if binary is None or not Path(binary).exists():
        return ""
    digest = md5_file(Path(binary))
    serial.write_state_text(outdir / "binary_hash", digest)
    return digest


def _write_manifest(
    outdir: Path, *, target: str = "", binary_hash: str = "", input_hash: str = ""
) -> str:
    """Write ``manifest.toml`` (timestamp, content hash) and return the hash.

    Idempotent: when ``content_hash`` / ``target`` / ``binary_hash`` match the
    existing manifest, the file is left untouched (``exported_at`` preserved).
    An unreadable artifact under *outdir* propagates unread; the manifest is
    left unchanged — a hash that skipped that file would report the tree
    unchanged while it still differed on disk.
    """
    from rebrew.metadata.document import FORMAT_VERSION

    content_hash = artifact_hash(outdir)
    manifest_path = outdir / "manifest.toml"
    existing: dict[str, Any] | None = None
    if manifest_path.exists():
        try:
            # utf-8-sig: Windows editors may prefix EF BB BF; plain utf-8
            # leaves U+FEFF and tomlkit rejects the file (EmptyKeyError).
            parsed = tomlkit.parse(manifest_path.read_text(encoding="utf-8-sig", newline=""))
            if isinstance(parsed, dict):
                existing = dict(parsed)
        except OSError, TypeError, ValueError, TOMLKitError:
            existing = None
    if existing is not None and existing.get("content_hash") == content_hash:
        same_target = not target or existing.get("target") == target
        same_binary = not binary_hash or existing.get("binary_hash") == binary_hash
        same_input = not input_hash or existing.get("input_hash") == input_hash
        same_schema = existing.get("metadata_schema") == FORMAT_VERSION
        if same_target and same_binary and same_input and same_schema:
            # Fully unchanged; no rewrite, no timestamp bump.
            return content_hash
    doc = tomlkit.document()
    doc["exported_at"] = stamp_now(None)
    doc["content_hash"] = content_hash
    doc["metadata_schema"] = FORMAT_VERSION
    if input_hash:
        doc["input_hash"] = input_hash
    if target:
        doc["target"] = target
    if binary_hash:
        doc["binary_hash"] = binary_hash
    serial.write_state_text(manifest_path, tomlkit.dumps(doc))
    return content_hash


_EXPORT_COUNT_KEYS: tuple[str, ...] = (
    "functions",
    "globals",
    "structs",
    "enums",
    "typedefs",
    "comments",
)


def print_export_result(result: dict[str, object], *, json_output: bool, dry_run: bool) -> None:
    """Render an :func:`export_state` result (the CLI summary path)."""
    if result.get("empty"):
        error_exit("No annotations found.", json_mode=json_output)

    outdir = str(result["outdir"])
    counts = {k: result_count(result, k) for k in _EXPORT_COUNT_KEYS}
    if json_output:
        payload: dict[str, object] = {
            "outdir": outdir,
            "dry_run": dry_run,
            **counts,
            "function_files": result_paths(result, "function_files"),
            "global_vars_file": result.get("global_vars_file"),
            "struct_files": result_paths(result, "struct_files"),
            "enums_file": result.get("enums_file"),
            "typedefs_file": result.get("typedefs_file"),
            "comments_file": result.get("comments_file"),
            "metadata_file": result.get("metadata_file"),
        }
        for key in ("warnings", "cleaned"):
            items = result_paths(result, key)
            if items:
                payload[key] = items
        for key in ("user", "commit"):
            if result.get(key):
                payload[key] = result[key]
        if "health" in result:
            payload["health"] = result["health"]
        clean_skipped = result.get("clean_skipped")
        if isinstance(clean_skipped, str) and clean_skipped:
            payload["clean_skipped"] = clean_skipped
        if result.get("module") is not None:
            payload["module"] = result["module"]
        json_print(payload)
    else:
        action = "Dry run: would write" if dry_run else "Wrote"
        summary = counted_kinds((counts[key], key.removesuffix("s")) for key in _EXPORT_COUNT_KEYS)
        console.print(f"{action} {summary} to {untrusted_ident(outdir)}")
        health = result.get("health", {})
        if isinstance(health, dict):
            for message in sync_health_messages(health):
                console.print(message, markup=False)


def main_entry() -> None:
    """Run the Typer CLI application."""
    run_standalone(main)


if __name__ == "__main__":
    main_entry()
