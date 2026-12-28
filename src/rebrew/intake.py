"""rebrew intake — one-shot binary onboarding.

Takes a target binary and produces a working rebrew decomp project:

1. Detect the compiler family (diec -> PDB -> PE metadata -> heuristics) and pick a matching
   ``[compiler] profile``.
2. ``rebrew init`` with that profile.
3. Copy the binary into ``original/`` and, when a vendored toolchain tree is
   present, symlink it into ``tools/``; image-backed profiles run through
   their container image instead.
4. Enumerate functions via the discoverer plugins and
   write ``function_structure.json``.
5. Document every function: a STUB .c + metadata blocker explaining the
   family.

The result is a lint-clean project where every function is either matched or
blocker-documented, ready for the per-function decomp loop.

Usage:

    rebrew intake ./game.exe --target game
    rebrew intake game.exe --toolchain msvc-6.0-sp3 --dry-run
"""

from __future__ import annotations

import logging
import re
import threading
from dataclasses import dataclass
from pathlib import Path
lazy import contextlib
lazy import filecmp
lazy import os
lazy import shutil
lazy from typing import Any

import typer
lazy import msgspec
lazy from typer.testing import CliRunner

from rebrew.utils import (
    SOURCE_CHECKOUT,
    atomic_write_text,
    c_comment_safe,
    format_name,
    read_json_text,
    read_source_text,
    read_toml_text,
    truncate_text,
)
lazy from rebrew.cli import (
    EXIT_OK,
    NO_FUNCTIONS_KIND,
    console,
    error_exit,
    json_print,
    require_config,
)
lazy from rebrew.config import (
    ConfigError,
    inventory_path_for,
    read_project_toml,
    target_module,
    validate_target_name,
)
lazy from rebrew.metadata.bindings import derive_c_symbol, iter_source_bindings
lazy from rebrew.metadata.storage import metadata_store
lazy from rebrew.source.discovery import files_with_ext, iter_sources
lazy from rebrew.source.rename_ops import is_valid_new_name
lazy from rebrew.toolchain_detect import ToolchainInfo
lazy from rebrew.utils import (
    counted,
    preset_module_key,
    replace_lone_surrogates,
    untrusted_ident,
    untrusted_text,
)
lazy from rebrew.workspace.status import PENDING_BLOCKERS

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  rebrew intake mini.exe --dry-run  # Plan the onboarding, write nothing\n\n"
    "  rebrew intake mini.exe --toolchain msvc-6.0  # Pin the toolchain profile\n\n"
    "  rebrew intake mini.exe --json\n"
)


app = typer.Typer(
    help="Set up a project from a binary: find its compiler, list its functions, write stubs.",
    epilog=_EPILOG,
)

logger = logging.getLogger(__name__)


def _link_names_for(profile: str) -> tuple[str, str] | None:
    """Derive the ``(link_name, src_name)`` toolchain symlink for *profile*.

    Image ``rebrew/<family>:<tag>`` maps to ``<family>/<tag>`` (the
    vendored toolchain layout, e.g. msvc-6.0 → ``msvc/6.0-win32``).
    ``None`` for an image-less spec (a plugin toolchain, nothing to link)
    and unknown profiles.
    """
    from rebrew.compiler.toolchain import TOOLCHAINS

    spec = TOOLCHAINS.get(profile)
    if spec is None or spec.image is None:
        return None
    _repo, _, tag = spec.image.partition(":")
    if not tag:
        return None
    name = f"{spec.family}/{tag}"
    return name, name


REPO_TOOLS: Path | None = SOURCE_CHECKOUT / "tools" if SOURCE_CHECKOUT is not None else None


@dataclass(slots=True)
class IntakeResult:
    """Outcome of an intake run."""

    target: str
    binary: Path
    profile: str
    family: str
    version_hint: str
    function_count: int
    documented: int


def _suggest_profile(binary: Path) -> tuple[str, str, str, list[str]]:
    """Detect the toolchain and pick a profile. Returns (profile, family, hint, notes)."""
    from rebrew.toolchain_detect import detect_toolchain, suggest_profile

    info = detect_toolchain(binary)
    notes: list[str] = []
    family = info.family
    hint = info.version_hint
    profile = suggest_profile(info, binary)
    if family == "msvc" and info.arch == "x86_16":
        notes.append(
            "binary is 16-bit NE (x86_16), using the msvc-1.52 profile "
            "(DOSBox CL.EXE, 16-bit OMF objects)"
        )
    elif family == "watcom":
        notes.append(
            "binary looks Watcom C/C++; byte matching works via the watcom-2.0-win32 "
            "profile (OMF objects, see the rebrew repo's docs/OMF_NOTES.md)"
        )
    elif family == "delphi":
        notes.append(
            "binary looks Borland Delphi, using the delphi-1.0 profile "
            "(whole-program NE builds; verdicts compare each function's span)"
        )
    if profile is None:
        if family == "unknown" and _native_format_and_arch(binary) == ("elf", "x86_64"):
            profile = "gcc-14.2.0"
            notes.append(
                "compiler family not identified, using gcc-14.2.0 as a provisional "
                "ELF x86-64 compatible profile, not a compiler identification"
            )
        elif family != "unknown":
            profile = "msvc-6.0"
            notes.append(
                f"no profile is suggested for {info.family} on {info.machine}. "
                "The project gets the default msvc-6.0, which cannot match this binary; pass "
                "--toolchain with a fitting profile ('rebrew toolchain list' prints every profile)"
            )
        else:
            profile = "msvc-6.0"
            notes.append(
                "compiler family not identified, defaulting to msvc-6.0 (check 'rebrew doctor')"
            )
    elif family == "borlandc":
        notes.append(
            f"binary looks Borland C/C++, using the {profile} profile "
            "(Turbo C++ 3.1 / bcc32 objects, see the rebrew repo's docs/TOOLCHAIN.md)"
        )
    return profile, family, hint, notes


def _enumerate_functions(binary: Path) -> list[tuple[int, int, str]]:
    """Function list for a binary via the discoverer plugins.

    The same pipeline ``rebrew binary functions`` runs (packaged rizin /
    capstone / NE / MZ providers plus ``rebrew.discoverers`` plugins) with
    its size refine pass; ``rebrew test --fix-sizes`` converges sizes later.
    """
    from rebrew.binary.discover import discover_functions

    return sorted(discover_functions(binary).functions)


def blocker_reason(family: str, size: int, version_hint: str) -> str:
    """Describe pending native review or a known compiler-family limitation."""
    if size <= 8:
        return "Short body or unknown size, needs native review"
    if family == "delphi":
        return (
            "Borland Delphi application code; compare the whole-program NE build "
            "span; setting up Pascal sources is pending"
        )
    if family in ("mingw", "zig", "gcc", "clang"):
        from rebrew.toolchain_detect import compiler_name

        # The hint carries PDB/DIE strings from the binary into a ``/* ... */``
        # comment of a stub rebrew compiles.
        compiler = c_comment_safe(compiler_name(family, version_hint))
        version = "" if version_hint else " (version not identified)"
        return (
            f"Application code built with {compiler}{version}. "
            "Byte-exact matching needs the author's exact toolchain version; "
            "structural matching may be viable"
        )
    return PENDING_BLOCKERS[0]


#: A definition name an address anchor can bind, optionally ``::``- or ``.``-qualified
#: (C++ and Delphi definitions), a destructor's ``~`` kept.
_FUNCTION_NAME_RE = re.compile(r"~?[A-Za-z_][A-Za-z0-9_]*(?:(?:::|\.)~?[A-Za-z_][A-Za-z0-9_]*)*")

#: How a record's note keeps the name a placeholder replaced.
_EARLIER_NAME_NOTE = "earlier name: {name}"


def _kept_name_note(entry: dict[str, Any], new_name: str) -> dict[str, Any]:
    """The ``note`` field that keeps *entry*'s name when *new_name* replaces it; else nothing."""
    old = str(entry.get("name") or "")
    if not old or old == new_name:
        return {}
    kept = _EARLIER_NAME_NOTE.format(name=old)
    note = str(entry.get("note") or "")
    if kept in note.splitlines():
        return {}
    return {"note": f"{note}\n{kept}" if note else kept}


def _repair_free_text_names(
    meta_base: Path, module: str, existing: dict[tuple[str, int], dict[str, Any]]
) -> int:
    """Give each source-bound record of *module* whose name is no identifier its anchor's name.

    The binding check refuses such a record (its source's anchor names a definition the
    record does not), so every read skipped its function. The anchor's definition name
    becomes the record's name and symbol; the old text moves to the note. A record whose
    source has no anchor for it, or a LIBRARY row, is left alone: nothing refuses it.
    Answers the number of records repaired; a repaired store repairs nothing again.
    """
    from rebrew.config import address_comments_for_file
    from rebrew.metadata.anchors import parse_address_anchors
    from rebrew.metadata.functions import record_function_rows

    module_key = preset_module_key(module)
    rows = []
    candidates = [
        (va, entry, name, stored)
        for (row_module, va), entry in existing.items()
        if row_module == module
        and (name := str(entry.get("name") or ""))
        and not _FUNCTION_NAME_RE.fullmatch(name)
        and (stored := str(entry.get("file") or ""))
        and entry.get("kind") != "LIBRARY"
    ]
    if not candidates:
        return 0
    candidates.sort(key=lambda item: item[0])
    # One read/parse per source file: many free-text names often share a TU,
    # and re-walking anchors for every VA repeats the same tree-sitter work.
    anchors_by_file: dict[str, dict[int, Any]] = {}
    missing_files: set[str] = set()
    for va, entry, name, stored in candidates:
        source = meta_base / stored
        path_key = str(source)
        if path_key in missing_files:
            continue
        by_va = anchors_by_file.get(path_key)
        if by_va is None:
            if not source.is_file():
                missing_files.add(path_key)
                continue
            syntax = address_comments_for_file(source, module=module)
            text, _ = read_source_text(source)
            by_va = {}
            for found in parse_address_anchors(text, syntax=syntax):
                if (
                    found.kind == "FUNCTION"
                    and preset_module_key(found.module) == module_key
                    and found.va not in by_va
                ):
                    by_va[found.va] = found
            anchors_by_file[path_key] = by_va
        anchor = by_va.get(va)
        if anchor is None or anchor.name == name:
            continue
        rows.append(
            {
                "module": module,
                "va": va,
                "identity": {
                    "name": anchor.name,
                    "symbol": derive_c_symbol(anchor.name, anchor.prototype),
                },
                "fields": _kept_name_note(entry, anchor.name),
            }
        )
    if rows:
        record_function_rows(meta_base, rows, overwrite_name=True, updated_by="intake")
    return len(rows)


def _auto_stub_body(name: str, reason: str) -> str:
    return f"void {name}(void)\n{{\n    /* {c_comment_safe(reason)} */\n}}\n"


def classify_all(
    project: Path,
    src_dir: Path,
    target_module_name: str,
    funcs: list[tuple[int, int, str]],
    family: str,
    hint: str,
    metadata_dir: Path | None = None,
) -> int:
    """Write source stubs and blockers for eligible unmatched functions.

    Intake and ``rebrew source document-unmatched`` share this step. Without
    *metadata_dir*, use the project root unless an existing store under
    ``src/`` is the only store. Existing bindings prevent duplicate stubs
    after a source is renamed or moved.
    """
    from rebrew.metadata.functions import (
        METADATA_FILENAME,
        identity_file,
        load_metadata,
        record_function_rows,
        set_fields_batch,
        update_statuses_batch,
    )

    if metadata_dir is not None:
        meta_base = metadata_dir
    elif (
        metadata_store(project / "src" / METADATA_FILENAME).exists()
        and not metadata_store(project / METADATA_FILENAME).exists()
    ):
        meta_base = project / "src"
    else:
        meta_base = project
    documented = 0
    # Batched metadata writes instead of per-function RMWs, each of which
    # rewrites the whole TOML.
    existing = load_metadata(meta_base, deepcopy=False, slim=True)
    if _repair_free_text_names(meta_base, target_module_name, existing):
        existing = load_metadata(meta_base, deepcopy=False, slim=True)
    field_updates: list[dict[str, Any]] = []
    status_updates: list[dict[str, Any]] = []
    identity_rows: list[dict[str, Any]] = []
    from rebrew.config import address_comments_for_file
    from rebrew.metadata.anchors import address_comment

    syntax = address_comments_for_file(src_dir / "fcn.c", module=target_module_name)
    if syntax.style == "delphi":
        raise ValueError("C stub generation requires c89 or cpp address_comments.style")
    # One top-level listing replaces per-VA ``Path.exists`` syscalls across the
    # discovery list (thousands of functions on a full intake).
    # An unlistable directory must fail here: treating it as empty would
    # make every stub look absent and overwrite user files at fcn_<va>.c
    # with a fresh STUB, discarding worked source. classify_all is a
    # writer; fail loudly instead of guessing.
    dir_entries = list(src_dir.iterdir())
    existing_stubs = {
        child.name
        for child in dir_entries
        if child.name.startswith("fcn_") and child.name.endswith(".c")
    }
    # Check retained bindings even when their stubs exist so reanalysis
    # reports disagreements without overwriting the stored identity.
    existing_vas = (
        {
            ann["va"]
            for _, annotations in iter_source_bindings(
                iter_sources(src_dir),
                target=target_module_name,
                metadata_dir=meta_base,
                function_entries=existing,
            )
            for ann in annotations
        }
        if dir_entries
        else set()
    )

    # Precompute the metadata-relative prefix for stubs directly under src_dir
    # so we avoid per-stub Path.resolve() syscalls in identity_file().
    stub_file_prefix: str | None = None
    try:
        sample_id = identity_file(src_dir / "fcn_00000000.c", meta_base)
        if sample_id.endswith("fcn_00000000.c"):
            stub_file_prefix = sample_id[: -len("fcn_00000000.c")]
    except OSError, ValueError:
        stub_file_prefix = None

    wrote_stubs = False
    for va, size, _name in funcs:
        stub_name = f"fcn_{va:08x}.c"
        stub_present = stub_name in existing_stubs
        row_key = (target_module_name, va)
        prev = existing.get(row_key)
        if prev is not None and stub_present:
            continue
        prev_status = str(prev.get("status") or "STUB") if prev is not None else "STUB"
        # A rerun (`rebrew intake` on an existing project) must never demote
        # worked functions: write STUB only for entries the store still calls
        # a stub (not EXACT/RELOC/NEAR_MATCHING/...), and replace only the
        # auto-generated blocker, never a user-written one.
        #
        # This also covers files: a deleted matched source must not return as
        # a STUB whose ADDRESS anchor contradicts the store's EXACT row.
        if prev_status != "STUB":
            continue
        if prev is not None and va in existing_vas:
            continue
        prev_dict = prev if prev is not None else {}
        # The stub defines the record's name, so the binding check accepts the pair. A name
        # no C definition can carry gives way to the placeholder; its text stays in the note.
        placeholder = f"fcn_{va:08x}"
        prev_name = str(prev_dict.get("name") or "")
        c_name = prev_name if is_valid_new_name(prev_name) else placeholder
        reason = blocker_reason(family, size, hint)
        prev_blocker = str(prev_dict.get("blocker") or "")
        fields: dict[str, Any] = {}
        # A user-supplied blocker survives re-runs; only the auto reason
        # for a fresh/unblocked stub is written.
        if not prev_blocker or prev_blocker == reason:
            fields["blocker"] = reason
        # Record the disassembly size: without SIZE a stub is untestable
        # (test refuses "Invalid SIZE: 0", verify reports MISSING_SIZE, todo
        # shows a fake "0B diff" quick-win). Never clobber a user-corrected size.
        if size > 0 and prev_dict.get("size") is None:
            fields["size"] = size
        if va not in existing_vas and not stub_present:
            out = src_dir / stub_name
            # Pure C. The ADDRESS anchor binds the identity; the blocker reason is
            # an ordinary comment.
            stub = (
                address_comment(target_module_name, va, syntax=syntax)
                + "\n\n"
                + _auto_stub_body(c_name, reason)
            )
            # Generated stubs are reproducible on re-run; skip per-file fsync
            # and sync src_dir once before committing the durable metadata write.
            atomic_write_text(out, stub, encoding="utf-8", durable=False)
            wrote_stubs = True
            existing_vas.add(va)
            existing_stubs.add(stub_name)
            row_fields = _kept_name_note(prev_dict, c_name)
            if fields:
                row_fields.update(fields)
            identity_rows.append(
                {
                    "module": target_module_name,
                    "va": va,
                    "identity": {
                        "file": (
                            stub_file_prefix + stub_name
                            if stub_file_prefix is not None
                            else identity_file(out, meta_base)
                        ),
                        "symbol": derive_c_symbol(c_name, ""),
                        "name": c_name,
                        "kind": "STUB",
                    },
                    "fields": row_fields,
                }
            )
        elif fields:
            field_updates.append({"module": target_module_name, "va": va, "fields": fields})
        status_updates.append(
            {
                "module": target_module_name,
                "va": va,
                "new_status": "STUB",
                "clear_blockers": False,
                "updated_by": "intake",
            }
        )
        documented += 1
    if wrote_stubs:
        with contextlib.suppress(OSError):
            dir_fd = os.open(src_dir, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
    # A placeholder replaces a stored name only together with its stub and note.
    if identity_rows:
        record_function_rows(meta_base, identity_rows, overwrite_name=True)
    if field_updates:
        set_fields_batch(meta_base, field_updates)
    if status_updates:
        update_statuses_batch(meta_base, status_updates)
    return documented


#: The whole generated stub, end-anchored: ADDRESS anchor, blank line,
#: signature, generated body comment, closing brace. Any user edit (body,
#: extra lines, own trailing newline) breaks the match, so prune spares it.
_AUTO_STUB_BODY_RE = re.compile(
    r"\Avoid fcn_([0-9a-fA-F]{8})\(void\)\n\{\n    /\*(?:(?!\*/).)*\*/\n\}\n?\Z",
    re.DOTALL,
)
# Case-insensitive stem/suffix: a FCN_*.C file from a case-insensitive volume
# is the same generated stub, and glob("fcn_*.c") misses it on POSIX.
_AUTO_STUB_FILE_RE = re.compile(r"fcn_([0-9a-fA-F]{8})\.c", re.IGNORECASE)


def _snapshot_functions_store(meta_base: Path, project: Path | None = None) -> None:
    """Preserve pre-prune functions-store bytes beside the live store.

    Same shapes as ``rebrew.orphans.snapshot_prune_targets`` without a
    loaded config: SQLite rides as ``<db>.before-prune`` (rotated on a
    differing re-run), TOML/PGSQL logical documents ride in
    ``.rebrew/prune-snapshots/`` via ``preserve_prune_snapshot``.  Raises
    on failure so the caller can abort the prune before deleting.
    """
    from rebrew.metadata.sqlite import (
        DATABASE_FILENAME,
        preserve_prune_snapshot,
        preserve_sqlite_before_prune,
    )

    # No explicit root: resolve exactly as delete_entries_batch does
    # (walk up from the metadata dir), so snapshot and delete agree.
    store = metadata_store(meta_base / "rebrew-functions.toml")
    location = getattr(store, "location", None)
    if isinstance(location, Path) and location.name == DATABASE_FILENAME:
        if location.is_file():
            preserve_sqlite_before_prune(location)
        return
    data = store.snapshot()
    if data is None:
        return
    from rebrew.metadata.functions import resolve_metadata_dir

    store_path = resolve_metadata_dir(meta_base) / "rebrew-functions.toml"
    root = project if project is not None else store_path.parent
    if not (Path(root) / "rebrew-project.toml").exists():
        # The metadata dir may nest below the project root; walk up from the
        # resolved store path to the ancestor holding the project config.
        resolved = store_path.resolve()
        for candidate in resolved.parents:
            if (candidate / "rebrew-project.toml").exists():
                root = candidate
                break
        store_path = resolved
    preserve_prune_snapshot(Path(root), store_path, data)


def prune_stale_stubs(
    project: Path,
    src_dir: Path,
    target_module_name: str,
    funcs: list[tuple[int, int, str]],
    metadata_dir: Path | None = None,
    prior_inventory: list[Any] | _UnreadableInventory | None = None,
) -> int:
    """Remove auto-generated STUB files + metadata for functions absent from
    the (re-discovered) function list.

    Re-running intake after a discovery change (new plugin, NE fix, …) can
    leave orphaned ``fcn_<va>.c`` stubs behind; they inflate ``rebrew
    status`` totals and clutter the source tree.  This prunes only files
    whose content still matches the exact auto-stub pattern (one ADDRESS
    anchor, the generated signature and body comment, and the closing brace);
    any file the user has edited or renamed is untouched.  A metadata entry
    is removed only together with its stub file, so progressed functions
    (renamed/edited sources) are never dropped.  Returns the number of
    stale stubs removed.

    A discovery that came back *shorter* than the inventory it would prune
    against is treated as degraded (a provider that timed out or errored
    contributes zero rows, see ``rebrew.binary.discover._run_providers``), and
    nothing is deleted: a short list is indistinguishable from a real
    removal, and the caller has already overwritten the previous inventory.

    *prior_inventory* is the list the previous run wrote, read by the caller
    before replacing it; when omitted it is read from *src_dir* instead.
    An :class:`_UnreadableInventory` there means the guard has no baseline to
    compare, and the prune is skipped for the same reason.
    """
    from rebrew.config import address_comments_for_file
    from rebrew.metadata.anchors import address_comment
    from rebrew.metadata.document import nfc_module
    from rebrew.metadata.functions import delete_entries_batch, identity_file, load_metadata

    previous = (
        _read_prior_inventory(src_dir / _INVENTORY_FILENAME)
        if prior_inventory is None
        else prior_inventory
    )
    if isinstance(previous, _UnreadableInventory):
        # No previous count (truncated or unreadable function_structure.json):
        # a degraded discovery looks like real removal, and pruning would
        # delete live stubs and their metadata.
        logger.warning(
            "the previous inventory at %s could not be read; skipping the stale-stub "
            "prune so a degraded discovery cannot delete live stubs",
            src_dir / _INVENTORY_FILENAME,
        )
        return 0
    if previous is not None and len(funcs) < len(previous):
        logger.warning(
            "discovery returned %s but the previous inventory had %d; "
            "skipping the stale-stub prune so a degraded discovery cannot delete live stubs",
            counted(len(funcs), "function"),
            len(previous),
        )
        return 0

    valid_vas = {va for va, _size, _name in funcs}
    meta_base = metadata_dir if metadata_dir is not None else project / "src"
    # One read of the function table. get_entry copies its row, so a stub
    # each paid for a copy of fields this loop only compares.
    metadata = load_metadata(meta_base, deepcopy=False)
    module_key = nfc_module(target_module_name)
    # Explicit module: comment format does not depend on the stub path, so
    # resolve once instead of re-walking the project config per candidate.
    syntax = address_comments_for_file(src_dir / "fcn.c", module=target_module_name)
    stale: list[tuple[Path, int]] = []
    for path in files_with_ext(src_dir, {".c"}):
        if not path.name.casefold().startswith("fcn_"):
            continue
        filename = _AUTO_STUB_FILE_RE.fullmatch(path.name)
        if filename is None:
            continue
        va = int(filename.group(1), 16)
        if va in valid_vas:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            # Skip unreadable stubs; aborting after earlier unlinks would leave
            # an unreported partial prune.
            logger.warning("skipping unreadable stub %s during prune: %s", path, exc)
            continue
        header, separator, body = text.partition("\n\n")
        if not separator:
            continue
        if header != address_comment(target_module_name, va, syntax=syntax):
            continue
        entry = metadata.get((module_key, va)) or {}
        if entry.get("status_history") or entry.get("binding_history"):
            continue
        placeholder = _AUTO_STUB_BODY_RE.fullmatch(body)
        if placeholder is None or int(placeholder.group(1), 16) != va:
            name = str(entry.get("name") or "")
            reason = entry.get("blocker")
            if (
                entry.get("kind") != "STUB"
                or entry.get("status") != "STUB"
                or entry.get("file") != identity_file(path, meta_base)
                or not is_valid_new_name(name)
                or not isinstance(reason, str)
                or body != _auto_stub_body(name, reason)
            ):
                continue
        stale.append((path, va))

    # Snapshot the store before deleting, as orphans prune does: on
    # SQLite/PGSQL pruned rows exist nowhere else (a stale discovery past the
    # guards must stay recoverable); on TOML the sidecar keeps pre-prune
    # bytes. A failed snapshot aborts the prune.
    if stale:
        try:
            _snapshot_functions_store(meta_base, project)
        except Exception as exc:  # abort prune, do not delete
            logger.warning("skipping stale-stub prune: pre-prune snapshot failed: %s", exc)
            return 0

    # Unlink each stub before dropping its row, but rewrite the store once
    # (per-file deletes cost N full TOML read/write pairs).
    removed = 0
    deleted: list[tuple[str, int]] = []
    for path, va in stale:
        try:
            path.unlink()
        except OSError as exc:
            logger.warning("could not remove stale stub %s: %s", path, exc)
            continue
        deleted.append((target_module_name, va))
        removed += 1
    if deleted:
        delete_entries_batch(meta_base, deleted)
    return removed


class _UnreadableInventory:
    """Sentinel: a prior inventory exists but could not be read.

    Distinct from ``None`` (no prior inventory, so nothing to compare and
    nothing to protect) because a corrupt file and an absent one demand
    opposite prune decisions.
    """


#: The function inventory the previous intake run wrote, in *src_dir*.
_INVENTORY_FILENAME = "function_structure.json"


class _InventoryFunctionRow(msgspec.Struct):
    """Serialized function entry written to ``function_structure.json``."""

    va: int
    size: int
    name: str


def _read_prior_inventory(path: Path) -> list[Any] | _UnreadableInventory | None:
    """The prior run's function inventory at *path*.

    ``None`` when no inventory was ever written, a list when one parses, and
    :class:`_UnreadableInventory` when one exists but is corrupt or
    unreadable.  The last case is not a missing file: the degraded-discovery
    guard has no baseline to compare against, so the caller must skip the
    prune rather than treat the absence as permission to delete.
    """
    try:
        data = msgspec.json.decode(read_json_text(path))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        logger.warning("could not read %s for the stale-stub prune guard: %s", path, exc)
        return _UnreadableInventory()
    if not isinstance(data, list):
        # A JSON object where the array belongs is as unusable as a parse
        # failure: there is no previous count to guard the prune with.
        logger.warning("%s is not a JSON array; cannot guard the stale-stub prune", path)
        return _UnreadableInventory()
    return data


# One format probe per intake binary: warn, suggest, and arch recording
# each used to call detect_format_and_arch (is_ne + is_mz + LIEF) separately.
_FORMAT_PROBE: (
    tuple[str, tuple[int, int, int, int] | None, tuple[str | None, str | None]] | None
) = None
#: Guards :data:`_FORMAT_PROBE` check-then-store: ops request threads call
#: intake concurrently (free-threaded builds), and an unsynchronized swap
#: can publish one binary's stamp with another's result — the shape
#: ``rebrew.ops.staging._ipv6_nets`` locks.
_FORMAT_PROBE_LOCK = threading.Lock()


def _probe_format_and_arch(bin_path: Path) -> tuple[str | None, str | None]:
    """``(format, arch)`` from the header, memoized for this process by path+stat."""
    global _FORMAT_PROBE
    from rebrew.formats.binary_loader import detect_format_and_arch

    key = str(bin_path)
    try:
        st = bin_path.stat()
        stamp: tuple[int, int, int, int] | None = (
            st.st_mtime_ns,
            st.st_size,
            st.st_ino,
            st.st_ctime_ns,
        )
    except OSError:
        stamp = None
    with _FORMAT_PROBE_LOCK:
        cached = _FORMAT_PROBE
        if cached is not None and cached[0] == key and cached[1] == stamp:
            return cached[2]
    try:
        result: tuple[str | None, str | None] = detect_format_and_arch(bin_path)
    except OSError, ValueError:
        result = (None, None)
    with _FORMAT_PROBE_LOCK:
        # A peer probe may have filled the slot while this one ran: keep the
        # first store for this key+stamp so concurrent probes share one answer.
        cached = _FORMAT_PROBE
        if cached is not None and cached[0] == key and cached[1] == stamp:
            return cached[2]
        _FORMAT_PROBE = (key, stamp, result)
    return result


def _native_format_and_arch(bin_path: Path) -> tuple[str, str] | None:
    """``(format, arch)`` from the header when it is not the ``pe``/``x86_32``
    that ``rebrew init`` assumes, else None (also for an unknown format or
    machine, which keeps init's default)."""
    fmt, arch = _probe_format_and_arch(bin_path)
    if fmt is None or arch is None or (fmt, arch) == ("pe", "x86_32"):
        return None
    return fmt, arch


def _set_target_arch(project: Path, target_name: str, arch: str, fmt: str) -> None:
    """Record the detected architecture and format for the selected target."""
    import tomlkit

    from rebrew.config import project_toml_lock

    # One locked read-modify-write, so the wholesale replace cannot drop a
    # concurrent writer's edit to another key.
    with project_toml_lock(project) as toml_path:
        doc = tomlkit.parse(read_toml_text(toml_path))
        targets = doc.get("targets")
        if targets is not None and target_name in targets:
            current = targets[target_name]
            # A re-discovery of the same binary must not rewrite the project file
            # when the detected format and arch are already recorded.
            if str(current.get("arch") or "") == arch and str(current.get("format") or "") == fmt:
                return
            current["arch"] = arch
            current["format"] = fmt
            atomic_write_text(toml_path, tomlkit.dumps(doc), encoding="utf-8")


def _link_toolchain(project: Path, profile: str) -> str | None:
    """Symlink the vendored toolchain into project/tools; None when not needed/available."""
    entry = _link_names_for(profile)
    if entry is None:
        return None
    link_name, src_name = entry
    tools = project / "tools"
    tools.mkdir(exist_ok=True)
    link = tools / link_name
    if link.is_symlink() or link.exists():
        return str(link)
    if REPO_TOOLS is None:
        return None
    src = REPO_TOOLS / src_name
    if not src.exists():
        return None
    try:
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(src, target_is_directory=True)
        return str(link)
    except OSError as exc:
        logger.warning("could not link toolchain %s at %s: %s", src, link, exc)
        return None


def _warn_explicit_toolchain(binary: Path, profile: str) -> ToolchainInfo | None:
    """Warn when an explicit ``--toolchain`` contradicts the detected binary; return what was found.

    Same alignment checks ``init`` applies to its profile choice (compiler
    family + 16/32-bit arch); warnings only; the explicit profile still
    wins.  Detection failure is silent (best-effort, like init).
    """

    log = logging.getLogger(__name__)
    try:
        from rebrew.toolchain_detect import detect_toolchain

        tc = detect_toolchain(binary)
    except Exception:
        log.warning(
            "toolchain detection failed for %s; explicit profile %s still wins",
            binary,
            profile,
            exc_info=True,
        )
        return None
    from rebrew.init import warn_profile_family_mismatch, warn_profile_mismatch

    # Shared with arch recording below: one detect_format_and_arch per binary.
    fmt, arch = _probe_format_and_arch(binary)
    if fmt is None and arch is None:
        arch = tc.arch
    if fmt == "ne":
        warn_profile_mismatch(profile, "ne", "x86_16")
    elif fmt == "mz":
        warn_profile_mismatch(profile, "mz", "x86_16")
    else:
        # Keep the historical "pe" label for every non-NE/MZ format so
        # warn_profile_mismatch messages stay byte-identical.
        resolved_arch = arch or tc.arch
        if resolved_arch:
            warn_profile_mismatch(profile, "pe", resolved_arch)
    warn_profile_family_mismatch(profile, tc)
    return tc


@app.callback(invoke_without_command=True)
def main(
    binary: str = typer.Argument(
        ...,
        help="Path to the target binary (copied into original/)",
    ),
    toolchain: str | None = typer.Option(
        None, "--toolchain", help="Compiler profile (default: auto-detected)"
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = typer.Option(
        None, "--target", "-t", help="Target name (default: binary stem)"
    ),
) -> None:
    """Run the one-shot onboarding flow in the current directory."""
    bin_path = Path(binary)
    if not bin_path.exists():
        msg = f"binary not found: {bin_path}"
        error_exit(msg, json_mode=json_output)

    target_name = target or bin_path.stem
    # The name becomes src/<target>/ and a [targets.<name>] key.
    try:
        target_name = validate_target_name(target_name)
    except ConfigError as exc:
        error_exit(str(exc), json_mode=json_output)
    project_config = Path("rebrew-project.toml")
    project_existed = project_config.exists()
    if project_existed:
        try:
            # The arch/format patch below edits [targets.X] as a table.
            targets = read_project_toml(project_config).get("targets", {})
            configured = [validate_target_name(name) for name in targets]
        except (OSError, ValueError) as exc:
            error_exit(f"Cannot read {project_config}: {exc}", json_mode=json_output)
        if target_name not in configured:
            error_exit(
                f"Target {target_name!r} is not configured. "
                f"Configured targets: {', '.join(configured) or '(none)'}.",
                hint="Add a target with 'rebrew cfg target add <name> --binary <path>'.",
                json_mode=json_output,
            )

    explicit: ToolchainInfo | None = None
    if toolchain is None:
        profile, family, hint, notes = _suggest_profile(bin_path)
        toolchain = profile
    else:
        profile = toolchain
        family, hint = "unknown", ""
        notes = []
        # An explicit --toolchain gets init's alignment checks: warn when the
        # binary's family/arch contradicts it.
        explicit = _warn_explicit_toolchain(bin_path, profile)

    if dry_run:
        # Preview enumerates functions (discoverers are read-only) to report
        # the count, and stops: `classify_all` writes SIZE per function, so
        # the documented subset is unknown, and reporting 0 would read as
        # "none would be documented".
        funcs = _enumerate_functions(bin_path)
        preview_count = len(funcs)
        if not preview_count:
            # Same gate as a real run (docs/CLI.md: exit 2 when no discoverer
            # yields a function), so a missing rizin is not previewed as a
            # successful zero-function onboarding.
            error_exit(
                "no functions discovered; install rizin (or register another "
                "rebrew.discoverers plugin) and re-run intake",
                json_mode=json_output,
                kind=NO_FUNCTIONS_KIND,
            )
        payload = {
            "dry_run": True,
            "target": target_name,
            "binary": str(bin_path),
            "profile": profile,
            "family": family,
            "version_hint": hint,
            "function_count": preview_count,
            "documented": None,
            "notes": notes,
            "actions": [
                "rebrew init --target <name> --binary <name>.exe --toolchain <profile>",
                "copy binary to original/",
                "symlink vendored toolchain into tools/",
                "enumerate functions via the discoverer plugins",
                "write STUB .c + blocker per function",
            ],
        }
        if json_output:
            json_print(payload)
        else:
            console.print("Dry run: would onboard this binary:")
            console.print(
                f"  target {target_name}, profile {profile}, "
                f"{counted(preview_count, 'function')} found"
            )
            for note in notes:
                console.print(f"  note: {note}")
        raise typer.Exit(code=EXIT_OK)

    # init (in-process via the init Typer app), skipped when the project
    #    already exists so re-running intake is idempotent (re-discovery).
    from rebrew.init import app as init_app

    runner = CliRunner()
    bin_filename = f"{target_name}{bin_path.suffix}" if bin_path.suffix else target_name
    if project_existed:
        notes.append("project already exists: re-running intake (re-discovery)")
    else:
        init_result = runner.invoke(
            init_app,
            ["--target", target_name, "--binary", bin_filename, "--toolchain", toolchain],
        )
        if init_result.exit_code != 0:
            msg = f"rebrew init failed: {truncate_text(init_result.output, 300)}"
            error_exit(msg, json_mode=json_output)

    project = Path()
    # Record the detected format and architecture before discovery.
    # Hits the process memo when warn/suggest already probed this binary.
    fmt, arch = _probe_format_and_arch(bin_path)
    if fmt == "ne":
        _set_target_arch(project, target_name, "x86_16", fmt="ne")
        notes.append("16-bit NE target: target arch set to x86_16 (CS_MODE_16)")
    elif fmt == "mz":
        _set_target_arch(project, target_name, "x86_16", fmt="mz")
        notes.append("plain DOS MZ target; target arch set to x86_16 (CS_MODE_16)")
    elif fmt is not None and arch is not None and (fmt, arch) != ("pe", "x86_32"):
        _set_target_arch(project, target_name, arch, fmt=fmt)
        notes.append(
            f"{format_name(fmt)} {arch} target: target format and arch set from the header"
        )

    original_dir = project / "original"
    original_dir.mkdir(exist_ok=True)
    dest = original_dir / bin_filename
    # Re-discovery passes the binary already in original/: copy2 onto itself
    # raises SameFileError, and recopying an identical dest only risks
    # truncation if interrupted.
    try:
        already = dest.is_file() and filecmp.cmp(bin_path, dest, shallow=False)
    except OSError:
        already = False
    if not already:
        try:
            shutil.copy2(bin_path, dest)
        except OSError as e:
            msg = f"failed to copy binary: {e}"
            error_exit(msg, json_mode=json_output)

    linked = _link_toolchain(project, profile)

    # Function inventory via the discoverer plugins
    funcs = _enumerate_functions(dest)
    if not funcs:
        # No discoverer found functions: fail loudly, not "Intake complete: 0".
        msg = (
            "no functions discovered; install rizin (or register another "
            "rebrew.discoverers plugin) and re-run intake; the project "
            "scaffold was still created"
        )
        error_exit(msg, json_mode=json_output, kind=NO_FUNCTIONS_KIND)

    cfg = require_config(target=target_name, json_mode=json_output)
    src_dir = cfg.reversed_dir
    target_module_name = target_module(cfg)
    metadata_dir = cfg.metadata_dir
    src_dir.mkdir(parents=True, exist_ok=True)
    # Read the previous inventory (honoring the inventory_file override, as
    # every reader does) before the write: prune_stale_stubs uses it to tell
    # real removal from degraded discovery.
    inventory = inventory_path_for(src_dir, cfg)
    prior_inventory = _read_prior_inventory(inventory) if project_existed else None
    # A corrupt prior inventory only feeds the prune guard: carry the
    # sentinel, not None ("no prior inventory, nothing to protect").
    inventory.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(
        inventory,
        msgspec.json.format(
            msgspec.json.encode(
                [
                    _InventoryFunctionRow(va=va, size=size, name=replace_lone_surrogates(name))
                    for va, size, name in funcs
                ]
            ),
            indent=2,
        ).decode("utf-8")
        + "\n",
        encoding="utf-8",
    )

    documented = classify_all(
        project, src_dir, target_module_name, funcs, family, hint, metadata_dir=metadata_dir
    )
    # Prune auto-stubs orphaned by a changed function list (re-discovery
    #    only, a fresh onboarding has nothing stale).
    if project_existed:
        pruned = prune_stale_stubs(
            project,
            src_dir,
            target_module_name,
            funcs,
            metadata_dir=metadata_dir,
            prior_inventory=prior_inventory,
        )
        if pruned:
            notes.append(f"pruned {counted(pruned, 'stale auto-stub')} from the previous discovery")
        elif isinstance(prior_inventory, _UnreadableInventory):
            notes.append("stale-stub prune skipped: the previous function inventory was unreadable")

    result = IntakeResult(
        target=target_name,
        binary=dest,
        profile=profile,
        family=family,
        version_hint=hint,
        function_count=len(funcs),
        documented=documented,
    )

    if json_output:
        json_print(
            {
                "target": result.target,
                "binary": str(result.binary),
                "profile": result.profile,
                "family": result.family,
                "version_hint": result.version_hint,
                "functions": result.function_count,
                "documented": result.documented,
                "toolchain_link": linked,
                "notes": notes,
                "next": "rebrew doctor && rebrew status --json",
            }
        )
    else:
        console.print(
            f"[bold]Intake complete:[/bold] {untrusted_ident(result.target)}"
            f" ({untrusted_ident(result.profile)})"
        )
        # The JSON fields state the detection the profile came from, "unknown" for a given
        # profile; a reader wants the compiler of the binary either way.
        found, version = result.family, result.version_hint or ""
        if explicit is not None:
            found, version = explicit.family, explicit.version_hint or ""
        compiler = "not identified"
        if found and found != "unknown":
            from rebrew.toolchain_detect import compiler_name

            compiler = untrusted_text(compiler_name(found, version))
        console.print(f"  detected compiler: {compiler}")
        console.print(f"  functions: {result.function_count:,}, documented: {result.documented:,}")
        if linked:
            console.print(f"  toolchain: {linked}")
        else:
            # Docker-backed profiles run in their image; the vendored tree
            # symlink is optional. Say so, not "symlink tools/ yourself".
            from rebrew.compiler.toolchain import TOOLCHAINS
            from rebrew.utils import container_runtime

            spec = TOOLCHAINS.get(profile)
            if spec is not None and spec.image is not None:
                backend = getattr(cfg, "execution_backend", "") or container_runtime()
                console.print(
                    f"  toolchain: {profile}, {backend} image {spec.image} "
                    f"('rebrew toolchain build {profile}' builds it)"
                )
            elif spec is None or spec.image is None:
                console.print(
                    f"[yellow]  toolchain:[/yellow] not found in {REPO_TOOLS or 'the rebrew install'}: symlink "
                    "tools/ yourself or run rebrew doctor"
                )
        for note in notes:
            console.print(f"  note: {note}")
        console.print("[bold]Next:[/bold] rebrew doctor, then rebrew todo")
        console.print(
            "In the rebrew repository: docs/GETTING_STARTED.md (walkthrough), "
            "docs/ONBOARDING.md (first errors)"
        )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
