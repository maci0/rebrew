"""Linked-image EXACT: a RELOC function whose bytes in the raw link equal the reference.

The object compare masks relocation slots, so a function with a relocation
tops out at RELOC there. The raw link resolves those slots: when the built
image places the function at its reference VA and ``[va, va + size)`` equals
the reference unmasked, compiler and linker produced the reference bytes,
which is what EXACT claims.

``rebrew verify --text`` with an acknowledged raw link records EXACT with
linked evidence in the function's ``verification`` table: the usual
comparison inputs plus ``linked_image`` (image path relative to the project
root) and ``linked_image_hash`` (its SHA-256). An image outside the project
cannot supply linked evidence. A later object RELOC verdict keeps EXACT while
compile inputs and linked image bytes still match the evidence; otherwise
ordinary STATUS promotion rules apply.
"""

from __future__ import annotations

import threading
lazy import hashlib
lazy import json
lazy import stat
lazy from pathlib import Path
lazy from typing import Any

lazy from rebrew.source.discovery import contained_path
lazy from rebrew.utils import (
    is_racy_stat,
    last_change_ns,
    portable_path_parts,
    sha256_file,
    try_parse_int,
)

__all__ = [
    "LINKED_MESSAGE",
    "image_sha256",
    "linked_evidence",
    "linked_exact_holds",
    "linked_image_current",
    "promote_linked_exact",
]

#: Appended to a result message when EXACT comes from the linked image.
LINKED_MESSAGE = "EXACT in the raw link (linked bytes identical)"

#: Comparison inputs that must be unchanged for linked evidence to hold.
_COMPILE_FIELDS = (
    "source_hash",
    "headers_hash",
    "compiler_hash",
    "toolchain",
    "cflags",
    "defines",
    "context_hash",
    "reference_hash",
    "reference_size",
    "module",
    "va",
)

#: Bounded: a long-lived process (verify --watch, the dashboard) checks one
#: image per linked-evidence row, and a rebuilt image adds a key instead of
#: replacing it.  The cap is per image revision, so 32 covers a project with
#: many linked targets without retaining every historical build.
_HASH_MEMO_MAX = 32

_hash_lock = threading.Lock()
_hash_memo: dict[tuple[str, int, int, int, int], str] = {}


def image_sha256(path: Path) -> str:
    """SHA-256 of *path*, memoized per (path, mtime_ns, size, inode, ctime_ns).

    Raises :class:`OSError` when the file cannot be read.
    """
    resolved = path.resolve()
    st = resolved.stat()
    if not stat.S_ISREG(st.st_mode):  # a FIFO blocks the read, a device never ends
        raise OSError(f"{resolved} is not a regular file")
    key = (str(resolved), st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)
    # A stat-keyed digest published inside the racily-clean window can be
    # served later for same-key bytes edited in that window (coarse ctime
    # tick): skip both lookup and publish there, as the lookup already did.
    racy = is_racy_stat(st.st_ctime_ns)
    if not racy:
        with _hash_lock:
            cached = _hash_memo.get(key)
        if cached is not None:
            return cached
    value = sha256_file(resolved, _st=st)
    if not racy:
        # Re-stat after the read: publishing under the pre-hash stamp would
        # replay this digest after a restore of those bytes (same hazard as
        # compile-commands / File API memoization in buildsys.check).
        try:
            st_after = resolved.stat()
        except OSError:
            return value
        after = (
            str(resolved),
            st_after.st_mtime_ns,
            st_after.st_size,
            st_after.st_ino,
            st_after.st_ctime_ns,
        )
        if after != key or is_racy_stat(st_after.st_ctime_ns):
            return value
        with _hash_lock:
            if key not in _hash_memo and len(_hash_memo) >= _HASH_MEMO_MAX:
                _hash_memo.pop(next(iter(_hash_memo)))
            _hash_memo[key] = value
    return value


def _image_ref(cfg: Any, image: Path) -> str | None:
    """*image* relative to the project root (posix), or None outside it."""
    try:
        return image.resolve().relative_to(Path(cfg.root).resolve()).as_posix()
    except ValueError:
        return None


def _image_path(cfg: Any, ref: str) -> Path | None:
    """The project file stored evidence *ref* names, or None for a path outside the root.

    *ref* comes from the project's metadata, so it is held to the rule of
    :func:`rebrew.metadata.functions.validate_provenance_table`.
    """

    return contained_path(cfg.root, ref) if portable_path_parts(ref) else None


def linked_evidence(inputs: dict[str, str], image_ref: str, image_hash: str) -> dict[str, str]:
    """Comparison *inputs* extended with the linked image, with a fresh ``input_hash``."""
    evidence = {k: v for k, v in inputs.items() if k not in {"input_hash", "status", "writer"}}
    evidence["linked_image"] = image_ref
    evidence["linked_image_hash"] = image_hash
    evidence["input_hash"] = hashlib.sha256(
        json.dumps(evidence, sort_keys=True, ensure_ascii=True).encode()
    ).hexdigest()
    return evidence


def linked_image_current(cfg: Any, stored: dict[str, Any] | None) -> bool:
    """True when *stored* is linked EXACT evidence and its image still has the recorded hash."""
    if not stored or stored.get("status") != "EXACT":
        return False
    ref, recorded = stored.get("linked_image"), stored.get("linked_image_hash")
    if not isinstance(ref, str) or not isinstance(recorded, str) or not ref or not recorded:
        return False
    path = _image_path(cfg, ref)
    if path is None:
        return False
    try:
        return image_sha256(path) == recorded
    except OSError:
        return False


def linked_exact_holds(
    cfg: Any, stored: dict[str, Any] | None, measured: dict[str, str] | None
) -> dict[str, str] | None:
    """The evidence to keep when an object RELOC is still a linked EXACT, else None.

    *stored* is the function's ``verification`` table and *measured* the
    comparison inputs of the object compare that just returned RELOC.  The
    linked evidence holds when every compile input matches and the recorded
    image still hashes to the recorded digest.
    """
    if not measured or not stored or not linked_image_current(cfg, stored):
        return None
    if any(stored.get(k) != measured.get(k) for k in _COMPILE_FIELDS):
        return None
    return linked_evidence(measured, str(stored["linked_image"]), str(stored["linked_image_hash"]))


def _first_diff(a: bytes, b: bytes) -> int:
    limit = min(len(a), len(b))
    if a[:limit] == b[:limit]:
        return limit
    lo, hi = 0, limit
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if a[lo:mid] == b[lo:mid]:
            lo = mid
        else:
            hi = mid
    return lo


def promote_linked_exact(
    cfg: Any,
    entries: list[Any],
    results: list[dict[str, Any]],
    built: Path,
    placed_vas: set[int],
    *,
    context_hash: str,
    write: bool,
) -> dict[str, Any]:
    """Check RELOC rows against raw-linked bytes and optionally record EXACT.

    *placed_vas*: functions at their reference VA. The report separates RELOC
    candidates, byte-identical rows and actual promotions; ``kept_reloc``
    records why (missing placement, newer source, different linked bytes,
    unavailable evidence). Source freshness uses the later of mtime and change
    time, so an in-place rewrite (``cp -p``) still invalidates an older link.

    *write* records linked evidence and EXACT for eligible rows in one locked
    metadata write and updates the report rows; a preview measures the same
    candidates without publishing.
    """
    from rebrew.compiler.compile import clears_blocker
    from rebrew.compiler.overrides import batch_override_scope, resolve_compile_overrides_cached
    from rebrew.formats.binary_loader import extract_bytes_at_va, extract_raw_bytes, load_binary
    from rebrew.metadata.functions import is_status_parked, update_statuses_batch
    from rebrew.source.discovery import source_roots
    from rebrew.verify.hash import comparison_inputs

    by_va = {int(e.va): e for e in entries}
    roots = source_roots(cfg)
    image_hash = image_sha256(built)
    image_ref = _image_ref(cfg, built)
    built_mtime = built.stat().st_mtime_ns
    ref_info: Any = None
    built_info: Any = None
    infos_loaded = False
    report: dict[str, Any] = {
        "image": image_ref or built.resolve().as_posix(),
        "image_hash": image_hash,
        "candidates": 0,
        "identical": 0,
        "promoted": 0,
        "kept_reloc": [],
    }
    updates: list[dict[str, Any]] = []
    promoted_rows: list[dict[str, Any]] = []

    def _keep(row: dict[str, Any], reason: str, **extra: Any) -> None:
        report["kept_reloc"].append(
            {"va": row["va"], "name": row.get("name", ""), "reason": reason, **extra}
        )

    with batch_override_scope():
        for row in results:
            if row.get("status") != "RELOC":
                continue
            report["candidates"] += 1
            va = int(str(row["va"]), 16)
            entry = by_va.get(va)
            if entry is None or is_status_parked(getattr(entry, "status", "") or ""):
                _keep(row, "parked" if entry is not None else "no annotation")
                continue
            if va not in placed_vas:
                _keep(row, "not placed at its reference VA")
                continue
            source = contained_path(roots, getattr(entry, "filepath", ""))
            if source is None:
                _keep(row, "source not found")
                continue
            try:
                source_stat = source.stat()
            except OSError:
                _keep(row, "source not found")
                continue
            if not stat.S_ISREG(source_stat.st_mode):
                _keep(row, "source not found")
                continue
            if last_change_ns(source_stat) > built_mtime:
                _keep(row, "source newer than the built image")
                continue
            size = try_parse_int(getattr(entry, "size", 0) or 0) or 0
            if size > 0:
                if not infos_loaded:
                    infos_loaded = True
                    try:
                        ref_info = load_binary(cfg.target_binary)
                        built_info = load_binary(built)
                    except OSError, ValueError:
                        ref_info = None
                        built_info = None
                if ref_info is not None and built_info is not None:
                    reference = extract_bytes_at_va(ref_info, va, size, trim_padding=False) or b""
                    linked = extract_bytes_at_va(built_info, va, size, trim_padding=False) or b""
                else:
                    reference = extract_raw_bytes(cfg.target_binary, va, size)
                    linked = extract_raw_bytes(built, va, size)
            else:
                reference = b""
                linked = b""
            if not reference or len(reference) != size:
                _keep(row, "reference bytes unreadable")
                continue
            if linked != reference:
                _keep(row, "linked bytes differ", first_diff=_first_diff(linked, reference))
                continue
            report["identical"] += 1
            if image_ref is None:  # the evidence travels with the project's metadata
                _keep(row, "built image outside the project")
                continue
            toolchain, cflags = resolve_compile_overrides_cached(
                cfg,
                source.parent,
                getattr(entry, "toolchain", ""),
                getattr(entry, "cflags", ""),
                getattr(entry, "module", ""),
            )
            inputs = comparison_inputs(
                cfg,
                source,
                reference,
                toolchain=toolchain,
                cflags=cflags,
                module=entry.module,
                va=va,
                context_hash=context_hash,
            )
            if inputs is None:
                _keep(row, "comparison inputs unreadable")
                continue
            updates.append(
                {
                    "module": entry.module,
                    "va": va,
                    "new_status": "EXACT",
                    "clear_blockers": clears_blocker("EXACT", source),
                    "updated_by": "verify",
                    "verification": {
                        **linked_evidence(inputs, image_ref, image_hash),
                        "status": "EXACT",
                        "writer": "verify",
                    },
                }
            )
            promoted_rows.append(row)

    report["promoted_vas"] = []
    if write and updates:
        update_statuses_batch(cfg.metadata_dir, updates)
        for row in promoted_rows:
            row["status"] = "EXACT"
            row["message"] = LINKED_MESSAGE
        report["promoted"] = len(promoted_rows)
        report["promoted_vas"] = [int(u["va"]) for u in updates]
    return report
