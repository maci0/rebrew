"""Selected native inventory extent repairs guarded by complete binary/input hashes."""

from __future__ import annotations

lazy import bisect
lazy import hashlib
lazy from datetime import datetime
lazy from typing import Any

lazy import msgspec

lazy from rebrew.config import ProjectConfig, inventory_path_for
lazy from rebrew.formats.binary_loader import load_binary
lazy from rebrew.metadata.document import stamp_now
lazy from rebrew.utils import (
    atomic_write_text,
    file_bytes_equal,
    file_lock,
    replace_lone_surrogates,
    sha256_file,
    try_parse_int,
    within_char_limit,
)
lazy from rebrew.workspace.status import MATCHED_STATUSES, canonical_status


def _row_int(value: Any, *, field: str = "value") -> int:
    """Integral address/size from a native-inventory JSON row.

    Bools and non-integral floats are rejected: ``isinstance(True, int)`` is
    true in Python, so a JSON ``true`` would otherwise become VA/size 1, and
    ``int(12.9)`` would truncate a corrupt extent onto a wrong span.
    """
    if type(value) is int:
        return value
    parsed = try_parse_int(value)
    if parsed is None:
        raise ValueError(f"native inventory {field} must be an integer, got {value!r}")
    return parsed


def _validate_merges(merges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Reject malformed merge specifications before any input is read.

    Each pair names a surviving head row and the immediately following row it
    absorbs. Order is preserved: chained merges rely on it.
    """
    checked: list[tuple[int, int]] = []
    seen: set[tuple[int, int]] = set()
    for pair in merges:
        if not isinstance(pair, (tuple, list)) or len(pair) != 2:
            raise ValueError("merges require (head, tail) address pairs")
        head, tail = pair
        for value in (head, tail):
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValueError("merge addresses must be non-negative integers")
        if head >= tail:
            raise ValueError(f"merge head 0x{head:x} must precede tail 0x{tail:x}")
        if (head, tail) in seen:
            raise ValueError(f"duplicate merge 0x{head:x}=0x{tail:x}")
        seen.add((head, tail))
        checked.append((head, tail))
    return checked


def preview_verified_extents(cfg: ProjectConfig) -> dict[str, Any]:
    """Compare stored byte-match evidence with the target's native inventory."""
    from bisect import bisect_left

    from rebrew.config import target_module
    from rebrew.formats.binary_loader import PADDING_BYTES, extract_bytes_at_va
    from rebrew.metadata.functions import load_metadata
    from rebrew.utils import preset_module_key

    inventory = inventory_path_for(cfg.reversed_dir, cfg)
    document = msgspec.json.decode(inventory.read_bytes().removeprefix(b"\xef\xbb\xbf"))
    # Same shape and int rules as repair_inventory_extents.prepare: non-dict
    # rows and bool/truncated-float extents must raise ValueError, not TypeError
    # from subscripting null or parse_int_literal(str(16.0)) rejecting a size
    # the write path would accept via _row_int.
    if not isinstance(document, list) or any(not isinstance(row, dict) for row in document):
        raise ValueError("native inventory must be an array of function rows")
    rows = {}
    for row in document:
        va = _row_int(row["va"], field="va")
        inventory_size = _row_int(row["size"], field="size")
        if va < 0 or inventory_size < 0 or va in rows:
            raise ValueError("native inventory has duplicate addresses or negative extents")
        rows[va] = inventory_size
    starts = sorted(rows)
    # The largest end before a function decides whether it has any
    # containers, without enumerating them for stale or unchanged rows.
    prefix_reach: list[int] = []
    reach = -1
    for start in starts:
        end_reach = start + rows[start]
        reach = max(reach, end_reach)
        prefix_reach.append(reach)
    binary = load_binary(cfg.target_binary)
    padding = bytes(PADDING_BYTES) if binary.arch in {"x86_16", "x86_32", "x86_64"} else b""
    module = preset_module_key(target_module(cfg) or "")
    # Filter the store first, then sort only the target's FUNCTION rows by VA.
    # Sorting every metadata key before the module/kind filter re-ordered rows
    # this preview never emits, and re-folded each module string.
    mod_key_cache: dict[str, str] = {}
    matched: list[tuple[int, dict[str, Any]]] = []
    # Hoisted: metadata_dir probes ancestors per access; read once per row loop.
    metadata_dir = cfg.metadata_dir
    for (row_module, va), row in load_metadata(
        metadata_dir, deepcopy=False, omit_history=True
    ).items():
        mod_key = mod_key_cache.get(row_module)
        if mod_key is None:
            mod_key = mod_key_cache[row_module] = preset_module_key(row_module)
        if mod_key != module or row.get("kind") != "FUNCTION":
            continue
        size = row.get("size")
        # type() rejects bool: isinstance(True, int) is true and would treat a
        # corrupt True size as a 1-byte EXACT match candidate.
        if (
            type(size) is not int
            or size < 1
            or canonical_status(str(row.get("status") or "")) not in MATCHED_STATUSES
        ):
            continue
        matched.append((va, row))
    items = []
    containers: list[int] = []
    cursor = 0
    for va, row in sorted(matched, key=lambda item: item[0]):
        size = row["size"]
        end = va + size
        old_size = rows.get(va)
        left = bisect_left(starts, va)
        first_inside = left + (old_size is not None)
        enclosed = left > 0 and prefix_reach[left - 1] > va
        if (
            old_size == size
            and not enclosed
            and (first_inside == len(starts) or starts[first_inside] >= end)
        ):
            continue
        comparison = row.get("verification") or {}
        if comparison.get("status") != row.get("status") or comparison.get("reference_size") != str(
            size
        ):
            items.append({"va": f"0x{va:x}", "state": "unverified", "size": size})
            continue
        try:
            data = extract_bytes_at_va(binary, va, size, trim_padding=False)
        except ValueError:
            # A stored size past the loader's per-read cap cannot be
            # verified against the binary: this row reads unverified
            # below instead of aborting the whole preview.
            data = None
        if (
            not data
            or len(data) != size
            or comparison.get("reference_hash") != hashlib.sha256(data).hexdigest()
        ):
            items.append({"va": f"0x{va:x}", "state": "unverified", "size": size})
            continue
        # Verified queries advance monotonically. An expired container
        # cannot return. Each surviving start contributes an update, and
        # each new start is considered once, in ascending address order.
        if enclosed:
            containers = [s for s in containers if s + rows[s] > va]
            for index in range(cursor, left):
                start = starts[index]
                if start + rows[start] > va:
                    containers.append(start)
        else:
            containers.clear()
        cursor = left
        right = bisect_left(starts, end, first_inside)
        interior = starts[first_inside:right]
        # Any row ending beyond end must be the old row, a container
        # or an interior start. All three lie in this prefix.
        overhang = max(end, prefix_reach[right - 1]) if right else end
        try:
            tail = (
                extract_bytes_at_va(binary, end, overhang - end, trim_padding=False)
                if overhang > end
                else b""
            )
        except ValueError:
            # An overhang past the loader's per-read cap (a corrupt
            # inventory extent) reads as an unreadable tail below,
            # not an abort of the whole preview.
            tail = None
        stripped = tail.lstrip(padding) if tail else b""
        first_code = len(tail) - len(stripped) if tail and stripped else None
        if overhang > end and (tail is None or len(tail) != overhang - end):
            state = "review-unreadable-tail"
        elif first_code is not None:
            state = "review-trailing-code"
        elif old_size is not None and old_size > size and not interior and not containers:
            state = "padding"
        else:
            state = "candidate"
        updates = {f"0x{va:x}": size, **{f"0x{s:x}": va - s for s in containers}}
        items.append(
            {
                "va": f"0x{va:x}",
                "size": size,
                "old_size": old_size,
                "state": state,
                "add_missing": old_size is None,
                "updates": updates,
                "retire": [f"0x{s:x}" for s in interior],
                "trailing_start": f"0x{end + first_code:x}" if first_code is not None else None,
                "trailing_end": f"0x{overhang:x}" if first_code is not None else None,
            }
        )
    return {"target": cfg.target_name, "items": items, "total": len(items)}


def repair_inventory_extents(
    cfg: ProjectConfig,
    updates: dict[int, int],
    *,
    reason: str,
    dry_run: bool = False,
    expected_digest: str | None = None,
    add_missing: bool = False,
    merges: list[tuple[int, int]] | None = None,
    retire: list[int] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Repair selected sizes without replacing unrelated rows or earned measurements.

    Reasons record reviewed native evidence, not an inferred byte match. Every
    selected span must fit file-backed executable bytes and stop before the next
    inventory start. Preview creates no files; apply rechecks both full inputs
    under the inventory lock before one atomic publication. Explicit admission
    may add reviewed missing entries, but cannot overlap any retained extent.
    A retirement inside a retained extent is recorded in that row's
    extent_history; replaying it is an already-applied no-op only when that
    record names the address, as with merges below.

    A merge pair ``(head, tail)`` is the inverse of a split: when the head row
    is immediately followed by the tail row and the reviewed evidence shows one
    routine, the head extent grows to the tail's end and the tail row is
    removed with its own extent history preserved on the head. The command
    still touches only the native inventory; source bindings and verdicts are
    retired through their own reviewed writers. Replaying a merge whose tail
    is already recorded in the head's history is an already-applied no-op.
    """
    # Retirement receipts return complete original rows; source identity and
    # earned verdicts remain in their separate metadata owner.
    # Single wall-clock seam: a supplied *now* gives byte-identical replays;
    # default reads the clock once per call.  stamp_now makes a zone-less
    # *now* UTC and converts other offsets to +00:00, so extent_history never
    # holds an offset-less stamp (sorts after aware stamps of the same wall
    # time) or a foreign offset for the same instant.
    changed_at = stamp_now(now)
    merge_list = _validate_merges(list(merges or []))
    retire_list = list(retire or [])
    if any(not isinstance(va, int) or isinstance(va, bool) or va < 0 for va in retire_list):
        raise ValueError("retirement addresses must be non-negative integers")
    retire_set = set(retire_list)
    if len(retire_set) != len(retire_list):
        raise ValueError("duplicate retirement addresses")
    if retire_set & (set(updates) | {va for pair in merge_list for va in pair}):
        raise ValueError("a retired row cannot also be resized or merged")
    if retire_list and not dry_run and expected_digest is None:
        raise ValueError("retirement requires a preview's --expected-digest")
    if not updates and not merge_list and not retire_list:
        raise ValueError("extent repairs require at least one size, merge or retirement")
    if any(
        not isinstance(va, int)
        or isinstance(va, bool)
        or va < 0
        or not isinstance(size, int)
        or isinstance(size, bool)
        or size <= 0
        for va, size in updates.items()
    ):
        raise ValueError("extent repairs require non-negative addresses and positive sizes")
    if merge_list and any(head in updates for head, _tail in merge_list):
        raise ValueError("a row cannot be both merged and resized in one review")
    if not isinstance(reason, str) or not reason.strip() or not within_char_limit(reason, 2000):
        raise ValueError("extent repair reason must contain 1 to 2,000 characters")
    retire_list.sort()
    reason_clean = reason.strip()
    if not isinstance(add_missing, bool):
        raise ValueError("add_missing must be a Boolean")
    inventory = inventory_path_for(cfg.reversed_dir, cfg)
    # ``prepare`` runs twice on writes (preview, then under the lock); reuse
    # the hash only while stat identity holds.  The end-of-prepare check always
    # re-hashes, so a same-tick rewrite restoring mtime/ctime cannot pass on
    # the memo.
    binary_hash_memo: list[tuple[tuple[int, int, int, int], str]] = []

    def _binary_hash(stat_identity: tuple[int, int, int, int]) -> str:
        if binary_hash_memo and binary_hash_memo[0][0] == stat_identity:
            return binary_hash_memo[0][1]
        # Streamed: read_bytes() pinned the whole image in memory only to hash it.
        digest = sha256_file(cfg.target_binary)
        binary_hash_memo[:] = [(stat_identity, digest)]
        return digest

    def prepare() -> tuple[list[dict[str, Any]], dict[str, Any]]:
        inventory_stat = inventory.stat()
        binary_stat = cfg.target_binary.stat()
        raw = inventory.read_bytes()
        binary_hash = _binary_hash(
            (
                binary_stat.st_ino,
                binary_stat.st_size,
                binary_stat.st_mtime_ns,
                binary_stat.st_ctime_ns,
            )
        )
        inventory_hash = hashlib.sha256(raw).hexdigest()
        # ``replace_lone_surrogates``: ``msgspec`` refuses surrogateescape
        # code points from non-UTF-8 paths; the digest needs only a stable
        # spelling, never a reopenable one.
        digest = hashlib.sha256(
            msgspec.json.encode(
                {
                    "target": cfg.target_name,
                    "inventory": replace_lone_surrogates(str(inventory.resolve())),
                    "binary": replace_lone_surrogates(str(cfg.target_binary.resolve())),
                    "inventory_hash": inventory_hash,
                    "binary_hash": binary_hash,
                    "updates": sorted(updates.items()),
                    "merges": [list(pair) for pair in merge_list],
                    "retire": retire_list,
                    "reason": reason_clean,
                    "add_missing": add_missing,
                },
                order="sorted",
            )
        ).hexdigest()
        if expected_digest is not None and digest != expected_digest:
            raise ValueError("inventory review inputs changed; review a new preview")
        document = msgspec.json.decode(raw.removeprefix(b"\xef\xbb\xbf"))
        if not isinstance(document, list) or any(not isinstance(row, dict) for row in document):
            raise ValueError("native inventory must be an array of function rows")
        rows: dict[int, dict[str, Any]] = {}
        row_sizes: dict[int, int] = {}
        row_vas: list[int] = []
        for row in document:
            va = _row_int(row["va"], field="va")
            size = _row_int(row["size"], field="size")
            if va in rows or va < 0 or size < 0:
                raise ValueError("native inventory has duplicate addresses or negative extents")
            rows[va] = row
            row_sizes[va] = size
            row_vas.append(va)
        retired: list[dict[str, Any]] = []
        if retire_list:
            # Build the extent_history retirement index only when a requested
            # retirement VA is actually absent from ``rows`` (replay check).
            retired_vas: set[int] | None = None
            for va in retire_list:
                if va not in rows:
                    if retired_vas is None:
                        retired_vas = set()
                        for retained in rows.values():
                            history = retained.get("extent_history")
                            if not isinstance(history, list):
                                continue
                            for item in history:
                                if not isinstance(item, dict):
                                    continue
                                retired_rec = item.get("retired")
                                if (
                                    isinstance(retired_rec, dict)
                                    and type(retired_rec.get("va")) is int
                                ):
                                    retired_vas.add(retired_rec["va"])
                    # Replayed retirement (retry after lost response, crash-
                    # restart): converge only when a retained row's
                    # extent_history records retiring this address; a mistyped
                    # address inside an extent is still refused.
                    if va in retired_vas:
                        retired.append(
                            {
                                "va": f"0x{va:x}",
                                "row": None,
                                "reason": reason_clean,
                                "already_applied": True,
                            }
                        )
                        continue
                    raise ValueError(f"retirement address 0x{va:x} is absent from inventory")
                row = rows.pop(va)
                row_sizes.pop(va, None)
                if row.get("_generated_by"):
                    raise ValueError(
                        "derived coverage rows cannot establish native inventory extents"
                    )
                retired.append({"va": f"0x{va:x}", "row": row, "reason": reason_clean})
            new_doc: list[dict[str, Any]] = []
            new_vas: list[int] = []
            for row, va in zip(document, row_vas, strict=True):
                if va not in retire_set:
                    new_doc.append(row)
                    new_vas.append(va)
            document = new_doc
            row_vas = new_vas
        binary = load_binary(cfg.target_binary)
        bin_data_len = len(binary.data)
        code_sections = [
            (section.va, section.va + min(section.size, section.raw_size), section.file_offset)
            for section in binary.sections.values()
            if section.is_code_section and section.file_offset >= 0
        ]

        def complete_span(va: int, size: int) -> bool:
            end = va + size
            hits = 0
            for sec_va, sec_end, file_offset in code_sections:
                if (
                    sec_va <= va
                    and end <= sec_end
                    and file_offset + (va - sec_va) + size <= bin_data_len
                ):
                    hits += 1
                    if hits > 1:
                        return False
            return hits == 1

        merged: list[dict[str, Any]] = []
        if merge_list:
            # Only an immediate successor can be removed. Splice the
            # tail out by changing its head's successor, never shifting
            # the remaining sorted list. Replays need no sorted list.
            starts_before_merge: list[int] | None = None
            successors: dict[int, int | None] = {}
            recorded: dict[int, set[int | float]] = {}

            def successor(start: int) -> int | None:
                nonlocal starts_before_merge
                if start in successors:
                    return successors[start]
                if starts_before_merge is None:
                    starts_before_merge = sorted(rows)
                index = bisect.bisect_right(starts_before_merge, start)
                return starts_before_merge[index] if index < len(starts_before_merge) else None

            for head_va, tail_va in merge_list:
                if head_va not in rows:
                    raise ValueError(f"merge address 0x{head_va:x} is absent from inventory")
                if tail_va not in rows:
                    # Index only heads with missing tails. Pairs are
                    # unique, so an event we append cannot satisfy a
                    # later replay for the same head and tail.
                    if head_va not in recorded:
                        history = rows[head_va].get("extent_history", [])
                        tails: set[int | float] = set()
                        if isinstance(history, list):
                            for item in history:
                                evidence = item.get("merged") if isinstance(item, dict) else None
                                if isinstance(evidence, dict):
                                    address = evidence.get("va")
                                    # Preserve numeric equality and ignore
                                    # malformed, possibly unhashable values.
                                    if isinstance(address, (int, float)):
                                        tails.add(address)
                        recorded[head_va] = tails
                    if tail_va in recorded[head_va]:
                        merged.append(
                            {
                                "va": f"0x{head_va:x}",
                                "tail": f"0x{tail_va:x}",
                                "old_size": None,
                                "new_size": row_sizes[head_va],
                                "already_applied": True,
                            }
                        )
                        continue
                    raise ValueError(f"merge address 0x{tail_va:x} is absent from inventory")
                head_row = rows[head_va]
                tail_row = rows[tail_va]
                for label, row in (("head", head_row), ("tail", tail_row)):
                    if row.get("_generated_by"):
                        raise ValueError(
                            f"{label} row 0x{head_va if label == 'head' else tail_va:x} is derived "
                            "coverage and cannot establish native extents"
                        )
                head_size = row_sizes[head_va]
                tail_size = row_sizes[tail_va]
                if head_size <= 0 or tail_size <= 0:
                    raise ValueError("merge requires positive head and tail extents")
                if head_va + head_size != tail_va:
                    raise ValueError(
                        f"merge head 0x{head_va:x}+{head_size} does not end at tail 0x{tail_va:x}"
                    )
                new_size = tail_va + tail_size - head_va
                after = successor(tail_va)
                if successor(head_va) != tail_va or (
                    after is not None and tail_va + tail_size > after
                ):
                    raise ValueError("merge must stop before the next inventory start")
                if not complete_span(head_va, new_size):
                    raise ValueError(
                        f"0x{head_va:x}+{new_size} is not a complete file-backed executable span"
                    )
                event = {
                    "old_size": head_size,
                    "new_size": new_size,
                    "reason": reason_clean,
                    "binary_hash": binary_hash,
                    "changed_at": changed_at,
                    "merged": {
                        "va": tail_va,
                        "size": tail_size,
                        "name": str(tail_row.get("name") or ""),
                        "extent_history": tail_row.get("extent_history", []),
                    },
                }
                # This prepare owns the decoded rows. A changed head
                # already passed validation and holds only appended events.
                if head_va not in successors:
                    history = head_row.setdefault("extent_history", [])
                    if not isinstance(history, list) or any(
                        not isinstance(item, dict) for item in history
                    ):
                        raise ValueError("extent_history must be an array of evidence tables")
                head_row["extent_history"].append(event)
                head_row["size"] = new_size
                row_sizes[head_va] = new_size
                # Defer the document rebuild: chained merges would otherwise
                # re-scan the whole document per pair (O(merges x rows)).
                successors[head_va] = after
                del rows[tail_va]
                del row_sizes[tail_va]
                merged.append(
                    {
                        "va": f"0x{head_va:x}",
                        "tail": f"0x{tail_va:x}",
                        "old_size": head_size,
                        "new_size": new_size,
                    }
                )

            if successors:
                new_doc = []
                new_vas = []
                for row, va in zip(document, row_vas, strict=True):
                    if va in rows:
                        new_doc.append(row)
                        new_vas.append(va)
                document = new_doc
                row_vas = new_vas

        unknown = set(updates) - rows.keys()
        if unknown and not add_missing:
            raise ValueError(
                f"selected addresses are absent from inventory: {', '.join(f'0x{va:08x}' for va in sorted(unknown))}"
            )
        if unknown:
            # Linear O(N + K) merge preserving the relative order of every
            # pre-existing row: repeated list.insert was O(admissions x rows).
            sorted_unknown = sorted(unknown)
            new_doc = []
            new_vas = []
            doc_idx = 0
            doc_len = len(row_vas)
            for va in sorted_unknown:
                while doc_idx < doc_len and row_vas[doc_idx] <= va:
                    new_doc.append(document[doc_idx])
                    new_vas.append(row_vas[doc_idx])
                    doc_idx += 1
                row = {"va": va, "size": 0, "name": f"fcn.{va:08x}"}
                rows[va] = row
                row_sizes[va] = 0
                new_doc.append(row)
                new_vas.append(va)
            if doc_idx < doc_len:
                new_doc.extend(document[doc_idx:])
                new_vas.extend(row_vas[doc_idx:])
            document = new_doc
            row_vas = new_vas

        has_active_retired = any(item["row"] is not None for item in retired)
        need_prefix = bool(unknown) or has_active_retired
        starts: list[int] = sorted(rows) if (updates or need_prefix) else []
        _prefix_end: list[int] = []
        if need_prefix:
            # Prefix-max of effective ends (admitted rows use their update size)
            # makes the unknown-overlap check O(log n) per admission. The
            # next-start check already excludes successors, leaving predecessors.
            _running = -1
            for _sva in starts:
                _ssize = updates[_sva] if _sva in updates else row_sizes[_sva]
                _end = _sva + _ssize
                _running = max(_running, _end)
                _prefix_end.append(_running)
        changed = []
        starts_len = len(starts)
        for va, size in sorted(updates.items()):
            row = rows[va]
            if row.get("_generated_by"):
                raise ValueError("derived coverage rows cannot establish native inventory extents")
            if not complete_span(va, size):
                raise ValueError(f"0x{va:x}+{size} is not a complete file-backed executable span")
            _next_idx = bisect.bisect_right(starts, va)
            if _next_idx < starts_len and va + size > starts[_next_idx]:
                raise ValueError(
                    f"0x{va:x}+{size} overlaps next inventory start 0x{starts[_next_idx]:x}"
                )
            if va in unknown:
                _pred = bisect.bisect_left(starts, va)
                if _pred > 0 and _prefix_end[_pred - 1] > va:
                    raise ValueError(f"0x{va:x}+{size} overlaps inventory extent")
            old_size = None if va in unknown else row_sizes[va]
            if old_size == size:
                continue
            event = {
                "old_size": old_size,
                "new_size": size,
                "reason": reason_clean,
                "binary_hash": binary_hash,
                "changed_at": changed_at,
            }
            history = row.get("extent_history", [])
            if not isinstance(history, list) or any(not isinstance(item, dict) for item in history):
                raise ValueError("extent_history must be an array of evidence tables")
            row["extent_history"] = [*history, event]
            row["size"] = size
            row_sizes[va] = size
            changed.append({"va": f"0x{va:x}", **event})

        if has_active_retired:
            # The first prefix end above va must have been set by that
            # row. If its start is too late, every later start is too.
            # Sorted retirements make owner indices nondecreasing.
            previous = -1
            owner_history: list[dict[str, Any]] = []
            for va, item in zip(retire_list, retired, strict=True):
                gone = item["row"]
                if gone is None:
                    continue
                owner = bisect.bisect_right(_prefix_end, va)
                if owner == starts_len or starts[owner] >= va:
                    continue
                owner_va = starts[owner]
                size = row_sizes[owner_va]
                if owner != previous:
                    # Each prepare decodes a private document. Validate
                    # once per owner before appending in address order.
                    owner_history = rows[owner_va].setdefault("extent_history", [])
                    if not isinstance(owner_history, list) or any(
                        not isinstance(entry, dict) for entry in owner_history
                    ):
                        raise ValueError("extent_history must be an array of evidence tables")
                    previous = owner
                owner_history.append(
                    {
                        "old_size": size,
                        "new_size": size,
                        "reason": reason_clean,
                        "binary_hash": binary_hash,
                        "changed_at": changed_at,
                        "retired": {
                            "va": va,
                            "size": _row_int(gone["size"], field="size"),
                            "name": str(gone.get("name") or ""),
                        },
                    }
                )

        def identity(stat: Any) -> tuple[int, int, int, int]:
            return stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns

        # Fresh hash here, not the memo: this check must catch a same-tick
        # rewrite that restored the stat identity during prepare.
        if (
            not file_bytes_equal(inventory, raw)
            or sha256_file(cfg.target_binary) != binary_hash
            or identity(inventory.stat()) != identity(inventory_stat)
            or identity(cfg.target_binary.stat()) != identity(binary_stat)
        ):
            raise ValueError("inventory review inputs changed while reading; retry")
        return document, {
            "dry_run": dry_run,
            "input_digest": digest,
            "repairs": changed,
            "merges": merged,
            "retirements": retired,
            "target": cfg.target_name,
            "inventory": str(inventory.resolve()),
            "binary_hash": binary_hash,
            "measurements_changed": False,
            "changed": bool(
                changed
                or any(not m.get("already_applied") for m in merged)
                or any(not r.get("already_applied") for r in retired)
            ),
        }

    document, report = prepare()
    if not dry_run:
        with file_lock(inventory.with_suffix(inventory.suffix + ".lock")):
            document, report = prepare()
            if (
                report["repairs"]
                or any(not merge.get("already_applied") for merge in report["merges"])
                or any(not r.get("already_applied") for r in report["retirements"])
            ):
                atomic_write_text(
                    inventory,
                    msgspec.json.format(msgspec.json.encode(document), indent=2).decode("utf-8")
                    + "\n",
                    mode=inventory.stat().st_mode & 0o777,
                )
    return report
