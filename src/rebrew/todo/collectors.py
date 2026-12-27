"""Action collectors for ``rebrew todo``."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any
lazy import math
lazy import sys
lazy from collections.abc import Callable, Sequence
lazy from pathlib import Path

if TYPE_CHECKING:
    from rebrew.catalog import FunctionEntry
    from rebrew.config import ProjectConfig
    from rebrew.verify.cache import VerifyCacheEntry

lazy from rebrew.compiler.compile import NEAR_MATCH_DEN, NEAR_MATCH_NUM, NEAR_MATCH_THRESHOLD
lazy from rebrew.config import inventory_path_for
lazy from rebrew.metadata.functions import GA_CEILING_PREFIX
lazy from rebrew.naming import (
    detect_unmatchable,
    estimate_difficulty,
    find_neighbor_file,
    ignored_symbols,
    inside_annotated_vas,
    parse_byte_delta,
)
lazy from rebrew.status.collect import copied_span_index, find_built_image
lazy from rebrew.utils import byte_size, console, counted, shell_quote, truncate_text, try_parse_int
lazy from rebrew.workspace.status import (
    EARNED_STATUSES,
    FUZZY_STATUSES,
    INFRASTRUCTURE_OR_MISSING_SIZE,
    MATCHED_STATUSES,
    PARTIAL_COMPARISON_STATUSES,
    effective_status,
)

lazy from .models import (
    CAT_COMPILE_ERROR,
    CAT_DATA_DRIFT,
    CAT_DOCUMENTED,
    CAT_EXACT_ONLY,
    CAT_EXTRACT_ERROR,
    CAT_FIX_DELTA,
    CAT_IDENTIFY_LIBRARY,
    CAT_IMPROVE_MATCH,
    CAT_MISSING_ANNOTATION,
    CAT_NAKED,
    CAT_POSTLINK,
    CAT_RUN_PROVER,
    CAT_SETUP,
    CAT_START_DATA,
    CAT_START_FUNCTION,
    NON_TARGET_MARKERS,
    PROVE_MAX_DIFF_BYTES,
    PROVE_MAX_FUNC_BYTES,
    TodoItem,
    calculate_roi,
    caller_boost_for_count,
    caller_count,
    caller_counts,
    comparable_roi,
    item_domain,
    load_verify_entries,
    rank_by_impact,
)
lazy from .models import (
    caller_suffix as caller_suffix,
)

log = logging.getLogger(__name__)

#: Most start-function and identify-library items the new-function lane emits.
_NEW_FUNCTION_CAP = 50

#: Sentinel: lane did not receive a shared target-binary parse, so load locally.
#: Distinct from ``None`` (parse failed / missing binary), which must not reload.
_BINARY_UNSET: Any = object()


def _default_angr_available() -> bool:
    """Fallback probe delegating to the owner, ``rebrew.angr_analysis``.

    ``collectors`` stays import-free of the command ``__init__`` that injects
    the real probe via ``prover_available_fn``; this fallback reaches the
    library owner directly instead of duplicating its ``find_spec`` probe.
    """
    from rebrew.angr_analysis import angr_available

    return angr_available()


def collect_setup_steps(
    cfg: ProjectConfig, ghidra_funcs: list[FunctionEntry], existing: dict[int, dict[str, str]]
) -> list[TodoItem]:
    """Detect missing project setup steps for fresh/incomplete projects.

    Returns high-priority setup items that guide the user through initial
    project configuration. Scored 90-99 so they always appear first.
    """
    from rebrew.verify.cache import cache_path_for

    items: list[TodoItem] = []

    def add(base_score: float, description: str, command: str) -> None:
        items.append(
            TodoItem(
                category=CAT_SETUP,
                roi_score=base_score - len(items) - 1,
                va=0,
                name="",
                size=0,
                filename="",
                description=description,
                command=command,
            )
        )

    if not inventory_path_for(Path(cfg.reversed_dir), cfg).exists():
        add(99.0, "Export function inventory from Ghidra/r2/rizin", "rebrew doctor")
        return items  # Can't do much more without the inventory

    if not ghidra_funcs:
        return items

    if not existing:
        add(99.0, f"Run todo to survey {len(ghidra_funcs)} functions", "rebrew todo --json")
        add(99.0, "Generate first skeleton files to start reversing", "rebrew skeleton --batch 5")
    elif not cache_path_for(cfg, for_read=True).exists():
        add(90.0, f"Run first verify on {len(existing)} functions", "rebrew verify")

    return items


def collect_active_functions(
    existing: dict[int, dict[str, str]],
    size_by_va: dict[int, int],
    name_by_va: dict[int, str],
    verify_entries: dict[str, VerifyCacheEntry],
    caller_counts_map: dict[str, int] | None = None,
    *,
    effective_status_fn: Callable[[str, str | None], str] | None = None,
    prover_available_fn: Callable[[], bool] | None = None,
) -> list[TodoItem]:
    """Collect and score all incomplete functions currently tracked in the project.

    Compile errors, near misses, stubs, and verify failures share one pass
    and one effort heuristic; collection ranks their affected scope afterward.
    """
    from rebrew.metadata.document import canonical_va_key

    overlay_status = effective_status_fn or effective_status
    probe_angr = prover_available_fn or _default_angr_available

    items: list[TodoItem] = []
    prover_available: bool | None = None  # one angr probe per call, taken on first need

    # Only the zero-padded ``0x%08x`` spelling joins: short-spelling verify
    # rows enter the VA union but never join. An int map would change that.
    verify_only: set[int] = set()
    padded: dict[int, Any] = {}
    verify_only_add = verify_only.add
    _hex_lower = "0123456789abcdef"
    for va_str, entry in verify_entries.items():
        if type(va_str) is str:
            n = len(va_str)
            if n == 10:
                if va_str[0] == "0" and va_str[1] == "x":
                    try:
                        va = int(va_str, 16)
                    except ValueError:
                        va = -1
                    if va >= 0 and f"0x{va:08x}" == va_str:
                        padded[va] = entry
                        if va not in existing:
                            verify_only_add(va)
                        continue
            elif (
                2 < n < 10
                and va_str[0] == "0"
                and va_str[1] == "x"
                and not va_str[2:].strip(_hex_lower)
            ):
                va = int(va_str, 16)
                if va not in existing:
                    verify_only_add(va)
                continue
        va = canonical_va_key(va_str)
        # type() rejects bool: isinstance(True, int) would join VA 1.
        if type(va) is int:
            if va not in existing:
                verify_only_add(va)
            if va_str == f"0x{va:08x}":
                padded[va] = entry

    use_default_overlay = overlay_status is effective_status
    matched_statuses = MATCHED_STATUSES
    fuzzy_statuses = FUZZY_STATUSES
    partial_statuses = PARTIAL_COMPARISON_STATUSES
    infra_or_missing = INFRASTRUCTURE_OR_MISSING_SIZE
    ga_prefix = GA_CEILING_PREFIX
    ga_first = ga_prefix[0]
    non_target_markers = NON_TARGET_MARKERS
    single_non_target = non_target_markers[0] if len(non_target_markers) == 1 else None
    fast_statuses = frozenset(
        {
            "EXACT",
            "RELOC",
            "PROVEN",
            "NEAR_MATCHING",
            "STUB",
            "SKIP",
            "COMPILE_ERROR",
            "EXTRACT_ERROR",
        }
    )
    padded_get = padded.get
    size_by_va_get = size_by_va.get
    name_by_va_get = name_by_va.get
    items_append = items.append
    has_padded = bool(padded)

    # Pre-fold caller counts into a single name -> (boost, suffix) map when
    # every entry is a plain int, avoiding per-item ``"_" + name`` allocation
    # and a second dict lookup on the hot loop.
    caller_by_name: dict[str, tuple[float, str]] | None = None
    caller_get = caller_counts_map.get if caller_counts_map else None
    if caller_counts_map:
        _totals: dict[str, int] = {}
        _all_plain = True
        for _k, _v in caller_counts_map.items():
            if type(_k) is not str or type(_v) is not int:
                _all_plain = False
                break
            _totals[_k] = _totals.get(_k, 0) + _v
            if _k.startswith("_"):
                _bare = _k[1:]
                _totals[_bare] = _totals.get(_bare, 0) + _v
        if _all_plain:
            _caller_by_name: dict[str, tuple[float, str]] = {}
            for _k, _c in _totals.items():
                if _c > 0:
                    _b = 15.0 if _c >= 3 else 5.0 * _c
                    _caller_by_name[_k] = (
                        _b,
                        f", declared by {counted(_c, 'unfinished source file')}",
                    )
            caller_by_name = _caller_by_name

    reloc_desc = "Identical only with relocations masked; the toolchain output itself still differs"
    naked_desc = (
        "Byte-exact via generated naked asm; implement the "
        "real C body and drop the REBREW_ALLOW_NAKED fence"
    )
    _todo_item = TodoItem
    _obj_new = object.__new__
    _calc_roi = calculate_roi
    _try_parse_int = try_parse_int
    _parse_bd = parse_byte_delta
    _truncate = truncate_text

    int_str_cache: dict[str, int] = {}
    bd_cache: dict[str, int | None] = {}
    trunc_cache: dict[tuple[str, int], str] = {}
    trunc_cache_get = trunc_cache.get
    improve_desc_cache: dict[str, tuple[str, tuple[str, ...]]] = {}

    for va, info in existing.items():
        v_entry = padded_get(va) if has_padded else None
        v_status = v_entry.status if v_entry is not None else None
        try:
            raw_status = info["status"]
        except KeyError:
            raw_status = "STUB"
        if use_default_overlay and v_status is None:
            if raw_status == "SKIP":
                continue
            if raw_status == "EXACT":
                if "source" not in info or info["source"] != "naked":
                    continue
                status = "EXACT"
            elif raw_status == "RELOC" and ("source" not in info or info["source"] != "naked"):
                raw_size: Any = info.get("size")
                if raw_size is None:
                    size = None
                elif type(raw_size) is int:
                    size = raw_size
                elif type(raw_size) is str:
                    try:
                        size = int_str_cache[raw_size]
                    except KeyError:
                        if raw_size.isascii() and raw_size.isdigit() and len(raw_size) <= 4000:
                            size = int(raw_size)
                            int_str_cache[raw_size] = size
                        else:
                            size = _try_parse_int(raw_size)
                else:
                    size = _try_parse_int(raw_size)
                if not size:
                    size = size_by_va_get(va) or 0
                size = max(size, 0)
                try:
                    sym = info["symbol"]
                except KeyError:
                    sym = ""
                va_hex = f"0x{va:08x}"
                try:
                    filename = info["filename"]
                except KeyError:
                    filename = ""
                obj = _obj_new(_todo_item)
                obj.category = CAT_EXACT_ONLY
                obj.roi_score = 0.0
                obj.va = va
                obj.name = sym or name_by_va_get(va) or ("FUN_" + va_hex[2:])
                obj.size = size
                obj.filename = filename
                obj.description = reloc_desc
                obj.command = "rebrew test " + va_hex + " --linked"
                obj.byte_delta = None
                obj.difficulty = 0
                obj.status = "RELOC"
                obj.match_percent = None
                obj.mutations = []
                obj.blocker = ""
                obj.impact_bytes = 0
                obj.affected_functions = 0
                items_append(obj)
                continue
            elif raw_status in fast_statuses:
                status = raw_status
            else:
                status = overlay_status(raw_status, v_status)
        else:
            status = overlay_status(raw_status, v_status)

        # User-parked: never actionable (flag sweep / GA / prove) until
        # unparked with force.
        if status == "SKIP":
            continue

        # Byte-exact assembly still needs a C reconstruction, so keep it queued.
        matched = status in matched_statuses
        naked = matched and "source" in info and info["source"] == "naked"
        if matched and not naked and status != "RELOC":
            continue

        # The annotated SIZE is what verify compares; the inventory extent
        # can carry alignment padding or run into a missed neighbour.
        # try_parse_int rejects non-integral/non-finite floats instead of
        # truncating them (int(12.9)) or raising OverflowError (int(inf)).
        raw_size = info.get("size")
        if raw_size is None:
            size = None
        elif type(raw_size) is int:
            size = raw_size
        elif type(raw_size) is str:
            try:
                size = int_str_cache[raw_size]
            except KeyError:
                if raw_size.isascii() and raw_size.isdigit() and len(raw_size) <= 4000:
                    size = int(raw_size)
                    int_str_cache[raw_size] = size
                else:
                    size = _try_parse_int(raw_size)
        else:
            size = _try_parse_int(raw_size)
        if not size:
            size = size_by_va_get(va) or 0
        # Negative SIZE is truthy through the ``or`` chain; clamp to
        # unknown (0) like the prove lane and status/coverage collectors.
        size = max(size, 0)
        try:
            sym = info["symbol"]
        except KeyError:
            sym = ""
        va_hex = f"0x{va:08x}"
        name = sym or name_by_va_get(va) or ("FUN_" + va_hex[2:])
        try:
            filename = info["filename"]
        except KeyError:
            filename = ""

        if matched:
            obj = _obj_new(_todo_item)
            obj.category = CAT_NAKED if naked else CAT_EXACT_ONLY
            obj.roi_score = 0.0
            obj.va = va
            obj.name = name
            obj.size = size
            obj.filename = filename
            obj.description = naked_desc if naked else reloc_desc
            obj.command = (
                "rebrew test " + va_hex if naked else "rebrew test " + va_hex + " --linked"
            )
            obj.byte_delta = None
            obj.difficulty = 0
            obj.status = status
            obj.match_percent = None
            obj.mutations = []
            obj.blocker = ""
            obj.impact_bytes = 0
            obj.affected_functions = 0
            items_append(obj)
            continue

        # Documented non-targets (IAT import thunks):
        # not decomp work, so never a "5B diff, try flag sweep" quick-win.
        # Listed under their own category so the decision stays auditable.
        try:
            blocker = info["blocker"]
        except KeyError:
            blocker = ""
        if blocker and status in partial_statuses:
            if single_non_target is not None:
                is_non_target = single_non_target in blocker
            else:
                is_non_target = False
                for m in non_target_markers:
                    if m in blocker:
                        is_non_target = True
                        break
            if is_non_target:
                if len(blocker) <= 60:
                    b_short = blocker
                else:
                    tk = (blocker, 60)
                    b_short = trunc_cache_get(tk)
                    if b_short is None:
                        b_short = _truncate(blocker, 60)
                        trunc_cache[tk] = b_short
                obj = _obj_new(_todo_item)
                obj.category = CAT_DOCUMENTED
                obj.roi_score = -1.0  # never outranks actionable work
                obj.va = va
                obj.name = name
                obj.size = size
                obj.filename = filename
                obj.description = "Documented non-target: " + b_short
                obj.command = ""
                obj.byte_delta = None
                obj.difficulty = 0
                obj.status = status
                obj.match_percent = None
                obj.mutations = []
                obj.blocker = blocker
                obj.impact_bytes = 0
                obj.affected_functions = 0
                items_append(obj)
                continue

        if v_entry is not None:
            unmeasured = v_status in infra_or_missing
            if unmeasured:
                # Failed runs carry default metrics, not a byte comparison.
                v_delta = None
                v_match = None
            else:
                v_match = v_entry.match_percent
                v_delta = v_entry.delta
        else:
            unmeasured = False
            v_match = None
            v_delta = None

        calc_delta = v_delta
        if calc_delta is None and status in fuzzy_statuses and not unmeasured:
            raw_bd = info.get("blocker_delta", "")
            if raw_bd:
                if type(raw_bd) is int:
                    parsed_bd: int | None = raw_bd
                elif type(raw_bd) is str:
                    try:
                        parsed_bd = int_str_cache[raw_bd]
                    except KeyError:
                        if raw_bd.isascii() and raw_bd.isdigit() and len(raw_bd) <= 4000:
                            parsed_bd = int(raw_bd)
                            int_str_cache[raw_bd] = parsed_bd
                        else:
                            parsed_bd = _try_parse_int(raw_bd)
                else:
                    parsed_bd = _try_parse_int(raw_bd)
            else:
                parsed_bd = None
            if parsed_bd is not None:
                calc_delta = parsed_bd
            elif blocker:
                try:
                    calc_delta = bd_cache[blocker]
                except KeyError:
                    calc_delta = _parse_bd(blocker)
                    bd_cache[blocker] = calc_delta
            else:
                calc_delta = None

        zero_delta = calc_delta == 0
        if zero_delta:
            calc_delta = None
            v_match = None

        # GA mutation suggestions parsed from a near-diag-written blocker
        # (populated in the improve-match branch below).
        mutations: list[str] = []

        if status == "COMPILE_ERROR":
            category = CAT_COMPILE_ERROR
            desc = "Compile error: fix the syntax or the includes"
            score = 200.0
            cmd = "rebrew test " + va_hex
        elif status == "EXTRACT_ERROR":
            # Symbol absent from the .obj (wrong symbol, optimized away, or a
            # STUB whose decorated name differs). delta is 0, so it would read
            # as a "0B diff" fix-delta quick-win; a flag sweep cannot fix it.
            category = CAT_EXTRACT_ERROR
            desc = "Symbol not found in .obj: check STUB/FUNCTION binding, symbol name, or implementation"
            score = 150.0  # High priority: nothing else can proceed until resolved
            cmd = "rebrew test " + va_hex
        else:
            if (
                (v_match is None or (type(v_match) is float and -1e308 <= v_match <= 1e308))
                and (calc_delta is None or type(calc_delta) is int)
                and type(size) is int
                and size >= 0
            ):
                if v_match is None or v_match <= 0.0:
                    mp = 0.0
                elif v_match >= 100.0:
                    mp = 100.0
                else:
                    mp = v_match
                base_score = 65.0 - (mp * 0.4)
                modifier = 0.0
                if calc_delta is not None and calc_delta >= 0:
                    if calc_delta <= 4:
                        modifier += 25.0
                    elif calc_delta <= 20:
                        modifier += 15.0
                    elif mp >= 90.0:
                        modifier -= 15.0
                elif mp >= 90.0:
                    modifier -= 15.0
                if size < 50:
                    modifier += 15.0
                elif size < 150:
                    modifier += 10.0
                elif size < 300:
                    modifier += 5.0
                elif size > 1000:
                    modifier -= 15.0
                elif size > 500:
                    modifier -= 5.0
                score = base_score + modifier
                if score > 89.0:
                    score = 89.0
                elif score < 1.0:
                    score = 1.0
            else:
                score = _calc_roi(size, v_match, calc_delta)
            if (not name or (name[0] == "F" and name.startswith("FUN_"))) and v_status not in (
                "NEAR_MATCHING",
                "MISSING_SIZE",
            ):
                # Verify state beats the placeholder name: NEAR_MATCHING goes to the
                # verify branches below (STRUCTURAL demotion, blockers/GA hints) and
                # MISSING_SIZE to its self-heal lane. Handled here, a STRUCTURAL 20B
                # diff became a flag-sweep quick-win and MISSING_SIZE went to `skeleton`.
                category = CAT_MISSING_ANNOTATION
                desc = "Missing C function definition (needs skeleton)"
                cmd = "rebrew skeleton " + va_hex
            elif v_status == "MISSING_SIZE":
                # No SIZE in binding or metadata: rebrew test refuses the entry and
                # byte extraction is vacuous. verify --fix-sizes backfills the binary-derived size.
                category = CAT_MISSING_ANNOTATION
                desc = "Missing SIZE annotation: backfill with rebrew verify --fix-sizes"
                cmd = "rebrew verify --fix-sizes"
            elif zero_delta:
                category = CAT_IMPROVE_MATCH
                desc = "Zero delta without a byte-match verdict; rerun rebrew test"
                cmd = "rebrew test " + va_hex
            elif status == "PROVEN":
                # Semantic equivalence is established but the bytes still differ:
                # the prover has nothing left to add and the GA/flag sweep that
                # led here already ran, so this is improve-match work.
                category = CAT_IMPROVE_MATCH
                if blocker:
                    if len(blocker) <= 50:
                        b_short = blocker
                    else:
                        tk = (blocker, 50)
                        b_short = trunc_cache_get(tk)
                        if b_short is None:
                            b_short = _truncate(blocker, 50)
                            trunc_cache[tk] = b_short
                    desc = "PROVEN, bytes still differ. Blocked: " + b_short
                else:
                    desc = "PROVEN, bytes still differ"
                cmd = "rebrew diff " + va_hex
            elif blocker and blocker[0] == ga_first and blocker.startswith(ga_prefix):
                # A register-only result is a candidate for symbolic verification.
                # Without angr, keep the item in the matching queue.
                if prover_available is None:
                    prover_available = probe_angr()
                if prover_available:
                    category = CAT_RUN_PROVER
                    desc = "GA ceiling (register-only delta); prove semantic equivalence for PROVEN"
                    score += 10.0
                    cmd = "rebrew prove " + va_hex
                else:
                    category = CAT_IMPROVE_MATCH
                    desc = (
                        "GA ceiling (register-only delta); angr unavailable, "
                        "no prover to run; try match variants or diagnose near"
                    )
                    cmd = "rebrew diagnose near " + va_hex
            elif calc_delta is not None and calc_delta <= 20:
                # A near-diag STRUCTURAL verdict means the diff is control-flow
                # layout, not a flag/padding quick-win, so demote it rather than
                # offering it as one.
                structural = bool(blocker) and "STRUCTURAL" in blocker
                if structural:
                    category = CAT_IMPROVE_MATCH
                    if len(blocker) <= 70:
                        b_short = blocker
                    else:
                        tk = (blocker, 70)
                        b_short = trunc_cache_get(tk)
                        if b_short is None:
                            b_short = _truncate(blocker, 70)
                            trunc_cache[tk] = b_short
                    desc = "Needs work. Blocked: " + b_short
                    cmd = "rebrew diff " + va_hex
                else:
                    category = CAT_FIX_DELTA
                    desc = f"{byte_size(calc_delta)} diff: try a flag sweep, GA, or padding adjustments"
                    if blocker:
                        if len(blocker) <= 60:
                            b_short = blocker
                        else:
                            tk = (blocker, 60)
                            b_short = trunc_cache_get(tk)
                            if b_short is None:
                                b_short = _truncate(blocker, 60)
                                trunc_cache[tk] = b_short
                        desc += ". Blocked: " + b_short
                    cmd = (
                        "rebrew diff " + va_hex
                        if calc_delta <= 4
                        else "rebrew match flags " + va_hex
                    )
            else:
                category = CAT_IMPROVE_MATCH
                if blocker:
                    try:
                        desc, mut_tuple = improve_desc_cache[blocker]
                        if mut_tuple:
                            mutations = list(mut_tuple)
                    except KeyError:
                        if len(blocker) <= 50:
                            b_short = blocker
                        else:
                            tk = (blocker, 50)
                            b_short = trunc_cache_get(tk)
                            if b_short is None:
                                b_short = _truncate(blocker, 50)
                                trunc_cache[tk] = b_short
                        desc = "Needs work. Blocked: " + b_short
                        # rebrew diagnose near --fix-blocker writes the suggested GA operators
                        # after "— try: "; expose them as structured data (and a
                        # short terminal hint) so todo consumers can act without
                        # re-running diagnose near.
                        if "— try: " in blocker:
                            mut_tuple = tuple(
                                m.strip()
                                for m in blocker.split("— try: ", 1)[1].split(",")
                                if m.strip()
                            )
                            if mut_tuple:
                                mutations = list(mut_tuple)
                                desc += f" [try: {', '.join(mut_tuple[:3])}]"
                        else:
                            mut_tuple = ()
                        improve_desc_cache[blocker] = (desc, mut_tuple)
                else:
                    desc = "Needs implementation/fixing"
                # Use the VA instead of a reversed_dir-relative path: rebrew diff calls
                # resolve_source_arg from the project root.
                cmd = "rebrew diff " + va_hex

        if caller_by_name is not None:
            if name in caller_by_name:
                boost, caller_sfx = caller_by_name[name]
                desc += caller_sfx
            else:
                boost = 0.0
        elif caller_get is not None:
            _c1 = caller_get(name, 0)
            _c2 = caller_get("_" + name, 0)
            if type(_c1) is int and type(_c2) is int:
                callers = _c1 + _c2
                boost = 15.0 if callers >= 3 else 5.0 * callers if callers > 0 else 0.0
            else:
                callers = caller_count(name, caller_counts_map)
                boost = caller_boost_for_count(callers)
            if callers > 0:
                desc = f"{desc}, declared by {counted(callers, 'unfinished source file')}"
        else:
            boost = 0.0
        obj = _obj_new(_todo_item)
        obj.category = category
        obj.roi_score = score + boost
        obj.va = va
        obj.name = name
        obj.size = size
        obj.filename = filename
        obj.description = desc
        obj.command = cmd
        obj.byte_delta = calc_delta
        obj.difficulty = 0
        obj.status = status
        obj.match_percent = v_match
        obj.mutations = mutations
        obj.blocker = blocker or ""
        obj.impact_bytes = 0
        obj.affected_functions = 0
        items_append(obj)

    if verify_only:
        for va in verify_only:
            v_entry = padded_get(va) if has_padded else None
            v_status = v_entry.status if v_entry is not None else None
            status = overlay_status("STUB", v_status)
            if status == "SKIP":
                continue
            matched = status in matched_statuses
            if matched and status != "RELOC":
                continue
            size = size_by_va_get(va) or 0
            size = max(size, 0)
            va_hex = f"0x{va:08x}"
            name = name_by_va_get(va) or ("FUN_" + va_hex[2:])
            if matched:
                obj = _obj_new(_todo_item)
                obj.category = CAT_EXACT_ONLY
                obj.roi_score = 0.0
                obj.va = va
                obj.name = name
                obj.size = size
                obj.filename = ""
                obj.description = reloc_desc
                obj.command = "rebrew test " + va_hex + " --linked"
                obj.byte_delta = None
                obj.difficulty = 0
                obj.status = status
                obj.match_percent = None
                obj.mutations = []
                obj.blocker = ""
                obj.impact_bytes = 0
                obj.affected_functions = 0
                items_append(obj)
                continue
            if v_entry is not None:
                unmeasured = v_status in infra_or_missing
                if unmeasured:
                    v_delta = None
                    v_match = None
                else:
                    v_match = v_entry.match_percent
                    v_delta = v_entry.delta
            else:
                v_match = None
                v_delta = None
            calc_delta = v_delta
            zero_delta = calc_delta == 0
            if zero_delta:
                calc_delta = None
                v_match = None
            if status == "COMPILE_ERROR":
                category = CAT_COMPILE_ERROR
                desc = "Compile error: fix the syntax or the includes"
                score = 200.0
                cmd = "rebrew test " + va_hex
            elif status == "EXTRACT_ERROR":
                category = CAT_EXTRACT_ERROR
                desc = "Symbol not found in .obj: check STUB/FUNCTION binding, symbol name, or implementation"
                score = 150.0
                cmd = "rebrew test " + va_hex
            else:
                if (
                    (v_match is None or (type(v_match) is float and -1e308 <= v_match <= 1e308))
                    and (calc_delta is None or type(calc_delta) is int)
                    and type(size) is int
                    and size >= 0
                ):
                    if v_match is None or v_match <= 0.0:
                        mp = 0.0
                    elif v_match >= 100.0:
                        mp = 100.0
                    else:
                        mp = v_match
                    base_score = 65.0 - (mp * 0.4)
                    modifier = 0.0
                    if calc_delta is not None and calc_delta >= 0:
                        if calc_delta <= 4:
                            modifier += 25.0
                        elif calc_delta <= 20:
                            modifier += 15.0
                        elif mp >= 90.0:
                            modifier -= 15.0
                    elif mp >= 90.0:
                        modifier -= 15.0
                    if size < 50:
                        modifier += 15.0
                    elif size < 150:
                        modifier += 10.0
                    elif size < 300:
                        modifier += 5.0
                    elif size > 1000:
                        modifier -= 15.0
                    elif size > 500:
                        modifier -= 5.0
                    score = base_score + modifier
                    if score > 89.0:
                        score = 89.0
                    elif score < 1.0:
                        score = 1.0
                else:
                    score = _calc_roi(size, v_match, calc_delta)
                if (not name or (name[0] == "F" and name.startswith("FUN_"))) and v_status not in (
                    "NEAR_MATCHING",
                    "MISSING_SIZE",
                ):
                    category = CAT_MISSING_ANNOTATION
                    desc = "Missing C function definition (needs skeleton)"
                    cmd = "rebrew skeleton " + va_hex
                elif v_status == "MISSING_SIZE":
                    category = CAT_MISSING_ANNOTATION
                    desc = "Missing SIZE annotation: backfill with rebrew verify --fix-sizes"
                    cmd = "rebrew verify --fix-sizes"
                elif zero_delta:
                    category = CAT_IMPROVE_MATCH
                    desc = "Zero delta without a byte-match verdict; rerun rebrew test"
                    cmd = "rebrew test " + va_hex
                elif status == "PROVEN":
                    category = CAT_IMPROVE_MATCH
                    desc = "PROVEN, bytes still differ"
                    cmd = "rebrew diff " + va_hex
                elif calc_delta is not None and calc_delta <= 20:
                    category = CAT_FIX_DELTA
                    desc = f"{byte_size(calc_delta)} diff: try a flag sweep, GA, or padding adjustments"
                    cmd = (
                        "rebrew diff " + va_hex
                        if calc_delta <= 4
                        else "rebrew match flags " + va_hex
                    )
                else:
                    category = CAT_IMPROVE_MATCH
                    desc = "Needs implementation/fixing"
                    cmd = "rebrew diff " + va_hex
            if caller_by_name is not None:
                if name in caller_by_name:
                    boost, caller_sfx = caller_by_name[name]
                    desc += caller_sfx
                else:
                    boost = 0.0
            elif caller_get is not None:
                _c1 = caller_get(name, 0)
                _c2 = caller_get("_" + name, 0)
                if type(_c1) is int and type(_c2) is int:
                    callers = _c1 + _c2
                    boost = 15.0 if callers >= 3 else 5.0 * callers if callers > 0 else 0.0
                else:
                    callers = caller_count(name, caller_counts_map)
                    boost = caller_boost_for_count(callers)
                if callers > 0:
                    desc = f"{desc}, declared by {counted(callers, 'unfinished source file')}"
            else:
                boost = 0.0
            obj = _obj_new(_todo_item)
            obj.category = category
            obj.roi_score = score + boost
            obj.va = va
            obj.name = name
            obj.size = size
            obj.filename = ""
            obj.description = desc
            obj.command = cmd
            obj.byte_delta = calc_delta
            obj.difficulty = 0
            obj.status = status
            obj.match_percent = v_match
            obj.mutations = []
            obj.blocker = ""
            obj.impact_bytes = 0
            obj.affected_functions = 0
            items_append(obj)

    return items


def collect_prover_candidates(
    existing: dict[int, dict[str, str]],
    size_by_va: dict[int, int],
    verify_entries: dict[str, Any],
    *,
    effective_status_fn: Callable[[str, str | None], str] | None = None,
    prover_available_fn: Callable[[], bool] | None = None,
) -> list[TodoItem]:
    """Collect functions suitable for symbolic equivalence proving."""
    # find_spec probe; never import angr here (import costs ~0.5 s).
    probe_angr = prover_available_fn or _default_angr_available
    overlay_status = effective_status_fn or effective_status

    has_angr = probe_angr()
    if not has_angr:
        return []

    items: list[TodoItem] = []
    for va, info in existing.items():
        ann_status = info.get("status", "STUB")
        # Byte-matched needs no proof; PROVEN already has one.
        if ann_status in EARNED_STATUSES:
            continue
        va_key = f"0x{va:08x}"
        cached = verify_entries.get(va_key)
        # The shared overlay, not a bare "cache wins": a metadata STUB keeps
        # its classification over a placeholder verdict.
        reported = overlay_status(ann_status, cached.status if cached else None)
        if reported != "NEAR_MATCHING":
            continue
        if any(marker in info.get("blocker", "") for marker in NON_TARGET_MARKERS):
            continue  # A documented non-target stays audit-only.
        if cached and cached.delta == 0:
            continue  # Retest the contradictory verdict before offering proof.
        # Prefer measured metadata sizes for the prover cap; discovery can undercount.
        # try_parse_int rejects non-integral/non-finite floats instead of
        # truncating them (int(12.9)) or raising OverflowError (int(inf)).
        size = try_parse_int(info.get("size")) or size_by_va.get(va) or 0
        # A negative SIZE is truthy: it survives the `or` chain, misses
        # `size == 0`, and makes est_diff negative, disarming the gate below.
        # Clamp to 0 (unknown), as rebrew.status.collect / coverage/toml.py do.
        size = max(size, 0)
        if size > PROVE_MAX_FUNC_BYTES or size == 0:
            continue

        filename = info.get("filename", "")
        match_pct = cached.match_percent if cached else None
        byte_delta = cached.delta if cached else None

        # A measured candidate far from matching (e.g. 65% of 340B) only
        # exhausts the prover timeout; it belongs in improve-match/fix-delta.
        if match_pct is not None:
            # Clamp, not reject (an out-of-range row is still "measured, not a
            # match"): above 100 makes est_diff negative and disarms the gate.
            # Non-finite reads as 0.0: max/min with NaN returns the 100.0 bound
            # on Python 3.13+, a perfect match. Compare before isfinite so a
            # huge int clamps instead of raising OverflowError.
            if (
                isinstance(match_pct, bool)
                or (isinstance(match_pct, float) and not math.isfinite(match_pct))
                or match_pct <= 0
            ):
                match_pct = 0.0
            elif match_pct >= 100:
                match_pct = 100.0
            else:
                match_pct = float(match_pct)
            # Exact integer gate when cached counts exist: the float percent
            # errs across the cap (2/3*100 on 24B estimates 8.000000000000002
            # and skipped a function at exactly the 8-byte cap). Cross-multiply
            # ``size * miss / total > cap``; percent-only rows use the float
            # estimate. A count above total reads as no miss.
            _mc_gate = getattr(cached, "match_count", None) if cached else None
            _tot_gate = getattr(cached, "total", None) if cached else None
            if (
                isinstance(_mc_gate, int)
                and not isinstance(_mc_gate, bool)
                and isinstance(_tot_gate, int)
                and not isinstance(_tot_gate, bool)
                and _tot_gate > 0
                and match_pct > 0.0
            ):
                _miss = max(0, _tot_gate - _mc_gate)
                if size * _miss > PROVE_MAX_DIFF_BYTES * _tot_gate:
                    continue
            else:
                est_diff = size * (100.0 - match_pct) / 100.0
                # Tolerates float error (``2/3`` of 24B stores as
                # ``66.66666666666666``, estimating 8.000000000000002) and the
                # floored-percent step: ``floored_match_percent`` sits up to
                # 1e-6 percent below the true share, inflating the estimate
                # by up to ``size * 1e-8`` bytes (24B at exactly the cap
                # estimates 8.00000016). A real over-cap integer diff clears
                # the cap by a whole byte, far more than either term.
                if est_diff > PROVE_MAX_DIFF_BYTES + size * 1e-8 + 1e-9:
                    continue

        # Exact integer threshold with cached counts: the float percent rounds
        # a just-below-3/5 ratio (59999999999999997/10**17) up to 60.0 and
        # would grant the bonus. Float compare without counts.
        _mc = getattr(cached, "match_count", None) if cached else None
        _tot = getattr(cached, "total", None) if cached else None
        if (
            isinstance(_mc, int)
            and not isinstance(_mc, bool)
            and isinstance(_tot, int)
            and not isinstance(_tot, bool)
            and _tot > 0
        ):
            _near = _mc * NEAR_MATCH_DEN >= _tot * NEAR_MATCH_NUM
        else:
            _near = bool(match_pct and match_pct >= NEAR_MATCH_THRESHOLD * 100)
        items.append(
            TodoItem(
                category=CAT_RUN_PROVER,
                # Prover is most useful at high match% (few diffs to prove).
                # Give it a bonus so it wins dedup over improve-match/fix-delta.
                roi_score=calculate_roi(size, match_pct, None) + (10.0 if _near else -10.0),
                va=va,
                name=info.get("symbol", ""),
                size=size,
                filename=filename,
                description="Small and nearly matching: prove semantic equivalence",
                command=f"rebrew prove 0x{va:08x}",
                status=reported,
                match_percent=match_pct,
                byte_delta=byte_delta,
            )
        )
    return items


def load_target_binary(cfg: ProjectConfig) -> Any | None:
    """Parse the target binary for unmatchable detection, or ``None``.

    A parse failure is not the same answer as "no binary": the callers below
    pass the result to ``detect_unmatchable``, which treats ``None`` as "no
    unmatchable evidence" and would recommend library and thunk stubs as new
    work.  Report the failure and continue, so the operator knows the lanes
    below are running unfiltered.
    """
    bin_path = getattr(cfg, "target_binary", None)
    if not bin_path or not Path(bin_path).exists():
        return None
    from rebrew.formats.binary_loader import load_binary

    try:
        return load_binary(Path(bin_path))
    except (OSError, ValueError, RuntimeError) as exc:
        log.warning("cannot parse %s: %s", bin_path, exc, exc_info=True)
        console.print(
            f"[yellow]WARNING: cannot parse {bin_path} ({exc}); "
            "unmatchable detection is disabled[/yellow]"
        )
        return None


def inferred_module(name: str, *, infer_module_fn: Callable[[str, str], str] | None = None) -> str:
    """Library module for a bare function name, or "" when unclassified.

    ``FunctionEntry`` carries no module (only va/size/name/tool_name), so every
    module-aware branch here (the identify-library lane and
    ``estimate_difficulty``'s reference-source levels) infers it from the name
    with the same heuristic the FLIRT/import backends use.
    """
    if infer_module_fn is None:
        return ""
    return infer_module_fn(name, "")


def collect_new_functions(
    ghidra_funcs: list[FunctionEntry],
    existing: dict[int, dict[str, str]],
    covered_vas: dict[int, str],
    cfg: ProjectConfig,
    skip_vas: frozenset[int] | set[int] = frozenset(),
    *,
    infer_module_fn: Callable[[str, str], str] | None = None,
    stock_lib_fns: tuple[Any, Any, Any, Any] | None = None,
    binary_info: Any = _BINARY_UNSET,
) -> list[TodoItem]:
    """Collect uncovered functions as start-function candidates.

    *skip_vas* are never candidates: attributed library code and pseudo-
    functions found against rows the caller has already removed from
    *existing*.  The 50-item cap counts emitted items, largest first: a
    candidate skipped as tiny, unmatchable or impossible lets the next in.

    *binary_info* is the shared target parse from :func:`collect_all` when
    several lanes probe the same image; omit it for a one-shot load here.
    """
    ignored = ignored_symbols(cfg)
    iat_set: set[int] = set(getattr(cfg, "iat_thunks", None) or [])
    sorted_covered = sorted(covered_vas)

    # Use annotated extents, as status does, to exclude interior starts.
    skip_set = set(skip_vas)
    unskipped = [f for f in ghidra_funcs if f.va not in existing and f.va not in skip_set]
    pseudo_vas = (inside_annotated_vas(unskipped, existing) if unskipped else set()) | skip_set

    # Reuse the library match index to identify code supplied by archives.
    lib_index = None
    match_bytes_fn = None
    if stock_lib_fns is not None:
        stock_lib_cache, stock_lib_valid, index_library, match_bytes_fn = stock_lib_fns
        # Only this project's profile: the archive is another toolchain's code, so
        # indexing one extracted for a different profile would filter this list
        # against library bodies the build never links.
        profile = str(getattr(cfg, "compiler_profile", "") or "")
        cached = stock_lib_cache(cfg.root, "LIBCMT.LIB", profile) if profile else None
        if cached is not None and stock_lib_valid(cached):
            try:
                lib_index = index_library(cached)
            except Exception as exc:  # any archive parse failure; the filter is advisory
                console.print(
                    f"[yellow]WARNING: cannot index {cached} ({exc}); "
                    "library functions are not filtered from the list[/yellow]"
                )
        elif cached is not None and cached.exists():
            console.print(
                f"[yellow]WARNING: ignoring incomplete stock archive {cached}; "
                "run `rebrew library match --stock-lib LIBCMT.LIB` to refresh it[/yellow]"
            )

    lib_probe_warned = False

    if binary_info is _BINARY_UNSET:
        binary_info = load_target_binary(cfg)

    def _library_match(probe: int, probe_size: int) -> list[tuple[str, str]]:
        """Candidate symbols when *probe* is linked library code."""
        nonlocal lib_probe_warned
        if lib_index is None or match_bytes_fn is None:
            return []
        from rebrew.formats.binary_loader import extract_bytes_at_va, extract_raw_bytes

        want_size = probe_size or 64
        try:
            if binary_info is not None:
                extracted = extract_bytes_at_va(binary_info, probe, want_size, trim_padding=False)
                if extracted is None:
                    raise ValueError(f"VA 0x{probe:08x} not in binary")
                data = extracted
            else:
                data = extract_raw_bytes(cfg.target_binary, probe, want_size)
        except (OSError, ValueError, RuntimeError) as exc:
            # An unreadable target disables the filter for every probe; say so
            # once instead of recommending library code as new work silently.
            if not lib_probe_warned:
                lib_probe_warned = True
                console.print(
                    f"[yellow]WARNING: cannot read {cfg.target_binary} at 0x{probe:08x} "
                    f"({exc}); library functions may not be filtered[/yellow]"
                )
            return []
        return list(match_bytes_fn(lib_index, data))

    import heapq

    items: list[TodoItem] = []
    # Largest first: the lane is ranked by affected extent, so the cap keeps
    # the 50 largest emitted candidates, not the first 50 by address. The heap
    # pops lazily, so a candidate skipped below lets the next largest in.
    eligible = [
        func
        for func in ghidra_funcs
        if func.va not in existing
        and func.va not in iat_set
        and func.va not in pseudo_vas
        and (func.name or f"FUN_{func.va:08x}") not in ignored
    ]
    order = [(-func.size, func.va, index) for index, func in enumerate(eligible)]
    heapq.heapify(order)
    while order and len(items) < _NEW_FUNCTION_CAP:
        func = eligible[heapq.heappop(order)[2]]
        va = func.va
        size = func.size
        name = func.name or f"FUN_{va:08x}"
        lib = _library_match(va, size)
        if lib:
            # Not new work, but not done either: no library_*.h attributes it
            # yet, so `rebrew status` still counts it as unstarted.
            symbols = sorted({sym for sym, _ in lib})
            objects = ", ".join(sorted({obj for _, obj in lib}))
            items.append(
                TodoItem(
                    category=CAT_IDENTIFY_LIBRARY,
                    roi_score=max(10.0, calculate_roi(size, 0.0, None) - 10.0),
                    va=va,
                    name=symbols[0] if len(symbols) == 1 else name,
                    size=size,
                    filename="",
                    description=f"linked library code ({objects}); candidates: "
                    + ", ".join(symbols)
                    + ": record a LIBRARY row, "
                    "do not reverse",
                    command=f"rebrew library match --stock-lib LIBCMT.LIB --va 0x{va:08x}",
                )
            )
            continue
        if size < 10:
            continue

        if _is_unmatchable(cfg, va, size, binary_info, iat_set, ignored, name):
            continue

        difficulty, desc = estimate_difficulty(
            size,
            name,
            inferred_module(name, infer_module_fn=infer_module_fn),
            ignored=ignored,
            cfg=cfg,
        )
        if difficulty == 0:
            continue

        neighbor = find_neighbor_file(va, covered_vas, _sorted_keys=sorted_covered)
        # --append takes a reversed_dir-relative path; leave it as-is (skeleton
        # resolves it against reversed_dir) but keep the VA for the function.
        cmd = f"rebrew skeleton 0x{va:08x}" + (f" --append {neighbor}" if neighbor else "")

        items.append(
            TodoItem(
                category=CAT_START_FUNCTION,
                roi_score=max(10.0, calculate_roi(size, 0.0, None) - difficulty * 2),
                va=va,
                name=name,
                size=size,
                filename=neighbor or "",
                description=desc,
                command=cmd,
                difficulty=difficulty,
            )
        )

    return items


def _is_unmatchable(
    cfg: ProjectConfig,
    va: int,
    size: int,
    binary_info: Any,
    iat_set: set[int],
    ignored: set[str],
    name: str,
) -> bool:
    return bool(
        detect_unmatchable(
            va,
            size,
            binary_info,
            iat_set,
            ignored,
            name,
            cs_arch=getattr(cfg, "capstone_arch", None) if binary_info is not None else None,
            cs_mode=getattr(cfg, "capstone_mode", None) if binary_info is not None else None,
        )
    )


def collect_library_candidates(
    ghidra_funcs: list[FunctionEntry],
    existing: dict[int, dict[str, str]],
    cfg: ProjectConfig,
    *,
    infer_module_fn: Callable[[str, str], str] | None = None,
    binary_info: Any = _BINARY_UNSET,
) -> list[TodoItem]:
    """Collect uncovered functions with library module for identification.

    *binary_info* is the shared target parse from :func:`collect_all` when
    several lanes probe the same image; omit it for a one-shot load here.
    """
    lib_modules = set(cfg.library_modules) if cfg.library_modules else {"ZLIB", "MSVCRT"}
    # Same non-targets the start-function lane skips: an IAT thunk or ASM
    # builtin is import glue / compiler support, not a library function to
    # identify, and a sub-10B row is not actionable.
    ignored: set[str] = set(getattr(cfg, "ignored_symbols", None) or [])
    iat_set: set[int] = set(getattr(cfg, "iat_thunks", None) or [])
    if binary_info is _BINARY_UNSET:
        binary_info = load_target_binary(cfg)
    items: list[TodoItem] = []
    for func in ghidra_funcs:
        va = func.va
        if va in existing or va in iat_set:
            continue
        size = func.size
        name = func.name or f"FUN_{va:08x}"
        if name in ignored or size < 10:
            continue
        # FunctionEntry carries no module (only va/size/name/tool_name), so the
        # module is inferred from the name; an unclassifiable name infers "" and
        # is skipped.  Infer before the byte probe so only this target's library
        # modules are disassembled; ordinary game code is not scanned to be
        # discarded one step later.
        module = inferred_module(name, infer_module_fn=infer_module_fn)
        if not module or module not in lib_modules:
            continue
        # A probe failure must not read as "matchable work": the function is
        # then recommended as a candidate, which is exactly the wrong answer
        # for a thunk or library stub the probe could not classify.
        try:
            unmatchable = _is_unmatchable(cfg, va, size, binary_info, iat_set, ignored, name)
        except (TypeError, ValueError, AttributeError) as exc:
            log.warning(
                "unmatchable probe failed for %s (0x%08x): %s", name, va, exc, exc_info=True
            )
            continue
        if unmatchable:
            continue

        items.append(
            TodoItem(
                category=CAT_IDENTIFY_LIBRARY,
                roi_score=max(10.0, calculate_roi(size, 0.0, None) - 10.0),
                va=va,
                name=name,
                size=size,
                filename="",
                description=f"{module or 'library'} function: check reference sources or FLIRT",
                command=f"rebrew library scan-signatures --va 0x{va:08x}",
            )
        )
    return items


def collect_data_drift(
    cfg: ProjectConfig,
    data_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
    *,
    copied_ranges_fn: Callable[[ProjectConfig], list[tuple[int, int]]] | None = None,
    span_is_copied_fn: Callable[[int, int, list[tuple[int, int]]], bool] | None = None,
) -> list[TodoItem]:
    """Collect data symbols whose built bytes drift from the reference.

    Reads rebrew-data.toml STATUS verdicts written by ``verify --data``.
    Data VAs live in a separate address space from function VAs in practice
    (.data/.rdata vs .text), so no dedup against function items is needed.

    *data_entries* is the shared read-only table from
    :func:`rebrew.metadata.data.load_data_metadata`; the caller that also
    collects start-data loads it once for both lanes.
    """
    from rebrew.data.layout import data_symbol_size
    from rebrew.metadata.data import load_data_metadata, module_visible_in_scope, target_scope

    items: list[TodoItem] = []
    copied = copied_ranges_fn(cfg) if copied_ranges_fn is not None else []
    copied_contains = copied_span_index(copied)
    is_copied = span_is_copied_fn or (lambda va, size, _copied: copied_contains(va, size))
    if data_entries is None:
        data_entries = load_data_metadata(cfg.metadata_dir, deepcopy=False)
    scope = target_scope(cfg)
    for (module, va), fields in data_entries.items():
        if not module_visible_in_scope(module, scope):
            continue
        verdict = str(fields.get("status") or "").upper()
        if verdict not in ("DRIFT", "DISPLACED"):
            continue
        name = str(fields.get("name") or f"DAT_{va:08x}")
        size = data_symbol_size(fields, arch=getattr(cfg, "arch", "x86_32"))
        if is_copied(va, size, copied):
            continue
        items.append(
            TodoItem(
                category=CAT_DATA_DRIFT,
                roi_score=50.0,
                va=va,
                name=name,
                size=size,
                filename="",
                description=(
                    f"data symbol {name} is linked away from its reference address ({module} 0x{va:x})"
                    if verdict == "DISPLACED"
                    else f"data symbol {name} differs from reference bytes ({module} 0x{va:x})"
                ),
                command="rebrew verify --data",
                status=verdict,
                blocker=str(fields.get("note") or ""),
            )
        )
    return items


def zero_fill_tail_checker(
    cfg: ProjectConfig, *, binary_info: Any = _BINARY_UNSET
) -> Callable[[dict[str, Any]], bool]:
    """Return a predicate: whether this metadata symbol lives in a zero-fill tail.

    A section's bytes past ``raw_size`` exist in memory but not in the file, so
    the loader zero-fills them and ``section_symbol_bytes`` deliberately skips
    them.  ``verify --data`` can therefore never mark them VERIFIED.

    The binary is loaded once, lazily, on the first call that needs it, and any
    load failure degrades to "not in a tail" -- the conservative answer, since
    wrongly skipping a symbol would hide real work.  *binary_info* reuses a
    shared parse from :func:`collect_all` when several lanes already paid for it.
    """

    target_binary = getattr(cfg, "target_binary", None)
    if (
        binary_info is _BINARY_UNSET
        and "rebrew.formats.binary_loader" not in sys.modules
        and (not target_binary or not Path(target_binary).is_file())
    ):
        return lambda fields, _va=None, _size=None: str(fields.get("section") or "") == ".bss"

    from rebrew.data.layout import data_symbol_size

    arch = getattr(cfg, "arch", "x86_32")
    cache: dict[str, Any] = {}
    missing = object()
    if binary_info is not _BINARY_UNSET:
        cache["sections"] = (
            getattr(binary_info, "sections", None) if binary_info is not None else None
        )

    def in_tail(fields: dict[str, Any], va: int | None = None, size: int | None = None) -> bool:
        section = str(fields.get("section") or "")
        if section in ("", ".idata", ".bss"):
            return section == ".bss"
        sections: Any = cache.get("sections", missing)
        if sections is missing:
            try:
                from rebrew.formats.binary_loader import load_binary

                sections = load_binary(cfg.target_binary).sections
            except OSError, ValueError, KeyError, AttributeError, ImportError:
                sections = None
            cache["sections"] = sections
        if not sections:
            return False
        sec = sections.get(section)
        if sec is None:
            return False
        sym_size = data_symbol_size(fields, arch=arch) if size is None else size
        if sym_size <= 0:
            return False
        address = fields.get("va") if va is None else va
        if address is None:
            return False
        parsed_addr = try_parse_int(address)
        if parsed_addr is None:
            return False
        # Same gate for section geometry: int(100.7) invented extent 100 and
        # int(True) treated a bool section as VA/size 1.
        sec_va = try_parse_int(sec.va)
        extent = try_parse_int(sec.size if sec.size else sec.raw_size)
        raw_size = try_parse_int(sec.raw_size)
        if sec_va is None or extent is None or raw_size is None:
            return False
        if extent < 0 or raw_size < 0:
            return False
        offset = parsed_addr - sec_va
        if offset < 0 or offset >= extent:
            return False
        return offset + sym_size > raw_size

    return in_tail


def collect_start_data(
    cfg: ProjectConfig,
    data_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
    *,
    binary_info: Any = _BINARY_UNSET,
) -> list[TodoItem]:
    """Collect data symbols never verified (STATUS UNCHECKED or absent).

    The data-side "undone work" lane: same file already read for drift, so
    this costs one more filter pass, not another load.  Command verifies
    just the symbol's section scope.

    Import-table and BSS-resident entries are skipped. They are not C to
    edit. ``verify --data`` reads an import slot from ``.rdata`` and compares
    a zero-fill span as zeros when the built image covers it. A raw link's
    import-name RVAs may differ, and that drift is not a source edit.

    * Skip import slots identified by the ``__imp_`` prefix, including
      ``__imp_Name`` and ``__imp__Name@N``, or by ``section = ".idata"``.
      The name check also covers imports stored in ``.rdata``.
    * BSS slots have no file bytes. The loader zero-fills them, and so does
      the built image where its virtual size covers the span. Symbols declared
      ``.bss`` are the obvious case; so are symbols declared ``.data`` that sit
      beyond that section's raw extent. A span past the built virtual size
      stays UNCHECKED.
    """
    from rebrew.data.layout import data_symbol_size
    from rebrew.metadata.data import (
        data_status_bucket,
        load_data_metadata,
        module_visible_in_scope,
        target_scope,
    )

    in_zero_fill_tail: Any = zero_fill_tail_checker(cfg, binary_info=binary_info)
    items: list[TodoItem] = []
    if data_entries is None:
        data_entries = load_data_metadata(cfg.metadata_dir, deepcopy=False)
    scope = target_scope(cfg)
    arch = getattr(cfg, "arch", "x86_32")
    visible_modules: dict[str, bool] = {}
    vis_get = visible_modules.get
    items_append = items.append
    non_unchecked = frozenset({"EXACT", "RELOC", "DISPLACED", "MISMATCH", "STUB"})
    for (module, va), fields in data_entries.items():
        # Scope the shared store to modules visible to the selected target.
        vis = vis_get(module)
        if vis is None:
            vis = module_visible_in_scope(module, scope)
            visible_modules[module] = vis
        if not vis:
            continue
        fget = fields.get
        # Same unchecked bucket as ``rebrew status``, including a hand-edited
        # spelling the writer would have rejected.
        raw_status = fget("status")
        if (
            raw_status is not None
            and raw_status not in {"", "UNCHECKED"}
            and (raw_status in non_unchecked or data_status_bucket(raw_status) != "unchecked")
        ):
            continue
        raw_name_val = fget("name")
        raw_name = (
            raw_name_val
            if type(raw_name_val) is str
            else (str(raw_name_val) if raw_name_val else "")
        )
        raw_sec = fget("section")
        section = (raw_sec if type(raw_sec) is str else str(raw_sec or "")).lower()
        if raw_name.startswith("__imp_") or section in (".idata", ".bss"):
            continue
        raw_size = fget("size")
        if type(raw_size) is int and raw_size > 0:
            size = raw_size
        else:
            size = data_symbol_size(fields, arch=arch)
        if in_zero_fill_tail(fields, va, size):
            continue
        name = raw_name or f"DAT_{va:08x}"
        note_val = fget("note")
        items_append(
            TodoItem(
                category=CAT_START_DATA,
                roi_score=10.0,
                va=va,
                name=name,
                size=size,
                filename="",
                description=f"data symbol {name} never verified ({module} 0x{va:x})",
                command="rebrew verify --data",
                status=raw_status
                if (type(raw_status) is str and raw_status)
                else (str(raw_status) if raw_status else "UNCHECKED"),
                blocker=note_val if type(note_val) is str else (str(note_val) if note_val else ""),
            )
        )
    return items


def text_layout_differs(raw_info: Any, built_info: Any) -> bool:
    """True when the two images give .text a different VA or virtual size."""

    def text_span(info: Any) -> tuple[int, int] | None:
        sections = getattr(info, "sections", None) or {}
        section = sections.get(".text")
        if section is None:
            return None
        # try_parse_int + getattr: bare int() truncates non-integral floats
        # (layouts that differ read as equal) and reads True as 1, and a
        # direct attribute read raises on a mock/corrupt section instead
        # of reading as "differs" below.
        va = try_parse_int(getattr(section, "va", None))
        size = try_parse_int(getattr(section, "size", None))
        if va is None or size is None or size < 0:
            return None
        return va, size

    raw_span = text_span(raw_info)
    built_span = text_span(built_info)
    if raw_span is None or built_span is None:
        return True
    return raw_span != built_span


def postlink_rewritten_checker(
    cfg: ProjectConfig,
    *,
    find_built_image_fn: Callable[[Path, str, Path | None], Path | None] | None = None,
) -> Callable[[int, int], bool]:
    """Return a predicate: whether a postlink fixer rewrote this span's bytes.

    True when the shipped image's bytes at ``[va, va + size)`` differ from the
    pre-postlink ``raw_link`` image, i.e. the deliverable carries bytes the
    compiler and linker did not emit.  Both images are read and parsed once, on
    the first call that needs them; any failure degrades to "not rewritten" —
    the conservative answer, since claiming a rewrite that did not happen would
    invent work.
    """
    find_image = find_built_image_fn or find_built_image
    cache: dict[str, Any] = {}
    missing = object()

    def rewritten(va: int, size: int) -> bool:
        if size <= 0:
            return False
        images = cache.get("images", missing)
        if images is missing:
            images = None
            raw = getattr(cfg, "raw_link", None)
            if raw and Path(raw).is_file():
                built = find_image(cfg.root, cfg.target_name, None)
                if built and Path(raw) != built:
                    from rebrew.formats.binary_loader import load_binary

                    try:
                        # Prefer BinaryInfo.data (lazy file bytes) so a
                        # separate read_bytes does not re-open each image.
                        # Fall back to read_bytes when the parse has no
                        # retained bytes (test doubles, oversized files).
                        raw_path = Path(raw)
                        raw_info = load_binary(raw_path)
                        built_info = load_binary(built)
                        raw_data = getattr(raw_info, "data", None)
                        built_data = getattr(built_info, "data", None)
                        images = (
                            raw_path.read_bytes() if raw_data is None else raw_data,
                            built.read_bytes() if built_data is None else built_data,
                            raw_info,
                            built_info,
                        )
                    except OSError, ValueError, KeyError, RuntimeError:
                        images = None
            cache["images"] = images
            # .text spans are fixed for the loaded pair; hoist the check out
            # of the per-function path instead of re-reading both sections
            # on every rewritten() call.
            cache["layout_differs"] = (
                text_layout_differs(images[2], images[3]) if images is not None else False
            )
        if images is None:
            return False
        from rebrew.formats.binary_loader import va_to_file_offset

        raw_bytes, built_bytes, raw_info, built_info = images
        # try_parse_int: bare int() truncates a float offset and raises on
        # inf/nan from a corrupt loader span instead of degrading below.
        raw_off = try_parse_int(va_to_file_offset(raw_info, va))
        built_off = try_parse_int(va_to_file_offset(built_info, va))
        if raw_off is None or built_off is None or raw_off < 0 or built_off < 0:
            return False
        # Absolute VAs only compare meaningfully when both images place the same
        # function at the same address. Two independent links order functions
        # differently, so a shifted layout would sample unrelated bytes and report
        # a rewrite that never happened. Compare only when the containing .text
        # spans agree; otherwise the conservative answer is "not rewritten".
        if cache.get("layout_differs"):
            return False
        return raw_bytes[raw_off : raw_off + size] != built_bytes[built_off : built_off + size]

    return rewritten


def collect_postlink_rewritten(
    cfg: ProjectConfig,
    existing: dict[int, dict[str, str]],
    size_by_va: dict[int, int],
    *,
    find_built_image_fn: Callable[[Path, str, Path | None], Path | None] | None = None,
) -> list[TodoItem]:
    """Collect functions whose shipped bytes a postlink fixer produced.

    ``rebrew build postlink`` rewrites ``.text`` IAT slot operands, absolute data
    operands, and call/jump targets, so a function can be byte-matched in the
    deliverable while the toolchain never emitted those bytes.  Only detectable
    when the project configures ``raw_link``; without it the lane is empty
    rather than guessed.
    """
    rewritten = postlink_rewritten_checker(cfg, find_built_image_fn=find_built_image_fn)
    items: list[TodoItem] = []
    for va, info in existing.items():
        # try_parse_int rejects non-integral/non-finite floats instead of
        # truncating them (int(12.9)) or raising OverflowError (int(inf)).
        size = try_parse_int(info.get("size")) or size_by_va.get(va) or 0
        # Negative SIZE is truthy through the ``or`` chain; clamp to
        # unknown (0) like the prove lane and status/coverage collectors.
        size = max(size, 0)
        if not rewritten(va, size):
            continue
        items.append(
            TodoItem(
                category=CAT_POSTLINK,
                roi_score=0.0,
                va=va,
                name=str(info.get("symbol") or f"FUN_{va:08x}"),
                size=size,
                filename=str(info.get("filename", "")),
                description=(
                    "postlink rewrote these bytes; the raw link does not "
                    "produce them, so the build is not toolchain-identical"
                ),
                command=f"rebrew test 0x{va:08x} --linked",
                status=str(info.get("status") or ""),
            )
        )
    return items


def collect_missing_bindings(
    cfg: ProjectConfig,
    existing: dict[int, dict[str, str]],
    *,
    metadata: dict[tuple[str, int], dict[str, Any]] | None = None,
) -> list[TodoItem]:
    """Keep missing managed definitions visible without claiming source coverage."""
    from rebrew.c_syntax.parser import function_signatures
    from rebrew.config import target_module
    from rebrew.metadata.bindings import derive_c_symbol
    from rebrew.metadata.functions import load_metadata
    from rebrew.utils import preset_module_key, read_source_text, rel_display_path

    target_module_name = preset_module_key(target_module(cfg) or "")
    items: list[TodoItem] = []
    # Derived symbols for one existing file stay fixed for this collect.
    symbols_by_path: dict[str, set[str]] = {}
    # Many rows share one TU; one is_file probe per path avoids N stats.
    file_present: dict[str, bool] = {}
    entries = (
        metadata
        if metadata is not None
        else load_metadata(cfg.metadata_dir, deepcopy=False, slim=True)
    )
    mod_match: dict[str, bool] = {}
    for (module, va), row in entries.items():
        if va in existing:
            continue
        matched_mod = mod_match.get(module)
        if matched_mod is None:
            matched_mod = preset_module_key(module) == target_module_name
            mod_match[module] = matched_mod
        if (
            not matched_mod
            or row.get("kind") not in {"FUNCTION", "STUB"}
            or row.get("status") == "SKIP"
        ):
            continue
        stored = str(row.get("file") or "")
        if not stored.lower().endswith((".c", ".cpp", ".cc", ".cxx")):
            continue
        path = cfg.root / stored.replace("\\", "/")
        # A valid definition outside the normal source walk is not missing.
        path_key = str(path)
        is_file = file_present.get(path_key)
        if is_file is None:
            is_file = path.is_file()
            file_present[path_key] = is_file
        if is_file:
            symbols = symbols_by_path.get(path_key)
            if symbols is None:
                definitions = function_signatures(read_source_text(path)[0])
                symbols = {derive_c_symbol(name, proto) for name, proto in definitions.items()}
                symbols_by_path[path_key] = symbols
            symbol = str(row.get("symbol") or "")
            if symbol in symbols:
                continue
        items.append(
            TodoItem(
                category=CAT_EXTRACT_ERROR,
                roi_score=150.0,
                va=va,
                name=str(row.get("symbol") or row.get("name") or f"FUN_{va:08x}"),
                # Negative SIZE is truthy through ``or 0``; clamp to unknown.
                size=max(try_parse_int(row.get("size")) or 0, 0),
                filename=rel_display_path(path, cfg.reversed_dir),
                description=f"Managed source {'definition' if is_file else 'file'} missing: {stored}",
                command=f"rebrew test 0x{va:08x}",
                status="EXTRACT_ERROR",
                blocker=str(row.get("blocker") or ""),
            )
        )
    return items


def collect_all(
    cfg: ProjectConfig,
    ghidra_funcs: list[FunctionEntry],
    existing: dict[int, dict[str, str]],
    covered_vas: dict[int, str],
    exclude_vas: set[int] | None = None,
    *,
    scanned: Sequence[Path] | None = None,
    metadata: dict[tuple[str, int], dict[str, Any]] | None = None,
    effective_status_fn: Callable[[str, str | None], str] | None = None,
    prover_available_fn: Callable[[], bool] | None = None,
    infer_module_fn: Callable[[str, str], str] | None = None,
    stock_lib_fns: tuple[Any, Any, Any, Any] | None = None,
    copied_ranges_fn: Callable[[ProjectConfig], list[tuple[int, int]]] | None = None,
    span_is_copied_fn: Callable[[int, int, list[tuple[int, int]]], bool] | None = None,
    find_built_image_fn: Callable[[Path, str, Path | None], Path | None] | None = None,
) -> list[TodoItem]:
    """Collect and rank actions by affected bytes, using effort to break ties.

    *exclude_vas* holds linked library functions supplied by archives.
    These addresses do not enter the implementation or matching queues.
    """
    items: list[TodoItem] = []

    # Setup steps for fresh/incomplete projects (scored highest)
    items.extend(collect_setup_steps(cfg, ghidra_funcs, existing))
    items.extend(collect_missing_bindings(cfg, existing, metadata=metadata))

    size_by_va: dict[int, int] = {f.va: f.size for f in ghidra_funcs}
    name_by_va: dict[int, str] = {f.va: f.name or "" for f in ghidra_funcs}
    verify_entries = load_verify_entries(cfg)

    # A caller whose own function is already byte-matched does not need its
    # callees implemented, so it must not boost them (the caller-count
    # docstring's "unresolved caller" contract).
    matched_files = {
        str(info.get("filename", ""))
        for info in existing.values()
        if str(info.get("status", "")).upper() in MATCHED_STATUSES
    }
    items.extend(
        collect_active_functions(
            existing,
            size_by_va,
            name_by_va,
            verify_entries,
            caller_counts(cfg, matched_files, scanned=scanned),
            effective_status_fn=effective_status_fn,
            prover_available_fn=prover_available_fn,
        )
    )

    items.extend(
        collect_prover_candidates(
            existing,
            size_by_va,
            verify_entries,
            effective_status_fn=effective_status_fn,
            prover_available_fn=prover_available_fn,
        )
    )
    # One target-binary parse for every lane that probes the image (new /
    # library / start-data zero-fill tails). Each lane used to call
    # load_target_binary independently.
    binary_info = load_target_binary(cfg)
    items.extend(
        collect_new_functions(
            ghidra_funcs,
            existing,
            covered_vas,
            cfg,
            exclude_vas or set(),
            infer_module_fn=infer_module_fn,
            stock_lib_fns=stock_lib_fns,
            binary_info=binary_info,
        )
    )
    items.extend(
        collect_library_candidates(
            ghidra_funcs,
            existing,
            cfg,
            infer_module_fn=infer_module_fn,
            binary_info=binary_info,
        )
    )
    items.extend(
        collect_postlink_rewritten(
            cfg, existing, size_by_va, find_built_image_fn=find_built_image_fn
        )
    )
    # Both data lanes read the same store; one read-only load serves them.
    from rebrew.metadata.data import load_data_metadata

    data_entries = load_data_metadata(cfg.metadata_dir, deepcopy=False)
    items.extend(
        collect_data_drift(
            cfg,
            data_entries,
            copied_ranges_fn=copied_ranges_fn,
            span_is_copied_fn=span_is_copied_fn,
        )
    )
    items.extend(collect_start_data(cfg, data_entries, binary_info=binary_info))

    # Library rows are never actions (see the docstring): drop them before
    # ranking so they cannot displace real work.
    if exclude_vas:
        items = [item for item in items if item.category == CAT_SETUP or item.va not in exclude_vas]

    # One action per code address, and one per data address. Setup items
    # are category-level, so they skip dedup. A function and a data
    # symbol can share an address; folding them into one VA dropped the
    # function, because exact-only scores 0 and start-data scores 10.
    best: dict[tuple[str, int], TodoItem] = {}
    non_va_items: list[TodoItem] = []
    for item in items:
        if item.category == CAT_SETUP:
            non_va_items.append(item)
            continue
        key = (item_domain(item), item.va)
        prev = best.get(key)
        # comparable_roi: NaN > x is always false, so a NaN first row would
        # keep blocking a later finite 50.0 at the same VA (50.0 > nan is
        # false). Rank the comparable values, matching rank_by_impact.
        if prev is None or comparable_roi(item.roi_score) > comparable_roi(prev.roi_score):
            best[key] = item
    items = non_va_items + list(best.values())

    if getattr(cfg, "execution_backend", "") == "unshare":
        raw_link = getattr(cfg, "raw_link", None)
        command = ""
        next_step = "build and configure a raw linker image before verification"
        if raw_link is not None and Path(raw_link).is_file():
            command = (
                "rebrew verify --text --raw-link "
                f"--built {shell_quote(str(raw_link))} --target {shell_quote(cfg.target_name)}"
            )
            next_step = "compare the configured raw linker image"
        for item in items:
            if item.category in {CAT_EXACT_ONLY, CAT_POSTLINK}:
                item.command = command
                item.description += f"; unshare cannot run linked comparison; {next_step}"

    return rank_by_impact(items)


__all__ = [
    "collect_active_functions",
    "collect_all",
    "collect_data_drift",
    "collect_library_candidates",
    "collect_missing_bindings",
    "collect_new_functions",
    "collect_postlink_rewritten",
    "collect_prover_candidates",
    "collect_setup_steps",
    "collect_start_data",
    "inferred_module",
    "load_target_binary",
    "postlink_rewritten_checker",
    "text_layout_differs",
    "zero_fill_tail_checker",
]
