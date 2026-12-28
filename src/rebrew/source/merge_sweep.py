"""merge_sweep.py - deterministic TU-partition search over cu_map clusters.

``rebrew source graph --cu-map`` infers translation units from gap analysis plus call-graph
signals, but the inference never compiles anything: a boundary it proposes
may not reproduce.  This tool closes the loop.  It starts from the
:func:`rebrew.cu_map.cluster_functions` partition and hill-climbs toward the
partition whose merged translation units compile to the most matched bytes:

- **Phase A (merge)**: greedily merge adjacent cluster pairs that share a
  call edge or a string, accepting only moves that increase total matched
  bytes (ties: fewer clusters, then lower VA).
- **Phase B (split)**: greedily split clusters at internal
  ``large_nonpadding`` gaps, accepting strict improvements and ties.

Both phases repeat to a fixpoint (cap: 3 passes, 2n compiler invocations).
Scoring compiles each merged TU once via the :mod:`rebrew.source.merge` machinery
plus :func:`rebrew.compiler.compile.compile_to_obj`, extracts every member function
from that single object, and compares the sum of matched bytes.  Traversal
is VA-ordered, there is no RNG, and every accepted move is appended to a
JSON audit log.
"""

from __future__ import annotations

lazy import json
lazy import tempfile
lazy from collections.abc import Callable
lazy from itertools import pairwise
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import (
    TargetOption,
    console,
    error_exit,
    json_print,
    require_config,
)
lazy from rebrew.catalog import (
    build_function_registry,
    cached_function_list,
)
lazy from rebrew.compare.coff_reloc import build_name_to_va
lazy from rebrew.compiler.overrides import resolve_compile_overrides_cached
lazy from rebrew.config import ProjectConfig, target_module
lazy from rebrew.formats.binary_loader import extract_bytes_many, extract_raw_bytes, load_binary
lazy from rebrew.metadata.bindings import derive_c_symbol, read_source_bindings
lazy from rebrew.source.discovery import contained_path, iter_sources, source_roots
lazy from rebrew.utils import atomic_write_text, byte_size, counted, resolved_path, try_parse_int

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  rebrew match partitions  # Search the deterministic TU partitions\n\n"
    "  # Cap the search budget\n"
    "  rebrew match partitions --passes 3 --max-compiles 200\n\n"
    "  # Plan the passes, compile nothing\n"
    "  rebrew match partitions --dry-run --json\n"
)


app = typer.Typer(
    help="Search for the grouping of functions into source files that matches best.",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)

#: Search caps from the spec: at most 3 full passes, at most 2n compiles.
DEFAULT_MAX_PASSES = 3

#: Gap classes that mark a compilation-unit boundary (cu_map splits on these).
BOUNDARY_GAP_CLASSES = frozenset({"large_nonpadding"})


# ---------------------------------------------------------------------------
# Pure partition logic (no compiler)
# ---------------------------------------------------------------------------


def _partition_key(partition: list[list[int]]) -> tuple[tuple[int, ...], ...]:
    """Hashable key for one partition (sorted VAs per cluster, VA-ordered)."""
    return tuple(tuple(sorted(cluster)) for cluster in partition)


def _shared_call_edge(
    left: set[int],
    right: set[int],
    call_map: dict[int, set[int]],
) -> bool:
    """True when any call crosses the left/right boundary in either direction."""
    for va in left:
        callees = call_map.get(va)
        if callees and not callees.isdisjoint(right):
            return True
    for va in right:
        callees = call_map.get(va)
        if callees and not callees.isdisjoint(left):
            return True
    return False


def _shared_string(
    left: set[int],
    right: set[int],
    func_strings: dict[int, set[int]],
) -> bool:
    """True when a function in *left* and one in *right* reference one string."""
    left_strings: set[int] = set()
    for va in left:
        strings = func_strings.get(va)
        if strings:
            left_strings |= strings
    if not left_strings:
        return False
    # isdisjoint avoids allocating a fresh intersection set per right VA.
    return any(
        not left_strings.isdisjoint(strings) for va in right if (strings := func_strings.get(va))
    )


def _merge_candidates(
    partition: list[list[int]],
    call_map: dict[int, set[int]],
    func_strings: dict[int, set[int]],
) -> list[tuple[int, int, str]]:
    """Adjacent merge candidates in VA order as ``(left_idx, right_idx, reason)``.

    A pair qualifies when it shares a call edge (``"call"``) or a referenced
    string (``"string"``); a pair sharing both reports ``"call+string"``.
    """
    if len(partition) < 2 or (not call_map and not func_strings):
        return []
    cluster_sets = [set(cluster) for cluster in partition]
    out: list[tuple[int, int, str]] = []
    for i, (left, right) in enumerate(pairwise(cluster_sets)):
        has_call = bool(call_map) and _shared_call_edge(left, right, call_map)
        has_str = bool(func_strings) and _shared_string(left, right, func_strings)
        if has_call and has_str:
            out.append((i, i + 1, "call+string"))
        elif has_call:
            out.append((i, i + 1, "call"))
        elif has_str:
            out.append((i, i + 1, "string"))
    return out


def _split_candidates(
    partition: list[list[int]],
    gap_classes: dict[tuple[int, int], str],
) -> list[tuple[int, int]]:
    """Split points in VA order as ``(cluster_idx, position_after)``.

    Position *k* of a cluster splits after its k-th function (1-based) when
    the gap between function k-1 and k is a ``large_nonpadding`` boundary.
    """
    out: list[tuple[int, int]] = []
    for i, cluster in enumerate(partition):
        for k in range(1, len(cluster)):
            if gap_classes.get((cluster[k - 1], cluster[k])) in BOUNDARY_GAP_CLASSES:
                out.append((i, k))
    return out


def _apply_merge(partition: list[list[int]], left: int, right: int) -> list[list[int]]:
    """Return *partition* with clusters *left* and *right* joined."""
    merged = sorted(partition[left] + partition[right])
    return partition[:left] + [merged] + partition[right + 1 :]


def _apply_split(partition: list[list[int]], cluster: int, at: int) -> list[list[int]]:
    """Return *partition* with cluster *cluster* split after its *at*-th function."""
    left = partition[cluster][:at]
    right = partition[cluster][at:]
    return partition[:cluster] + [left, right] + partition[cluster + 1 :]


def _rank_key(partition: list[list[int]], score: int) -> tuple[int, int, int]:
    """Ordering key for one candidate partition.

    Primary key is matched bytes; ties break toward fewer clusters, then
    lower first VA, so winner selection among equal-scoring candidates is
    deterministic.
    """
    first_va = partition[0][0] if partition and partition[0] else 0
    return (score, -len(partition), -first_va)


def search_partitions(
    initial: list[list[int]],
    score_fn: Callable[[list[list[int]]], tuple[int, int]],
    call_map: dict[int, set[int]],
    func_strings: dict[int, set[int]],
    gap_classes: dict[tuple[int, int], str],
    *,
    max_passes: int = DEFAULT_MAX_PASSES,
    max_compiles: int | None = None,
    on_accept: Callable[[dict[str, Any]], None] | None = None,
) -> tuple[list[list[int]], int, list[dict[str, Any]], int, bool]:
    """Hill-climb *initial* toward the highest-scoring TU partition.

    Phase A merges adjacent cluster pairs sharing a call edge or string;
    Phase B splits clusters at internal ``large_nonpadding`` gaps.  Both
    repeat to a fixpoint.  *score_fn* maps a partition to ``(matched_bytes,
    compiler_invocations)``; the invocation count is charged against
    *max_compiles*, so the cap counts real compiler runs, not partitions.
    Scores memoize per partition key so a revisited shape never recompiles.
    Returns ``(partition, score, moves, compile_count, exhausted)`` where each move
    records its phase, kind, affected VAs, reason, and scores, and *exhausted* is
    whether the cap stopped the search (scoring a candidate broke it); an initial
    score over the cap with nothing left to score is not exhausted.
    """
    memo: dict[tuple[tuple[int, ...], ...], int] = {}
    compiles = 0

    def scored(partition: list[list[int]]) -> int:
        nonlocal compiles
        # Every cluster in current and in _apply_merge/_apply_split candidates
        # is already sorted, so avoid re-sorting every cluster per evaluation.
        key = tuple(tuple(cluster) for cluster in partition)
        hit = memo.get(key)
        if hit is not None:
            return hit
        value, invocations = score_fn(partition)
        compiles += invocations
        if max_compiles is not None and compiles > max_compiles:
            raise _BudgetExhausted
        memo[key] = value
        return value

    moves: list[dict[str, Any]] = []
    # The initial score is the fallback result, so it is never budget-aborted.
    current = [sorted(cluster) for cluster in initial]
    best, compiles = score_fn(current)
    memo[tuple(tuple(cluster) for cluster in current)] = best
    try:
        for sweep in range(max(1, max_passes)):
            changed = False
            for phase in ("merge", "split"):
                while True:
                    incumbent = best
                    winner: list[list[int]] | None = None
                    winner_key: tuple[int, int, int] | None = None
                    winner_info: dict[str, Any] = {}
                    if phase == "merge":
                        cands: list[tuple[list[list[int]], dict[str, Any]]] = [
                            (
                                _apply_merge(current, left, right),
                                {
                                    "kind": "merge",
                                    "left": list(current[left]),
                                    "right": list(current[right]),
                                    "reason": reason,
                                },
                            )
                            for left, right, reason in _merge_candidates(
                                current, call_map, func_strings
                            )
                        ]
                    else:
                        cands = [
                            (
                                _apply_split(current, cluster, at),
                                {
                                    "kind": "split",
                                    "cluster": list(current[cluster]),
                                    "at": current[cluster][at],
                                },
                            )
                            for cluster, at in _split_candidates(current, gap_classes)
                        ]
                    for cand_partition, info in cands:
                        score = scored(cand_partition)
                        key = _rank_key(cand_partition, score)
                        if winner_key is None or key > winner_key:
                            winner = cand_partition
                            winner_key = key
                            winner_info = info
                    if winner is None or winner_key is None:
                        break
                    # Merges need strictly more matched bytes; splits accept
                    # ties (a zero-cost split still reveals a real boundary).
                    if winner_key[0] < best or (phase == "merge" and winner_key[0] == best):
                        break
                    best = winner_key[0]
                    current = winner
                    changed = True
                    move = {
                        "pass": sweep,
                        "phase": phase,
                        **winner_info,
                        "before": incumbent,
                        "after": best,
                        "clusters": len(current),
                    }
                    moves.append(move)
                    if on_accept is not None:
                        on_accept(move)
            if not changed:
                break
    except _BudgetExhausted:
        return current, best, moves, compiles, True
    return current, best, moves, compiles, False


def _member_symbol(ann: Any) -> str:
    """COFF symbol a cluster member is extracted under.

    A stored symbol is kept. An empty symbol uses the prototype when that
    is vectorcall (``hook@@4``), fastcall (``@keeps@4``), or stdcall
    (``_bar@4``). Cdecl stays ``_name``. A name that already starts with
    ``_`` is kept, not dropped and not given a second underscore.
    """
    if ann.symbol:
        return str(ann.symbol)
    name = str(ann.name or "")
    proto = str(getattr(ann, "prototype", "") or "")
    if name and proto:
        derived = derive_c_symbol(name, proto)
        # Cdecl derivation adds one ``_``. A legacy name ``_foo`` must stay
        # ``_foo``. A real decoration differs from that cdecl spelling.
        if derived and derived != f"_{name}":
            return derived
    if name and not name.startswith("_"):
        return "_" + name
    return name


class _BudgetExhausted(Exception):
    """Internal signal: the compile budget ran out mid-search."""


# ---------------------------------------------------------------------------
# Binary-derived inputs (call graph, strings, gaps)
# ---------------------------------------------------------------------------


def _function_call_map(
    registry: dict[int, Any],
    info: Any,
    cfg: ProjectConfig | None,
) -> dict[int, set[int]]:
    """Caller VA to callee-VA set, restricted to functions in *registry*."""
    from rebrew.cu_map import scan_call_targets

    return scan_call_targets(info, registry, cfg)


def _function_strings(info: Any) -> dict[int, set[int]]:
    """Function VA to referenced string-VA set."""
    from rebrew.binary.analysis import iter_strings, string_refs

    strings = iter_strings(info)
    refs = string_refs(info, strings)
    string_vas = {s.va for s in strings}
    out: dict[int, set[int]] = {}
    for string_va, xrefs in refs.items():
        if string_va not in string_vas:
            continue
        for xref in xrefs:
            out.setdefault(xref.from_va, set()).add(string_va)
    return out


def _gap_classes(
    vas: list[int],
    registry: dict[int, Any],
    info: Any,
    cfg: ProjectConfig | None,
) -> dict[tuple[int, int], str]:
    """Gap class for each consecutive VA pair, via cu_map's classifier."""
    from rebrew.cu_map import classify_gap
    from rebrew.formats.binary_loader import extract_bytes_at_va

    padding = tuple(cfg.padding_bytes) if cfg else (0xCC, 0x90)
    configured = getattr(cfg, "arch", "") if cfg is not None else ""
    arch = configured or getattr(info, "arch", "") or "x86_32"
    endian = getattr(info, "endian", "") or ""
    text_va = info.text_va
    text_size = info.text_size
    out: dict[tuple[int, int], str] = {}
    for prev_va, curr_va in pairwise(vas):
        # pairwise drops the trailing element (no successor). try_parse_int:
        # bare int() truncates a corrupt float size (12.9 -> 12) and raises on
        # inf/NaN/str/None; a corrupt or non-positive size reads as 0, like
        # cu_map._canonical_size. ``or 0`` alone is not enough: a negative
        # size is truthy, so ``prev_va + (-N)`` would start the gap inside
        # the previous function and misclassify its bytes.
        parsed_size = try_parse_int(registry.get(prev_va, {}).get("canonical_size", 0))
        size = parsed_size if parsed_size is not None and parsed_size > 0 else 0
        gap_start = prev_va + size
        gap_len = curr_va - gap_start
        if gap_len <= 0:
            out[prev_va, curr_va] = "padding"
            continue
        try:
            gap_data = extract_bytes_at_va(info, gap_start, gap_len, trim_padding=False)
        except ValueError:
            # A gap past the loader's per-read cap (two corrupt VAs
            # 600 MiB apart) is unreadable, like a None read below,
            # not an abort of the whole sweep.
            gap_data = None
        if gap_data is None:
            out[prev_va, curr_va] = "unknown"
        else:
            out[prev_va, curr_va] = classify_gap(
                gap_data, text_va, text_size, padding, arch, endian
            )
    return out


def _initial_partition(
    registry: dict[int, Any],
    info: Any,
    cfg: ProjectConfig | None,
) -> list[list[int]]:
    """cluster_functions output as VA-ordered VA lists."""
    from rebrew.cu_map import cluster_functions

    clusters = cluster_functions(registry, info, cfg)
    return [sorted(c.functions) for c in clusters]


# ---------------------------------------------------------------------------
# Compile-backed scoring (merge machinery + compile_and_compare)
# ---------------------------------------------------------------------------


class _PartitionScorer:
    """Score one partition as total matched bytes over its merged TUs.

    Each cluster becomes one merged TU in a temp dir (via
    :mod:`rebrew.source.merge` helpers), compiled **once**; every function in the
    TU is extracted by symbol from that single object and compared, and the
    matched-byte counts are summed.  A cluster with no reversed source
    scores 0 without compiling.  Compile overrides resolve against each
    function's real source path (never the temp dir), so per-function
    TOOLCHAIN/CFLAGS and the nearest ``rebrew-libraries.toml`` apply.
    """

    def __init__(
        self,
        cfg: ProjectConfig,
        annotations: dict[int, Any],
        name_to_va: dict[str, int],
    ) -> None:
        self._cfg = cfg
        self._annotations = annotations
        self._name_to_va = name_to_va
        # Contained-path roots and the project root resolve once per scorer so
        # cluster text and override walks do not rebuild them per VA.
        self._source_roots = source_roots(cfg)
        self._root_resolved = resolved_path(Path(cfg.root))
        # A cluster's score is fixed for the run (its sources and the target do
        # not change), so a candidate partition pays only for clusters it changed.
        self._cluster_scores: dict[tuple[int, ...], int] = {}
        # Same fixed-for-the-run lifetime as the scores: assembling the TU
        # re-reads and re-parses member files on every neighbour re-score.
        self._cluster_texts: dict[tuple[int, ...], str | None] = {}
        self._source_dirs: dict[int, Path] = {}
        self._resolved_files: dict[str, Path | None] = {}
        self._file_layouts: dict[str, tuple[bytes, list[Any]]] = {}
        self._iat_region_loaded = False
        self._iat_region: Any = None
        self._target_bytes_cache: dict[tuple[int, int], bytes] = {}

    def _resolve_member_path(self, raw_filepath: str) -> Path | None:
        if raw_filepath in self._resolved_files:
            return self._resolved_files[raw_filepath]
        resolved = contained_path(self._source_roots, raw_filepath)
        if resolved is None:
            path = Path(raw_filepath)
            if path.is_absolute():
                path = resolved_path(path)
                if path.is_relative_to(self._root_resolved):
                    resolved = path
        self._resolved_files[raw_filepath] = resolved
        return resolved

    def _cluster_text(self, cluster: list[int]) -> str | None:
        """Merged TU text for *cluster*, or None when no source covers it."""
        from rebrew.source.merge import merge_preambles
        from rebrew.source.split import shared_preamble, source_layout, span_extent
        from rebrew.utils import read_compile_source

        preambles: list[str] = []
        blocks: list[tuple[int, int, int, str]] = []  # (bound VA, file order, byte offset, text)
        seen_files: set[str] = set()
        # First cluster VA wins when several members share a C name (same as the
        # former linear scan). Built once so each span does not walk the cluster.
        name_to_va: dict[str, int] = {}
        names_by_filepath: dict[str, set[str]] = {}
        for v in cluster:
            member = self._annotations.get(v)
            if member is None:
                continue
            name = str(member.name)
            if name not in name_to_va:
                name_to_va[name] = v
            names_by_filepath.setdefault(str(member.filepath), set()).add(name)
        empty_names: set[str] = set()
        for va in cluster:
            ann = self._annotations.get(va)
            if ann is None:
                continue
            # The stored path is a display form (``../``-prefixed for shared
            # sources; an older absolute value resolves as itself). Re-root and
            # refuse anything outside the project's source trees.
            path = self._resolve_member_path(str(ann.filepath))
            if path is None:
                continue
            key = str(path)
            if key not in seen_files:
                seen_files.add(key)
                layout = self._file_layouts.get(key)
                if layout is None:
                    try:
                        text = read_compile_source(path)
                    except OSError as exc:
                        # A dropped member scores the partial TU as complete:
                        # a merge hiding the unreadable member reads like a
                        # converged partition. Refuse; the run decided nothing
                        # for this cluster.
                        raise ValueError(f"merge-sweep: unreadable source {path}: {exc}") from exc
                    layout = source_layout(text)
                    self._file_layouts[key] = layout
                raw, spans = layout
                selected_names = names_by_filepath.get(str(ann.filepath), empty_names)
                selected = [
                    span
                    for span in spans
                    if span.kind == "storage"
                    or (span.kind == "function" and (span.static or span.name in selected_names))
                ]
                extents = [span_extent(raw, span, spans) for span in selected]
                preambles.append(shared_preamble(raw, spans, extents))
                for span, (start, end) in zip(selected, extents, strict=True):
                    body = raw[start:end].decode("utf-8", errors="surrogateescape")
                    bound = name_to_va.get(span.name, va)
                    blocks.append((bound, len(preambles), start, body.strip("\n")))
        if not blocks:
            return None
        wanted = set(cluster)
        # VA order, then source order: storage and static helpers bound to a
        # function's VA stay ahead of it.  An identical block is kept once.
        seen: set[tuple[int, str]] = set()
        picked: list[str] = []
        for bound, _file, _start, block in sorted(b for b in blocks if b[0] in wanted):
            if (bound, block) not in seen:
                seen.add((bound, block))
                picked.append(block)
        if not picked:
            return None
        return merge_preambles(preambles) + "\n\n".join(picked) + "\n"

    def _real_source_dir(self, va: int) -> Path:
        """Directory holding *va*'s real source file (override resolution root)."""
        hit = self._source_dirs.get(va)
        if hit is not None:
            return hit
        ann = self._annotations.get(va)
        rel = str(getattr(ann, "filepath", "") or "")
        # The metadata-supplied path starts a rebrew-libraries.toml walk-up, so
        # it must stay inside the source roots, else a foreign libraries file
        # hands its flags to the compiler. Unresolvable falls back to the
        # display base.
        resolved = contained_path(self._source_roots, rel) if rel else None
        if resolved is None:
            resolved = Path(self._cfg.reversed_dir)
        result = resolved.parent
        self._source_dirs[va] = result
        return result

    def _cluster_overrides(self, cluster: list[int]) -> tuple[str | None, str]:
        """Effective (toolchain, cflags) for one merged TU.

        Resolved per member against its real source path, then merged: one
        TU compiles with one toolchain, so a split vote keeps the first
        member's toolchain and its cflags (both reported per member in the
        audit path by the caller).
        """
        toolchains: list[str | None] = []
        cflags_list: list[str] = []
        for va in cluster:
            ann = self._annotations.get(va)
            if ann is None:
                continue
            toolchain, cflags = resolve_compile_overrides_cached(
                self._cfg,
                self._real_source_dir(va),
                getattr(ann, "toolchain", ""),
                getattr(ann, "cflags", ""),
                getattr(ann, "module", ""),
            )
            toolchains.append(toolchain)
            cflags_list.append(cflags)
        toolchain = next((t for t in toolchains if t), None)
        cflags = cflags_list[0] if cflags_list else ""
        return toolchain, cflags

    def _cluster_text_cached(self, cluster: list[int]) -> str | None:
        """``_cluster_text`` memoized per scorer: its result is fixed for the run.

        Partition search re-scores neighbouring clusters sharing members,
        and assembling the TU re-reads and re-parses each member file.
        """
        key = tuple(cluster)
        # ``in`` (not truthiness): a cached ``None`` is a settled no-cover.
        if key not in self._cluster_texts:
            self._cluster_texts[key] = self._cluster_text(cluster)
        return self._cluster_texts[key]

    def _score_cluster(self, cluster: list[int], workdir: Path) -> tuple[int, int]:
        """Score one cluster as ``(matched_bytes, compiler_invocations)``."""
        from rebrew.compare.coff_reloc import build_iat_region, smart_reloc_compare
        from rebrew.compiler.compile import compile_to_obj
        from rebrew.matcher.parsers import parse_obj_symbol_and_relocs
        from rebrew.utils import safe_shlex_split

        # Every cluster VA must be scored: a member with no annotation or a
        # non-positive size scored 0 silently, so a partition hiding it read
        # as complete (cf. the unreadable-source refusal in _cluster_text).
        # Clusters come from _initial_partition_for_annotated, so an
        # unannotated VA here means the caller built an incomplete partition.
        unscored = [
            va
            for va in cluster
            if (ann := self._annotations.get(va)) is None or not ann.size or ann.size <= 0
        ]
        if unscored:
            raise ValueError(
                "merge-sweep: cluster members "
                + ", ".join(f"0x{va:x}" for va in unscored)
                + " have no annotation or a non-positive size; refusing to score the rest"
            )
        text = self._cluster_text_cached(cluster)
        if text is None:
            raise ValueError(
                "merge-sweep: no source spans for cluster members "
                + ", ".join(f"0x{va:x}" for va in cluster)
                + "; refusing to score the cluster as 0"
            )
        tu_path = workdir / f"tu_{cluster[0]:08x}.c"
        # Atomic publish: a direct write truncates the TU first, so a
        # concurrent compile (or a crash) would read a torn file. The
        # temp+rename helper never exposes a partial TU.
        atomic_write_text(tu_path, text, encoding="utf-8", errors="surrogateescape")
        members = [
            va for va in cluster if (ann := self._annotations.get(va)) is not None and ann.size > 0
        ]
        toolchain, cflags = self._cluster_overrides(cluster)
        obj_path, _err = compile_to_obj(
            self._cfg,
            tu_path,
            safe_shlex_split(cflags),
            workdir,
            toolchain=toolchain,
        )
        if obj_path is None:
            return 0, 1
        if not self._iat_region_loaded:
            self._iat_region = build_iat_region(self._cfg)
            self._iat_region_loaded = True
        iat_region = self._iat_region
        scored: list[tuple[int, Any, str]] = []
        for va in members:
            ann = self._annotations[va]
            symbol = _member_symbol(ann)
            if not symbol:
                raise ValueError(
                    f"merge-sweep: cluster member 0x{va:x} has no symbol to extract; "
                    "refusing to score the rest of the cluster"
                )
            scored.append((va, ann, symbol))
        if not scored:
            raise ValueError("merge-sweep: cluster scored no members; refusing the run")
        # One binary load for the cluster when extract_raw_bytes is the real
        # loader helper. Unit tests patch that name on this module, so keep
        # the per-VA call when replaced (same discipline as skeleton listing).
        extract_fn = extract_raw_bytes
        unpatched = (
            getattr(extract_fn, "__module__", "") == "rebrew.formats.binary_loader"
            and getattr(extract_fn, "__name__", "") == "extract_raw_bytes"
        )
        requests = [(va, ann.size) for va, ann, _symbol in scored]
        if unpatched:
            missing = [req for req in requests if req not in self._target_bytes_cache]
            if missing:
                try:
                    fetched = extract_bytes_many(self._cfg.target_binary, missing)
                except ValueError:
                    # One member past the loader's per-read cap (a corrupt
                    # stored size) reads as no bytes for that member only,
                    # scored 0 below, instead of aborting the cluster score.
                    fetched = []
                    for va, size in missing:
                        try:
                            fetched.append(extract_raw_bytes(self._cfg.target_binary, va, size))
                        except ValueError:
                            fetched.append(b"")
                for req, blob in zip(missing, fetched, strict=True):
                    self._target_bytes_cache[req] = blob
            target_blobs = [self._target_bytes_cache[req] for req in requests]
        else:
            target_blobs = [extract_fn(self._cfg.target_binary, va, size) for va, size in requests]
        total = 0
        for (va, ann, symbol), target_bytes in zip(scored, target_blobs, strict=True):
            if not target_bytes:
                raise ValueError(
                    f"merge-sweep: no target bytes for 0x{va:x} ({symbol}); "
                    "refusing to score the rest of the cluster"
                )
            if len(target_bytes) != ann.size:
                raise ValueError(
                    f"merge-sweep: target bytes for 0x{va:x} ({symbol}) are "
                    f"{len(target_bytes)} of {ann.size} bytes; refusing a short read"
                )
            obj_bytes, reloc_dict, full_relocs = parse_obj_symbol_and_relocs(obj_path, symbol)
            if obj_bytes is None:
                raise ValueError(
                    f"merge-sweep: compiled object has no {symbol} at 0x{va:x}; "
                    "refusing to score the rest of the cluster"
                )
            coff_relocs = full_relocs if full_relocs else reloc_dict
            size_mismatch = len(obj_bytes) != len(target_bytes)
            # Bytes the compile adds or lacks are unmatched: without this a
            # longer body sharing the target's prefix scored as an exact match.
            size_gap = abs(len(obj_bytes) - len(target_bytes))
            if size_mismatch:
                if len(obj_bytes) > len(target_bytes):
                    obj_bytes = obj_bytes[: len(target_bytes)]
                else:
                    target_bytes = target_bytes[: len(obj_bytes)]
            # Both sides are truncated to equal length above, so match_count
            # is already a byte count over len(target_bytes).
            matched, match_count, _total, _relocs, _inv = smart_reloc_compare(
                obj_bytes,
                target_bytes,
                coff_relocs,
                name_to_va=self._name_to_va,
                section_va=va,
                iat_region=iat_region,
            )
            if size_mismatch:
                total += max(0, match_count - size_gap)
            else:
                total += len(target_bytes) if matched else match_count
        return total, 1

    def __call__(self, partition: list[list[int]]) -> tuple[int, int]:
        with tempfile.TemporaryDirectory(prefix="merge_sweep_") as tmp:
            workdir = Path(tmp)
            matched = 0
            invokes = 0
            for cluster in partition:
                key = tuple(cluster)
                if key not in self._cluster_scores:
                    self._cluster_scores[key], n = self._score_cluster(cluster, workdir)
                    invokes += n
                matched += self._cluster_scores[key]
            return matched, invokes


def _load_annotations(cfg: ProjectConfig, sources: list[Path] | None = None) -> dict[int, Any]:
    """VA to annotation over every reversed source for the active target."""
    from rebrew.metadata.bindings import iter_source_bindings

    target_module_name = target_module(cfg)
    out: dict[int, Any] = {}
    for _path, anns in iter_source_bindings(
        sources if sources is not None else iter_sources(cfg.reversed_dir, cfg),
        target=target_module_name,
        metadata_dir=cfg.metadata_dir,
        project_root=getattr(cfg, "root", None),
        inventory_only=True,
        include_evidence=False,
    ):
        for ann in anns:
            out.setdefault(ann.va, ann)
    return out


def _initial_partition_for_annotated(
    partition: list[list[int]],
    annotated: set[int],
) -> list[list[int]]:
    """Restrict *partition* to annotated functions, preserving VA order."""
    return [
        sorted(va for va in cluster if va in annotated)
        for cluster in partition
        if any(va in annotated for va in cluster)
    ]


def _parse_annotations_fallback(
    cfg: ProjectConfig, sources: list[Path] | None = None
) -> dict[int, Any]:
    """VA to annotation via direct per-file parse (no metadata overlay)."""
    target_module_name = target_module(cfg)
    out: dict[int, Any] = {}
    metadata_dir = cfg.metadata_dir
    project_root = getattr(cfg, "root", None)
    from rebrew.metadata.data import data_file_index, data_rows_for_path, load_data_metadata
    from rebrew.metadata.functions import load_metadata

    function_entries = load_metadata(metadata_dir, deepcopy=False, slim=True)
    data_entries = load_data_metadata(metadata_dir, deepcopy=False)
    data_index = data_file_index(metadata_dir, data_entries=data_entries, copy=False)
    for src in sources if sources is not None else iter_sources(cfg.reversed_dir, cfg):
        try:
            anns = read_source_bindings(
                src,
                target_name=target_module_name,
                metadata_dir=metadata_dir,
                project_root=project_root,
                function_entries=function_entries,
                data_entries=data_entries,
                preloaded_data_rows=data_rows_for_path(metadata_dir, src, index=data_index),
            )
        except (OSError, ValueError) as exc:
            # Skipping drops this file's VAs from every partition while the
            # payload still reads as a complete sweep. Refuse the run.
            raise ValueError(f"merge-sweep: unparseable source {src}: {exc}") from exc
        for ann in anns:
            out.setdefault(ann.va, ann)
    return out


def _hex_vas(vas: list[int]) -> list[str]:
    return [f"0x{va:08X}" for va in vas]


def _va_list(vas: list[int]) -> str:
    """The addresses of one cluster for a terminal: the first four and how many follow."""
    shown = ", ".join(f"0x{va:08x}" for va in vas[:4])
    return shown + (f" and {len(vas) - 4:,} more" if len(vas) > 4 else "")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


@app.callback(invoke_without_command=True)
def main(
    passes: int = typer.Option(
        DEFAULT_MAX_PASSES, "--passes", help="Search passes over the partition"
    ),
    max_compiles: int | None = typer.Option(
        None, "--max-compiles", min=1, help="Cap on TU compilations (at least 1)"
    ),
    audit: str | None = typer.Option(
        None,
        "--audit",
        help="Write the JSON audit log to FILE",
        metavar="<path>",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Search cu-map TU partitions for the most matched bytes."""
    cfg = require_config(target=target, json_mode=json_output)
    if passes < 1:
        error_exit("--passes must be at least 1", json_mode=json_output)

    if not cfg.target_binary.exists():
        error_exit(f"Target binary not found: {cfg.target_binary}", json_mode=json_output)
    funcs = cached_function_list(cfg)
    if not funcs:
        error_exit("No function inventory; run 'rebrew intake' first", json_mode=json_output)
    info = load_binary(cfg.target_binary)
    registry = build_function_registry(funcs, cfg, bin_path=cfg.target_binary)
    if not registry:
        error_exit("No functions in registry", json_mode=json_output)

    # One walk serves both annotation passes: the fallback (empty first
    # pass) re-used the same source list instead of re-walking the tree.
    from rebrew.source.discovery import scan_files

    scanned = scan_files(cfg.reversed_dir)
    annotations = _load_annotations(cfg, iter_sources(cfg.reversed_dir, cfg, scanned=scanned))
    if not annotations:
        annotations = _parse_annotations_fallback(
            cfg, iter_sources(cfg.reversed_dir, cfg, scanned=scanned)
        )
    if not annotations:
        error_exit("No annotated functions found", json_mode=json_output)

    full_initial = _initial_partition(registry, info, cfg)
    annotated = set(annotations)
    initial = _initial_partition_for_annotated(full_initial, annotated)
    if not initial:
        initial = [sorted(annotated)]

    vas = sorted(annotated)
    call_map = _function_call_map(registry, info, cfg)
    func_strings = _function_strings(info)
    gaps = _gap_classes(vas, registry, info, cfg)

    if dry_run:
        candidates = _merge_candidates(initial, call_map, func_strings)
        splits = _split_candidates(initial, gaps)
        payload: dict[str, Any] = {
            "dry_run": True,
            "clusters": len(initial),
            "initial_partition": [[f"0x{va:08X}" for va in cluster] for cluster in initial],
            "merge_candidates": [
                {
                    "left": _hex_vas(initial[left]),
                    "right": _hex_vas(initial[right]),
                    "reason": reason,
                }
                for left, right, reason in candidates
            ],
            "split_candidates": [
                {
                    "cluster": _hex_vas(initial[cluster]),
                    "at": f"0x{initial[cluster][at]:08X}",
                }
                for cluster, at in splits
            ],
        }
        if json_output:
            json_print(payload)
            return
        console.print(
            f"Dry run: {counted(len(initial), 'initial cluster')}, "
            f"{counted(len(candidates), 'merge candidate')}, {counted(len(splits), 'split candidate')}"
        )
        for left, right, reason in candidates:
            console.print(
                f"  merge {_va_list(initial[left])} with {_va_list(initial[right])} ({reason})"
            )
        for cluster, at in splits:
            console.print(f"  split {_va_list(initial[cluster])} at 0x{initial[cluster][at]:08x}")
        return

    default_cap = 2 * max(len(initial), 1)
    cap = max_compiles if max_compiles is not None else default_cap
    scorer = _PartitionScorer(cfg, annotations, build_name_to_va(cfg))
    audit_moves: list[dict[str, Any]] = []

    def on_accept(move: dict[str, Any]) -> None:
        audit_moves.append(move)
        joined = f" with {_va_list(move['right'])}" if "right" in move else ""
        console.print(
            f"  {move['kind']} {_va_list(move.get('left', move.get('cluster', [])))}{joined}: "
            f"{move['before']:,} → {byte_size(move['after'])}"
        )

    final, best, moves, compiles, budget_exhausted = search_partitions(
        initial,
        scorer,
        call_map,
        func_strings,
        gaps,
        max_passes=passes,
        max_compiles=cap,
        on_accept=on_accept,
    )

    audit_log = [
        {
            "pass": move["pass"],
            "phase": move["phase"],
            "kind": move["kind"],
            "reason": move.get("reason", ""),
            "vas": _hex_vas(move.get("left", move.get("cluster", []))),
            "before": move["before"],
            "after": move["after"],
            "clusters": move["clusters"],
        }
        for move in moves
    ]
    if audit is not None:
        atomic_write_text(Path(audit), json.dumps(audit_log, indent=2) + "\n")

    payload = {
        "clusters": len(final),
        "initial_clusters": len(initial),
        "matched_bytes": best,
        "compiles": compiles,
        "budget_exhausted": budget_exhausted,
        "moves": len(moves),
        "audit": audit_log,
        "partition": [_hex_vas(cluster) for cluster in final],
    }
    if json_output:
        json_print(payload)
        return
    console.print(
        f"{counted(len(initial), 'cluster')} before, {len(final):,} after "
        f"{counted(len(moves), 'move')} and {counted(compiles, 'compile')}. "
        f"{counted(best, 'byte')} matched."
    )
    if budget_exhausted:
        console.print(
            f"[yellow]warning:[/yellow] the compile budget ran out ({cap}) before the search converged; "
            "raise --max-compiles to search further"
        )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
