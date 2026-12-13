"""Structural matching, signature extraction, and byte-level preview helpers."""

from __future__ import annotations

import logging
import math
import threading
from decimal import Decimal
lazy import hashlib
lazy import heapq
lazy from collections.abc import Callable, Iterable, Iterator, MutableMapping
lazy from typing import Any

lazy from rebrew.binary.analysis import DEFAULT_CS_ARCH, DEFAULT_CS_MODE, is_function_opener
lazy from rebrew.catalog import RegistryEntry
lazy from rebrew.config import METADATA_FILENAME, ProjectConfig, inventory_path_for, target_module
lazy from rebrew.source.discovery import iter_sources
lazy from rebrew.utils import preset_module_key, try_parse_int
lazy from rebrew.workspace.status import MATCHED_STATUSES

_log = logging.getLogger(__name__)

# One source walk per config identity per process: a cross-import command
# asks for annotations/library VAs of both targets several times (dest
# eligibility, donor selection, sizeless split, apply), and each ask re-walked
# ``reversed_dir`` and re-parsed every source. Keyed by ``id(cfg)`` plus every
# field either walk reads (``external_libs`` included: ``library_vas`` folds
# it into the result, so a mutated config must re-walk, not serve the
# pre-mutation set) and the store fingerprint, so a metadata edit landing
# mid-process (status write, then a donor re-ask in a long-lived ops host)
# re-walks instead of serving the pre-edit annotations for the process life.
# Bounded.
_WalkKey = tuple[
    int,
    str,
    str,
    str,
    str,
    tuple[tuple[str, int, int, int, int] | tuple[str, int, int, int, int, str], ...],
]
_ANNOTATION_CACHE: dict[_WalkKey, tuple[ProjectConfig, dict[int, tuple[str, str]]]] = {}
_LIBRARY_VA_CACHE: dict[_WalkKey, tuple[ProjectConfig, set[int]]] = {}
_ANNOTATION_CACHE_MAX = 8
#: Guards both walk caches. Long-lived threaded hosts (ops HTTP handlers,
#: parallel verify) can call ``annotations_by_va``/``library_vas`` from
#: several threads; the unlocked check-then-evict in ``_cache_put`` raced
#: peers (``KeyError`` from ``pop(next(iter(...)))`` on a shrunk dict, and
#: the bound could be exceeded), and a cold-path return handed out the
#: live cached dict/set, so a caller mutation poisoned peers. Copies are
#: made under this lock; the walk itself stays outside it.
_WALK_CACHE_LOCK = threading.Lock()

#: Cap one big-int XOR chunk so a huge function never materializes one giant
#: int (mirrors ``status.compare_file_bytes``).
_COMPARE_CHUNK = 4 * 1024 * 1024


def _cfg_walk_key(cfg: ProjectConfig) -> _WalkKey:
    from rebrew.metadata.functions import metadata_store

    metadata_dir = str(getattr(cfg, "metadata_dir", "") or "")
    return (
        id(cfg),
        str(getattr(cfg, "reversed_dir", "")),
        metadata_dir,
        str(target_module(cfg) or ""),
        "\x00".join(sorted(str(m) for m in (getattr(cfg, "external_libs", None) or ()))),
        metadata_store(cfg.metadata_dir / METADATA_FILENAME).fingerprint() if metadata_dir else (),
    )


def _cache_put[K: _WalkKey, V](cache: MutableMapping[K, V], key: K, value: V) -> None:
    """Store *value*, evicting oldest-first past the bound. Caller holds the lock.

    Sibling generations of the same config (a mutated ``external_libs`` or an
    edited store changed the key) are dropped first: without this, repeated
    edits fill every slot with dead generations and the live walk is evicted
    by its own predecessors.
    """
    for stale in [k for k in cache if k[0] == key[0]]:
        del cache[stale]
    if key not in cache and len(cache) >= _ANNOTATION_CACHE_MAX:
        cache.pop(next(iter(cache)))
    cache[key] = value


def _finite_number(value: object) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return not isinstance(value, float) or math.isfinite(value)


__all__ = [
    "annotations_by_va",
    "cross_match",
    "disasm_sizes",
    "import_size",
    "interior_preview_rows",
    "library_vas",
    "matched_source_bytes",
    "merge_sizeless_warning",
    "range_contains_factory",
    "rank_source_candidates",
    "registry",
    "same_va_preview_rows",
    "score_gap_at_least",
    "score_gate_usable",
    "signature_for",
    "signatures_for",
    "sizeless_dest_vas",
    "sizeless_warning",
    "target_bytes_by_va",
    "unmatched_dest_bytes",
]

# ---------------------------------------------------------------------------
# Pure matching core (testable with hand-crafted signatures)
# ---------------------------------------------------------------------------


def cross_match(
    dest_sigs: dict[int, dict[str, Any]],
    src_sigs: dict[int, dict[str, Any]],
    min_score: float = 95.0,
    min_gap: float = 5.0,
    *,
    similarity_score_fn: Callable[[dict[str, Any], dict[str, Any]], float] | None = None,
    similarity_scores_fn: Callable[[dict[str, Any], list[dict[str, Any]]], Iterable[float]]
    | None = None,
) -> dict[int, tuple[int, float]]:
    """Map each destination function to its best source-target counterpart.

    *dest_sigs* / *src_sigs* map VA -> structural signature (see
    :func:`rebrew.compare.similar.disasm_signature`). Each destination keeps
    its best source when it scores at least *min_score* (0-100) AND beats the
    runner-up by *min_gap*; near-duplicate sources leave it untouched.

    *min_score* defaults to 95.0 because prologue-heavy signatures score a
    different sibling with a shared prologue/epilogue in the high 80s-low 90s
    (92.9 on the two-PE fixture), while identical code scores 100 (~99.x for
    reloc-only differences). Lower it only when you know the sibling noise floor.

    Provide a pairwise *similarity_score_fn* or a batch *similarity_scores_fn*
    (takes precedence; yields scores in source-candidate order).

    Returns ``{dest_va: (src_va, score)}``.
    """
    return {
        va: (ranked[0][1], ranked[0][0])
        for va, ranked, verdict in rank_source_candidates(
            dest_sigs, src_sigs, min_score, min_gap, similarity_score_fn, similarity_scores_fn
        )
        if verdict == "matched"
    }


def score_gap_at_least(top: float, other: float, gap: float) -> bool:
    """``top - other >= gap`` in decimal, not binary float subtraction.

    Scores are floored 6dp decimals; float subtraction can fall just short of
    an exact gap (9.99983 - 4.99983 == 4.999999999999999), flipping matched to
    ambiguous. Non-finite or non-numeric operands (``--min-gap nan``, a
    corrupt score row) cannot confirm a gap: ``Decimal(repr(nan))`` raises
    ``InvalidOperation`` and would abort ranking mid-import.
    """
    if not (_finite_number(top) and _finite_number(other) and _finite_number(gap)):
        return False
    try:
        return Decimal(repr(top)) - Decimal(repr(other)) >= Decimal(repr(gap))
    except OverflowError, ValueError, ArithmeticError:
        return False


def score_gate_usable(min_score: float, min_gap: float) -> bool:
    """True when both thresholds are finite numbers; else no pair may match.

    ``--min-score nan`` / ``--min-gap inf`` are parseable floats, but every
    ``>=`` against NaN is false while ``< min_score`` is also false, so raw
    comparisons silently split: NaN score admits nothing in one lane and
    everything in another, and a sole candidate bypasses a nan/inf gap.
    Fail closed at every gate.
    """
    if not (_finite_number(min_score) and _finite_number(min_gap)):
        return False
    # Scores live in [0, 100]: a negative bound admits scores/gaps the
    # ranker cannot produce — a negative min_gap is met by every tied
    # runner-up (80 >= 80 - -5) and matches the ambiguous pairs the gap
    # exists to reject. A min_score above 100 is the documented
    # match-nothing sentinel and stays usable.
    return min_score >= 0.0 and min_gap >= 0.0


def rank_source_candidates(
    dest_sigs: dict[int, dict[str, Any]],
    src_sigs: dict[int, dict[str, Any]],
    min_score: float,
    min_gap: float,
    similarity_score_fn: Callable[[dict[str, Any], dict[str, Any]], float] | None = None,
    similarity_scores_fn: Callable[[dict[str, Any], list[dict[str, Any]]], Iterable[float]]
    | None = None,
) -> Iterator[tuple[int, list[tuple[float, int]], str]]:
    """Yield each destination with its top two (score, source VA) pairs and gate outcome."""
    if similarity_score_fn is None and similarity_scores_fn is None:
        raise ValueError("similarity_score_fn or similarity_scores_fn is required")
    candidates = list(src_sigs.values())
    gate_usable = score_gate_usable(min_score, min_gap)
    for d_va, d_sig in dest_sigs.items():
        # Select the top two (descending ``(score, va)`` tie-break) in O(S), not a full sort.
        if similarity_scores_fn is not None:
            scores = similarity_scores_fn(d_sig, candidates)
        else:
            assert similarity_score_fn is not None
            scores = (similarity_score_fn(d_sig, sig) for sig in candidates)
        # A corrupt non-finite score must not enter the heap: NaN compares
        # false against everything, so nlargest ordering (and the verdict
        # below) becomes input-order noise, and inf/NaN would reach JSON
        # consumers that cannot represent them. Read it as 0.0 (no
        # similarity), the same fail-closed value similarity_score uses.
        ranked = heapq.nlargest(
            2,
            (
                (score if _finite_number(score) else 0.0, va)
                for score, va in zip(scores, src_sigs, strict=True)
            ),
        )
        verdict = "no-match"
        if ranked and gate_usable and ranked[0][0] >= min_score:
            second = ranked[1][0] if len(ranked) > 1 else -1.0
            verdict = (
                "matched" if score_gap_at_least(ranked[0][0], second, min_gap) else "ambiguous"
            )
        yield d_va, ranked, verdict


def signature_for(
    cfg: ProjectConfig,
    code: bytes,
    va: int,
    *,
    disasm_signature_fn: Callable[[bytes, int, int | str, int | str], dict[str, Any] | None]
    | None = None,
    binary_info: Any | None = None,
) -> dict[str, Any] | None:
    """Structural signature excluding proven x86 alignment padding.

    Pass *binary_info* (from :func:`~rebrew.formats.binary_loader.load_binary`)
    when calling this for many VAs of one target so the padding strip does not
    re-enter the binary loader on every row.
    """
    from rebrew.formats.binary_loader import (
        PADDING_BYTES,
        PADDING_BYTES_STRIP,
        function_extent_from_bytes,
        load_binary,
    )

    if disasm_signature_fn is None:
        raise ValueError("disasm_signature_fn is required")
    if code and code[-1] in PADDING_BYTES:
        try:
            info = binary_info if binary_info is not None else load_binary(cfg.target_binary)
            if info.arch in ("x86_16", "x86_32", "x86_64"):
                got = function_extent_from_bytes(info, code, va, with_kind=True)
                if isinstance(got, tuple):
                    extent, kind = got
                    if (
                        kind == "ret"
                        and 0 < extent < len(code)
                        and not code[extent:].strip(PADDING_BYTES_STRIP)
                    ):
                        code = code[:extent]
        except (OSError, ValueError) as exc:
            _log.warning(
                "signature_for: cannot load %s to strip padding at 0x%x (%s); "
                "signature includes the padding bytes",
                cfg.target_binary,
                va,
                exc,
            )
    return disasm_signature_fn(
        code,
        va,
        getattr(cfg, "capstone_arch", DEFAULT_CS_ARCH),
        getattr(cfg, "capstone_mode", DEFAULT_CS_MODE),
    )


def signatures_for(
    cfg: ProjectConfig,
    codes: dict[int, bytes],
    *,
    signature_fn: Callable[..., dict[str, Any] | None],
) -> dict[int, dict[str, Any]]:
    """Structural signatures for *codes*, loading the binary once when needed.

    *signature_fn* is ``(cfg, code, va, binary_info) -> dict | None`` (see
    :func:`signature_for`): callers pass it so this stays free of the
    disassembler import. The binary loads only when some code ends on a
    padding byte (the strip in :func:`signature_for` would otherwise
    re-enter the loader per row); a load failure degrades to ``None``
    exactly as the per-row path does.
    """
    from rebrew.formats.binary_loader import PADDING_BYTES, load_binary

    binary_info = None
    if any(code and code[-1] in PADDING_BYTES for code in codes.values()):
        try:
            binary_info = load_binary(cfg.target_binary)
        except OSError, ValueError:
            binary_info = None
    out: dict[int, dict[str, Any]] = {}
    for va, code in codes.items():
        sig = signature_fn(cfg, code, va, binary_info)
        if sig is not None:
            out[va] = sig
    return out


# ---------------------------------------------------------------------------
# Target-facing data (statuses, target bytes)
# ---------------------------------------------------------------------------


def annotations_by_va(cfg: ProjectConfig) -> dict[int, tuple[str, str]]:
    """``va -> (status, filepath)`` from the target's sources + metadata.

    Status comes from the metadata overlay (``rebrew-functions.toml`` via
    ``cfg.metadata_dir``); filepath is relative to ``cfg.reversed_dir``.
    """
    from rebrew.metadata.bindings import iter_source_bindings
    from rebrew.metadata.functions import load_metadata

    key = _cfg_walk_key(cfg)
    with _WALK_CACHE_LOCK:
        cached_entry = _ANNOTATION_CACHE.get(key)
        if cached_entry is not None and cached_entry[0] is cfg:
            return dict(cached_entry[1])
    out: dict[int, tuple[str, str]] = {}
    metadata_dir = cfg.metadata_dir
    module_name = target_module(cfg)
    project_root = getattr(cfg, "root", None)
    function_entries = load_metadata(metadata_dir, deepcopy=False, slim=True)
    for _path, annos in iter_source_bindings(
        list(iter_sources(cfg.reversed_dir, cfg)),
        target=module_name,
        base_dir=cfg.reversed_dir,
        metadata_dir=metadata_dir,
        project_root=project_root,
        inventory_only=True,
        function_entries=function_entries,
    ):
        for ann in annos:
            out[ann.va] = (getattr(ann, "status", "") or "", getattr(ann, "filepath", "") or "")
    with _WALK_CACHE_LOCK:
        # A peer may have filled this key while this walk ran; prefer its
        # entry so the cache holds one generation, and never hand out the
        # live cached dict (a caller mutation would poison peers).
        raced = _ANNOTATION_CACHE.get(key)
        if raced is not None and raced[0] is cfg:
            return dict(raced[1])
        _cache_put(_ANNOTATION_CACHE, key, (cfg, out))
    return dict(out)


def registry(cfg: ProjectConfig) -> dict[int, RegistryEntry]:
    """The target's function catalog (VA -> entry with ``canonical_size``)."""
    from rebrew.catalog import build_function_registry, cached_function_list

    funcs = cached_function_list(cfg)
    return build_function_registry(funcs, cfg, cfg.target_binary)


def target_bytes_by_va(cfg: ProjectConfig, vas: dict[int, int]) -> dict[int, bytes]:
    """``va -> target-binary bytes`` for the given ``va -> size`` map.

    Raises ``OSError`` / ``ValueError`` when the binary itself is missing or
    unparseable; only a VA whose own extraction fails is skipped.
    """
    from rebrew.formats.binary_loader import extract_bytes_at_va, load_binary

    out: dict[int, bytes] = {}
    if not vas:
        return out
    info = load_binary(cfg.target_binary)
    for va, size in vas.items():
        try:
            raw = extract_bytes_at_va(info, va, size, trim_padding=False)
        except ValueError:
            continue
        if raw is not None:
            out[va] = raw
    return out


def disasm_sizes(cfg: ProjectConfig, vas: list[int]) -> tuple[dict[int, int], list[int]]:
    """Disassembly-derived sizes for sizeless registry entries.

    Returns ``(sizes, refused)``: extents ending in a real ``ret`` (never a
    branch-merge ``jmp``) feed the match bytes; unsizable VAs surface the
    ``sizeless, use --va`` guidance instead of a silent drop.
    """
    import rebrew.formats.binary_loader as bl

    sizes: dict[int, int] = {}
    refused: list[int] = []
    if not vas:
        return sizes, refused

    extent_fn = bl.function_extent_from_disasm
    # Batch one BinaryInfo + extract when the shipped helper is intact.
    # Tests monkeypatch ``binary_loader.function_extent_from_disasm``; keep
    # their per-VA contract by detecting a non-stock replacement.
    stock = (
        getattr(extent_fn, "__module__", "") == "rebrew.formats.binary_loader"
        and getattr(extent_fn, "__qualname__", "") == "function_extent_from_disasm"
    )
    if stock:
        try:
            info = bl.load_binary(cfg.target_binary)
        except OSError, ValueError:
            return sizes, list(vas)
        for va in vas:
            try:
                data = bl.extract_bytes_at_va(info, va, 65536, trim_padding=False)
                got = (
                    bl.function_extent_from_bytes(info, data, va, with_kind=True) if data else None
                )
            except OSError, ValueError:
                got = None
            if not isinstance(got, tuple):
                refused.append(va)
                continue
            extent, kind = got
            if kind != "ret" or extent <= 0:
                refused.append(va)
                continue
            sizes[va] = extent
        return sizes, refused

    for va in vas:
        try:
            got = extent_fn(cfg.target_binary, va, with_kind=True)
        except OSError, ValueError:
            got = None
        if not isinstance(got, tuple):
            refused.append(va)
            continue
        extent, kind = got
        if kind != "ret" or extent <= 0:
            refused.append(va)
            continue
        sizes[va] = extent
    return sizes, refused


def sizeless_dest_vas(
    cfg: ProjectConfig, only_va: int | None = None
) -> tuple[dict[int, int], list[int]]:
    """Sizeless registry entries (``canonical_size`` 0/missing), split into
    disassembly-sized matches and refusals (see :func:`disasm_sizes`).

    Public so the CLI can attach ``sizeless, use --va`` rows for refusals.
    """
    entries = registry(cfg)
    eligible = _destination_eligibility(cfg)
    sizeless = [
        va
        for va, reg in entries.items()
        if (only_va is None or va == only_va)
        # A negative size is sizeless too: positive-only keeps it out of ``not size``.
        and not (
            (parsed := try_parse_int(reg.get("canonical_size") or 0)) is not None and parsed > 0
        )
        and eligible(va)
    ]
    return disasm_sizes(cfg, sizeless)


def matched_source_bytes(cfg_src: ProjectConfig, only_va: int | None = None) -> dict[int, bytes]:
    """Source side: target bytes of the source target's matched functions.

    Donors need EXACT or RELOC; ``only_va`` restricts to one. Managed source
    extents override discovery spans that may include trailing padding.
    Without a source or registry size, the ret-ended disassembly extent is
    used; unsizable entries are skipped with ``sizeless, use --va`` guidance.
    """
    from rebrew.metadata.functions import load_metadata

    statuses = annotations_by_va(cfg_src)
    entries = registry(cfg_src)
    if only_va is not None:
        if only_va not in entries:
            return {}
        entries = {only_va: entries[only_va]}
    metadata_dir = getattr(cfg_src, "metadata_dir", None)
    metadata = (
        load_metadata(metadata_dir, deepcopy=False, slim=True) if metadata_dir is not None else {}
    )
    module = (target_module(cfg_src) or "") if metadata else ""
    # A corrupt float size falls back to the registry size, not truncation (12.9 -> 12).
    # A negative size is likewise sizeless: ``or`` chaining would keep -8
    # and hand target_bytes_by_va a negative extent.
    sizes = {
        va: (
            next(
                (
                    v
                    for v in (
                        try_parse_int(metadata.get((module, va), {}).get("size") or 0),
                        try_parse_int(reg.get("canonical_size") or 0),
                    )
                    if v is not None and v > 0
                ),
                0,
            )
        )
        for va, reg in entries.items()
    }
    vas = {
        va: sizes[va]
        for va in entries
        if sizes[va] > 0 and statuses.get(va, ("", ""))[0] in MATCHED_STATUSES
    }
    sizeless = [
        va for va in entries if sizes[va] <= 0 and statuses.get(va, ("", ""))[0] in MATCHED_STATUSES
    ]
    if sizeless:
        sizes, _refused = disasm_sizes(cfg_src, sizeless)
        vas.update(sizes)
    return target_bytes_by_va(cfg_src, vas)


def import_size(dst_size: int, src_code: bytes | None) -> int:
    """The size an imported binding claims.

    At least the matched body size: a stale registry size (e.g. from an earlier
    skeleton) verifies only a prefix, a false ``EXACT MATCH`` that the next
    ``rebrew verify --no-cache`` flags ``SIZE_MISMATCH`` (guild-rebrew: GOLD
    0x00449d80 claimed 23 bytes of a 25-byte body, from the superseded stub).
    A copy failing verification is reported as ``imported-unverified``.
    """
    # A negative registry size is sizeless, not a claim: it must not
    # survive as the claimed size when no source bytes are at hand.
    dst_size = max(0, dst_size)
    if src_code and len(src_code) > dst_size:
        return len(src_code)
    return dst_size


def sizeless_warning(size: int) -> str:
    """Warning attached to a match sized by disassembly, not the registry."""
    return (
        "warning: no registry size — matched on the disassembly-derived "
        f"extent ({size}B); pass --va to confirm"
    )


def merge_sizeless_warning(res: dict[str, Any], size: int | None) -> dict[str, Any]:
    """Attach :func:`sizeless_warning` to *res* when it reports no message.

    An existing verification message (a real mismatch explanation) wins.
    """
    if size is not None and not res.get("message"):
        res["message"] = sizeless_warning(size)
    return res


def library_vas(cfg: ProjectConfig) -> set[int]:
    """VAs the destination binary gets from a linked library, not game source.

    ``LIBRARY`` rows in the target's ``library_*.h`` headers, plus rows whose
    module is in ``targets.<name>.external_libs`` (D3DX8, LIBCMT, MSS32, …).
    Cross-import must never annotate these as game source: linker-supplied
    code is byte-identical across clients, and importing it made dozens of
    unmatchable "game" functions (guild-rebrew: ~50 D3DX8 bodies in GOLDTL's
    ``0x5e0000-0x64ffff`` band matched GOLD's copies).
    """
    from rebrew.metadata.bindings import library_bindings_for_file, library_inventory_bindings
    from rebrew.metadata.functions import load_metadata
    from rebrew.source.discovery import iter_library_headers

    reversed_dir = getattr(cfg, "reversed_dir", None)
    if reversed_dir is None:
        return set()
    key = _cfg_walk_key(cfg)
    with _WALK_CACHE_LOCK:
        cached_lib_entry = _LIBRARY_VA_CACHE.get(key)
        if cached_lib_entry is not None and cached_lib_entry[0] is cfg:
            return set(cached_lib_entry[1])
    modules = {preset_module_key(str(m)) for m in (getattr(cfg, "external_libs", None) or ())}
    # Read the store once, not per header.
    function_entries = load_metadata(cfg.metadata_dir, deepcopy=False)
    project_root = getattr(cfg, "root", None)
    out: set[int] = set()
    for path in iter_library_headers(reversed_dir, cfg):
        for ann in library_bindings_for_file(
            path,
            metadata_dir=cfg.metadata_dir,
            project_root=project_root,
            function_entries=function_entries,
            inventory_only=True,
        ):
            kind = str(getattr(ann, "kind", "") or "").upper()
            module = preset_module_key(str(getattr(ann, "module", "") or ""))
            if kind == "LIBRARY" or module in modules:
                out.add(ann.va)
    for ann in library_inventory_bindings(
        cfg.metadata_dir, reversed_dir, function_entries=function_entries
    ):
        out.add(ann.va)
    # ``library bind-source`` rows can name a vendored file outside reversed_dir
    # (references/zlib/deflate.c), which neither scan above reaches.
    module = target_module(cfg)
    for (row_module, va), entry in function_entries.items():
        if row_module == module and str(entry.get("kind") or "").upper() == "LIBRARY":
            out.add(int(va))
    with _WALK_CACHE_LOCK:
        raced = _LIBRARY_VA_CACHE.get(key)
        if raced is not None and raced[0] is cfg:
            return set(raced[1])
        _cache_put(_LIBRARY_VA_CACHE, key, (cfg, out))
    return set(out)


def range_contains_factory(spans: list[tuple[int, int]]) -> Callable[[int], bool]:
    """O(log n) membership for half-open ``[start, end)`` spans (start included).

    Unlike :func:`rebrew.metadata.bindings.span_contains_factory`, a probe equal
    to a span start is inside. Empty / inverted spans are dropped.
    """
    from bisect import bisect_right

    ordered = sorted((start, end) for start, end in spans if end > start)
    starts = [start for start, _end in ordered]
    prefix_max_end = [0] * (len(ordered) + 1)
    for i, (_start, end) in enumerate(ordered):
        prefix_max_end[i + 1] = max(prefix_max_end[i], end)

    def contains(probe: int) -> bool:
        i = bisect_right(starts, probe)
        return i > 0 and prefix_max_end[i] > probe

    return contains


def _destination_eligibility(cfg: ProjectConfig) -> Callable[[int], bool]:
    statuses = annotations_by_va(cfg)
    library = library_vas(cfg)
    bands = list(getattr(cfg, "external_ranges", None) or [])
    # Inclusive config bands -> half-open for the indexed probe.
    in_band = range_contains_factory([(lo, hi + 1) for lo, hi in bands])

    def eligible(va: int) -> bool:
        return (
            statuses.get(va, ("", ""))[0] not in MATCHED_STATUSES
            and va not in library
            and not in_band(va)
        )

    return eligible


def unmatched_dest_bytes(
    cfg_dst: ProjectConfig,
    only_va: int | None = None,
) -> dict[int, bytes]:
    """Destination side: target bytes of the destination's NOT-yet-matched
    functions (anything whose STATUS is not EXACT/RELOC, PROVEN included).

    Excludes library VAs (:func:`library_vas`) and ``external_ranges`` bands:
    linked, not reversed, they would pollute progress accounting.

    Without a registry size, the ret-ended disassembly extent is used;
    unsizable entries surface as ``sizeless, use --va`` rows from
    :func:`sizeless_dest_vas`."""
    eligible = _destination_eligibility(cfg_dst)
    if only_va is not None and not eligible(only_va):
        return {}
    entries = registry(cfg_dst)
    if only_va is not None:
        entries = {only_va: entries.get(only_va, {})}
    candidates = {va: entry for va, entry in entries.items() if eligible(va)}
    # A non-integral size (int() would truncate 12.9 -> 12) falls back to the disassembly extent.
    vas = {
        va: size
        for va, reg in candidates.items()
        if (size := try_parse_int(reg.get("canonical_size") or 0) or 0) > 0
    }
    missing = list(candidates.keys() - vas.keys())
    if missing:
        sizes, _refused = disasm_sizes(cfg_dst, sorted(missing))
        vas.update(sizes)
    return target_bytes_by_va(cfg_dst, vas)


# ---------------------------------------------------------------------------
# Same-VA byte preview (read-only; no register/import apply)
# ---------------------------------------------------------------------------


def _masked_digest(code: bytes, reloc_offsets: list[int]) -> str:
    """SHA-256 of *code* with the relocation slots zeroed.

    Uses ``normalize_with_reloc_offsets`` (the same normaliser
    ``ops.binary_function_digests`` digests with), so the same function
    linked at another base digests alike."""
    from rebrew.matcher.scoring import normalize_with_reloc_offsets

    normalized = normalize_with_reloc_offsets(code, reloc_offsets, pointer_size=1)
    return hashlib.sha256(normalized).hexdigest()


def same_va_preview_rows(
    cfg_src: ProjectConfig,
    cfg_dst: ProjectConfig,
    vas: list[int],
    *,
    source_vas: dict[int, int] | None = None,
) -> tuple[list[dict[str, Any]], str]:
    """Per-VA verdict: destination binary bytes at the same VA vs the source
    function reference bytes.

    The source is the same VA in *cfg_src* unless *source_vas* maps
    ``dst_va -> src_va``, sized by ``matched_source_bytes``; a VA without a
    matched donor is ``unavailable``, never inferred.

    Returns ``(rows, inputs_digest)``: SHA-256 over sorted
    ``dst_va|src_va|src_digest|dst_digest`` lines. The relocation mask comes
    from the image's base-relocation table via
    :func:`rebrew.formats.relocations.relocation_spans` (the loaders
    ``ops.binary_function_digests`` uses; no invented fixups). Read-only and
    never proves an adopt: ``reloc-equal``/``exact`` rows are byte evidence
    only, and any apply still needs re-verification."""
    from rebrew.formats.binary_loader import extract_bytes_at_va, load_binary

    source_vas = dict(source_vas or {})
    only_source_va = source_vas.get(vas[0], vas[0]) if len(vas) == 1 else None
    src_bytes = matched_source_bytes(cfg_src, only_va=only_source_va)
    rows: list[dict[str, Any]] = []
    digest_lines: list[str] = []
    try:
        dst_info = load_binary(cfg_dst.target_binary)
    except (OSError, ValueError) as exc:
        for va in sorted(vas):
            rows.append(
                {
                    "dst_va": f"0x{va:08x}",
                    "src_va": None,
                    "size": None,
                    "verdict": "unreadable",
                    "message": f"destination binary unreadable: {exc}",
                }
            )
        return rows, hashlib.sha256(b"").hexdigest()
    from rebrew.formats.relocations import relocation_spans, spans_in_range

    try:
        spans = relocation_spans(dst_info)
    except NotImplementedError, ValueError:
        spans = []
    span_starts = [address for address, _width in spans]
    for va in sorted(set(vas)):
        src_va = source_vas.get(va, va)
        src_code = src_bytes.get(src_va)
        if src_code is None:
            rows.append(
                {
                    "dst_va": f"0x{va:08x}",
                    "src_va": f"0x{src_va:08x}",
                    "size": None,
                    "verdict": "unavailable",
                    "message": (
                        "no matched EXACT/RELOC source function at this VA "
                        "in the source target; extent not inferred"
                    ),
                }
            )
            continue
        size = len(src_code)
        dst_code = extract_bytes_at_va(dst_info, va, size, trim_padding=False)
        offsets: list[int] = []
        masked_pair: tuple[str, str] | None = None
        if dst_code is None:
            rows.append(
                {
                    "dst_va": f"0x{va:08x}",
                    "src_va": f"0x{src_va:08x}",
                    "size": size,
                    "verdict": "unreadable",
                    "message": "destination VA is outside file-backed image bytes",
                }
            )
            continue
        if len(dst_code) != size:
            verdict = "differ"
            message = f"destination extent is {len(dst_code)}B, source is {size}B"
        elif dst_code == src_code:
            verdict = "exact"
            message = "byte-identical at the same VA"
        else:
            offsets = spans_in_range(spans, span_starts, va, size)
            masked_pair = (
                (_masked_digest(src_code, offsets), _masked_digest(dst_code, offsets))
                if spans and offsets
                else None
            )
            if masked_pair is not None and masked_pair[0] == masked_pair[1]:
                verdict = "reloc-equal"
                message = (
                    "equal after masking linked-image relocation spans "
                    f"({len(offsets)} offset(s)); base-relocation evidence only, "
                    "not a compile proof"
                )
            else:
                # Differing-byte count via word-level XOR: a byte differs
                # exactly where the XOR is nonzero, so count the zero
                # bytes in C instead of one Python comparison per byte
                # (same lane as status.compare_file_bytes; chunked so a
                # huge function never materializes one giant int).
                mismatches = 0
                for off in range(0, size, _COMPARE_CHUNK):
                    end = min(off + _COMPARE_CHUNK, size)
                    xor = int.from_bytes(src_code[off:end], "little") ^ int.from_bytes(
                        dst_code[off:end], "little"
                    )
                    mismatches += (end - off) - xor.to_bytes(end - off, "little").count(0)
                verdict = "differ"
                message = f"{mismatches}/{size} byte(s) differ at the same VA"
        src_sha256 = hashlib.sha256(src_code).hexdigest()
        dst_sha256 = hashlib.sha256(dst_code).hexdigest()
        if verdict == "reloc-equal":
            assert masked_pair is not None
            src_masked, dst_masked = masked_pair
        else:
            src_masked, dst_masked = src_sha256, dst_sha256
        row: dict[str, Any] = {
            "dst_va": f"0x{va:08x}",
            "src_va": f"0x{src_va:08x}",
            "size": size,
            "verdict": verdict,
            "message": message,
            "src_sha256": src_sha256,
            "dst_sha256": dst_sha256,
            "src_masked_sha256": src_masked,
            "dst_masked_sha256": dst_masked,
        }
        if verdict == "reloc-equal":
            row["reloc_offsets"] = offsets
        rows.append(row)
        digest_lines.append(
            f"{row['dst_va']}|{row['src_va']}|{row['src_masked_sha256']}|{row['dst_masked_sha256']}"
        )
    inputs_digest = hashlib.sha256("\n".join(digest_lines).encode(encoding="utf-8")).hexdigest()
    return rows, inputs_digest


def _looks_like_prologue(code: bytes | None) -> bool:
    """Whether *code* opens with a function prologue the discoverer accepts.

    Shares :func:`rebrew.binary.analysis.is_function_opener` on the bytes
    after optional nop/int3 padding.  Deliberately narrow: this is evidence
    for a secondary entry point, not a boundary proof, so a false positive
    would invent a head alias.
    """
    if not code:
        return False
    i = 0
    while i < len(code) and code[i] in (0x90, 0xCC):
        i += 1
    return is_function_opener(code[i:])


def interior_preview_rows(
    cfg_dst: ProjectConfig,
    vas: list[int],
) -> tuple[list[dict[str, Any]], str]:
    """Per-VA interior-entry evidence against the destination inventory head.

    The head is the greatest inventory start at or below the VA; ``head_end``
    adds its inventory size (else the next inventory start, else the VA).
    ``external_callers`` counts ``call``/``jmp`` sites
    (:func:`rebrew.binary.analysis.scan_references`) outside
    ``[head_va, head_end)`` targeting the VA exactly; ``prologue`` says whether
    the VA's bytes open with a function prologue.

    Returns ``(rows, inputs_digest)``: SHA-256 over sorted
    ``va|head_va|head_offset|head_end|external_callers|prologue`` lines, like
    :func:`same_va_preview_rows`. Read-only, records no alias; a VA with no
    head below reports null head fields and zero external callers.
    """
    from bisect import bisect_right

    from rebrew.binary.analysis import scan_references
    from rebrew.catalog.loaders import load_function_structure
    from rebrew.formats.binary_loader import extract_bytes_at_va, load_binary

    rows: list[dict[str, Any]] = []
    digest_lines: list[str] = []
    inventory: list[tuple[int, int]] = sorted(
        {
            (int(e.va), int(e.size))
            for e in load_function_structure(inventory_path_for(cfg_dst.reversed_dir, cfg_dst))
        }
    )
    starts = [va for va, _size in inventory]
    sizes = dict(inventory)
    try:
        info = load_binary(cfg_dst.target_binary)
    except (OSError, ValueError) as exc:
        for va in sorted(set(vas)):
            rows.append(
                {
                    "va": f"0x{va:08x}",
                    "head_va": None,
                    "head_offset": None,
                    "head_end": None,
                    "external_callers": 0,
                    "prologue": False,
                    "message": f"destination binary unreadable: {exc}",
                }
            )
        return rows, hashlib.sha256(b"").hexdigest()
    # One scan indexed by target; scan_references(target_va=...) disassembles the whole section per call.
    callers_by_target: dict[int, list[int]] = {}
    wanted = set(vas)
    if wanted:
        for ref in scan_references(info):
            if ref.to_va in wanted and ref.kind in ("call", "jmp"):
                callers_by_target.setdefault(ref.to_va, []).append(ref.from_va)
    for va in sorted(set(vas)):
        head_index = bisect_right(starts, va) - 1
        head_va = starts[head_index] if head_index >= 0 else None
        if head_va is None:
            rows.append(
                {
                    "va": f"0x{va:08x}",
                    "head_va": None,
                    "head_offset": None,
                    "head_end": None,
                    "external_callers": 0,
                    "prologue": _looks_like_prologue(
                        extract_bytes_at_va(info, va, 16, trim_padding=False)
                    ),
                    "message": "no inventory function start at or below this VA",
                }
            )
            continue
        head_size = sizes.get(head_va, 0)
        if head_size > 0:
            head_end = head_va + head_size
        else:
            head_end = starts[head_index + 1] if head_index + 1 < len(starts) else va
        head_offset = va - head_va
        external_callers = sum(
            1 for from_va in callers_by_target.get(va, ()) if not (head_va <= from_va < head_end)
        )
        prologue = _looks_like_prologue(extract_bytes_at_va(info, va, 16, trim_padding=False))
        row: dict[str, Any] = {
            "va": f"0x{va:08x}",
            "head_va": f"0x{head_va:08x}",
            "head_offset": head_offset,
            "head_end": f"0x{head_end:08x}",
            "external_callers": external_callers,
            "prologue": prologue,
        }
        rows.append(row)
        digest_lines.append(
            f"{row['va']}|{row['head_va']}|{row['head_offset']}|{row['head_end']}"
            f"|{row['external_callers']}|{row['prologue']}"
        )
    inputs_digest = hashlib.sha256("\n".join(digest_lines).encode(encoding="utf-8")).hexdigest()
    return rows, inputs_digest
