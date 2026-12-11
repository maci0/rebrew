"""cu_map.py – Compilation unit boundary inference.

MSVC6 linker places functions from the same .obj (translation unit)
contiguously in .text with only alignment padding between them.  This module
exploits that deterministic layout plus binary-level call analysis to infer
which functions were compiled together.

Algorithm
---------
**Pass 1 – Contiguity clustering**: sort functions by VA, walk consecutive
pairs, classify inter-function gaps (padding, jump table, small/large
non-padding) and split at large gaps.

**Pass 2 – Call-graph refinement**: disassemble each function, extract call
targets, and boost confidence for clusters containing functions that are only
called from within the same cluster (static-function signal).
"""

from dataclasses import dataclass
lazy from typing import Any

lazy from rebrew.binary.analysis import direct_call_target
lazy from rebrew.binary.sections import is_all_padding
lazy from rebrew.catalog import (
    RegistryEntry,
    build_function_registry,
    is_jump_table,
)
lazy from rebrew.config import ProjectConfig
lazy from rebrew.formats.binary_loader import capstone_config_for, extract_bytes_at_va, load_binary
lazy from rebrew.formats.binary_model import BinaryInfo
lazy from rebrew.utils import floor_places, try_parse_int


def _canonical_size(entry: Any) -> int:
    """Registry size without truncating casts.

    ``int(12.9)`` truncates, ``int(inf)`` raises, ``int(True)`` is 1:
    feed gap/overlap math only integral sizes, else 0 (unknown).
    """
    return try_parse_int(entry.get("canonical_size", 0)) or 0


def _score_hundredths(value: float) -> int:
    """Floor *value* to hundredths as an integer count of 0.01 units.

    ``round`` banker's-rounds (0.995 -> 1.0, 0.985 -> 0.98), and
    ``int(score * 100)`` loses a point on float dust (0.57 * 100 ==
    56.999...). Non-finite parts read as 0.0. Integer hundredths come
    from the decimal, not ``round(floored * 100)``, which raises
    OverflowError past ~1e306.
    """
    from decimal import Decimal
    from fractions import Fraction

    scaled = Fraction(Decimal(repr(floor_places(value, 2)))) * 100
    return scaled.numerator // scaled.denominator


def safe_confidence(value: float) -> float:
    """Finite confidence floored to 2dp in ``[0, 1]``, else ``0.0``.

    Production clusters always hold integer hundredths, but a hand-built
    cluster (test double, checkpoint) with NaN/inf would put non-JSON floats
    in ``cluster_to_dict`` and print verbatim in the table; a value like
    ``0.8499`` must not display as ``0.85`` beside counts it fails.
    """
    hundredths = _score_hundredths(value)
    if hundredths < 0:
        return 0.0
    return min(hundredths, 100) / 100


# ---------------------------------------------------------------------------
# Data types
# ---------------------------------------------------------------------------


@dataclass
class TUCluster:
    """A group of functions inferred to belong to the same translation unit.

    Attributes:
        cluster_id: Unique cluster identifier.
        functions: Sorted list of function VAs in this cluster.
        gap_classes: Classification of each inter-function gap
            (``'padding'``, ``'jump_table'``, ``'small_nonpadding'``,
            ``'large_nonpadding'``, ``'unknown'`` — bytes unavailable).
        confidence: Confidence score 0.0–1.0; higher means stronger TU evidence.
        evidence: Human-readable justifications for the clustering decision.

    """

    cluster_id: int
    functions: list[int]
    gap_classes: list[str]
    confidence: float
    evidence: list[str]


# ---------------------------------------------------------------------------
# Gap analysis (pure, testable)
# ---------------------------------------------------------------------------


def classify_gap(
    data: bytes,
    text_va: int,
    text_size: int,
    padding_bytes: tuple[int, ...] = (0xCC, 0x90),
    arch: str = "x86_32",
    endian: str = "",
) -> str:
    """Classify a gap between two consecutive functions.

    Returns one of: ``"padding"``, ``"jump_table"``, ``"small_nonpadding"``,
    ``"large_nonpadding"``.

    *arch* and *endian* are the image's, forwarded to
    :func:`rebrew.catalog.is_jump_table`. A 64-bit or big-endian pointer
    table is not a table when those stay at the x86-32 default.
    """
    if not data:
        return "padding"

    if is_all_padding(data, padding_bytes):
        return "padding"

    if is_jump_table(data, text_va, text_size, arch, endian):
        return "jump_table"

    if len(data) <= 64:
        return "small_nonpadding"
    return "large_nonpadding"


def _contiguity_score(gap_classes: list[str]) -> tuple[float, list[str]]:
    """Compute a confidence score from gap classifications.

    Returns ``(score, evidence)`` where score is in [0.40, 1.0].
    ``"unknown"`` gaps (bytes unavailable) carry no signal either way: no
    penalty, no confidence.
    """
    if not gap_classes:
        return 1.0, ["single function"]

    evidence: list[str] = []
    n_padding = 0
    n_jt = 0
    n_small = 0
    n_unknown = 0

    # Integer hundredths: repeated float ``-= 0.05`` drifts over thousands of gaps.
    hundredths = 100

    for gc in gap_classes:
        if gc == "padding":
            n_padding += 1
        elif gc == "jump_table":
            hundredths -= 5
            n_jt += 1
        elif gc == "small_nonpadding":
            hundredths -= 10
            n_small += 1
        elif gc == "unknown":
            n_unknown += 1

    if n_padding == len(gap_classes):
        evidence.append("all gaps are padding")
    else:
        parts = []
        if n_padding:
            parts.append(f"{n_padding} padding")
        if n_jt:
            parts.append(f"{n_jt} jump table")
        if n_small:
            parts.append(f"{n_small} small non-padding")
        if n_unknown:
            parts.append(f"{n_unknown} unknown")
        evidence.append("gaps: " + ", ".join(parts))

    return max(hundredths, 40) / 100, evidence


# ---------------------------------------------------------------------------
# Call scanning
# ---------------------------------------------------------------------------


def scan_call_targets(
    info: BinaryInfo,
    registry: dict[int, RegistryEntry],
    cfg: ProjectConfig | None,
) -> dict[int, set[int]]:
    """Disassemble each function and extract direct call targets.

    A project config supplies the capstone arch and mode.  Without one, the
    image's own arch, endianness, and container (NE/MZ is 16-bit) do.
    ``call``, ``bl``/``blx``, ``jal``, and ``bsr`` with an immediate address
    count; register-indirect calls do not.

    Returns ``{caller_va: {callee_vas}}`` for callees present in the registry.
    """
    import importlib.util

    if importlib.util.find_spec("capstone") is None:
        return {}

    if cfg is not None:
        arch = cfg.capstone_arch
        mode = cfg.capstone_mode
    else:
        arch, mode = capstone_config_for(info)
    from rebrew.binary.analysis import capstone_handle

    md = capstone_handle(arch, mode, detail=False)
    disasm_lite = getattr(md, "disasm_lite", None)

    registry_vas = set(registry.keys())
    call_map: dict[int, set[int]] = {}

    for va, entry in registry.items():
        size = _canonical_size(entry)
        if size <= 0:
            continue
        code = extract_bytes_at_va(info, va, size, trim_padding=False)
        if not code:
            continue

        targets: set[int] = set()
        if disasm_lite is not None:
            for _addr, _size, mnem, op_str in disasm_lite(code, va):
                target = direct_call_target(mnem, op_str)
                if target is not None and target in registry_vas and target != va:
                    targets.add(target)
        else:
            for insn in md.disasm(code, va):
                target = direct_call_target(insn.mnemonic, insn.op_str)
                if target is not None and target in registry_vas and target != va:
                    targets.add(target)
        if targets:
            call_map[va] = targets

    return call_map


def _invert_call_map(call_map: dict[int, set[int]]) -> dict[int, set[int]]:
    """Build inverse mapping: ``{callee_va: {caller_vas}}``."""
    caller_map: dict[int, set[int]] = {}
    for caller, callees in call_map.items():
        for callee in callees:
            caller_map.setdefault(callee, set()).add(caller)
    return caller_map


def _call_graph_boost(
    cluster_vas: set[int],
    caller_map: dict[int, set[int]],
) -> tuple[float, list[str]]:
    """Compute confidence boost from static-function signals.

    A function called **only** by functions within the same cluster is likely
    a static (file-scope) function — strong evidence of same-TU membership.

    Returns ``(boost, evidence)`` with boost capped at 0.10.

    Boost is counted in integer hundredths (5 per signal, cap 10), matching
    :func:`_contiguity_score`: ``static_signals * 0.05`` in float is exact for
    the values below the cap today, but a later cap change or a non-dyadic
    step would reintroduce the drift that hundredths were introduced to kill.
    """
    static_signals = 0
    for va in cluster_vas:
        callers = caller_map.get(va)
        if callers and callers.issubset(cluster_vas):
            static_signals += 1
            # Boost caps at two signals (10 hundredths); further hits cannot
            # raise confidence, so stop walking the cluster early.
            if static_signals >= 2:
                break

    # Integer hundredths: 0.05 per signal, capped at 0.10 (10 hundredths).
    boost_hundredths = min(static_signals * 5, 10)
    boost = boost_hundredths / 100
    evidence: list[str] = []
    if static_signals:
        evidence.append(
            f"{static_signals} static-function signal{'s' if static_signals != 1 else ''}"
        )
    return boost, evidence


def _gap_class(
    info: BinaryInfo,
    gap_start: int,
    gap_len: int,
    text_va: int,
    text_size: int,
    padding_bytes: tuple[int, ...],
    arch: str,
    endian: str,
) -> str:
    if gap_len == 0:
        return "padding"
    gap_data = extract_bytes_at_va(info, gap_start, gap_len, trim_padding=False)
    # ``b""``: file-backed bytes exhausted (VirtualSize > SizeOfRawData), so
    # unavailable, NOT padding (which would falsely join one TU).
    if not gap_data:
        return "unknown"
    return classify_gap(gap_data, text_va, text_size, padding_bytes, arch, endian)


def cluster_functions(
    registry: dict[int, RegistryEntry],
    info: BinaryInfo,
    cfg: ProjectConfig | None,
) -> list[TUCluster]:
    """Cluster functions into inferred translation units.

    Pass 1: contiguity clustering based on gap analysis.
    Pass 2: call-graph refinement (if capstone available).

    Overlapping registry ranges raise ``ValueError`` (merging would inflate
    same-TU confidence). Gaps with unavailable bytes are ``"unknown"`` (no
    boundary, no signal), not ``large_nonpadding``.

    Args:
        registry: Function VA → registry entry.
        info: Loaded target binary.
        cfg: Project config (``padding_bytes`` and ``arch``; Pass 2 also
            reads its capstone arch/mode).

    """
    padding_bytes = tuple(cfg.padding_bytes) if cfg else (0xCC, 0x90)
    text_va = info.text_va
    text_size = info.text_size

    text_end = text_va + text_size
    eligible: list[tuple[int, RegistryEntry]] = []

    for va, entry in sorted(registry.items()):
        if entry.get("is_thunk"):
            continue
        size = _canonical_size(entry)
        if size <= 0:
            continue
        if va < text_va or va >= text_end:
            continue
        eligible.append((va, entry))

    if not eligible:
        return []

    configured = getattr(cfg, "arch", "") if cfg is not None else ""
    arch = configured or getattr(info, "arch", "") or "x86_32"
    endian = getattr(info, "endian", "") or ""

    clusters_raw: list[list[tuple[int, RegistryEntry]]] = [[eligible[0]]]
    gap_classes_raw: list[list[str]] = [[]]

    for i in range(1, len(eligible)):
        prev_va, prev_entry = eligible[i - 1]
        curr_va, curr_entry = eligible[i]
        prev_size = _canonical_size(prev_entry)
        gap_start = prev_va + prev_size
        gap_len = curr_va - gap_start

        if gap_len < 0:
            # Overlap means a self-contradicting registry; fail rather than
            # inflate same-TU confidence.
            prev_end = prev_va + prev_size
            raise ValueError(
                f"overlapping functions 0x{prev_va:08x} (ends 0x{prev_end:08x}) "
                f"and 0x{curr_va:08x}: fix the registry before clustering"
            )
        gc = _gap_class(info, gap_start, gap_len, text_va, text_size, padding_bytes, arch, endian)

        if gc == "large_nonpadding":
            clusters_raw.append([(curr_va, curr_entry)])
            gap_classes_raw.append([])
        else:
            clusters_raw[-1].append((curr_va, curr_entry))
            gap_classes_raw[-1].append(gc)

    # Pass 2 only helps multi-function clusters: a singleton cannot show a
    # static-function signal (``callers.issubset`` needs peers). Disassembling
    # every function for an all-singleton layout is pure overhead.
    call_map: dict[int, set[int]] = {}
    if any(len(funcs) > 1 for funcs in clusters_raw):
        call_map = scan_call_targets(info, registry, cfg)
    caller_map = _invert_call_map(call_map) if call_map else {}

    result: list[TUCluster] = []
    for cid, (funcs, gaps) in enumerate(zip(clusters_raw, gap_classes_raw, strict=True)):
        vas = [va for va, _ in funcs]
        score, evidence = _contiguity_score(gaps)

        if call_map and len(vas) > 1:
            boost, call_evidence = _call_graph_boost(set(vas), caller_map)
            hundredths = _score_hundredths(score) + _score_hundredths(boost)
            score = min(hundredths, 100) / 100
            evidence.extend(call_evidence)

        result.append(
            TUCluster(
                cluster_id=cid,
                functions=vas,
                gap_classes=gaps,
                confidence=score,
                evidence=evidence,
            )
        )

    return result


# ---------------------------------------------------------------------------
# Serialization
# ---------------------------------------------------------------------------


def cluster_to_dict(
    cluster: TUCluster,
    registry: dict[int, RegistryEntry],
) -> dict[str, Any]:
    """Convert a TUCluster to a JSON-serializable dict."""
    func_dicts: list[dict[str, Any]] = []
    for idx, va in enumerate(cluster.functions):
        entry = registry.get(va, {})
        name = entry.get("list_name") or ""
        size = _canonical_size(entry)
        # gap_after: gap class for the gap after this function, None for last
        gap_after: str | None = None
        if idx < len(cluster.gap_classes):
            gap_after = cluster.gap_classes[idx]
        func_dicts.append(
            {
                "va": f"0x{va:08X}",
                "name": name,
                "size": size,
                "gap_after": gap_after,
            }
        )

    va_start = cluster.functions[0]
    va_end = cluster.functions[-1]
    last_entry = registry.get(va_end, {})
    last_size = _canonical_size(last_entry)
    va_end_actual = va_end + last_size

    return {
        "cluster_id": cluster.cluster_id,
        "va_start": f"0x{va_start:08X}",
        "va_end": f"0x{va_end_actual:08X}",
        "function_count": len(cluster.functions),
        "confidence": safe_confidence(cluster.confidence),
        "evidence": cluster.evidence,
        "functions": func_dicts,
    }


# ---------------------------------------------------------------------------
# Library entry point (presentation lives in rebrew.cu_map_cli)
# ---------------------------------------------------------------------------


def cluster_target(cfg: ProjectConfig) -> tuple[list[TUCluster], dict[int, RegistryEntry]]:
    """Cluster *cfg*'s target binary functions into inferred translation units.

    Uses gap analysis and call-graph signals to find functions likely compiled
    from one .c/.cpp file. Returns the clusters and their registry.
    """
    bin_path = cfg.target_binary
    info = load_binary(bin_path)

    from rebrew.catalog import cached_function_list

    funcs = cached_function_list(cfg)
    registry = build_function_registry(funcs, cfg, bin_path=bin_path)

    return cluster_functions(registry, info, cfg), registry
