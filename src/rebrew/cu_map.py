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
lazy import struct
lazy from decimal import Decimal
lazy from fractions import Fraction
lazy from typing import Any

lazy from rebrew.binary.analysis import DIRECT_CALL_MNEMONICS, direct_call_target
lazy from rebrew.binary.sections import is_all_padding
lazy from rebrew.cache_scope import PERSISTENT_CACHES
lazy from rebrew.catalog import (
    RegistryEntry,
    build_function_registry,
    is_jump_table,
)
lazy from rebrew.catalog.registry import JumpTableProbe
lazy from rebrew.config import ProjectConfig
lazy from rebrew.fact_cache import command_facts, image_key
lazy from rebrew.formats.binary_loader import (
    capstone_config_for,
    extract_bytes_at_va,
    load_binary,
    section_at_va,
)
lazy from rebrew.formats.binary_model import BinaryInfo
lazy from rebrew.utils import floor_places, try_parse_int


def _canonical_size(entry: Any) -> int:
    """Registry size without truncating casts.

    ``int(12.9)`` truncates, ``int(inf)`` raises, ``int(True)`` is 1:
    feed gap/overlap math only integral sizes, else 0 (unknown).
    """
    raw = entry.get("canonical_size", 0)
    if type(raw) is int:
        return raw
    return try_parse_int(raw) or 0


def _score_hundredths(value: float) -> int:
    """Floor *value* to hundredths as an integer count of 0.01 units.

    ``round`` banker's-rounds (0.995 -> 1.0, 0.985 -> 0.98), and
    ``int(score * 100)`` loses a point on float dust (0.57 * 100 ==
    56.999...). Non-finite parts read as 0.0. Integer hundredths come
    from the decimal, not ``round(floored * 100)``, which raises
    OverflowError past ~1e306.
    """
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
# Direct byte extraction helper (avoids per-VA section/lock overhead)
# ---------------------------------------------------------------------------


def _text_slice_reader(info: BinaryInfo) -> tuple[bytes, int, int, int, int, int] | None:
    """Resolve ``info.data`` and ``.text`` section bounds once for fast slicing.

    Returns ``None`` when ``extract_bytes_at_va`` has been monkeypatched or the
    image has no ``.text`` section covering ``info.text_va``.
    """
    from rebrew.formats import binary_loader as _bl

    if extract_bytes_at_va is not _bl.extract_bytes_at_va:
        return None
    sec = section_at_va(info, info.text_va)
    if sec is None:
        return None
    raw = info.data
    sec_va = sec.va
    sec_mapped = sec.size if sec.size > 0 else sec.raw_size
    sec_end = sec_va + sec_mapped
    return raw, len(raw), sec_va, sec_end, sec.file_offset, sec.raw_size


# ---------------------------------------------------------------------------
# Call scanning
# ---------------------------------------------------------------------------


def _x86_call_window(
    code: bytes,
    va: int,
    registry_vas: set[int],
    *,
    is_32_or_64: bool,
    addr_mask: int,
    unpack_i32: Any,
) -> bytes | None:
    """Narrow *code* to the prefix ending at the last reachable x86 direct ``call``.

    Every x86 immediate ``call`` decoded as mnemonic ``"call"`` carries opcode
    ``0xE8``.  On x86-32/64 we also check whether any ``0xE8`` displacement can
    reach a target in *registry_vas* (or carries a preceding ``0x66`` prefix for
    16-bit operand override), skipping Capstone completely for functions that
    cannot emit any in-registry edge.  Truncating at ``last_e8 + 15`` (max x86
    instruction length) preserves exact decoding of every instruction covering
    or preceding ``last_e8``.
    """
    code_len = len(code)
    pos = code.find(0xE8)
    if pos < 0:
        return None
    if not is_32_or_64:
        last_e8 = code.rfind(0xE8)
        end = last_e8 + 15
        return code if end >= code_len else code[:end]

    code_find = code.find
    last_hit = -1
    while pos >= 0:
        matched = False
        if pos + 5 <= code_len:
            rel32 = unpack_i32(code, pos + 1)[0]
            cand = (va + pos + 5 + rel32) & addr_mask
            if cand in registry_vas and cand != va:
                last_hit = pos
                matched = True
        if not matched and pos > 0:
            # Preserve operand-size override `66 E8 rel16` in 32-bit mode.
            pfx_start = pos - 14 if pos > 14 else 0
            if code_find(0x66, pfx_start, pos) >= 0:
                last_hit = pos
        pos = code_find(0xE8, pos + 1)

    if last_hit < 0:
        return None
    end = last_hit + 15
    return code if end >= code_len else code[:end]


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
    A command keeps the result per image and inventory.
    """
    if not PERSISTENT_CACHES.get():
        return _scan_call_targets(info, registry, cfg)
    extents = [(va, str(entry.get("canonical_size", 0))) for va, entry in registry.items()]
    disassembler = [cfg.capstone_arch, cfg.capstone_mode] if cfg is not None else None
    key = image_key(info, disassembler, extents)
    decoders = (direct_call_target, extract_bytes_at_va)
    modules = (function.__code__.co_filename for function in decoders)
    facts = command_facts("call-targets", __file__, *modules)
    stored = facts.get(
        key,
        lambda: [
            [va, sorted(targets)] for va, targets in _scan_call_targets(info, registry, cfg).items()
        ],
    )
    return {va: set(targets) for va, targets in stored}


def _scan_call_targets(
    info: BinaryInfo,
    registry: dict[int, RegistryEntry],
    cfg: ProjectConfig | None,
) -> dict[int, set[int]]:
    if cfg is not None:
        arch = cfg.capstone_arch
        mode = cfg.capstone_mode
    else:
        arch, mode = capstone_config_for(info)
    from rebrew.binary.analysis import capstone_handle

    try:
        md = capstone_handle(arch, mode, detail=False)
    except ImportError:
        return {}
    disasm_lite = getattr(md, "disasm_lite", None)

    is_x86 = False
    is_x86_32_64 = False
    addr_mask = 0xFFFFFFFF
    unpack_i32: Any = None
    if disasm_lite is not None:
        import capstone

        if isinstance(md, capstone.Cs) and arch == capstone.CS_ARCH_X86:
            is_x86 = True
            if (mode & (capstone.CS_MODE_32 | capstone.CS_MODE_64)) and not (
                mode & capstone.CS_MODE_16
            ):
                is_x86_32_64 = True
                unpack_i32 = struct.Struct("<i").unpack_from
                if mode & capstone.CS_MODE_64:
                    addr_mask = 0xFFFFFFFFFFFFFFFF

    registry_vas = set(registry.keys())
    call_map: dict[int, set[int]] = {}
    call_mnems = DIRECT_CALL_MNEMONICS
    fast_reader = _text_slice_reader(info)
    if fast_reader is not None:
        raw_data, raw_len, sec_va, sec_end, sec_file_off, sec_raw_size = fast_reader

    for va, entry in registry.items():
        raw_sz = entry.get("canonical_size", 0)
        size = raw_sz if type(raw_sz) is int else (try_parse_int(raw_sz) or 0)
        if size <= 0:
            continue
        if fast_reader is not None and sec_va <= va < sec_end:
            offset = va - sec_va
            avail = sec_raw_size - offset
            if avail <= 0:
                continue
            max_read = min(avail, size)
            file_pos = sec_file_off + offset
            if file_pos < 0 or file_pos + max_read > raw_len:
                continue
            code: bytes | None = raw_data[file_pos : file_pos + max_read]
        else:
            code = extract_bytes_at_va(info, va, size, trim_padding=False)
        if not code:
            continue

        if is_x86:
            code = _x86_call_window(
                code,
                va,
                registry_vas,
                is_32_or_64=is_x86_32_64,
                addr_mask=addr_mask,
                unpack_i32=unpack_i32,
            )
            if code is None:
                continue

        targets: set[int] = set()
        if disasm_lite is not None:
            for _addr, _size, mnem, op_str in disasm_lite(code, va):
                if mnem in call_mnems:
                    target = direct_call_target(mnem, op_str)
                    if target is not None and target in registry_vas and target != va:
                        targets.add(target)
        else:
            for insn in md.disasm(code, va):
                mnem = insn.mnemonic
                if mnem in call_mnems:
                    target = direct_call_target(mnem, insn.op_str)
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


_DEFAULT_CLASSIFY_GAP = classify_gap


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
    eligible: list[tuple[int, int]] = []

    for va, entry in sorted(registry.items()):
        if entry.get("is_thunk"):
            continue
        raw_sz = entry.get("canonical_size", 0)
        size = raw_sz if type(raw_sz) is int else (try_parse_int(raw_sz) or 0)
        if size <= 0:
            continue
        if va < text_va or va >= text_end:
            continue
        eligible.append((va, size))

    if not eligible:
        return []

    configured = getattr(cfg, "arch", "") if cfg is not None else ""
    arch = configured or getattr(info, "arch", "") or "x86_32"
    endian = getattr(info, "endian", "") or ""

    fast_reader = _text_slice_reader(info)
    use_fast_classify = classify_gap is _DEFAULT_CLASSIFY_GAP
    pad_strip = bytes(padding_bytes)
    jt_probe = JumpTableProbe(arch, endian) if use_fast_classify else None
    if fast_reader is not None:
        raw_data, raw_len, sec_va, sec_end, sec_file_off, sec_raw_size = fast_reader

    clusters_raw: list[list[int]] = [[eligible[0][0]]]
    gap_classes_raw: list[list[str]] = [[]]

    prev_va, prev_size = eligible[0]
    for i in range(1, len(eligible)):
        curr_va, curr_size = eligible[i]
        gap_start = prev_va + prev_size
        gap_len = curr_va - gap_start

        if gap_len < 0:
            # Overlap means a self-contradicting registry; fail rather than
            # inflate same-TU confidence.
            raise ValueError(
                f"overlapping functions 0x{prev_va:08x} (ends 0x{gap_start:08x}) "
                f"and 0x{curr_va:08x}: fix the registry before clustering"
            )
        if gap_len == 0:
            gc = "padding"
        elif fast_reader is not None and sec_va <= gap_start < sec_end:
            offset = gap_start - sec_va
            avail = sec_raw_size - offset
            if avail <= 0:
                gc = "unknown"
            else:
                max_read = min(avail, gap_len)
                file_pos = sec_file_off + offset
                if file_pos < 0 or file_pos + max_read > raw_len:
                    gc = "unknown"
                else:
                    gap_data = raw_data[file_pos : file_pos + max_read]
                    if jt_probe is not None:
                        if not gap_data.strip(pad_strip):
                            gc = "padding"
                        elif jt_probe(gap_data, text_va, text_size):
                            gc = "jump_table"
                        elif len(gap_data) <= 64:
                            gc = "small_nonpadding"
                        else:
                            gc = "large_nonpadding"
                    else:
                        gc = classify_gap(gap_data, text_va, text_size, padding_bytes, arch, endian)
        else:
            gc = _gap_class(
                info, gap_start, gap_len, text_va, text_size, padding_bytes, arch, endian
            )

        if gc == "large_nonpadding":
            clusters_raw.append([curr_va])
            gap_classes_raw.append([])
        else:
            clusters_raw[-1].append(curr_va)
            gap_classes_raw[-1].append(gc)

        prev_va = curr_va
        prev_size = curr_size

    # Pass 2 only helps multi-function clusters: a singleton cannot show a
    # static-function signal (``callers.issubset`` needs peers). Disassembling
    # every function for an all-singleton layout is pure overhead.
    call_map: dict[int, set[int]] = {}
    if any(len(vas) > 1 for vas in clusters_raw):
        call_map = scan_call_targets(info, registry, cfg)
    caller_map = _invert_call_map(call_map) if call_map else {}

    result: list[TUCluster] = []
    for cid, (vas, gaps) in enumerate(zip(clusters_raw, gap_classes_raw, strict=True)):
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
    registry_get = registry.get
    gap_classes = cluster.gap_classes
    n_gaps = len(gap_classes)
    func_dicts: list[dict[str, Any]] = []
    append_func = func_dicts.append
    for idx, va in enumerate(cluster.functions):
        entry = registry_get(va)
        if entry is not None:
            name = entry.get("list_name") or ""
            raw_sz = entry.get("canonical_size", 0)
            size = raw_sz if type(raw_sz) is int else (try_parse_int(raw_sz) or 0)
        else:
            name = ""
            size = 0
        append_func(
            {
                "va": f"0x{va:08X}",
                "name": name,
                "size": size,
                "gap_after": gap_classes[idx] if idx < n_gaps else None,
            }
        )

    va_start = cluster.functions[0]
    va_end = cluster.functions[-1]
    last_entry = registry_get(va_end)
    last_size = _canonical_size(last_entry) if last_entry is not None else 0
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
