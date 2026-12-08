"""Whole-binary structural similarity between two binaries.

The binary-level analog of the per-function diff metrics: instead of scoring
ONE function against the target (``rebrew similarity function``,
``rebrew diagnose near``, ``rebrew diff``),
this aggregates the per-function structural signatures across EVERY function
of two binaries — the current project target vs another binary (a different
game version, or a DLL+EXE pair sharing code).

For each function in binary A, the best-matching function in binary B is
found by the same structural signature ``rebrew similarity function`` and
``rebrew source import-related`` use (mnemonic-histogram cosine + call/branch
agreement, 0-100), then the
per-function scores are aggregated:

- ``overall`` is the byte-weighted mean of A's best-match scores.
- ``mean`` / ``median`` — unweighted per-function stats
- threshold buckets (>=95 near-identical, 85-95, 60-85, <60) with byte shares
- the lowest-scoring functions and their best counterparts

Matching is one-to-many best-per-A-function (a duplicated function in A may
both match the same B function) — a similarity metric, not an alignment.
Pairwise scoring is vectorised (numpy), so two ~2000-function binaries
compare in seconds.

Usage:

    rebrew similarity binary ../v2/server.dll --other-list ../v2/src/SERVER/function_structure.json
    rebrew similarity binary --other-target CLIENT --json
"""

from __future__ import annotations

import logging
import math
from typing import TYPE_CHECKING, Any
lazy from pathlib import Path

import typer

lazy from rebrew.utils import TerminalTable, try_parse_int, untrusted_ident

if TYPE_CHECKING:
    import numpy as np

from rebrew.cli import (
    TargetOption,
    console,
    error_exit,
    json_print,
    option_default,
    require_config,
    require_non_negative,
)
lazy from rebrew.binary.analysis import DEFAULT_CS_ARCH, DEFAULT_CS_MODE
lazy from rebrew.compare.similar import clean_count, disasm_signature
lazy from rebrew.config import inventory_path_for

log = logging.getLogger(__name__)

#: Decimal places :func:`score_matrix` rounds to.  Deep enough to erase the
#: float noise of the weighted sum, far above the 1 decimal shown in reports.
_SCORE_NOISE_DECIMALS = 6

#: :func:`_count_agreement` gathers from a table of distinct count pairs only
#: when the matrix has at least this many cells and each table cell serves at
#: least ``_COUNT_TABLE_MIN_REUSE`` matrix cells (measured: with mostly distinct
#: counts the table plus the gather is slower than the direct ratio).
_COUNT_TABLE_MIN_CELLS = 10_000
_COUNT_TABLE_MIN_REUSE = 8

# Bound pairwise scratch to 1 MiB per float64 array, or one row for very wide inputs.
_SCORE_BLOCK_CELLS = 128 * 1024


def _pair_ratio(a: np.ndarray, b: np.ndarray) -> np.ndarray:
    """Element-wise min/max ratio matching :func:`rebrew.compare.similar._ratio`.

    ``a`` is ``(N, 1)``, ``b`` is ``(1, M)``.  Equal values (including both
    zero) → 1.0; one side zero → 0.0; otherwise min/max.  Negative counts
    are clamped to zero, matching :func:`rebrew.compare.similar._ratio`: unclamped,
    -5/10 is -0.5 and -2/-10 is 5.0, pushing the 0-100 score out of range.
    """
    import numpy as np  # Defer to save ~60 ms on non-similarity startup.

    # A non-finite side (NaN/inf from a corrupt signature) reads as zero,
    # matching _ratio: unclamped, nan == 0 is False and nan/1 is NaN (poisoning
    # the score -- and, via the masked divide below, its JSON output).
    a = np.where(np.isfinite(a), np.maximum(a, 0), 0.0)
    b = np.where(np.isfinite(b), np.maximum(b, 0), 0.0)
    denom = np.maximum(a, b)
    out = np.divide(np.minimum(a, b), denom, out=np.zeros_like(denom), where=denom > 0)
    return np.where(a == b, 1.0, out)


def _prepare_score_inputs(
    sigs_a: list[dict[str, Any]],
    sigs_b: list[dict[str, Any]],
) -> tuple[
    np.ndarray,
    np.ndarray,
    np.ndarray,
    np.ndarray,
    list[tuple[np.ndarray, np.ndarray, np.ndarray | None, np.ndarray | None]],
]:
    """Encode signature lists into scaled histogram matrices, norms, and count specs."""
    import numpy as np  # Defer to save ~60 ms on non-similarity startup.

    vocab = sorted(
        {m for s in sigs_a for m in s["histogram"]} | {m for s in sigs_b for m in s["histogram"]}
    )
    vmap = {m: i for i, m in enumerate(vocab)}

    dim = len(vocab)
    max_safe_int = 1 << 1000  # well below float64 overflow (~1.8e308)

    def _hist_rows(sigs: list[dict[str, Any]]) -> np.ndarray:
        rows = np.zeros((len(sigs), dim), dtype=float)
        for i, s in enumerate(sigs):
            for m, c in s["histogram"].items():
                if type(c) is int:
                    if 0 < c < max_safe_int:
                        rows[i, vmap[m]] = c
                    elif c > 0:
                        rows[i, vmap[m]] = clean_count(c)
                else:
                    cleaned = clean_count(c)
                    if cleaned > 0.0:
                        rows[i, vmap[m]] = cleaned
        return rows

    ha, hb = _hist_rows(sigs_a), _hist_rows(sigs_b)
    # Scale each row by its max before the norm/matmul: a 1e308 count made
    # both overflow to inf and the cosine read as inf/inf = NaN (identical
    # histograms scoring NaN). Scaling cancels in the cosine.
    for hist in (ha, hb):
        if hist.size:
            scale = hist.max(axis=1, keepdims=True)
            np.divide(hist, scale, out=hist, where=scale > 0)
    na = np.linalg.norm(ha, axis=1)
    nb = np.linalg.norm(hb, axis=1)
    counts = [
        (
            np.array(
                [
                    float(v)
                    if type(v := s[key]) is int and 0 < v < max_safe_int
                    else clean_count(v)
                    for s in sigs_a
                ],
                dtype=float,
            ),
            np.array(
                [
                    float(v)
                    if type(v := s[key]) is int and 0 < v < max_safe_int
                    else clean_count(v)
                    for s in sigs_b
                ],
                dtype=float,
            ),
        )
        for key in ("calls", "branches")
    ]
    # Precompute unique right-hand count values once across all row blocks.
    count_specs: list[tuple[np.ndarray, np.ndarray, np.ndarray | None, np.ndarray | None]] = []
    for left, right in counts:
        if left.size * right.size >= _COUNT_TABLE_MIN_CELLS:
            ub_val, ib_val = np.unique(right, return_inverse=True)
            count_specs.append((left, right, ub_val, ib_val))
        else:
            count_specs.append((left, right, None, None))
    return ha, hb, na, nb, count_specs


def _score_block(
    block: np.ndarray,
    na_rows: np.ndarray,
    nb: np.ndarray,
    rows: slice,
    count_specs: list[tuple[np.ndarray, np.ndarray, np.ndarray | None, np.ndarray | None]],
) -> None:
    """Finish one row-block of raw dot products into rounded 0-100 scores in place."""
    import numpy as np

    norms = np.multiply.outer(na_rows, nb)
    np.divide(block, norms, out=block, where=norms > 0)
    np.clip(block, 0.0, 1.0, out=block)
    # Preserve operation order and rounding at the report's threshold edges.
    block *= 0.6
    block *= 100.0
    use_fast = _count_agreement is _DEFAULT_COUNT_AGREEMENT
    for left, right, ub_opt, ib_opt in count_specs:
        if use_fast and ub_opt is not None and ib_opt is not None:
            block += _count_agreement_precomputed(left[rows], right, ub_opt, ib_opt)
        else:
            block += _count_agreement(left[rows], right)
    # Floored, not rounded to nearest (mirrors compare.similar._floor_score):
    # rounding a just-below-95 score up to 95.0 crosses the ``--min-score``
    # gate it did not meet. The inner round absorbs float noise (a true
    # 57.3 scales to 57299999.999...) without crossing a real sixth decimal.
    block *= 10**_SCORE_NOISE_DECIMALS
    np.round(block, 6, out=block)
    np.floor(block, out=block)
    block /= 10**_SCORE_NOISE_DECIMALS


def score_matrix(sigs_a: list[dict[str, Any]], sigs_b: list[dict[str, Any]]) -> np.ndarray:
    """The full N×M similarity score matrix (0-100) between two signature lists.

    Each signature is ``{"histogram": {mnemonic: count}, "calls": int,
    "branches": int}``.  Scores mirror the size-less branch of
    :func:`rebrew.compare.similar.similarity_score` (60% histogram cosine + 20% call
    agreement + 20% branch agreement; that function adds a 20% size term when
    both sizes are known, which this matrix cannot — it takes no sizes).  The
    arithmetic is the same; only the layout differs: computed vectorised with
    one shared mnemonic vocabulary, normalised histogram rows, and a single
    matrix product for all cosine pairs.
    """
    import numpy as np  # Defer to save ~60 ms on non-similarity startup.

    if not sigs_a or not sigs_b:
        return np.zeros((len(sigs_a), len(sigs_b)), dtype=float)

    ha, hb, na, nb, count_specs = _prepare_score_inputs(sigs_a, sigs_b)
    # In place from here: each N×M temporary is megabytes at ~2000 functions.
    # Rows with a zero norm have an all-zero product row, so skipping their
    # division leaves the 0.0 cosine the masked divide used to write.
    cos: np.ndarray = ha @ hb.T
    rows_per_block = max(1, _SCORE_BLOCK_CELLS // len(sigs_b))
    for start in range(0, len(sigs_a), rows_per_block):
        rows = slice(start, start + rows_per_block)
        _score_block(cos[rows], na[rows], nb, rows, count_specs)
    return cos


def _best_matches(
    sigs_a: list[dict[str, Any]],
    sigs_b: list[dict[str, Any]],
) -> tuple[np.ndarray, np.ndarray]:
    """Stream row blocks to find each A function's best B match in O(N + M + block) RAM."""
    import numpy as np

    n_a, n_b = len(sigs_a), len(sigs_b)
    if n_b == 0:
        # No candidate to match: every A row reads as unmatched (index
        # -1, score 0.0, like score_matrix's empty-B zeros) instead of
        # dividing by n_b below. aggregate_similarity guards this
        # earlier, but _best_matches is called directly in tests.
        return np.full(n_a, -1, dtype=np.intp), np.zeros(n_a, dtype=float)
    ha, hb, na, nb, count_specs = _prepare_score_inputs(sigs_a, sigs_b)
    hb_t = hb.T
    best_idx = np.empty(n_a, dtype=np.intp)
    best_scores = np.empty(n_a, dtype=float)
    rows_per_block = max(1, _SCORE_BLOCK_CELLS // n_b)
    for start in range(0, n_a, rows_per_block):
        stop = min(n_a, start + rows_per_block)
        rows = slice(start, stop)
        block: np.ndarray = ha[rows] @ hb_t
        _score_block(block, na[rows], nb, rows, count_specs)
        # A corrupt signature can still leave a non-finite cell (cosine overflow
        # on a 1e308 count); argmax would pick it as the best match and poison
        # overall/mean. Read non-finite cells as 0.0 like the scalar lanes.
        np.nan_to_num(block, copy=False, nan=0.0, posinf=0.0, neginf=0.0)
        idx = np.argmax(block, axis=1)
        best_idx[rows] = idx
        best_scores[rows] = block[np.arange(stop - start), idx]
    return best_idx, best_scores


def _count_agreement_precomputed(
    a: np.ndarray, b: np.ndarray, ub: np.ndarray, ib: np.ndarray
) -> np.ndarray:
    """Variant of :func:`_count_agreement` reusing precomputed unique values for *b*."""
    import numpy as np

    if a.size * b.size >= _COUNT_TABLE_MIN_CELLS:
        ua, ia = np.unique(a, return_inverse=True)
        if ua.size * ub.size * _COUNT_TABLE_MIN_REUSE <= a.size * b.size:
            table: np.ndarray = 0.2 * _pair_ratio(ua[:, None], ub[None, :]) * 100.0
            gathered: np.ndarray = table[ia[:, None], ib[None, :]]
            return gathered
    return 0.2 * _pair_ratio(a[:, None], b[None, :]) * 100.0


def _count_agreement(a: np.ndarray, b: np.ndarray) -> np.ndarray:
    """The N×M ``0.2 * ratio * 100`` term of two count vectors.

    Counts repeat heavily (a handful of distinct call and branch counts per
    binary), so for a large matrix with few distinct pairs the ratio is
    computed once per pair and gathered.  Small matrices and mostly-distinct
    counts take the direct form, where the lookup would cost more than it saves.
    """
    import numpy as np  # Defer to save ~60 ms on non-similarity startup.

    if a.size * b.size >= _COUNT_TABLE_MIN_CELLS:
        ua, ia = np.unique(a, return_inverse=True)
        ub, ib = np.unique(b, return_inverse=True)
        if ua.size * ub.size * _COUNT_TABLE_MIN_REUSE <= a.size * b.size:
            table: np.ndarray = 0.2 * _pair_ratio(ua[:, None], ub[None, :]) * 100.0
            gathered: np.ndarray = table[ia[:, None], ib[None, :]]
            return gathered
    return 0.2 * _pair_ratio(a[:, None], b[None, :]) * 100.0


_DEFAULT_COUNT_AGREEMENT = _count_agreement


def aggregate_similarity(
    funcs_a: list[dict[str, Any]],
    funcs_b: list[dict[str, Any]],
    *,
    low_count: int = 10,
) -> dict[str, Any]:
    """Aggregate per-function best matches into the binary-level report.

    *funcs_a* / *funcs_b* are lists of ``{"va", "size", "name", "signature"}``
    records (signature may be ``None`` for undecodable functions, which are
    skipped).  Returns the aggregate dict (``overall`` byte-weighted 0-100,
    ``mean``/``median``, threshold buckets with byte shares, and the
    *low_count* lowest-scoring A functions with their B match).
    """
    import numpy as np  # Defer to save ~60 ms on non-similarity startup.

    from rebrew.utils import floor_pct

    def _positive_size(record: dict[str, Any]) -> int:
        # int() truncates a float size and raises on a non-numeric one; a
        # bool is not a byte count. Mirror clean_count's reading.
        size = record.get("size")
        return int(size) if isinstance(size, int) and not isinstance(size, bool) else 0

    sig_a: list[dict[str, Any]] = []
    meta_a: list[tuple[int, int, str]] = []  # (va, size, name)
    for f in funcs_a:
        if f.get("signature") is not None and _positive_size(f) > 0:
            sig_a.append(f["signature"])
            meta_a.append((f["va"], _positive_size(f), f["name"]))
    sig_b = [
        f["signature"] for f in funcs_b if f.get("signature") is not None and _positive_size(f) > 0
    ]
    meta_b: list[tuple[int, int, str]] = [
        (f["va"], _positive_size(f), f["name"])
        for f in funcs_b
        if f.get("signature") is not None and _positive_size(f) > 0
    ]

    n_a, n_b = len(sig_a), len(sig_b)
    if n_a == 0 or n_b == 0:
        return {
            "functions_a": n_a,
            "functions_b": n_b,
            "overall": 0.0,
            "mean": 0.0,
            "median": 0.0,
            "buckets": [],
            "low": [],
        }

    best_idx, best_scores = _best_matches(sig_a, sig_b)

    # Byte weights in exact integer/Fraction arithmetic, never scaled
    # floats: ``s / max_size`` underflows a 1-byte function beside a
    # 10**18-byte one to 0.0, so its bucket read 100.0% and ``overall``
    # read 100.0 while a byte still diverged. ``floor_pct`` on the exact
    # int byte counts keeps an imperfect share below 100 at any magnitude.
    sizes_a = [s for _, s, _ in meta_a]
    total_bytes_a = sum(sizes_a)
    # Weighted mean via Fraction(str(score)): scores are floored tenths,
    # so the exact weighted sum stays rational without float drift.
    from fractions import Fraction

    # Keep the Fraction: float(weighted/total) rounds a share one byte
    # short of whole up to 100.0 past 2**53, and the floor below then
    # credits the missing byte back.
    weighted_frac: Fraction | None = None
    if total_bytes_a > 0:
        weighted_frac = Fraction(0)
        for score, size in zip(best_scores, sizes_a, strict=True):
            if math.isfinite(float(score)):
                weighted_frac += Fraction(str(float(score))) * size
    # Exact mean/median from the scores' decimal spellings: the scores are
    # floored to 6dp, so ``str(float)`` round-trips them. A float64 mean of
    # three 57.3 scores is 57.29999999999999, which the 1dp floor below read
    # as 57.2; Fraction(str(score)) keeps the exact mean, floored in
    # integers like ``overall``. Non-finite scores are unmeasured (0.0),
    # matching the weighted lane above.

    def _floored_tenth(exact_mean: Any) -> float:
        return min(float((exact_mean * 10) // 1 / 10), 100.0) if exact_mean > 0 else 0.0

    finite_scores = [float(s) for s in best_scores if math.isfinite(float(s))]
    if finite_scores:
        exact_scores = sorted(Fraction(str(s)) for s in finite_scores)
        n_scores = len(exact_scores)
        mid = n_scores // 2
        median_exact = (
            exact_scores[mid] if n_scores % 2 else (exact_scores[mid - 1] + exact_scores[mid]) / 2
        )
        mean_exact = sum(exact_scores, Fraction(0)) / n_scores
    else:
        mean_exact = median_exact = Fraction(0)

    bucket_defs = (
        (95.0, float("inf"), ">= 95 (near-identical)"),
        (85.0, 95.0, "85 - 95 (structurally close)"),
        (60.0, 85.0, "60 - 85 (related)"),
        (0.0, 60.0, "< 60 (diverged)"),
    )

    buckets: list[dict[str, Any]] = []
    for lo, hi, label in bucket_defs:
        mask = (best_scores >= lo) & (best_scores < hi)
        bucket_bytes = sum(s for i, (_, s, _) in enumerate(meta_a) if mask[i])
        # Exact int share floored by floor_pct's integer lane: a scaled-float
        # weight sum underflows a tiny diverged bucket to 0.0 and reads the
        # rest as 100.0% (99995/100000 beside 5 diverged bytes, and worse at
        # 10**18 scale).
        buckets.append(
            {
                "label": label,
                "count": int(mask.sum()),
                "bytes": bucket_bytes,
                "percent": floor_pct(bucket_bytes, total_bytes_a, 1) if total_bytes_a > 0 else 0.0,
            }
        )

    low: list[dict[str, Any]] = []
    # Stable: equal scores keep inventory order, as a scalar
    # ``sorted(range(n), key=scores.__getitem__)`` oracle does. The
    # default introsort is unstable, so tied rows surfaced in an
    # n-dependent order (a327 before a2 at n=500) that no scalar
    # reference produces and that shifts across numpy builds.
    order = np.argsort(best_scores, kind="stable")
    for i in order[:low_count]:
        j = int(best_idx[i])
        va, size, name = meta_a[i]
        bva, bsize, bname = meta_b[j]
        low.append(
            {
                "va": f"0x{va:08x}",
                "size": size,
                "name": name,
                # Floored like overall/mean/median below: rounding a 94.98
                # to 95.0 puts it across the ">= 95" bucket edge it is not
                # in (85-95 bucket, near-identical).
                "score": floor_pct(float(best_scores[i]), 100.0, 1)
                if math.isfinite(float(best_scores[i]))
                else 0.0,
                "matches": {"va": f"0x{bva:08x}", "size": bsize, "name": bname},
            }
        )

    # Floor the exact Fraction in integers: float(overall) already rounded
    # a one-byte-short share to 100.0 at huge sizes (see weighted above).
    if weighted_frac is not None and total_bytes_a > 0 and weighted_frac > 0:
        overall_floored = min(float((weighted_frac * 10 // total_bytes_a) / 10), 100.0)
    else:
        overall_floored = 0.0

    return {
        "functions_a": n_a,
        "functions_b": n_b,
        # Floored, not rounded: round(99.96, 1) reads 100.0 while a
        # function still diverged (and the bucket above shows it).
        "overall": overall_floored,
        "mean": _floored_tenth(mean_exact),
        "median": _floored_tenth(median_exact),
        "buckets": buckets,
        "low": low,
    }


def _load_side(
    binary: Path,
    func_list: Path | None,
    cs_arch: str | int,
    cs_mode: str | int,
) -> list[dict[str, Any]]:
    """Load ``{va, size, name, signature}`` records for one binary."""
    from rebrew.catalog import load_function_structure
    from rebrew.formats.binary_loader import extract_bytes_at_va, load_binary

    funcs: list[dict[str, Any]] = (
        [
            {"va": e.va, "size": e.size, "name": e.name or e.tool_name}
            for e in load_function_structure(func_list)
        ]
        if func_list and func_list.exists()
        else []
    )
    out: list[dict[str, Any]] = []
    skipped: list[int] = []
    image = None
    for f in funcs:
        va = f.get("va")
        # try_parse_int: bare int() truncates a corrupt float size (12.9 -> 12).
        size = try_parse_int(f.get("size", 0) or 0) or 0
        # VA 0 is a real address on 16-bit targets; only a missing or negative
        # VA means the row is unusable.
        if not isinstance(va, int) or va < 0 or size <= 0:
            continue
        try:
            if image is None:
                image = load_binary(binary)
            code = extract_bytes_at_va(image, va, size, trim_padding=False)
        except Exception as exc:  # continue the report on function failure
            skipped.append(va)
            log.debug("skipped function at %#x: %s", va, exc)
            continue
        if not code:
            continue
        sig = disasm_signature(code, va, cs_arch, cs_mode)
        out.append({"va": va, "size": size, "name": str(f.get("name", "")), "signature": sig})
    if skipped:
        # A truncated scan reads as a complete one, and every skipped function
        # is a candidate the report silently dropped.
        log.warning(
            "%d of %d functions could not be read from %s and are absent from the report: %s",
            len(skipped),
            len(funcs),
            binary,
            ", ".join(f"{va:#x}" for va in skipped[:10]) + (" ..." if len(skipped) > 10 else ""),
        )
    return out


def run_binary_similarity(
    other_binary: Path,
    *,
    other_list: Path | None,
    json_output: bool,
    low_count: int,
    target: str | None,
    other_capstone: tuple[Any, Any] | None = None,
) -> None:
    """Compute the binary-level similarity between the target and *other_binary*.

    *other_capstone* is the other target's ``(capstone_arch, capstone_mode)``
    when it is a configured target; a different pair is refused.
    """
    cfg = require_config(target=target, json_mode=json_output)
    if not other_binary.exists():
        error_exit(f"other binary not found: {other_binary}", json_mode=json_output)
    if other_list is not None and not other_list.exists():
        error_exit(f"other function list not found: {other_list}", json_mode=json_output)
    if other_list is None:
        error_exit(
            "a function inventory for the other binary is required — pass --other-list "
            "(function_structure.json: [{va, size, name}]) or use --other-target to pick a "
            "configured target",
            json_mode=json_output,
        )

    cs_arch = getattr(cfg, "capstone_arch", DEFAULT_CS_ARCH)
    cs_mode = getattr(cfg, "capstone_mode", DEFAULT_CS_MODE)
    if other_capstone is not None and other_capstone != (cs_arch, cs_mode):
        error_exit(
            "the other target disassembles with another architecture or mode; "
            "binary similarity compares one architecture",
            json_mode=json_output,
        )
    own_list = inventory_path_for(cfg.reversed_dir, cfg)
    if not own_list.exists():
        error_exit(f"target function inventory not found: {own_list}", json_mode=json_output)

    funcs_a = _load_side(cfg.target_binary, own_list, cs_arch, cs_mode)
    funcs_b = _load_side(other_binary, other_list, cs_arch, cs_mode)
    # An empty side would score 0.0%: a missing input reads as "fully diverged".
    for side, binary in ((funcs_a, cfg.target_binary), (funcs_b, other_binary)):
        if not side:
            error_exit(
                f"no function of {binary} could be read from its inventory", json_mode=json_output
            )

    result = aggregate_similarity(funcs_a, funcs_b, low_count=low_count)
    result["binary_a"] = str(cfg.target_binary)
    result["binary_b"] = str(other_binary)

    if json_output:
        json_print(result)
        return

    console.print(
        f"[bold]Binary similarity:[/bold] {untrusted_ident(Path(cfg.target_binary).name)} → {untrusted_ident(other_binary.name)}"
    )
    console.print(
        f"  functions: {result['functions_a']} vs {result['functions_b']} "
        f"(scored {result['functions_a']})"
    )
    console.print(
        f"  [bold]overall (byte-weighted): {result['overall']:.1f}%[/bold]  "
        f"mean {result['mean']:.1f} · median {result['median']:.1f}"
    )
    table = TerminalTable(show_header=True, header_style="bold", pad_edge=False)
    table.add_column("Bucket")
    table.add_column("Count", justify="right")
    table.add_column("Bytes", justify="right")
    table.add_column("% of A", justify="right")
    for b in result["buckets"]:
        table.add_row(
            b["label"],
            str(b["count"]),
            f"0x{b['bytes']:x}",
            f"{b['percent']:.1f}",
        )
    console.print(table)
    if result["low"]:
        console.print("[dim]Lowest-similarity functions (the version deltas):[/dim]")
        for item in result["low"]:
            m = item["matches"]
            console.print(
                f"  {item['score']:6.1f}  {item['va']} {untrusted_ident(item['name'] or '?')} "
                f"({item['size']}B) → {m['va']} {untrusted_ident(m['name'] or '?')}"
            )


app = typer.Typer(
    help="Whole-binary structural similarity between the target and another binary.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew similarity binary other.exe --other-list functions.json\n\n"
        "  rebrew similarity binary --other-target CLIENT --json\n\n"
        "  rebrew similarity binary other.dll --other-list other.json --limit 20\n\n"
        "[dim]Finds each function's best structural match by mnemonic histogram and call/branch counts. Reports byte-weighted similarity and the lowest-scoring matches. Requires the same architecture.[/dim]"
    ),
)


@app.callback(invoke_without_command=True)
def main(
    other_binary: Path | None = typer.Argument(
        None, help="Path to the other binary (omit with --other-target)"
    ),
    other_list: Path | None = typer.Option(
        None,
        "--other-list",
        help="Function inventory for the other binary (function_structure.json); excludes --other-target",
    ),
    other_target: str | None = typer.Option(
        None,
        "--other-target",
        help="Use a configured target instead of OTHER_BINARY and --other-list",
    ),
    low: int = typer.Option(
        10, "--limit", help="Maximum lowest-scoring functions to list (0 = no rows)"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Report binary-level structural similarity against another binary."""
    low = require_non_negative(option_default(low, 10), "--limit", json_mode=json_output)
    if other_target and other_binary:
        error_exit(
            "--other-target cannot be combined with a positional binary",
            json_mode=json_output,
        )
    if other_target and other_list:
        error_exit(
            "--other-target cannot be combined with --other-list",
            json_mode=json_output,
        )

    if other_target:
        from rebrew.config import load_config

        try:
            other_cfg = load_config(target=other_target)
        except Exception as exc:  # report the config error
            error_exit(f"cannot load target {other_target!r}: {exc}", json_mode=json_output)
        run_binary_similarity(
            other_cfg.target_binary,
            other_list=inventory_path_for(other_cfg.reversed_dir, other_cfg),
            json_output=json_output,
            low_count=low,
            target=target,
            other_capstone=(
                getattr(other_cfg, "capstone_arch", DEFAULT_CS_ARCH),
                getattr(other_cfg, "capstone_mode", DEFAULT_CS_MODE),
            ),
        )
        return

    if other_binary is None:
        error_exit(
            "a positional OTHER_BINARY (or --other-target) is required",
            json_mode=json_output,
        )
    run_binary_similarity(
        other_binary, other_list=other_list, json_output=json_output, low_count=low, target=target
    )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
