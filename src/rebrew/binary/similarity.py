"""Whole-binary structural similarity between two binaries.

The binary-level analog of the per-function diff metrics: instead of scoring
ONE function against the target (``rebrew similarity function``,
``rebrew diagnose near``, ``rebrew diff``),
this aggregates the per-function structural signatures across every function
of two binaries — the current project target vs another binary (a different
game version, or a DLL+EXE pair sharing code). A function whose bytes cannot
be read or disassembled refuses the whole comparison: the CLI raises an
error naming the missed addresses instead of scoring a partial side as a
complete whole-binary comparison. (:func:`aggregate_similarity` itself still
excludes ``signature is None`` rows; only the CLI loader refuses them.)

For each function in binary A, the best-matching function in binary B is
found from the same structural signatures ``rebrew similarity function`` and
``rebrew source import-related`` build, scored with the size-less blend
(60% mnemonic-histogram cosine, 20% call agreement, 20% branch agreement;
0-100). Then the per-function scores are aggregated:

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
lazy import math
lazy from functools import partial
lazy from itertools import chain
lazy from pathlib import Path
lazy from typing import TYPE_CHECKING, Any

import typer

lazy from rebrew.utils import (
    TerminalTable,
    byte_size,
    floor_places,
    try_parse_int,
    untrusted_ident,
)

if TYPE_CHECKING:
    import numpy as np

lazy import numpy as np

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
lazy from rebrew.compare.similar import MAX_SAFE_INT, clean_count, disasm_signature
lazy from rebrew.config import inventory_path_for
lazy from rebrew.fact_cache import FactCache

log = logging.getLogger(__name__)

#: Decimal places :func:`score_matrix` floors to.  Deep enough for the
#: weighted sum, far above the 1 decimal shown in reports.
_SCORE_NOISE_DECIMALS = 6

#: A cosine this close to 1.0 is float noise from identical histograms
#: (same constant as ``compare.similar._COSINE_ONE_EPS`` / ``cfg_ged``).
_COSINE_ONE_EPS = 8 * 2.220446049250313e-16

#: :func:`_count_agreement` gathers from a distinct-pair table only when the
#: matrix has at least this many cells and each table cell serves at least
#: ``_COUNT_TABLE_MIN_REUSE`` cells; below either bound the direct ratio
#: computes each pair once instead of paying the lookup.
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

    # Non-finite (corrupt signature) reads as zero, like _ratio; NaN would
    # poison the score and its JSON output.
    a = np.where(np.isfinite(a), np.maximum(a, 0), 0.0)
    b = np.where(np.isfinite(b), np.maximum(b, 0), 0.0)
    denom = np.maximum(a, b)
    out = np.divide(np.minimum(a, b), denom, out=np.zeros_like(denom), where=denom > 0)
    return np.where(a == b, 1.0, out)


#: ``(left, right, unique_right, inverse_right, precomputed_table, inverse_left)``;
#: the middle four are ``None`` when no unique-count table is precomputed.
_CountSpec = tuple[
    "np.ndarray",
    "np.ndarray",
    "np.ndarray | None",
    "np.ndarray | None",
    "np.ndarray | None",
    "np.ndarray | None",
]


_INT_ONLY = frozenset((int,))
_INT_FLOAT_TYPES = frozenset((int, float))
_F32_EPS = 2.0**-24


def _prepare_score_inputs(
    sigs_a: list[dict[str, Any]],
    sigs_b: list[dict[str, Any]],
) -> tuple[np.ndarray, np.ndarray, list[_CountSpec]]:
    """Encode signature lists into unit-norm histogram matrices and count specs."""
    import numpy as np  # Defer to save ~60 ms on non-similarity startup.

    hists_a = [s["histogram"] for s in sigs_a]
    hists_b = [s["histogram"] for s in sigs_b]
    vocab_set: set[str] = set()
    vocab_update = vocab_set.update
    for h in hists_a:
        vocab_update(h)
    for h in hists_b:
        vocab_update(h)
    vocab = sorted(vocab_set)
    vmap = {m: i for i, m in enumerate(vocab)}

    dim = len(vocab)
    max_safe = MAX_SAFE_INT
    clean = clean_count
    int_type = int
    chain_from_iterable = chain.from_iterable
    dict_values = dict.values
    int_only = _INT_ONLY
    int_float_types = _INT_FLOAT_TYPES

    def _dense_normalize(rows: np.ndarray, scale_factor: float) -> np.ndarray:
        if rows.size:
            scale = rows.max(axis=1, keepdims=True)
            np.divide(rows, scale, out=rows, where=scale > 0)
            norms = np.sqrt(np.einsum("ij,ij->i", rows, rows))[:, None]
            np.divide(rows, norms, out=rows, where=norms > 0)
            if scale_factor > 1.0:
                rows *= scale_factor
        return rows

    def _hist_rows_norm(hists: list[dict[str, Any]], scale_factor: float) -> np.ndarray:
        n_sigs = len(hists)
        rows = np.zeros((n_sigs, dim), dtype=float)
        if not n_sigs or not dim:
            return rows
        sizes = np.fromiter(map(len, hists), dtype=np.intp, count=n_sigs)
        nnz = int(sizes.sum())
        if not nnz:
            return rows
        vmap_get = vmap.__getitem__
        try:
            vals = list(chain_from_iterable(map(dict_values, hists)))
            val_types = set(map(type, vals))
            if val_types <= int_float_types:
                v_arr = np.fromiter(vals, dtype=np.float64, count=nnz)
                if val_types == int_only:
                    if np.any(v_arr < 0.0):
                        np.maximum(v_arr, 0.0, out=v_arr)
                else:
                    bad = ~(np.isfinite(v_arr) & (v_arr > 0.0))
                    if np.any(bad):
                        v_arr[bad] = 0.0
                c_arr = np.fromiter(
                    map(vmap_get, chain_from_iterable(hists)),
                    dtype=np.intp,
                    count=nnz,
                )
                r_arr = np.repeat(np.arange(0, n_sigs * dim, dim, dtype=np.intp), sizes)
                c_arr += r_arr
                # Normalize on the sparse nonzeros when no row is empty and
                # squared values cannot overflow float64 (< 1e150), avoiding
                # 4 dense passes over (n_sigs * dim) floats.
                if np.all(sizes > 0) and float(v_arr.max()) < 1e150:
                    starts = np.empty(n_sigs, dtype=np.intp)
                    starts[0] = 0
                    np.cumsum(sizes[:-1], out=starts[1:])
                    norms = np.sqrt(np.add.reduceat(v_arr * v_arr, starts))
                    inv = np.zeros_like(norms)
                    np.divide(scale_factor, norms, out=inv, where=norms > 0.0)
                    v_arr *= np.repeat(inv, sizes)
                    rows.ravel()[c_arr] = v_arr
                    return rows
                rows.ravel()[c_arr] = v_arr
                return _dense_normalize(rows, scale_factor)
        except OverflowError, TypeError, ValueError:
            pass
        # Fallback for bools, huge ints (> float max), or non-int/float counts.
        mv = memoryview(rows.ravel())
        base = 0
        for h in hists:
            for m, c in h.items():
                if type(c) is int_type:
                    if 0 < c < max_safe:
                        mv[base + vmap_get(m)] = c
                    elif c > 0:
                        mv[base + vmap_get(m)] = clean(c)
                else:
                    cleaned = clean(c)
                    if cleaned > 0.0:
                        mv[base + vmap_get(m)] = cleaned
            base += dim
        return _dense_normalize(rows, scale_factor)

    ha, hb = _hist_rows_norm(hists_a, 60.0), _hist_rows_norm(hists_b, 1.0)

    def _count_vec(sigs: list[dict[str, Any]], key: str) -> np.ndarray:
        return np.array(
            [
                float(v) if type(v := s[key]) is int_type and 0 <= v < max_safe else clean(v)
                for s in sigs
            ],
            dtype=float,
        )

    counts = [(_count_vec(sigs_a, key), _count_vec(sigs_b, key)) for key in ("calls", "branches")]
    # Precompute unique count tables once across all row blocks.
    count_specs: list[_CountSpec] = []
    for left, right in counts:
        if left.size * right.size >= _COUNT_TABLE_MIN_CELLS:
            ub, ib = np.unique(right, return_inverse=True)
            ua, ia = np.unique(left, return_inverse=True)
            if (
                ua.size * ub.size * _COUNT_TABLE_MIN_REUSE <= left.size * right.size
                and ua.size * right.size <= 512 * 1024
            ):
                # Pre-gather columns once when the (unique_a x n_b) table stays compact (<= 4 MiB).
                table: np.ndarray = 0.2 * _pair_ratio(ua[:, None], ub[None, :]) * 100.0
                count_specs.append((left, right, ub, ib, table[:, ib], ia))
            else:
                count_specs.append((left, right, ub, ib, None, None))
        else:
            count_specs.append((left, right, None, None, None, None))
    return ha, hb, count_specs


def _score_block(
    block: np.ndarray,
    _na_rows: np.ndarray | None,
    _nb: np.ndarray | None,
    rows: slice,
    count_specs: list[_CountSpec],
    *,
    round_floor: bool = True,
) -> None:
    """Finish one row-block of 60*-scaled cosine dot products into floored 0-100 scores in place."""

    # All histogram entries are >= 0, so scaled cosines are >= 0; snapping
    # values above ``60.0 * (1.0 - _COSINE_ONE_EPS)`` both fixes sqrt rounding
    # noise on identical histograms and clamps any > 60.0 ulp overshoot.
    block[block > 60.0 * (1.0 - _COSINE_ONE_EPS)] = 60.0
    for left, right, ub_opt, ib_opt, pre_table, ia_opt in count_specs:
        if pre_table is not None and ia_opt is not None:
            block += pre_table[ia_opt[rows]]
        elif ub_opt is not None and ib_opt is not None:
            block += _count_agreement_precomputed(left[rows], right, ub_opt, ib_opt)
        else:
            block += _count_agreement(left[rows], right)
    if round_floor:
        # Floored like the scalar lane's utils.floor_places.
        # Bare ``floor(x * 1e6)`` never lifts a just-below-cut share onto
        # the cut (``nextafter(95, 0)`` stays 94.999999). Cosine snap above
        # keeps identical pairs at exact 100.0 so this path no longer needs
        # round-then-floor to recover them.
        block *= 10**_SCORE_NOISE_DECIMALS
        np.floor(block, out=block)
        block /= 10**_SCORE_NOISE_DECIMALS


def score_matrix(sigs_a: list[dict[str, Any]], sigs_b: list[dict[str, Any]]) -> np.ndarray:
    """The full N×M similarity score matrix (0-100) between two signature lists.

    Each signature is ``{"histogram": {mnemonic: count}, "calls": int,
    "branches": int}``.  Scores mirror the size-less branch of
    :func:`rebrew.compare.similar.similarity_score` (60% histogram cosine + 20% call
    agreement + 20% branch agreement; that function adds a 20% size term when
    both sizes are known; this matrix takes no sizes). Same arithmetic,
    vectorised: one shared mnemonic vocabulary, normalised histogram rows, and
    one matrix product for all cosine pairs.
    """
    import numpy as np  # Defer to save ~60 ms on non-similarity startup.

    if not sigs_a or not sigs_b:
        return np.zeros((len(sigs_a), len(sigs_b)), dtype=float)

    ha, hb, count_specs = _prepare_score_inputs(sigs_a, sigs_b)
    # In place from here (each N×M temporary is megabytes at ~2000 functions).
    cos: np.ndarray = ha @ hb.T
    n_a, n_b = len(sigs_a), len(sigs_b)
    rows_per_block = max(1, _SCORE_BLOCK_CELLS // n_b)
    for start in range(0, n_a, rows_per_block):
        rows = slice(start, min(n_a, start + rows_per_block))
        _score_block(cos[rows], None, None, rows, count_specs)
    return cos


def _best_matches(
    sigs_a: list[dict[str, Any]],
    sigs_b: list[dict[str, Any]],
) -> tuple[np.ndarray, np.ndarray]:
    """Stream row blocks to find each A function's best B match in O(N + M + block) RAM."""
    import numpy as np  # Defer to save ~60 ms on non-similarity startup.

    n_a, n_b = len(sigs_a), len(sigs_b)
    if n_b == 0:
        # No candidates: every A row is unmatched (-1, 0.0) instead of dividing
        # by n_b. aggregate_similarity guards earlier; tests call this directly.
        return np.full(n_a, -1, dtype=np.intp), np.zeros(n_a, dtype=float)
    ha, hb, count_specs = _prepare_score_inputs(sigs_a, sigs_b)
    scale_f = float(10**_SCORE_NOISE_DECIMALS)
    best_idx = np.empty(n_a, dtype=np.intp)
    best_scores = np.empty(n_a, dtype=float)

    # Screen with float32 sgemm (~2x faster than dgemm) when precomputed count
    # tables exist and the conservative IEEE-754 inner-product error bound for
    # non-negative vectors (||a||_2 <= 60, ||b||_2 <= 1) stays below 1.0.
    # Every winner and every row with another column inside ``margin`` is
    # scored in exact float64, preserving exact argmax, tie-breaks, and scores.
    dim = ha.shape[1]
    margin = (dim + 4) * _F32_EPS * 60.0 * 2.0 + 1e-4
    specs32: list[tuple[np.ndarray, np.ndarray]] | None = None
    if dim and margin < 1.0 and count_specs:
        candidate_specs: list[tuple[np.ndarray, np.ndarray]] = []
        for _left, _right, _ub, _ib, pre_table, ia_opt in count_specs:
            if pre_table is not None and ia_opt is not None:
                candidate_specs.append((pre_table.astype(np.float32), ia_opt))
            else:
                break
        else:
            specs32 = candidate_specs

    hb_t = hb.T
    if specs32 is not None:
        ha32 = ha.astype(np.float32)
        hb32_t = hb.astype(np.float32).T

        # When both count tables (calls, branches) are precomputed and the
        # pair table stays compact (<= 512K cells), combine them directly into
        # one float32 table and group A rows by pair id so the count term is
        # added via zero-allocation L1-resident slice broadcasts instead of
        # allocating (n_rows, n_b) gather temporaries twice per block.
        combined_spec: (
            tuple[
                np.ndarray,
                np.ndarray,
                np.ndarray,
                np.ndarray,
                np.ndarray,
                np.ndarray,
                list[int],
                list[int],
                list[int],
            ]
            | None
        ) = None
        if len(count_specs) == 2:
            p0, ia0 = count_specs[0][4], count_specs[0][5]
            p1, ia1 = count_specs[1][4], count_specs[1][5]
            if p0 is not None and ia0 is not None and p1 is not None and ia1 is not None:
                u0, u1 = p0.shape[0], p1.shape[0]
                if u0 * u1 * n_b <= 512 * 1024:
                    p0_32 = specs32[0][0]
                    p1_32 = specs32[1][0]
                    comb32 = (p0_32[:, None, :] + p1_32[None, :, :]).reshape(u0 * u1, n_b)
                    ik = ia0 * u1 + ia1
                    order = np.argsort(ik)
                    ik_sorted = ik[order]
                    bounds = np.flatnonzero(np.diff(ik_sorted)) + 1
                    g_starts = [0, *bounds.tolist()]
                    g_ends = [*bounds.tolist(), n_a]
                    g_ids = ik_sorted[g_starts].tolist()
                    combined_spec = (p0, ia0, p1, ia1, comb32, order, g_ids, g_starts, g_ends)

        if combined_spec is not None:
            p0, ia0, p1, ia1, comb32, order, g_ids, g_starts, g_ends = combined_spec
            ha32_s = ha32[order]
            rows_per_block = max(1, (4 * _SCORE_BLOCK_CELLS) // n_b)
            block_cap = min(rows_per_block, n_a)
            block32_full = np.empty((block_cap, n_b), dtype=np.float32)
            row_ar_full = np.arange(block_cap)
            n_groups = len(g_ids)
            gi = 0
            for start in range(0, n_a, rows_per_block):
                stop = min(n_a, start + rows_per_block)
                n_rows = stop - start
                block32 = block32_full[:n_rows]
                np.matmul(ha32_s[start:stop], hb32_t, out=block32)
                while gi < n_groups and g_starts[gi] < stop:
                    lo = max(start, g_starts[gi])
                    hi = min(stop, g_ends[gi])
                    block32[lo - start : hi - start] += comb32[g_ids[gi]]
                    if g_ends[gi] <= stop:
                        gi += 1
                    else:
                        break
                idx_s = np.argmax(block32, axis=1)
                row_ar = row_ar_full[:n_rows]
                s32_max = block32[row_ar, idx_s]
                block32[row_ar, idx_s] = -1.0
                tie_rows = np.flatnonzero(block32.max(axis=1) >= (s32_max - margin))
                if tie_rows.size:
                    for r_off in tie_rows:
                        abs_r = int(order[start + int(r_off)])
                        r_slice = slice(abs_r, abs_r + 1)
                        row64: np.ndarray = ha[r_slice] @ hb_t
                        _score_block(row64, None, None, r_slice, count_specs, round_floor=True)
                        idx_s[r_off] = int(np.argmax(row64[0]))
                best_idx[order[start:stop]] = idx_s
            cos64 = np.einsum("ij,ij->i", ha, hb[best_idx])
            cos64[cos64 > 60.0 * (1.0 - _COSINE_ONE_EPS)] = 60.0
            cos64 += p0[ia0, best_idx]
            cos64 += p1[ia1, best_idx]
            cos64 *= scale_f
            np.floor(cos64, out=cos64)
            cos64 /= scale_f
            return best_idx, cos64

        rows_per_block = max(1, (2 * _SCORE_BLOCK_CELLS) // n_b)
        block_cap = min(rows_per_block, n_a)
        block32_full = np.empty((block_cap, n_b), dtype=np.float32)
        row_ar_full = np.arange(block_cap)
        for start in range(0, n_a, rows_per_block):
            stop = min(n_a, start + rows_per_block)
            n_rows = stop - start
            rows = slice(start, stop)
            block32 = block32_full[:n_rows]
            np.matmul(ha32[rows], hb32_t, out=block32)
            for pre32, ia_opt in specs32:
                block32 += pre32[ia_opt[rows]]
            idx = np.argmax(block32, axis=1)
            row_ar = row_ar_full[:n_rows]
            s32_max = block32[row_ar, idx]
            block32[row_ar, idx] = -1.0
            tie_rows = np.flatnonzero(block32.max(axis=1) >= (s32_max - margin))
            if tie_rows.size:
                for r_off in tie_rows:
                    abs_r = start + int(r_off)
                    r_slice = slice(abs_r, abs_r + 1)
                    row64 = ha[r_slice] @ hb_t
                    _score_block(row64, None, None, r_slice, count_specs, round_floor=True)
                    idx[r_off] = int(np.argmax(row64[0]))
            cos64 = np.sum(ha[rows] * hb[idx], axis=1)
            cos64[cos64 > 60.0 * (1.0 - _COSINE_ONE_EPS)] = 60.0
            for _left, _right, _ub, _ib, pre_table, ia_opt in count_specs:
                if pre_table is not None and ia_opt is not None:
                    cos64 += pre_table[ia_opt[rows], idx]
            cos64 *= scale_f
            np.floor(cos64, out=cos64)
            cos64 /= scale_f
            best_idx[rows] = idx
            best_scores[rows] = cos64
        return best_idx, best_scores

    rows_per_block = max(1, _SCORE_BLOCK_CELLS // n_b)
    block_cap = min(rows_per_block, n_a)
    block_full = np.empty((block_cap, n_b), dtype=float)
    row_ar_full = np.arange(block_cap)
    for start in range(0, n_a, rows_per_block):
        stop = min(n_a, start + rows_per_block)
        n_rows = stop - start
        rows = slice(start, stop)
        block = block_full[:n_rows]
        np.matmul(ha[rows], hb_t, out=block)
        _score_block(block, None, None, rows, count_specs, round_floor=False)
        idx = np.argmax(block, axis=1)
        row_ar = row_ar_full[:n_rows]
        raw_max = block[row_ar, idx]
        # Floor is monotone, so an earlier column can only tie the raw argmax
        # after 6-decimal flooring if it lies within 2e-6 of raw_max. Mask the
        # winning entry below every valid score (>= 0.0) and check row maxima
        # without allocating an (n_rows, n_b) boolean temporary; restore only
        # when near-ties exist.
        block[row_ar, idx] = -1.0
        tie_rows = np.flatnonzero(block.max(axis=1) >= (raw_max - 2e-6))
        if tie_rows.size:
            block[row_ar, idx] = raw_max
            sub = block[tie_rows]
            sub *= scale_f
            np.floor(sub, out=sub)
            sub /= scale_f
            idx[tie_rows] = np.argmax(sub, axis=1)
            raw_max = block[row_ar, idx]
        raw_max *= scale_f
        np.floor(raw_max, out=raw_max)
        raw_max /= scale_f
        best_idx[rows] = idx
        best_scores[rows] = raw_max
    return best_idx, best_scores


def _count_agreement_precomputed(
    a: np.ndarray, b: np.ndarray, ub: np.ndarray, ib: np.ndarray
) -> np.ndarray:
    """Variant of :func:`_count_agreement` reusing precomputed unique values for *b*."""
    import numpy as np  # Defer to save ~60 ms on non-similarity startup.

    if a.size * b.size >= _COUNT_TABLE_MIN_CELLS:
        ua, ia = np.unique(a, return_inverse=True)
        if ua.size * ub.size * _COUNT_TABLE_MIN_REUSE <= a.size * b.size:
            table: np.ndarray = 0.2 * _pair_ratio(ua[:, None], ub[None, :]) * 100.0
            gathered: np.ndarray = table[ia[:, None], ib[None, :]]
            return gathered
    return 0.2 * _pair_ratio(a[:, None], b[None, :]) * 100.0


def _count_agreement(a: np.ndarray, b: np.ndarray) -> np.ndarray:
    """The N×M ``0.2 * ratio * 100`` term of two count vectors.

    Counts repeat heavily, so a large matrix with few distinct pairs computes
    the ratio once per pair and gathers; small or mostly-distinct inputs take
    the direct form, where the lookup costs more than it saves.
    """
    import numpy as np  # Defer to save ~60 ms on non-similarity startup.

    if a.size * b.size >= _COUNT_TABLE_MIN_CELLS:
        ub, ib = np.unique(b, return_inverse=True)
        return _count_agreement_precomputed(a, b, ub, ib)
    return 0.2 * _pair_ratio(a[:, None], b[None, :]) * 100.0


def aggregate_similarity(
    funcs_a: list[dict[str, Any]],
    funcs_b: list[dict[str, Any]],
    *,
    low_count: int = 10,
) -> dict[str, Any]:
    """Aggregate per-function best matches into the binary-level report.

    *funcs_a* / *funcs_b* are lists of ``{"va", "size", "name", "signature"}``
    records (signature may be ``None`` for undecodable functions, which are
    excluded from both sides).  Returns the aggregate dict (``overall``
    byte-weighted 0-100, ``mean``/``median``, threshold buckets with byte
    shares, and the
    *low_count* lowest-scoring A functions with their B match).
    """
    import numpy as np  # Defer to save ~60 ms on non-similarity startup.

    from rebrew.utils import floor_pct

    sig_a: list[dict[str, Any]] = []
    meta_a: list[tuple[int, int, str]] = []  # (va, size, name)
    sig_a_append = sig_a.append
    meta_a_append = meta_a.append
    int_type = int
    for f in funcs_a:
        sig = f.get("signature")
        if sig is not None:
            size = f.get("size")
            if type(size) is int_type and size > 0:
                sig_a_append(sig)
                meta_a_append((f["va"], size, f["name"]))
            elif isinstance(size, int_type) and not isinstance(size, bool) and size > 0:
                sig_a_append(sig)
                meta_a_append((f["va"], int(size), f["name"]))
    sig_b: list[dict[str, Any]] = []
    meta_b: list[tuple[int, int, str]] = []
    sig_b_append = sig_b.append
    meta_b_append = meta_b.append
    for f in funcs_b:
        sig = f.get("signature")
        if sig is not None:
            size = f.get("size")
            if type(size) is int_type and size > 0:
                sig_b_append(sig)
                meta_b_append((f["va"], size, f["name"]))
            elif isinstance(size, int_type) and not isinstance(size, bool) and size > 0:
                sig_b_append(sig)
                meta_b_append((f["va"], int(size), f["name"]))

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

    # Exact int/Fraction byte weights, never scaled floats: ``s / max_size``
    # underflows a 1-byte function beside a 10**18-byte one to 0.0, reading
    # 100.0 while a byte diverged. ``floor_pct`` on int counts stays below 100.
    sizes_a = [s for _, s, _ in meta_a]
    total_bytes_a = sum(sizes_a)
    scale_int = 10**_SCORE_NOISE_DECIMALS
    finite_mask = np.isfinite(best_scores)
    finite_arr = best_scores[finite_mask]
    scaled_f = np.rint(finite_arr * scale_int)
    exact_scaled = bool(
        finite_arr.size == 0
        or (np.all(np.abs(scaled_f) <= 10**12) and np.all((scaled_f / scale_int) == finite_arr))
    )

    if exact_scaled:
        # Every finite score is an exact integer multiple of 10**-6: arbitrary-
        # precision Python ints match Fraction(str(score)) bit-for-bit without
        # allocating/sorting Fraction objects.
        if total_bytes_a > 0:
            if np.all(finite_mask):
                scaled_all = scaled_f.astype(np.int64).tolist()
                weighted_int = sum(sc * sz for sc, sz in zip(scaled_all, sizes_a, strict=True))
            else:
                scaled_all_arr = np.rint(np.where(finite_mask, best_scores, 0.0) * scale_int)
                weighted_int = sum(
                    sc * sz
                    for sc, sz in zip(
                        scaled_all_arr.astype(np.int64).tolist(), sizes_a, strict=True
                    )
                )
            overall_floored = (
                min(((weighted_int * 10) // (total_bytes_a * scale_int)) / 10.0, 100.0)
                if weighted_int > 0
                else 0.0
            )
        else:
            overall_floored = 0.0

        n_scores = int(finite_arr.size)
        if n_scores:
            scaled_sorted = np.sort(scaled_f.astype(np.int64)).tolist()
            mid = n_scores // 2
            mean_sum = sum(scaled_sorted)
            mean_floored = (
                min(((mean_sum * 10) // (n_scores * scale_int)) / 10.0, 100.0)
                if mean_sum > 0
                else 0.0
            )
            if n_scores % 2:
                med_num = scaled_sorted[mid]
                median_floored = (
                    min(((med_num * 10) // scale_int) / 10.0, 100.0) if med_num > 0 else 0.0
                )
            else:
                med_sum = scaled_sorted[mid - 1] + scaled_sorted[mid]
                median_floored = (
                    min(((med_sum * 10) // (2 * scale_int)) / 10.0, 100.0) if med_sum > 0 else 0.0
                )
        else:
            mean_floored = median_floored = 0.0
    else:
        # Fallback for callers/tests injecting arbitrary non-6dp floats.
        from fractions import Fraction

        weighted_frac: Fraction | None = None
        if total_bytes_a > 0:
            weighted_frac = Fraction(0)
            for score, size in zip(best_scores, sizes_a, strict=True):
                if math.isfinite(float(score)):
                    weighted_frac += Fraction(str(float(score))) * size

        def _floored_tenth(exact_mean: Any) -> float:
            return min(float((exact_mean * 10) // 1 / 10), 100.0) if exact_mean > 0 else 0.0

        finite_scores = [float(s) for s in finite_arr.tolist()]
        if finite_scores:
            exact_scores = sorted(Fraction(str(s)) for s in finite_scores)
            n_scores = len(exact_scores)
            mid = n_scores // 2
            median_exact = (
                exact_scores[mid]
                if n_scores % 2
                else (exact_scores[mid - 1] + exact_scores[mid]) / 2
            )
            mean_exact = sum(exact_scores, Fraction(0)) / n_scores
        else:
            mean_exact = median_exact = Fraction(0)

        if weighted_frac is not None and total_bytes_a > 0 and weighted_frac > 0:
            overall_floored = min(float((weighted_frac * 10 // total_bytes_a) / 10), 100.0)
        else:
            overall_floored = 0.0
        mean_floored = _floored_tenth(mean_exact)
        median_floored = _floored_tenth(median_exact)

    bucket_defs = (
        (95.0, float("inf"), ">= 95 (near-identical)"),
        (85.0, 95.0, "85 - 95 (structurally close)"),
        (60.0, 85.0, "60 - 85 (related)"),
        (0.0, 60.0, "< 60 (diverged)"),
    )

    sizes_np: np.ndarray | None = (
        np.array(sizes_a, dtype=np.int64) if total_bytes_a < (1 << 62) else None
    )
    buckets: list[dict[str, Any]] = []
    for lo, hi, label in bucket_defs:
        mask = (best_scores >= lo) & (best_scores < hi)
        if sizes_np is not None:
            bucket_bytes = int(sizes_np[mask].sum())
        else:
            bucket_bytes = sum(s for i, (_, s, _) in enumerate(meta_a) if mask[i])
        # Exact int share via floor_pct: scaled floats underflow a tiny
        # diverged bucket to 0.0, reading the rest as 100.0%.
        buckets.append(
            {
                "label": label,
                "count": int(mask.sum()),
                "bytes": bucket_bytes,
                "percent": floor_pct(bucket_bytes, total_bytes_a, 1) if total_bytes_a > 0 else 0.0,
            }
        )

    low: list[dict[str, Any]] = []
    # Stable: ties keep inventory order like a scalar ``sorted`` oracle; the
    # default introsort orders ties by n and numpy build (a327 before a2 at n=500).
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
                # Floored like overall/mean/median: a rounded 94.98 would
                # read 95.0 yet sit in the 85-95 bucket.
                "score": floor_pct(float(best_scores[i]), 100.0, 1)
                if math.isfinite(float(best_scores[i]))
                else 0.0,
                "matches": {"va": f"0x{bva:08x}", "size": bsize, "name": bname},
            }
        )

    return {
        "functions_a": n_a,
        "functions_b": n_b,
        # Floored, not rounded: round(99.96, 1) reads 100.0 while a
        # function still diverged (and the bucket above shows it).
        "overall": overall_floored,
        "mean": mean_floored,
        "median": median_floored,
        "buckets": buckets,
        "low": low,
    }


def signature_facts(binary: Path) -> FactCache:
    """Stored :func:`disasm_signature` results of *binary*, by :func:`signature_key`."""
    from rebrew.matcher.scoring import get_cs

    modules = (clean_count.__code__.co_filename, get_cs.__code__.co_filename)
    return FactCache(binary, "signatures", *modules)


def signature_key(code: bytes, va: int, cs_arch: str | int, cs_mode: str | int) -> bytes:
    """Key in :func:`signature_facts` of the function *code* at *va*."""
    return f"{cs_arch}:{cs_mode}:{va}:".encode() + code


def _load_side(
    binary: Path,
    func_list: Path | None,
    cs_arch: str | int,
    cs_mode: str | int,
) -> list[dict[str, Any]]:
    """Load ``{va, size, name, signature}`` records for one binary.

    Raises :class:`ValueError` when any inventory row with a usable VA and
    size cannot be read or disassembled: a partial side would still score,
    and that score would read as a complete whole-binary comparison.
    """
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
    expected = 0
    image = None
    facts = signature_facts(binary)
    for f in funcs:
        va = f.get("va")
        size = try_parse_int(f.get("size", 0) or 0) or 0
        # VA 0 is a real address on 16-bit targets; only a missing or negative
        # VA means the row is unusable. type() rejects bool: True is VA 1.
        if type(va) is not int or va < 0 or size <= 0:
            continue
        expected += 1
        try:
            if image is None:
                image = load_binary(binary)
            code = extract_bytes_at_va(image, va, size, trim_padding=False)
        except Exception as exc:  # collect; refuse after the pass so every miss is named
            skipped.append(va)
            log.debug("could not read function at %#x: %s", va, exc)
            continue
        if not code:
            skipped.append(va)
            continue
        sig = facts.get(
            signature_key(code, va, cs_arch, cs_mode),
            partial(disasm_signature, code, va, cs_arch, cs_mode),
        )
        if sig is None:
            # Undecodable bytes are as unreadable as a failed extract:
            # keeping the row with signature=None lets aggregate_similarity
            # drop it and score a partial side as a complete comparison.
            skipped.append(va)
            continue
        out.append({"va": va, "size": size, "name": str(f.get("name", "")), "signature": sig})
    facts.save()
    if skipped:
        sample = ", ".join(f"{va:#x}" for va in skipped[:10])
        if len(skipped) > 10:
            sample += ", …"
        raise ValueError(
            f"{len(skipped)} of {expected} functions could not be read from {binary} "
            f"and are absent from the report: {sample}"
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
        error_exit(
            f"other function list not found: {other_list}. "
            "'rebrew binary functions BINARY --output FILE' writes one",
            json_mode=json_output,
        )
    if other_list is None:
        error_exit(
            "a function inventory for the other binary is required; pass --other-list "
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

    try:
        funcs_a = _load_side(cfg.target_binary, own_list, cs_arch, cs_mode)
        funcs_b = _load_side(other_binary, other_list, cs_arch, cs_mode)
    except ValueError as exc:
        # Incomplete sides must not score: the overall figure would read as a
        # full comparison while inventory rows never reached the scorer.
        error_exit(str(exc), json_mode=json_output)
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
        f"  functions: {result['functions_a']:,} against {result['functions_b']:,} "
        f"({result['functions_a']:,} scored)"
    )
    console.print(
        f"  [bold]overall (byte-weighted): {floor_places(result['overall'], 1):.1f}%[/bold]  "
        f"mean {floor_places(result['mean'], 1):.1f}% · "
        f"median {floor_places(result['median'], 1):.1f}%"
    )
    table = TerminalTable()
    table.add_column("Bucket")
    table.add_column("Count", justify="right")
    table.add_column("Bytes", justify="right")
    table.add_column("Share of A", justify="right")
    for b in result["buckets"]:
        table.add_row(
            b["label"],
            str(b["count"]),
            byte_size(b["bytes"]),
            f"{b['percent']:.1f}%",
        )
    console.print(table)
    if changed := [item for item in result["low"] if item["score"] < 100]:
        console.print("[dim]Least similar functions:[/dim]")
        for item in changed:
            m = item["matches"]
            console.print(
                f"  {floor_places(item['score'], 1):5.1f}%  {item['va']} {untrusted_ident(item['name'] or '?')} "
                f"({byte_size(item['size'])}) → {m['va']} {untrusted_ident(m['name'] or '?')}"
            )


app = typer.Typer(
    help="Compare the structure of two binaries, function by function.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew similarity binary other.exe --other-list functions.json\n\n"
        "  rebrew similarity binary --other-target CLIENT --json\n\n"
        "  rebrew similarity binary other.dll --other-list other.json --limit 20\n\n"
        "[dim]Finds each function's best structural match with the size-less "
        "60/20/20 blend (histogram cosine, call agreement, branch agreement). "
        "Reports byte-weighted similarity and the lowest-scoring matches. "
        "Requires the same architecture. A function that cannot be read or "
        "disassembled refuses the comparison instead of scoring a partial side.[/dim]"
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
            kind="usage",
        )
    if other_target and other_list:
        error_exit(
            "--other-target cannot be combined with --other-list",
            json_mode=json_output,
            kind="usage",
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
