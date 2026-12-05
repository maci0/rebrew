"""Review cross-target structural candidates against angr's independent BinDiff pairings."""

from __future__ import annotations

from typing import Any
lazy from collections.abc import Iterable
lazy from pathlib import Path

lazy from rebrew.angr_analysis import AngrAnalysisError, AngrImage


def review_pairs(
    source: Path,
    destination: Path,
    rankings: Iterable[tuple[int, list[tuple[float, int]], str]],
    donors: set[int],
    requested_source: int | None = None,
) -> list[dict[str, Any]]:
    """Report graph evidence only for eligible donors, in the binaries' linked VA spaces."""
    src, dst = AngrImage(source), AngrImage(destination)
    src_cfg, dst_cfg = src.cfg, dst.cfg
    try:
        diff = src.project.analyses.BinDiff(dst.project, cfg_a=src_cfg.model, cfg_b=dst_cfg.model)
    except Exception as exc:
        raise AngrAnalysisError(
            f"BinDiff could not compare {source} and {destination}: {exc}"
        ) from exc
    src_obj, dst_obj = src.project.loader.main_object, dst.project.loader.main_object
    pairs = {
        s: d
        for s, d in diff.function_matches
        if src_obj.contains_addr(s) and dst_obj.contains_addr(d)  # type: ignore[no-untyped-call]
    }
    by_dst = {d: s for s, d in pairs.items()}
    src_graph = src.project.kb.functions.callgraph
    dst_graph = dst.project.kb.functions.callgraph

    def neighbors(s: int, d: int, *, callers: bool) -> list[dict[str, str]]:
        if s not in src_graph or d not in dst_graph:
            return []
        left = src_graph.predecessors(s) if callers else src_graph.successors(s)
        right = set(dst_graph.predecessors(d) if callers else dst_graph.successors(d))
        return [
            {"src_va": f"0x{src.linked(n):08x}", "dst_va": f"0x{dst.linked(pairs[n]):08x}"}
            for n in sorted(left)
            if n != s and n in pairs and pairs[n] != d and pairs[n] in right
        ]

    rows = []
    for va, ranked, verdict in rankings:
        mapped = dst.mapped(va)
        match = by_dst.get(mapped)
        donor = src.linked(match) if match is not None else None
        scores = {s: score for score, s in ranked}
        candidates = list(scores)
        for extra in (requested_source, donor):
            if extra is not None and extra in donors and extra not in candidates:
                candidates.append(extra)
        rows.append(
            {
                "dst_va": f"0x{va:08x}",
                "structural": verdict,
                "bindiff_src_va": f"0x{donor:08x}" if donor is not None else None,
                "bindiff_eligible": donor in donors,
                "candidates": [
                    {
                        "src_va": f"0x{s:08x}",
                        "ranked_score": scores.get(s),
                        "bindiff_match": s == donor,
                        "matched_callers": neighbors(src.mapped(s), mapped, callers=True),
                        "matched_callees": neighbors(src.mapped(s), mapped, callers=False),
                    }
                    for s in candidates
                ],
            }
        )
    return rows
