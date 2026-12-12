"""Read-only pairing evidence from matched callers and bounded link-order gaps."""

from __future__ import annotations

from dataclasses import dataclass
lazy import csv
lazy from bisect import bisect_left, bisect_right
lazy from collections import Counter, defaultdict
lazy from pathlib import Path
lazy from typing import Any

lazy from rebrew.compare.alignment import AlignedMatcher as SequenceMatcher
lazy from rebrew.compare.alignment import floored_dice_percent
lazy from rebrew.config import ProjectConfig, target_module
lazy from rebrew.cross_import.matching import (
    matched_source_bytes,
    score_gap_at_least,
    score_gate_usable,
    target_bytes_by_va,
    unmatched_dest_bytes,
)
lazy from rebrew.formats.binary_loader import load_binary
lazy from rebrew.metadata.functions import load_metadata
lazy from rebrew.utils import parse_int_literal, try_parse_int
lazy from rebrew.workspace.status import MATCHED_STATUSES, canonical_status


@dataclass(frozen=True, slots=True)
class Instructions:
    """One complete decoded span, with address operands distinguished from opcodes."""

    mnemonics: tuple[str, ...]
    masked: tuple[bytes, ...]
    references: tuple[tuple[tuple[int, int], ...], ...]
    size: int


def _size_within_band(size: int, reference: int) -> bool:
    """True when *size* is within ``[0.8, 1.25]`` of *reference*, in integers.

    Cross-multiplied: float ``0.8 * reference`` loses one-byte steps past
    2**53, passing sizes just over the boundary. A non-positive side matches nothing.
    """
    if reference <= 0 or size <= 0:
        return False
    return 5 * size >= 4 * reference and 4 * size <= 5 * reference


def _quick_below(matcher: SequenceMatcher, cut: float) -> bool:
    """True when the quick-ratio percent is below *cut*, in shortest-repr decimals.

    The float product sits 1 ulp below an exact decimal boundary
    (100 * 0.575 == 57.49999999999999), pruning a pair whose exact score
    meets the gate. Decimal(repr(...)) names the decimal each float
    stands for, the same convention as the gated scores. Callers validate
    the gates usable (finite), so *cut* is finite here; a non-finite
    quick ratio prunes nothing.
    """
    from decimal import Decimal

    quick = matcher.quick_ratio()
    try:
        return Decimal(repr(quick)) * 100 < Decimal(repr(cut))
    except ValueError, ArithmeticError:
        return False


def _image_probe(image: Any) -> tuple[int, int, int, int, Any]:
    """(text_lo, text_hi, min_va, max_va, in_section) for one image, built once."""
    from rebrew.cross_import.matching import range_contains_factory

    section_spans = [(s.va, s.va + s.size) for s in image.sections.values() if s.size > 0]
    min_va = min((lo for lo, _ in section_spans), default=0)
    max_va = max((hi for _, hi in section_spans), default=0)
    # Per-operand probes in the disasm loop: O(log n) after one sort, not O(sections).
    in_section = range_contains_factory(section_spans)
    return image.text_va, image.text_va + image.text_size, min_va, max_va, in_section


def _decode(
    decoder: Any,
    content: bytes,
    va: int,
    *,
    probe: tuple[int, int, int, int, Any],
) -> Instructions | None:
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM

    text_lo, text_hi, min_va, max_va, in_section = probe
    mnemonics: list[str] = []
    masked: list[bytes] = []
    references: list[tuple[tuple[int, int], ...]] = []
    total_len = 0
    for insn in decoder.disasm(content, va):
        raw: bytearray | None = None
        code_refs: list[tuple[int, int]] = []
        for index, operand in enumerate(insn.operands):
            op_type = operand.type
            if op_type == X86_OP_IMM:
                offset, width = insn.imm_offset, insn.imm_size
                # Width-sized mask: ``& 0xFFFFFFFF`` dropped the high half of a
                # 64-bit absolute (PE32+ ``mov r64, imm64`` into .text above 4G
                # never matched ``text_lo``), while still folding Capstone's
                # sign-extended 32-bit immediates back to unsigned dwords.
                value = operand.imm & ((1 << (8 * width)) - 1 if 0 < width <= 8 else 0xFFFFFFFF)
            elif op_type == X86_OP_MEM and operand.mem.base == 0 and operand.mem.index == 0:
                offset, width = insn.disp_offset, insn.disp_size
                value = operand.mem.disp & (
                    (1 << (8 * width)) - 1 if 0 < width <= 8 else 0xFFFFFFFF
                )
            else:
                continue
            if text_lo <= value < text_hi:
                code_refs.append((index, value))
            if width == 4 and min_va <= value < max_va and in_section(value):
                if raw is None:
                    raw = bytearray(insn.bytes)
                raw[offset : offset + 4] = b"\0\0\0\0"
        insn_bytes = bytes(raw) if raw is not None else bytes(insn.bytes)
        total_len += len(insn_bytes)
        mnemonics.append(insn.mnemonic)
        masked.append(insn_bytes)
        references.append(tuple(code_refs))
    if not masked or total_len != len(content):
        return None
    return Instructions(tuple(mnemonics), tuple(masked), tuple(references), len(content))


def _reviewed_anchors(path: Path | None) -> list[tuple[int, int]]:
    if path is None:
        return []
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if not {"source_va", "destination_va"}.issubset(reader.fieldnames or ()):
            raise ValueError("pair anchors CSV needs source_va,destination_va columns")
        pairs = []
        for row in reader:
            source, destination = row["source_va"], row["destination_va"]
            if not source or not destination:
                raise ValueError(f"pair anchors CSV row {reader.line_num} needs both addresses")
            pairs.append(
                (parse_int_literal(source, base=16), parse_int_literal(destination, base=16))
            )
        return pairs


def pairing_candidates(
    donors: dict[int, Instructions],
    destinations: dict[int, Instructions],
    anchors: set[tuple[int, int]],
    callers: list[tuple[Instructions, Instructions]],
    *,
    min_score: float,
    min_gap: float,
    global_search: bool = False,
) -> list[dict[str, Any]]:
    """Report conflicting votes and possible gap matches without choosing an identity."""
    if not score_gate_usable(min_score, min_gap):
        return []
    items: list[dict[str, Any]] = []
    votes: Counter[tuple[int, int]] = Counter()
    by_source: dict[int, set[int]] = defaultdict(set)
    by_destination: dict[int, set[int]] = defaultdict(set)
    for source, destination in anchors:
        by_source[source].add(destination)
        by_destination[destination].add(source)
    anchored_source, anchored_destination = set(by_source), set(by_destination)
    in_order = sorted(
        (destination, source)
        for source, destination in anchors
        if len(by_source[source]) == len(by_destination[destination]) == 1
    )
    for left, right in callers:
        if left.mnemonics != right.mnemonics:
            continue
        for lhs, rhs in zip(left.references, right.references, strict=True):
            if [index for index, _ in lhs] != [index for index, _ in rhs]:
                continue
            for (_, source), (_, destination) in zip(lhs, rhs, strict=True):
                if source not in donors or destination not in destinations:
                    continue
                by_source[source].add(destination)
                by_destination[destination].add(source)
                votes[source, destination] += 1
    for (source, destination), count in sorted(votes.items()):
        if (source, destination) in anchors:
            continue
        items.append(
            {
                "source_va": f"0x{source:x}",
                "destination_va": f"0x{destination:x}",
                "method": "caller-references",
                "references": count,
                "conflict": len(by_source[source]) != 1 or len(by_destination[destination]) != 1,
            }
        )

    dst_keys = [dst for dst, _ in in_order]
    groups: dict[int, list[int]] = defaultdict(list)
    for destination in sorted(destinations.keys() - anchored_destination):
        index = bisect_right(dst_keys, destination)
        if 0 < index < len(in_order) and in_order[index - 1][1] < in_order[index][1]:
            groups[index].append(destination)
    unanchored_donors = sorted(donors.keys() - anchored_source)
    for index, dest_vas in groups.items():
        lo, hi = in_order[index - 1][1], in_order[index][1]
        source_vas = unanchored_donors[
            bisect_right(unanchored_donors, lo) : bisect_left(unanchored_donors, hi)
        ]
        exact_donors: dict[tuple[bytes, ...], list[int]] = defaultdict(list)
        exact_destinations: dict[tuple[bytes, ...], list[int]] = defaultdict(list)
        for va in source_vas:
            exact_donors[donors[va].masked].append(va)
        for va in dest_vas:
            exact_destinations[destinations[va].masked].append(va)
        for key in exact_donors.keys() & exact_destinations.keys():
            donor_group, destination_group = exact_donors[key], exact_destinations[key]
            balanced = len(donor_group) == len(destination_group)
            pairs = (
                zip(donor_group, destination_group, strict=True)
                if balanced
                else ((src, dst) for src in donor_group for dst in destination_group)
            )
            for source, destination in pairs:
                items.append(
                    {
                        "source_va": f"0x{source:x}",
                        "destination_va": f"0x{destination:x}",
                        "method": "link-order",
                        "score": 100.0,
                        "conflict": not balanced,
                    }
                )
        for at, destination in enumerate(dest_vas):
            unit: list[int] = []
            content: tuple[str, ...] = ()
            size = 0
            for fragment in dest_vas[at : at + 3]:
                if unit and destination + size != fragment:
                    break
                decoded = destinations[fragment]
                unit.append(fragment)
                size += decoded.size
                content += decoded.mnemonics
                # The score is SequenceMatcher(None, content, donor, autojunk=False).ratio().
                # quick_ratio() bounds it from above, so the prune drops only scores
                # below min_score, which no item reports. Compared on the
                # shortest-repr decimals: the float product sits 1 ulp below
                # an exact boundary (100 * 0.575 == 57.49999999999999) and
                # would prune a pair whose exact score meets the gate.
                matcher = SequenceMatcher(None, content, (), autojunk=False)
                scored: list[tuple[float, int]] = []
                for source in source_vas:
                    if not _size_within_band(size, donors[source].size):
                        continue
                    matcher.set_seq2(donors[source].mnemonics)
                    if _quick_below(matcher, min_score):
                        continue
                    # Floor before the gate so a just-below score cannot pass
                    # as raw float then display as the boundary (round-up).
                    # Integer lane from the matching-block count (like
                    # ``record_alignment``): ``100 * ratio()`` in float can
                    # sit 1 ulp below an exact decimal score (23 matches
                    # over 80 symbols is exactly 57.5, but the float product
                    # is 57.49999999999999) and floor to 57.499999, failing a
                    # 57.5 gate its exact score meets.
                    _matches = sum(block.size for block in matcher.get_matching_blocks())
                    _total = len(content) + len(donors[source].mnemonics)
                    score = floored_dice_percent(_matches, _total)
                    scored.append((score, source))
                ranked = sorted(scored, reverse=True)
                if not ranked or ranked[0][0] < min_score:
                    continue
                best = ranked[0][0]
                competing = [
                    candidate
                    for candidate in ranked
                    if candidate[0] >= min_score
                    and (
                        candidate[0] == best or not score_gap_at_least(best, candidate[0], min_gap)
                    )
                ]
                for score, source in competing:
                    if len(unit) == 1 and decoded.masked == donors[source].masked:
                        continue
                    items.append(
                        {
                            "source_va": f"0x{source:x}",
                            "destination_va": f"0x{destination:x}",
                            "method": "gap",
                            "score": score,
                            "conflict": len(competing) > 1,
                            "destination_fragments": [f"0x{va:x}" for va in unit],
                        }
                    )
    if global_search:
        items.extend(
            global_pair_candidates(
                {va: item for va, item in donors.items() if va not in by_source},
                {va: item for va, item in destinations.items() if va not in by_destination},
                min_score=min_score,
                min_gap=min_gap,
            )
        )
    return sorted(
        items,
        key=lambda row: (int(row["destination_va"], 16), int(row["source_va"], 16), row["method"]),
    )


def global_pair_candidates(
    donors: dict[int, Instructions],
    destinations: dict[int, Instructions],
    *,
    min_score: float,
    min_gap: float,
) -> list[dict[str, Any]]:
    """Report mutual best mnemonic pairs when link order is unavailable.

    A pair scores ``100 * SequenceMatcher(None, destination, donor, autojunk=False).ratio()``
    over the mnemonic sequences.
    """
    if not score_gate_usable(min_score, min_gap):
        return []
    by_source: dict[int, list[tuple[float, int]]] = defaultdict(list)
    by_destination: dict[int, list[tuple[float, int]]] = defaultdict(list)
    # Index destinations by size so each donor only scores the 4/5..5/4 band.
    dest_by_size = sorted(
        (right.size, destination, right.mnemonics)
        for destination, right in destinations.items()
        if right.size > 0
    )
    dest_sizes = [sz for sz, _, _ in dest_by_size]
    for source, left in donors.items():
        left_size = left.size
        if left_size <= 0:
            continue
        matcher = SequenceMatcher(None, (), left.mnemonics, autojunk=False)
        lo_i = bisect_left(dest_sizes, (4 * left_size + 4) // 5)
        hi_i = bisect_right(dest_sizes, (5 * left_size) // 4)
        for idx in range(lo_i, hi_i):
            _, destination, right_mnems = dest_by_size[idx]
            matcher.set_seq1(right_mnems)
            if _quick_below(matcher, min_score - min_gap):
                continue
            # Floor before ranking/gates so the reported score and the
            # min_score / min_gap decisions share one decimal. Integer lane
            # from the matching-block count: the float product sits 1 ulp
            # below an exact decimal score (57.5 reads 57.49999999999999)
            # and would floor below a gate its exact score meets.
            _matches = sum(block.size for block in matcher.get_matching_blocks())
            _total = len(left.mnemonics) + len(right_mnems)
            score = floored_dice_percent(_matches, _total)
            by_source[source].append((score, destination))
            by_destination[destination].append((score, source))
    for ranked in (*by_source.values(), *by_destination.values()):
        ranked.sort(reverse=True)

    def unique(ranked: list[tuple[float, int]]) -> bool:
        return len(ranked) == 1 or (
            ranked[0][0] > ranked[1][0] and score_gap_at_least(ranked[0][0], ranked[1][0], min_gap)
        )

    items = []
    for source, ranked in sorted(by_source.items()):
        score, destination = ranked[0]
        reverse = by_destination[destination]
        if score >= min_score and reverse[0][1] == source and unique(ranked) and unique(reverse):
            items.append(
                {
                    "source_va": f"{source:#x}",
                    "destination_va": f"{destination:#x}",
                    "method": "global-mnemonics",
                    "score": score,
                    "conflict": False,
                }
            )
    return items


def collect_pairing_evidence(
    source: ProjectConfig,
    destination: ProjectConfig,
    anchors_path: Path | None,
    *,
    min_score: float,
    min_gap: float,
    global_search: bool = False,
) -> dict[str, Any]:
    """Use managed byte-matched shared callers and optionally reviewed link-order anchors."""
    import capstone

    source_image, destination_image = (
        load_binary(cfg.target_binary) for cfg in (source, destination)
    )
    if source_image.arch != "x86_32" or destination_image.arch != "x86_32":
        raise ValueError("related pairing evidence currently requires two 32-bit x86 targets")
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    decoder.detail = True

    source_probe = _image_probe(source_image)
    destination_probe = _image_probe(destination_image)

    def decode_rows(
        rows: dict[int, bytes], probe: tuple[int, int, int, int, Any]
    ) -> dict[int, Instructions]:
        return {
            va: code
            for va, raw in rows.items()
            if (code := _decode(decoder, raw, va, probe=probe)) is not None
        }

    def shared_rows(cfg: ProjectConfig) -> dict[tuple[str, str], tuple[int, int]]:
        module = target_module(cfg)
        candidates: dict[tuple[str, str], list[tuple[int, int]]] = defaultdict(list)
        for (row_module, va), row in load_metadata(
            cfg.metadata_dir, deepcopy=False, slim=True
        ).items():
            file, name, size = row.get("file"), row.get("name"), row.get("size")
            size_i = try_parse_int(size)
            if (
                row_module == module
                and row.get("kind") == "FUNCTION"
                and canonical_status(str(row.get("status") or "")) in MATCHED_STATUSES
                and file
                and name
                and size_i is not None
                and size_i > 0
            ):
                candidates[file, name].append((va, size_i))
        return {key: rows[0] for key, rows in candidates.items() if len(rows) == 1}

    donors = decode_rows(matched_source_bytes(source), source_probe)
    destinations = decode_rows(unmatched_dest_bytes(destination), destination_probe)
    source_rows, dest_rows = shared_rows(source), shared_rows(destination)
    shared = sorted(source_rows.keys() & dest_rows.keys())
    anchors = set(_reviewed_anchors(anchors_path))
    source_raw = target_bytes_by_va(source, dict(source_rows[key] for key in shared))
    destination_raw = target_bytes_by_va(destination, dict(dest_rows[key] for key in shared))
    callers = []
    for key in shared:
        left, right = source_rows[key][0], dest_rows[key][0]
        if left in source_raw and right in destination_raw:
            old = donors.get(left)
            if old is None or old.size != len(source_raw[left]):
                old = _decode(decoder, source_raw[left], left, probe=source_probe)
            new = _decode(decoder, destination_raw[right], right, probe=destination_probe)
            if old is not None and new is not None and old.mnemonics == new.mnemonics:
                callers.append((old, new))
                anchors.add((left, right))
    items = pairing_candidates(
        donors,
        destinations,
        anchors,
        callers,
        min_score=min_score,
        min_gap=min_gap,
        global_search=global_search,
    )
    return {
        "source": source.target_name,
        "target": destination.target_name,
        "items": items,
        "total": len(items),
    }
