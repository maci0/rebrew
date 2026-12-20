"""Name a function's data operands alike in two targets that share its code.

Two binaries built from one source (a game's client variants) carry the same function at
different addresses, and its globals at different addresses too. A shared source that spells
a global as a raw address (``*(int *) 0x675170``) then matches only the target whose address
it spells. ``symbolize`` names such casts from base relocations, which most executables lack.

This pairs the two reference bodies instruction by instruction instead: every absolute data
operand (memory displacement or immediate inside a non-code section of each image) at the
same position gives one address pair. A named data row on one side yields the missing row on
the other side (same name, size, type and kind); disagreements are reported, never resolved.
``--rewrite`` then replaces the raw casts in the shared source with those names.

The ``rebrew data pair`` Typer command lives in :mod:`rebrew.data.pair_cli`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
lazy import bisect
lazy from typing import Any

lazy from rebrew.utils import try_parse_int


@dataclass(frozen=True, slots=True)
class OperandPair:
    """An operand's byte offset in the body and destination address in each target."""

    offset: int
    a: int
    b: int
    #: Bytes the instruction accesses at the address; 0 when it only takes the address.
    width: int = field(default=0, compare=False)
    #: The access is an x87 floating-point load, store or arithmetic operand.
    floating: bool = field(default=False, compare=False)


def pair_data_operands(
    code_a: bytes,
    va_a: int,
    code_b: bytes,
    va_b: int,
    is_data_a: Any,
    is_data_b: Any,
    cs_arch: int,
    cs_mode: int,
) -> tuple[list[OperandPair], list[OperandPair]]:
    """Return data operand pairs and external direct control-flow pairs.

    Raises ``ValueError`` when the bodies decode to different instruction streams.
    """
    import capstone
    from capstone import x86

    from rebrew.binary.analysis import capstone_handle

    md = capstone_handle(cs_arch, cs_mode, detail=True)
    ins_a = list(md.disasm(code_a, va_a))
    ins_b = list(md.disasm(code_b, va_b))
    len_a = len(code_a)
    len_b = len(code_b)
    if (
        len(ins_a) != len(ins_b)
        or sum(i.size for i in ins_a) != len_a
        or sum(i.size for i in ins_b) != len_b
    ):
        raise ValueError("the two bodies decode to different instruction streams")
    op_reg = x86.X86_OP_REG
    op_mem = x86.X86_OP_MEM
    op_imm = x86.X86_OP_IMM
    grp_call = capstone.CS_GRP_CALL
    grp_jump = capstone.CS_GRP_JUMP
    grp_branch_rel = capstone.CS_GRP_BRANCH_RELATIVE
    end_a = va_a + len_a
    end_b = va_b + len_b
    out: list[OperandPair] = []
    calls: list[OperandPair] = []
    for ia, ib in zip(ins_a, ins_b, strict=True):
        ops_a = ia.operands
        ops_b = ib.operands
        if (
            ia.mnemonic != ib.mnemonic
            or ia.size != ib.size
            or ia.prefix != ib.prefix
            or ia.rex != ib.rex
            or len(ops_a) != len(ops_b)
        ):
            raise ValueError(
                f"bodies differ at +0x{ia.address - va_a:x}: {ia.mnemonic} / {ib.mnemonic}"
            )
        for oa, ob in zip(ops_a, ops_b, strict=True):
            oa_type = oa.type
            if oa_type != ob.type or oa.size != ob.size:
                raise ValueError(f"bodies differ at +0x{ia.address - va_a:x}: operand kinds")
            if oa_type == op_reg:
                if oa.reg != ob.reg:
                    raise ValueError(f"bodies differ at +0x{ia.address - va_a:x}: registers")
                continue
            width, floating = 0, False
            if oa_type == op_mem:
                ma = oa.mem
                mb = ob.mem
                if (ma.segment, ma.base, ma.index, ma.scale) != (
                    mb.segment,
                    mb.base,
                    mb.index,
                    mb.scale,
                ):
                    raise ValueError(f"bodies differ at +0x{ia.address - va_a:x}: addressing")
                if ma.base or ma.index:
                    if ma.disp != mb.disp:
                        raise ValueError(f"bodies differ at +0x{ia.address - va_a:x}: displacement")
                    continue
                a, b = ma.disp & 0xFFFFFFFF, mb.disp & 0xFFFFFFFF
                width, floating = oa.size, ia.mnemonic.startswith("f")
            elif oa_type == op_imm:
                if ia.group(grp_call) or ia.group(grp_jump) or ia.group(grp_branch_rel):
                    # Relative control flow must retain its destination within the body.
                    oa_imm = oa.imm
                    ob_imm = ob.imm
                    internal_a = va_a <= oa_imm < end_a
                    internal_b = va_b <= ob_imm < end_b
                    if internal_a or internal_b:
                        if not (internal_a and internal_b and oa_imm - va_a == ob_imm - va_b):
                            raise ValueError(
                                f"bodies differ at +0x{ia.address - va_a:x}: control flow"
                            )
                    else:
                        calls.append(OperandPair(ia.address - va_a, oa_imm, ob_imm))
                    continue
                a, b = oa.imm & 0xFFFFFFFF, ob.imm & 0xFFFFFFFF
            else:
                continue
            if is_data_a(a) and is_data_b(b):
                out.append(OperandPair(ia.address - va_a, a, b, width, floating))
            elif a != b:
                raise ValueError(f"bodies differ at +0x{ia.address - va_a:x}: non-data value")
    return out, calls


def _containing(
    rows: dict[int, dict[str, Any]],
    starts: list[int],
    va: int,
    ends: list[int] | None = None,
) -> tuple[int, dict[str, Any]] | None:
    i = bisect.bisect_right(starts, va) - 1
    if i < 0:
        return None
    start = starts[i]
    if ends is not None:
        return (start, rows[start]) if va < ends[i] else None
    row = rows[start]
    return (start, row) if va < start + _extent_size(row) else None


def _extent_size(row: dict[str, Any]) -> int:
    raw = row.get("size")
    if type(raw) is int:
        return max(1, raw)
    return max(try_parse_int(raw) or 1, 1)


def _row_index_full(rows: dict[int, dict[str, Any]]) -> tuple[list[int], list[int], list[int]]:
    """Sorted starts, exclusive ends, and prefix-max exclusive ends for *rows*."""
    starts = sorted(rows)
    ends: list[int] = []
    prefix_max: list[int] = []
    best = -1
    for start in starts:
        end = start + _extent_size(rows[start])
        ends.append(end)
        best = max(best, end)
        prefix_max.append(best)
    return starts, ends, prefix_max


def _row_index(rows: dict[int, dict[str, Any]]) -> tuple[list[int], list[int]]:
    """Sorted starts and prefix-max exclusive ends for *rows*."""
    starts, _ends, prefix_max = _row_index_full(rows)
    return starts, prefix_max


def _overlaps_rows(
    start: int,
    size: int,
    starts: list[int],
    prefix_max: list[int],
) -> bool:
    """Whether ``[start, start+size)`` overlaps any indexed row, in ``O(log n)``.

    A row overlaps iff its start is ``< start+size`` and its end is
    ``> start``. Rows starting at/before *start*: the prefix-max end up to
    the last such row exceeds *start* iff some earlier row spans it (a
    spanning row can sit behind disjoint nearer rows). Rows starting
    after *start*: the first one's start inside the extent suffices.
    """

    at = bisect.bisect_right(starts, start) - 1
    if at >= 0 and prefix_max[at] > start:
        return True
    return at + 1 < len(starts) and starts[at + 1] < start + size


def _create(
    row: dict[str, Any],
    action: str,
    start: int,
    rows: dict[int, dict[str, Any]],
    section_for: Any,
    index: tuple[list[int], list[int]] | None = None,
) -> dict[str, Any]:
    """Copy an identity only when the complete new extent fits unoccupied data."""
    size = _extent_size(row)
    section = section_for(start)
    conflict = start < 0 or section is None or section_for(start + size - 1) != section
    if not conflict:
        if index is None:
            conflict = any(
                start < old + _extent_size(existing) and old < start + size
                for old, existing in rows.items()
            )
        else:
            conflict = _overlaps_rows(start, size, *index)
    return {
        "action": "conflict" if conflict else action,
        "name": row["name"],
        "size": size,
        "type": row.get("type"),
        "kind": row.get("kind") or "GLOBAL",
        "section": section,
    }


#: C types for a data address read or written at one width by every paired instruction.
_INTEGER_TYPES = {1: "unsigned char", 2: "unsigned short", 4: "int"}
_FLOAT_TYPES = {4: "float", 8: "double"}


def _evidenced_row(label: str, accesses: list[OperandPair]) -> dict[str, Any] | None:
    """Size and type a row can take from how the paired instructions access its address.

    ``size`` is the widest memory access. ``type`` is set only when every access
    has one width and is either all x87 or all integer; mixed or address-only
    uses leave it out. None when no instruction accesses memory there, since an
    address taken by ``push``/``lea`` evidences no extent.
    """
    accessing = [p for p in accesses if p.width > 0]
    if not accessing:
        return None
    widths = {p.width for p in accessing}
    floating = {p.floating for p in accessing}
    table = _FLOAT_TYPES if floating == {True} else _INTEGER_TYPES
    return {
        "name": label,
        "size": max(widths),
        "type": table.get(next(iter(widths))) if len(widths) == 1 and len(floating) == 1 else None,
        "kind": "GLOBAL",
        "evidence": {"widths": sorted(widths), "accesses": len(accessing)},
    }


def plan_pairs(
    pairs: list[OperandPair],
    rows_a: dict[int, dict[str, Any]],
    rows_b: dict[int, dict[str, Any]],
    sections_b: Any,
    sections_a: Any,
    *,
    name_unnamed: bool = False,
) -> list[dict[str, Any]]:
    """Classify each address pair: agree, conflict, create-a, create-b, create-both or unnamed.

    With *name_unnamed*, a pair named on neither side whose instructions evidence
    an access width becomes ``create-both``: the same ``g_<address in a>`` row in
    each target, sized from that width. Without evidence it stays ``unnamed``.
    """
    starts_a, ends_a, pmax_a = _row_index_full(rows_a)
    starts_b, ends_b, pmax_b = _row_index_full(rows_b)
    index_a = (starts_a, pmax_a)
    index_b = (starts_b, pmax_b)
    # Group accesses only when name_unnamed needs them.
    by_address: dict[tuple[int, int], list[OperandPair]] | None = None
    if name_unnamed:
        by_address = {}
        for q in pairs:
            by_address.setdefault((q.a, q.b), []).append(q)
    out: list[dict[str, Any]] = []
    seen: set[tuple[int, int]] = set()
    for p in pairs:
        pair_key = (p.a, p.b)
        if pair_key in seen:
            continue
        seen.add(pair_key)
        ha = _containing(rows_a, starts_a, p.a, ends_a)
        hb = _containing(rows_b, starts_b, p.b, ends_b)
        ha = ha if ha is not None and ha[1].get("name") else None
        hb = hb if hb is not None and hb[1].get("name") else None
        rec: dict[str, Any] = {"offset": p.offset, "a": f"0x{p.a:08x}", "b": f"0x{p.b:08x}"}
        if ha is not None and hb is not None:
            same = ha[1]["name"] == hb[1]["name"] and p.a - ha[0] == p.b - hb[0]
            rec.update(
                action="agree" if same else "conflict",
                name=ha[1]["name"] if same else None,
                name_a=ha[1]["name"],
                name_b=hb[1]["name"],
                a_row=f"0x{ha[0]:08x}",
                b_row=f"0x{hb[0]:08x}",
            )
        elif ha is not None:
            new_start = p.b - (p.a - ha[0])
            rec.update(_create(ha[1], "create-b", new_start, rows_b, sections_b, index_b))
            rec.update(a_row=f"0x{ha[0]:08x}", b_row=f"0x{new_start:08x}")
        elif hb is not None:
            new_start = p.a - (p.b - hb[0])
            rec.update(_create(hb[1], "create-a", new_start, rows_a, sections_a, index_a))
            rec.update(a_row=f"0x{new_start:08x}", b_row=f"0x{hb[0]:08x}")
        else:
            rec["action"] = "unnamed"
            row = (
                _evidenced_row(f"g_{p.a:x}", by_address[pair_key])
                if by_address is not None
                else None
            )
            if row is not None:
                created_a = _create(row, "create-a", p.a, rows_a, sections_a, index_a)
                created_b = _create(row, "create-b", p.b, rows_b, sections_b, index_b)
                fits = created_a["action"] != "conflict" and created_b["action"] != "conflict"
                rec.update(
                    action="create-both" if fits else "conflict",
                    name=row["name"],
                    size=row["size"],
                    type=row["type"],
                    kind=row["kind"],
                    section_a=created_a["section"],
                    section_b=created_b["section"],
                    evidence=row["evidence"],
                    a_row=f"0x{p.a:08x}",
                    b_row=f"0x{p.b:08x}",
                )
        out.append(rec)
    _check_proposals(out)
    return out


def _check_proposals(plan: list[dict[str, Any]]) -> None:
    """Reject all colliding proposals before any metadata or source is written."""
    for side in ("a", "b"):
        create_side = "create-" + side
        row_key = side + "_row"
        proposed = [p for p in plan if p["action"] in (create_side, "create-both")]
        if len(proposed) < 2:
            continue
        # Parse each range once and sweep in start order: only rows starting
        # before the current row ends can overlap it, so the scan is the
        # same overlapping pair set as the all-pairs check without its
        # O(n^2) re-parsing on large proposal lists.
        spans = sorted(
            (
                (
                    start := int(p[row_key], 16),
                    start + _extent_size(p),
                    p,
                )
                for p in proposed
            ),
            key=lambda span: (span[0], span[1]),
        )
        conflicts: set[int] = set()
        n_spans = len(spans)
        for i, (start, end, p) in enumerate(spans):
            p_sig = (p.get("name"), p.get("size"), p.get("type"), p.get("kind"), p.get("section"))
            for j in range(i + 1, n_spans):
                other, _other_end, q = spans[j]
                if other >= end:
                    break
                same = start == other and p_sig == (
                    q.get("name"),
                    q.get("size"),
                    q.get("type"),
                    q.get("kind"),
                    q.get("section"),
                )
                if not same:
                    conflicts.update((id(p), id(q)))
            if id(p) in conflicts:
                p["action"] = "conflict"
