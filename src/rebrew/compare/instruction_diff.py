"""Instruction-level comparison of a function's target bytes and its rebuilt bytes.

Both sides are decoded at the function's VA with the same capstone handle the
``asm`` listing uses, aligned with :class:`rebrew.compare.alignment.AlignedMatcher`
over :func:`rebrew.compare.alignment.normalize_instruction` texts, and each aligned
pair is classified with the relocation masking of the byte verdict: a pair
whose bytes differ only inside the rebuilt side's relocation fields is
``equal`` with ``reloc``.  Operand registers and numbers are marked with
character spans and a ``value`` id shared by both sides.  A rebuilt instruction
holding relocation fields names their symbols.
"""

from __future__ import annotations

import functools
import re
lazy import bisect
lazy from collections.abc import Iterable, Mapping
lazy from typing import Any

lazy from rebrew.binary.analysis import Insn
lazy from rebrew.binary.cfg_ged import ImageReader
lazy from rebrew.compiler.compile import CompareResult

#: Bytes of each side the comparison decodes; a longer side is cut there and
#: the answer says ``truncated``.
MAX_BYTES = 8192

#: Width of one relocation field: the span ``rebrew test`` masks per offset.
RELOC_FIELD_BYTES = 4

#: Mnemonic of the pseudo-instruction holding bytes that do not decode.
DATA_MNEMONIC = "db"

#: Highest capstone register id probed for register names (every ISA rebrew
#: supports numbers its registers below this).
_MAX_REGISTER_ID = 1024

# A signed number (hex or decimal) or an identifier, as capstone prints operands.
_TOKEN_RE = re.compile(r"-?0x[0-9a-fA-F]+|-?\d+|[A-Za-z_$%][\w.$]*")


#: Bounds the register-set memo: *cs_arch*/*cs_mode* arrive as config strings
#: (``cfg.capstone_arch`` spellings), so a string-keyed memo grows without
#: bound on junk spellings and duplicates one arch across its spellings.
_REGISTER_NAMES_CACHE_MAX = 64


@functools.lru_cache(maxsize=_REGISTER_NAMES_CACHE_MAX)
def _register_names(cs_arch: int, cs_mode: int) -> frozenset[str]:
    from rebrew.binary.analysis import capstone_handle

    md = capstone_handle(cs_arch, cs_mode)
    names = (md.reg_name(reg) for reg in range(1, _MAX_REGISTER_ID))
    return frozenset(name.lower() for name in names if name)


def _decode(
    code: bytes,
    va: int,
    cs_arch: str | int,
    cs_mode: str | int,
    read_image: ImageReader | None,
    resolved: bytes | None,
) -> list[Insn]:
    """Every byte of *code* as listing rows (:func:`rebrew.binary.cfg_ged.listing_items`):
    instructions, jump-table entries, and one ``db`` per undecodable stretch."""
    from rebrew.binary.cfg_ged import listing_items

    return listing_items(code, va, cs_arch, cs_mode, read_image, resolved).rows


def _tokens(insn: Insn, registers: frozenset[str]) -> list[tuple[int, int, str, Any]]:
    """``(start, end, kind, value)`` of each register and number in the operands.

    A ``db`` tail's operands are raw hex bytes, not operands: it has none.
    """
    out: list[tuple[int, int, str, Any]] = []
    if insn.mnemonic == DATA_MNEMONIC:
        return out
    for match in _TOKEN_RE.finditer(insn.op_str):
        text = match.group()
        if text[0] in "-0123456789":
            out.append((match.start(), match.end(), "immediate", int(text, 0)))
        else:
            lowered = text.lstrip("$%").lower()
            if lowered in registers:
                out.append((match.start(), match.end(), "register", lowered))
    return out


def _masked(raw: bytes, start: int, relocs: set[int]) -> bytes:
    """*raw* (at offset *start* of the rebuilt code) with relocation bytes zeroed.

    Zeroes only the relocation offsets that land in this span instead of
    rebuilding byte by byte: *relocs* is one function's fields (a handful
    of 4-byte spans), so the scan is O(relocs), not O(len(raw)).
    """
    if not relocs:
        return raw
    out = bytearray(raw)
    end = start + len(raw)
    for offset in relocs:
        if start <= offset < end:
            out[offset - start] = 0
    return bytes(out)


def instruction_diff(
    target: bytes,
    rebuilt: bytes,
    *,
    va: int,
    cs_arch: str | int,
    cs_mode: str | int,
    reloc_offsets: Iterable[int] = (),
    invalid_reloc_offsets: Iterable[int] = (),
    read_image: ImageReader | None = None,
    self_relocations: Mapping[int, int] | None = None,
    reloc_symbols: Mapping[int, str] | None = None,
) -> dict[str, Any]:
    """Both instruction lists, their alignment rows and operand spans.

    *reloc_offsets* and *invalid_reloc_offsets* are start offsets in
    *rebuilt* of relocation fields (``CompareResult.reloc_offsets`` and
    ``inv_reloc_offsets``); a pair touching an invalid one is a ``replace``,
    as the byte verdict counts it a mismatch.  Jump tables are data rows on
    both sides; *read_image* reads a table that extends past the code, and
    *self_relocations* (``CompareResult.self_relocations``) gives the
    rebuilt side's references to its own labels, which an unlinked object
    leaves unset: its tables resolve as the target's do, its operands show
    the labels' addresses while its ``bytes`` stay the object's, and a pair
    whose resolved bytes equal the target's is ``equal`` without ``reloc``.
    The byte verdict is not computed here.  *reloc_symbols*
    names the symbol of each relocation field by its start offset in *rebuilt*
    (``CompareResult.reloc_symbols``): a rebuilt instruction holding fields
    lists their nonempty names in ``symbols``, in byte order.
    """
    from rebrew.binary.cfg_ged import apply_self_relocations
    from rebrew.compare.alignment import AlignedMatcher, normalize_instruction

    truncated = len(target) > MAX_BYTES or len(rebuilt) > MAX_BYTES
    rebuilt = rebuilt[:MAX_BYTES]
    resolved = apply_self_relocations(rebuilt, va, self_relocations) if self_relocations else None
    left = _decode(target[:MAX_BYTES], va, cs_arch, cs_mode, read_image, None)
    right = _decode(rebuilt, va, cs_arch, cs_mode, read_image, resolved)
    relocs = {o + i for o in reloc_offsets for i in range(RELOC_FIELD_BYTES)}
    invalid = {o + i for o in invalid_reloc_offsets for i in range(RELOC_FIELD_BYTES)}

    linked = rebuilt if resolved is None else resolved

    def pair_row(i: int, j: int) -> dict[str, Any]:
        a, b = left[i], right[j]
        start = b.va - va
        span = range(start, start + b.size)
        valid = not any(o in invalid for o in span)
        if a.raw == b.raw or (valid and a.raw == linked[start : start + b.size]):
            return {"op": "equal", "left": i, "right": j}
        if (
            a.size == b.size
            and valid
            and _masked(a.raw, start, relocs) == _masked(b.raw, start, relocs)
        ):
            return {"op": "equal", "left": i, "right": j, "reloc": True}
        return {"op": "replace", "left": i, "right": j}

    # A function repeats few distinct instruction texts: each is normalized and
    # tokenized once per diff.  The token lists are shared and only read.
    normalized: dict[tuple[str, str], str] = {}
    parsed: dict[tuple[bool, str], list[tuple[int, int, str, Any]]] = {}
    from rebrew.binary.analysis import resolve_capstone

    registers = _register_names(resolve_capstone(cs_arch), resolve_capstone(cs_mode))

    def normal(insn: Insn) -> str:
        key = (insn.mnemonic, insn.op_str)
        text = normalized.get(key)
        if text is None:
            text = normalized[key] = normalize_instruction(insn)
        return text

    def tokens(insn: Insn) -> list[tuple[int, int, str, Any]]:
        key = (insn.mnemonic == DATA_MNEMONIC, insn.op_str)
        found = parsed.get(key)
        if found is None:
            found = parsed[key] = _tokens(insn, registers)
        return found

    rows: list[dict[str, Any]] = []
    matcher = AlignedMatcher(
        a=[normal(i) for i in left], b=[normal(i) for i in right], autojunk=False
    )
    for _tag, i1, i2, j1, j2 in matcher.get_opcodes():
        paired = min(i2 - i1, j2 - j1)
        rows.extend(pair_row(i1 + k, j1 + k) for k in range(paired))
        rows.extend({"op": "delete", "left": i, "right": None} for i in range(i1 + paired, i2))
        rows.extend({"op": "insert", "left": None, "right": j} for j in range(j1 + paired, j2))

    left_tokens = [tokens(i) for i in left]
    right_tokens = [tokens(i) for i in right]
    values: dict[tuple[str, Any], int] = {}
    left_spans: list[list[dict[str, Any]]] = [[] for _ in left]
    right_spans: list[list[dict[str, Any]]] = [[] for _ in right]

    def spans(
        tokens: list[tuple[int, int, str, Any]], other: list[tuple[int, int, str, Any]] | None
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        same_shape = other is not None and [t[2] for t in tokens] == [t[2] for t in other]
        for index, (start, end, kind, value) in enumerate(tokens):
            span: dict[str, Any] = {
                "start": start,
                "end": end,
                "kind": kind,
                "value": values.setdefault((kind, value), len(values)),
            }
            if other is not None and (not same_shape or other[index][3] != value):
                span["changed"] = True
            out.append(span)
        return out

    for row in rows:
        i, j = row["left"], row["right"]
        compared = row["op"] == "replace" or row.get("reloc", False)
        if i is not None:
            left_spans[i] = spans(
                left_tokens[i], right_tokens[j] if compared and j is not None else None
            )
        if j is not None:
            right_spans[j] = spans(
                right_tokens[j], left_tokens[i] if compared and i is not None else None
            )

    def listing(insns: list[Insn], all_spans: list[list[dict[str, Any]]]) -> list[dict[str, Any]]:
        return [
            {
                "offset": insn.va - va,
                "bytes": insn.raw.hex(),
                "mnemonic": insn.mnemonic,
                "operands": insn.op_str,
                "spans": insn_spans,
            }
            for insn, insn_spans in zip(insns, all_spans, strict=True)
        ]

    rebuilt_listing = listing(right, right_spans)
    named = sorted((offset, name) for offset, name in (reloc_symbols or {}).items() if name)
    named_offsets = [offset for offset, _name in named]
    for insn, entry in zip(right, rebuilt_listing, strict=True):
        start = insn.va - va
        lo = bisect.bisect_left(named_offsets, start)
        hi = bisect.bisect_left(named_offsets, start + insn.size, lo=lo)
        if lo < hi:
            entry["symbols"] = [name for _offset, name in named[lo:hi]]

    return {
        "max_bytes": MAX_BYTES,
        "truncated": truncated,
        "original": listing(left, left_spans),
        "rebuilt": rebuilt_listing,
        "rows": rows,
    }


def record_instructions(cfg: Any, result: CompareResult, target: bytes, va: int) -> None:
    """Set ``result.instructions`` unless the rebuild is ``EXACT`` or produced no code.

    An ``EXACT`` rebuild is the original byte for byte: its comparison is the
    original listing against itself, which a reader gets from the target
    alone (the ``rebrew.instruction_listing`` op), so it is not recorded.
    """
    from rebrew.formats.binary_loader import extract_raw_bytes

    rebuilt = result.full_obj_bytes if result.full_obj_bytes is not None else result.obj_bytes
    if result.status == "EXACT" or not rebuilt:
        return
    result.instructions = instruction_diff(
        target,
        rebuilt,
        va=va,
        cs_arch=cfg.capstone_arch,
        cs_mode=cfg.capstone_mode,
        reloc_offsets=result.reloc_offsets or [],
        invalid_reloc_offsets=result.inv_reloc_offsets,
        read_image=functools.partial(extract_raw_bytes, cfg.target_binary),
        self_relocations=result.self_relocations,
        reloc_symbols=result.reloc_symbols,
    )
