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
lazy import contextlib
lazy from collections.abc import Iterable, Mapping
lazy from typing import Any

lazy from rebrew.binary.analysis import Insn
lazy from rebrew.binary.cfg_ged import ImageReader
lazy from rebrew.compiler.compile import CompareResult
lazy from rebrew.utils import parse_int_literal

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


@functools.lru_cache(maxsize=4096)
def _tokenize_op_str(
    op_str: str, registers: frozenset[str]
) -> tuple[tuple[int, int, str, Any], ...]:
    """Cached ``(start, end, kind, value)`` tokenization of one operand string."""
    if not op_str:
        return ()
    out: list[tuple[int, int, str, Any]] = []
    append = out.append
    for match in _TOKEN_RE.finditer(op_str):
        text = match.group()
        c0 = text[0]
        if "0" <= c0 <= "9" or c0 == "-":
            # parse_int_literal: Capstone prints decimal and 0x-hex; bare
            # int(text, 0) raises on a leading-zero decimal ("08") and accepts
            # underscores ("1_0") that no disassembly emits.
            with contextlib.suppress(ValueError):
                append((match.start(), match.end(), "immediate", parse_int_literal(text)))
        else:
            lowered = (text.lstrip("$%") if c0 in "$%" else text).lower()
            if lowered in registers:
                append((match.start(), match.end(), "register", lowered))
    return tuple(out)


def _masked(raw: bytes, start: int, sorted_relocs: list[int]) -> bytes:
    """*raw* (at offset *start* of the rebuilt code) with relocation bytes zeroed.

    Binary-searches *sorted_relocs* to zero only the offsets inside
    ``[start, start + len(raw))`` in O(log R + k) instead of scanning every
    relocation offset in the function per mismatched instruction.
    """
    if not sorted_relocs:
        return raw
    idx = bisect.bisect_left(sorted_relocs, start)
    n = len(sorted_relocs)
    end = start + len(raw)
    if idx >= n or sorted_relocs[idx] >= end:
        return raw
    out = bytearray(raw)
    while idx < n:
        offset = sorted_relocs[idx]
        if offset >= end:
            break
        out[offset - start] = 0
        idx += 1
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
    from rebrew.binary.analysis import resolve_capstone
    from rebrew.binary.cfg_ged import apply_self_relocations
    from rebrew.compare.alignment import AlignedMatcher, normalize_instruction

    truncated = len(target) > MAX_BYTES or len(rebuilt) > MAX_BYTES
    rebuilt = rebuilt[:MAX_BYTES]
    resolved = apply_self_relocations(rebuilt, va, self_relocations) if self_relocations else None
    left = _decode(target[:MAX_BYTES], va, cs_arch, cs_mode, read_image, None)
    right = _decode(rebuilt, va, cs_arch, cs_mode, read_image, resolved)
    sorted_relocs = sorted({o + i for o in reloc_offsets for i in range(RELOC_FIELD_BYTES)})
    invalid = {o + i for o in invalid_reloc_offsets for i in range(RELOC_FIELD_BYTES)}
    has_invalid = bool(invalid)
    # Sorted byte offsets: the per-instruction overlap test below is one
    # bisect instead of probing every byte of the instruction.
    sorted_invalid = sorted(invalid)
    has_resolved = resolved is not None
    has_relocs = bool(sorted_relocs)

    # A function repeats few distinct instruction texts: each is normalized
    # once per diff.
    normalized: dict[tuple[str, str], str] = {}
    norm_get = normalized.get
    left_norm: list[str] = []
    left_norm_append = left_norm.append
    for insn in left:
        key = (insn.mnemonic, insn.op_str)
        text = norm_get(key)
        if text is None:
            text = normalized[key] = normalize_instruction(insn)
        left_norm_append(text)
    right_norm: list[str] = []
    right_norm_append = right_norm.append
    for insn in right:
        key = (insn.mnemonic, insn.op_str)
        text = norm_get(key)
        if text is None:
            text = normalized[key] = normalize_instruction(insn)
        right_norm_append(text)

    rows: list[dict[str, Any]] = []
    rows_append = rows.append
    matcher = AlignedMatcher(a=left_norm, b=right_norm, autojunk=False)
    for _tag, i1, i2, j1, j2 in matcher.get_opcodes():
        paired = min(i2 - i1, j2 - j1)
        for k in range(paired):
            i = i1 + k
            j = j1 + k
            a = left[i]
            b = right[j]
            if a.raw == b.raw:
                rows_append({"op": "equal", "left": i, "right": j})
                continue
            start = b.va - va
            if not has_invalid:
                valid = True
            else:
                _idx = bisect.bisect_left(sorted_invalid, start)
                valid = _idx >= len(sorted_invalid) or sorted_invalid[_idx] >= start + b.size
            if (
                has_resolved
                and valid
                and resolved is not None
                and a.raw == resolved[start : start + b.size]
            ):
                rows_append({"op": "equal", "left": i, "right": j})
            elif (
                has_relocs
                and a.size == b.size
                and valid
                and _masked(a.raw, start, sorted_relocs) == _masked(b.raw, start, sorted_relocs)
            ):
                rows_append({"op": "equal", "left": i, "right": j, "reloc": True})
            else:
                rows_append({"op": "replace", "left": i, "right": j})
        for i in range(i1 + paired, i2):
            rows_append({"op": "delete", "left": i, "right": None})
        for j in range(j1 + paired, j2):
            rows_append({"op": "insert", "left": None, "right": j})

    registers = _register_names(resolve_capstone(cs_arch), resolve_capstone(cs_mode))
    tokenize = _tokenize_op_str
    data_mnem = DATA_MNEMONIC
    left_tokens = [
        () if (insn.mnemonic == data_mnem or not insn.op_str) else tokenize(insn.op_str, registers)
        for insn in left
    ]
    right_tokens = [
        () if (insn.mnemonic == data_mnem or not insn.op_str) else tokenize(insn.op_str, registers)
        for insn in right
    ]
    values: dict[tuple[str, Any], int] = {}
    values_get = values.get
    plain_cache: dict[
        tuple[tuple[int, int, str, Any], ...], tuple[tuple[int, int, str, int], ...]
    ] = {}
    plain_cache_get = plain_cache.get
    left_spans: list[list[dict[str, Any]]] = [[] for _ in left]
    right_spans: list[list[dict[str, Any]]] = [[] for _ in right]

    def _spans_compared(
        toks: tuple[tuple[int, int, str, Any], ...],
        other: tuple[tuple[int, int, str, Any], ...],
    ) -> list[dict[str, Any]]:
        same_shape = len(toks) == len(other) and all(
            a[2] == b[2] for a, b in zip(toks, other, strict=True)
        )
        out: list[dict[str, Any]] = []
        for index, (start, end, kind, value) in enumerate(toks):
            vkey = (kind, value)
            vid = values_get(vkey)
            if vid is None:
                vid = len(values)
                values[vkey] = vid
            if not same_shape or other[index][3] != value:
                out.append(
                    {"start": start, "end": end, "kind": kind, "value": vid, "changed": True}
                )
            else:
                out.append({"start": start, "end": end, "kind": kind, "value": vid})
        return out

    def _spans_plain(toks: tuple[tuple[int, int, str, Any], ...]) -> list[dict[str, Any]]:
        cached = plain_cache_get(toks)
        if cached is None:
            resolved_toks: list[tuple[int, int, str, int]] = []
            for start, end, kind, value in toks:
                vkey = (kind, value)
                vid = values_get(vkey)
                if vid is None:
                    vid = len(values)
                    values[vkey] = vid
                resolved_toks.append((start, end, kind, vid))
            cached = tuple(resolved_toks)
            plain_cache[toks] = cached
        return [
            {"start": start, "end": end, "kind": kind, "value": vid}
            for start, end, kind, vid in cached
        ]

    for row in rows:
        i = row["left"]
        j = row["right"]
        compared = row["op"] == "replace" or "reloc" in row
        if compared and i is not None and j is not None:
            lt = left_tokens[i]
            rt = right_tokens[j]
            if lt:
                left_spans[i] = _spans_compared(lt, rt)
            if rt:
                right_spans[j] = _spans_compared(rt, lt)
        else:
            if i is not None:
                lt = left_tokens[i]
                if lt:
                    left_spans[i] = _spans_plain(lt)
            if j is not None:
                rt = right_tokens[j]
                if rt:
                    right_spans[j] = _spans_plain(rt)

    def _listing(side: Any, spans: Any) -> list[dict[str, Any]]:
        return [
            {
                "offset": insn.va - va,
                "bytes": insn.raw.hex(),
                "mnemonic": insn.mnemonic,
                "operands": insn.op_str,
                "spans": insn_spans,
            }
            for insn, insn_spans in zip(side, spans, strict=True)
        ]

    rebuilt_listing = _listing(right, right_spans)
    if reloc_symbols:
        named = sorted((offset, name) for offset, name in reloc_symbols.items() if name)
        if named:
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
        "original": _listing(left, left_spans),
        "rebuilt": rebuilt_listing,
        "rows": rows,
    }


def record_instructions(cfg: Any, result: CompareResult, target: bytes, va: int) -> None:
    """Set ``result.instructions`` unless the rebuild is ``EXACT`` or produced no code.

    An ``EXACT`` rebuild is the original byte for byte: its comparison is the
    original listing against itself, which a reader gets from the target
    alone (the ``rebrew.instruction_listing`` op), so it is not recorded.
    """
    rebuilt = result.full_obj_bytes if result.full_obj_bytes is not None else result.obj_bytes
    if result.status == "EXACT" or not rebuilt:
        return
    from rebrew.formats.binary_loader import extract_raw_bytes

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
