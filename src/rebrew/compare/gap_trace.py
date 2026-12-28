"""gap_trace.py — where a function loses (or gains) length vs the reference.

Aligns the two instruction streams and prints our offset minus the
reference's at the start of each equal block.  The running gap is the
instrument for a LENGTH hypothesis, which neither ``rebrew test`` nor
``rebrew diagnose near`` can see: a function whose real COMDAT body is N bytes
short has its out-of-line jump table / case map N bytes early, moving every
4-byte relocated entry in it, while the object score stays flat.

Generalized from guild-rebrew's ``scripts/gaptrace.py`` (MSVC6/x86-32
campaign).  Arch-neutral: disassembly and reloc masking go through the
project's configured toolchain and format handlers.
"""

from __future__ import annotations

lazy import logging
lazy from collections.abc import Collection
lazy from pathlib import Path
lazy from typing import Any

import typer
lazy from capstone import CS_GRP_CALL, CS_GRP_JUMP

from rebrew.cli import (
    CFLAGS_HELP,
    SOURCE_HELP,
    TargetOption,
    console,
    error_exit,
    json_print,
    require_config,
    select_annotation,
)
lazy from rebrew.binary.analysis import extract_bytes
lazy from rebrew.compiler.compile import compile_to_obj
lazy from rebrew.formats.binary_loader import decode_binary_name, load_binary
lazy from rebrew.utils import TerminalTable, byte_size, counted, untrusted_ident

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  # Trace the gap between streams\n"
    "  rebrew diagnose gap src/game_dll/my_func.c\n\n"
    "  rebrew diagnose gap f.c --va 0x10009310 --size 42  # Override VA and size\n\n"
    '  rebrew diagnose gap f.c --cflags "/O1 /Gd" --json\n'
)


app = typer.Typer(
    help="Trace length-gap drift between object and reference instruction streams.",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)

_BRANCHES = frozenset(
    {
        "call",
        "jmp",
        "jz",
        "jnz",
        "je",
        "jne",
        "jl",
        "jle",
        "jg",
        "jge",
        "jb",
        "jbe",
        "ja",
        "jae",
        "js",
        "jns",
        "jo",
        "jno",
        "jp",
        "jnp",
        "jcxz",
        "loop",
        "loope",
        "loopne",
    }
)


def reference_window(cfg: Any, va: int) -> int | None:
    """Bytes from *va* to the next known function VA (the real body).

    For a function with an out-of-line jump table or case map the real body
    is longer than the metadata ``size`` (code only).  Comparing only the
    metadata window decodes table bytes as phantom instructions.
    """
    from rebrew.binary.asm import next_function_va

    nxt = next_function_va(cfg, va)
    return (nxt - va) if nxt else None


_EMPTY_INT_SET: frozenset[int] = frozenset()


def _masked_key(
    insn: Any,
    relocated: Collection[int],
    *,
    grp_call: int | None = None,
    grp_jump: int | None = None,
) -> bytes:
    """Arch-neutral key of a Capstone *insn*: its bytes with those at *relocated*
    offsets (into the instruction) and a branch's target operand blanked."""
    raw = (
        bytes(0 if at in relocated else byte for at, byte in enumerate(insn.bytes))
        if relocated
        else bytes(insn.bytes)
    )
    if grp_call is None or grp_jump is None:
        grp_call = CS_GRP_CALL
        grp_jump = CS_GRP_JUMP

    try:
        is_branch = bool(insn.group(grp_jump) or insn.group(grp_call))
    except Exception:
        logging.getLogger(__name__).debug(
            "capstone groups unreadable for %r at %s; falling back to mnemonic",
            getattr(insn, "mnemonic", "?"),
            getattr(insn, "address", "?"),
            exc_info=True,
        )
        is_branch = insn.mnemonic in _BRANCHES
    if not is_branch:
        return raw
    # Capstone returns plain ints; bare int() would truncate a float mock
    # (2.9 -> 2) or treat True as 1 and blank the wrong bytes. Reject anything
    # that is not a non-negative int and fall back to whole-insn blanking.
    imm_off = getattr(insn, "imm_offset", 0) or 0
    imm_sz = getattr(insn, "imm_size", 0) or 0
    if (
        type(imm_off) is int
        and type(imm_sz) is int
        and imm_off > 0
        and imm_sz > 0
        and imm_off + imm_sz <= len(raw)
    ):
        return raw[:imm_off] + (b"\x00" * imm_sz) + raw[imm_off + imm_sz :]
    return raw[:1] + b"\x00" * (len(raw) - 1)


def _insn_row(raw: bytes, mnemonic: str, op: str) -> dict[str, Any]:
    return {"mnemonic": mnemonic, "op_str": op, "size": len(raw)}


def _unrelocated_key(off: int, key: bytes, relocated: Collection[int]) -> bytes:
    if not relocated:
        return key
    return bytes(0 if off + at in relocated else byte for at, byte in enumerate(key))


def _first_fault_via_maps(
    ref_insns: list[tuple[int, bytes, str, str]],
    obj_insns: list[tuple[int, bytes, str, str]],
    relocated: Collection[int],
) -> dict[str, Any] | None:
    """Dict+sort reference: last insn wins on a duplicate offset; unsorted OK."""

    ref_at = {off: (raw, mnemonic, op) for off, raw, mnemonic, op in ref_insns}
    obj_at = {off: (raw, mnemonic, op) for off, raw, mnemonic, op in obj_insns}
    for off in sorted(set(ref_at) | set(obj_at)):
        ref = ref_at.get(off)
        obj = obj_at.get(off)
        if ref is None or obj is None or ref[1] != obj[1]:
            return {
                "ref_off": off if ref is not None else None,
                "obj_off": off if obj is not None else None,
                "reference": None if ref is None else _insn_row(*ref),
                "object": None if obj is None else _insn_row(*obj),
            }
        if ref[0] != obj[0] and _unrelocated_key(off, ref[0], relocated) != _unrelocated_key(
            off, obj[0], relocated
        ):
            return {
                "ref_off": off,
                "obj_off": off,
                "reference": _insn_row(*ref),
                "object": _insn_row(*obj),
            }
    return None


def _first_fault_merge(
    ref_insns: list[tuple[int, bytes, str, str]],
    obj_insns: list[tuple[int, bytes, str, str]],
    relocated: Collection[int],
) -> tuple[dict[str, Any] | None, bool]:
    """Two-pointer merge for strictly increasing offset streams (hot path).

    Returns ``(fault, True)`` when both streams stayed unique-ascending, or
    ``(None, False)`` when a duplicate/descending offset forces the maps path.
    """
    i = j = 0
    n_ref = len(ref_insns)
    n_obj = len(obj_insns)
    prev_ref = prev_obj = -1
    has_relocs = bool(relocated)
    while i < n_ref and j < n_obj:
        r_item = ref_insns[i]
        o_item = obj_insns[j]
        roff = r_item[0]
        ooff = o_item[0]
        if roff == ooff:
            if roff <= prev_ref or ooff <= prev_obj:
                return None, False
            prev_ref = roff
            prev_obj = ooff
            rraw = r_item[1]
            oraw = o_item[1]
            if r_item[2] != o_item[2] or (
                rraw != oraw
                and (
                    not has_relocs
                    or _unrelocated_key(roff, rraw, relocated)
                    != _unrelocated_key(roff, oraw, relocated)
                )
            ):
                return (
                    {
                        "ref_off": roff,
                        "obj_off": roff,
                        "reference": _insn_row(rraw, r_item[2], r_item[3]),
                        "object": _insn_row(oraw, o_item[2], o_item[3]),
                    },
                    True,
                )
            i += 1
            j += 1
        elif roff < ooff:
            if roff <= prev_ref:
                return None, False
            return (
                {
                    "ref_off": roff,
                    "obj_off": None,
                    "reference": _insn_row(r_item[1], r_item[2], r_item[3]),
                    "object": None,
                },
                True,
            )
        else:
            if ooff <= prev_obj:
                return None, False
            return (
                {
                    "ref_off": None,
                    "obj_off": ooff,
                    "reference": None,
                    "object": _insn_row(o_item[1], o_item[2], o_item[3]),
                },
                True,
            )
    if i < n_ref:
        roff, rraw, rm, rop = ref_insns[i]
        if roff <= prev_ref:
            return None, False
        return (
            {
                "ref_off": roff,
                "obj_off": None,
                "reference": _insn_row(rraw, rm, rop),
                "object": None,
            },
            True,
        )
    if j < n_obj:
        ooff, oraw, om, oop = obj_insns[j]
        if ooff <= prev_obj:
            return None, False
        return (
            {
                "ref_off": None,
                "obj_off": ooff,
                "reference": None,
                "object": _insn_row(oraw, om, oop),
            },
            True,
        )
    return None, True


def first_fault(
    ref_insns: list[tuple[int, bytes, str, str]],
    obj_insns: list[tuple[int, bytes, str, str]],
    relocated: Collection[int] = frozenset(),
    *,
    _via_maps: bool = False,
) -> dict[str, Any] | None:
    """First instruction that disagrees, aligned by address.

    The fault is the first instruction whose mnemonic or key differs. The key
    blanks a branch target, and both sides blank the bytes at the object's
    *relocated* offsets, where the reference holds the linked value. Both sides
    are walked in address order and paired while their offsets match.

    The hot path merges two strictly increasing streams (``_key_seq`` order)
    in linear time. Duplicate or unsorted offsets fall back to a dict+sort
    walk that keeps the historical last-wins rule. ``_via_maps`` forces that
    reference so a caller can prove the merge keeps the same verdict.
    """
    if _via_maps:
        return _first_fault_via_maps(ref_insns, obj_insns, relocated)
    fault, ok = _first_fault_merge(ref_insns, obj_insns, relocated)
    if ok:
        return fault
    return _first_fault_via_maps(ref_insns, obj_insns, relocated)


if __debug__:

    def _check_first_fault_merge_matches_maps() -> None:
        cases: tuple[
            tuple[
                list[tuple[int, bytes, str, str]],
                list[tuple[int, bytes, str, str]],
                Collection[int],
            ],
            ...,
        ] = (
            ([], [], frozenset()),
            ([(0, b"\xc3", "ret", "")], [(0, b"\xc3", "ret", "")], frozenset()),
            (
                [(0, b"\x90", "nop", ""), (1, b"\x40", "inc", "eax")],
                [(0, b"\x90", "nop", ""), (1, b"\x48", "dec", "eax")],
                frozenset(),
            ),
            (
                [(0, b"\x90", "nop", ""), (4, b"\xc3", "ret", "")],
                [(0, b"\x90", "nop", "")],
                frozenset(),
            ),
            (
                [(0, b"\x90", "nop", "")],
                [(0, b"\x90", "nop", ""), (4, b"\xc3", "ret", "")],
                frozenset(),
            ),
            (
                [(0, b"\xe8\x00\x00\x00\x00", "call", "0")],
                [(0, b"\xe8\x11\x22\x33\x44", "call", "0")],
                frozenset({1, 2, 3, 4}),
            ),
            (
                [(0, b"\xb8\x00\x00\x00\x00", "mov", "eax, 0")],
                [(0, b"\xb8\x01\x00\x00\x00", "mov", "eax, 1")],
                frozenset(),
            ),
            # Duplicate offsets force the maps fallback (last-wins).
            (
                [(0, b"\x90", "nop", ""), (0, b"\x40", "inc", "eax")],
                [(0, b"\x90", "nop", ""), (0, b"\x48", "dec", "eax")],
                frozenset(),
            ),
        )
        for ref, obj, relocated in cases:
            fast = first_fault(ref, obj, relocated)
            slow = first_fault(ref, obj, relocated, _via_maps=True)
            if fast != slow:
                raise AssertionError(
                    f"first_fault merge diverged from maps reference "
                    f"for ref={ref!r} obj={obj!r} relocated={relocated!r}: "
                    f"fast={fast!r} slow={slow!r}"
                )

    _check_first_fault_merge_matches_maps()


def trace_gaps(
    ref_insns: list[tuple[int, bytes, str, str]], obj_insns: list[tuple[int, bytes, str, str]]
) -> list[dict[str, Any]]:
    """Align two (offset, key, mnemonic, op_str) streams; return gap events."""
    from rapidfuzz.distance import LCSseq

    events: list[dict[str, Any]] = []
    last_gap: int | None = None
    i = j = 0
    for mb in LCSseq.opcodes(
        [k for _, k, _, _ in ref_insns], [k for _, k, _, _ in obj_insns]
    ).as_matching_blocks():
        ai, bj, size = mb.a, mb.b, mb.size
        tag = ""
        if i < ai and j < bj:
            tag = "replace"
        elif i < ai:
            tag = "delete"
        elif j < bj:
            tag = "insert"
        if tag:
            events.append(
                {
                    "type": tag,
                    "ref_range": [i, ai],
                    "obj_range": [j, bj],
                    "ref_off": ref_insns[i][0] if i < len(ref_insns) else None,
                    "obj_off": obj_insns[j][0] if j < len(obj_insns) else None,
                }
            )
        i, j = ai + size, bj + size
        if size:
            gap = obj_insns[bj][0] - ref_insns[ai][0]
            if gap != last_gap:
                events.append(
                    {
                        "type": "gap",
                        "gap": gap,
                        "ref_off": ref_insns[ai][0],
                        "obj_off": obj_insns[bj][0],
                        "mnemonic": ref_insns[ai][2],
                        "op_str": ref_insns[ai][3],
                    }
                )
                last_gap = gap
    return events


_MAYBE_BRANCH_PREFIXES: tuple[str, ...] = ("j", "call", "loop", "b", "bl", "cb", "tb")
_BRANCH_FIRST_CHARS: frozenset[str] = frozenset("jclbt")
_ZERO_PAD: tuple[bytes, ...] = tuple(b"\x00" * n for n in range(16))


def _key_seq(
    md: Any, code: bytes, va: int, relocated: set[int]
) -> list[tuple[int, bytes, str, str]]:
    """``(offset, key, mnemonic, op_str)`` per instruction of *code* at *va*; *relocated*
    holds the offsets of relocated bytes, wherever they fall in an instruction."""
    seq: list[tuple[int, bytes, str, str]] = []
    append = seq.append
    has_relocs = bool(relocated)

    if hasattr(md, "disasm_lite"):
        # Pre-mask relocated byte offsets once instead of probing ``relocated``
        # per byte of every decoded instruction.
        if has_relocs:
            buf = bytearray(code)
            code_len = len(buf)
            for r in relocated:
                if 0 <= r < code_len:
                    buf[r] = 0
            masked = bytes(buf)
        else:
            masked = code
        is_x86 = getattr(md, "arch", None) == 3  # capstone.CS_ARCH_X86 == 3
        first_chars = _BRANCH_FIRST_CHARS
        prefixes = _MAYBE_BRANCH_PREFIXES
        zero_pad = _ZERO_PAD
        for address, size, mnemonic, op_str in md.disasm_lite(code, va):
            off = address - va
            if not mnemonic or mnemonic[0] not in first_chars or not mnemonic.startswith(prefixes):
                append((off, masked[off : off + size], mnemonic, op_str))
                continue
            if is_x86:
                op0 = code[off]
                if (op0 in (0xE8, 0xE9) and size == 5) or (
                    (op0 == 0xEB or 0x70 <= op0 <= 0x7F) and size == 2
                ):
                    append((off, masked[off : off + 1] + zero_pad[size - 1], mnemonic, op_str))
                    continue
                if op0 == 0x0F and size == 6 and 0x80 <= code[off + 1] <= 0x8F:
                    append((off, masked[off : off + 2] + b"\x00\x00\x00\x00", mnemonic, op_str))
                    continue
                if op0 == 0xFF and mnemonic in ("call", "jmp") and size <= 15:
                    append((off, masked[off : off + 1] + zero_pad[size - 1], mnemonic, op_str))
                    continue
                if mnemonic[0] in ("b", "t") or mnemonic.startswith("cb"):
                    append((off, masked[off : off + size], mnemonic, op_str))
                    continue
            raw = code[off : off + size]
            insn = next(md.disasm(raw, address, count=1), None)
            if insn is not None:
                inside: Collection[int] = (
                    {k for k in range(size) if off + k in relocated}
                    if has_relocs
                    else _EMPTY_INT_SET
                )
                append(
                    (
                        off,
                        _masked_key(insn, inside, grp_call=CS_GRP_CALL, grp_jump=CS_GRP_JUMP),
                        mnemonic,
                        op_str,
                    )
                )
        return seq

    for insn in md.disasm(code, va):
        off = insn.address - va
        inside_fb: Collection[int] = (
            {k for k in range(insn.size) if off + k in relocated} if has_relocs else _EMPTY_INT_SET
        )
        append(
            (
                off,
                _masked_key(insn, inside_fb, grp_call=CS_GRP_CALL, grp_jump=CS_GRP_JUMP),
                insn.mnemonic,
                insn.op_str,
            )
        )
    return seq


def _real_end(seq: list[tuple[int, bytes, str, str]]) -> str:
    if not seq:
        return "0"
    off, raw, _, _ = seq[-1]
    return hex(off + len(raw))


def _obj_text(obj_path: str) -> tuple[bytes, set[int]]:
    """(``.text`` body, reloc-offset set) of the section that defines code.

    A translation unit can emit several ``.text*`` sections: a lead pad or
    other filler becomes its own section ahead of the function, so taking the
    first one traces padding instead of the body. Prefer the section that
    defines function symbols, and fall back to the first text section when no
    section does.
    """
    from rebrew.formats.binary_loader import lief

    binary = lief.parse(obj_path)
    if binary is None:
        return b"", set()

    texts = []
    for number, section in enumerate(binary.sections, start=1):
        name = decode_binary_name(section.name)
        if name.startswith(".text"):
            texts.append((number, section))

    functions: dict[int, int] = {number: 0 for number, _ in texts}
    for symbol in binary.symbols:
        section_idx = getattr(symbol, "section_idx", None)
        if section_idx is None or not getattr(symbol, "is_function", False):
            continue
        if section_idx in functions:
            functions[section_idx] += 1

    chosen = texts[0][1] if texts else None
    if functions and any(functions.values()):
        most = max(functions.values())
        for number, section in texts:
            if functions[number] == most:
                chosen = section
                break
    if chosen is None:
        return b"", set()

    rels: set[int] = set()
    for r in getattr(chosen, "relocations", ()):
        rels.update(range(r.address, r.address + 4))
    return bytes(chosen.content), rels


@app.callback(invoke_without_command=True)
def main(
    source: str = typer.Argument(..., help=SOURCE_HELP),
    va: str | None = typer.Option(None, "--va", help="Target VA in hex (default: from metadata)"),
    size: int | None = typer.Option(None, "--size", help="Window in bytes (default: real body)"),
    cflags: str | None = typer.Option(None, "--cflags", help=CFLAGS_HELP),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Print the length-gap trace of SOURCE against the reference function."""
    cfg = require_config(target=target, json_mode=json_output)
    path, sel, va_int = select_annotation(cfg, source, va, json_mode=json_output)
    if va_int is None:
        error_exit("Need a VA (from the annotation or --va)", json_mode=json_output)

    real = reference_window(cfg, va_int)
    if size is None:
        if real is None:
            error_exit("Cannot derive window: no next function; pass --size", json_mode=json_output)
        size = real
    elif real and size != real:
        console.print(
            f"note: the size is {byte_size(size)}, but the next function starts after "
            f"{byte_size(real)} ({real - size:+,}). Without a size, rebrew takes the {byte_size(real)}."
        )

    info = load_binary(cfg.target_binary)

    from rebrew.compiler.overrides import resolve_compile_overrides

    # Same fallback chain as test/verify/diagnose near so module presets and
    # library overrides cannot make diagnose gap disagree with those tools.
    toolchain_name, cflags_str = resolve_compile_overrides(
        cfg, path.resolve().parent, sel.toolchain, cflags or sel.cflags or None, sel.module
    )
    flags = cflags_str.split()
    workdir = Path(cfg.root) / ".rebrew" / "gaptrace"
    workdir.mkdir(parents=True, exist_ok=True)
    obj_path, err = compile_to_obj(
        cfg, path, flags, workdir, use_cache=False, toolchain=toolchain_name
    )
    if obj_path is None:
        error_exit(f"Compile failed: {err}", json_mode=json_output)

    from rebrew.binary.analysis import capstone_for

    # One decoder and one key for both streams, so equal instructions key equal.
    md = capstone_for(info)
    body, rels = _obj_text(obj_path)
    # The streams share offsets up to the first gap, so the object's relocated bytes
    # are masked on the reference too: an absolute operand keys equal on both sides.
    ref_seq = _key_seq(md, extract_bytes(info, va_int, size), va_int, rels)
    obj_seq = _key_seq(md, body, va_int, rels)

    events = trace_gaps(ref_seq, obj_seq)
    fault = first_fault(ref_seq, obj_seq, rels)
    payload = {
        "va": hex(va_int),
        "size": size,
        "fault": fault,
        "reference_insns": len(ref_seq),
        "object_insns": len(obj_seq),
        "reference_code_end": _real_end(ref_seq),
        "object_code_end": _real_end(obj_seq),
        "events": events,
    }
    if json_output:
        json_print(payload)
        return
    console.print(
        f"Instructions: {len(ref_seq)} in the target, {len(obj_seq)} built "
        "(both include trailing alignment fill)"
    )
    console.print(f"Code ends at: {_real_end(ref_seq)} in the target, {_real_end(obj_seq)} built")
    if fault is None:
        console.print("The instructions agree.")
    else:
        ref_side = fault["reference"]
        obj_side = fault["object"]
        ref_text = "nothing" if ref_side is None else _instruction(ref_side)
        obj_text = "nothing" if obj_side is None else _instruction(obj_side)
        console.print(
            f"First difference at target offset {_offset(fault['ref_off'])}: "
            f"target {ref_text}, built {obj_text}"
        )
    table = TerminalTable()
    for label in ("Change", "Target", "Built", "From here on"):
        table.add_column(label, no_wrap=True)
    for ev in events:
        if ev["type"] == "gap":
            shift, following = f"{ev['gap']:+d} B", _instruction(ev)
        else:
            counts = [end - start for start, end in (ev["ref_range"], ev["obj_range"])]
            shift = _count_change(*counts)
            following = ""
        table.add_row(shift, _offset(ev["ref_off"]), _offset(ev["obj_off"]), following)
    if table.row_count:
        console.print()
        console.print(table)


def _count_change(target: int, built: int) -> str:
    """How many instructions the build has in place of *target* ones."""
    if target and built:
        return f"{counted(target, 'instruction')} became {built}"
    return f"{'-' if target else '+'}{counted(target or built, 'instruction')}"


def _offset(value: int | None) -> str:
    """An instruction offset, or ``end`` past the last instruction."""
    return "end" if value is None else f"{value:#06x}"


def _instruction(row: dict[str, Any]) -> str:
    """Mnemonic and operands as literal text: Rich reads ``[rdx + 1]`` as markup."""
    return untrusted_ident(f"{row['mnemonic']} {row['op_str']}".strip())


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
