"""float_const.py — find floating-point constants referenced from code.

Adapted from reccmp (isledecomp/reccmp, MIT License)
``analysis/float_const.py``.

x87 instructions with a memory operand that falls in the ``D8``-``DF``
two-byte opcode space can reference a constant instead of a variable.
Capstone walks those instructions; a pointer that lands in a read-only
data region is a constant. Complements :mod:`rebrew.source.inline_strings`
(strings, not floats) for data annotation.
"""

from __future__ import annotations

from dataclasses import dataclass
lazy import bisect
lazy import struct
lazy from collections.abc import Callable, Iterator, Sequence

SINGLE_PRECISION_OPCODES = frozenset(
    [
        (0xD8, 0x05),  # fadd
        (0xD8, 0x0D),  # fmul
        (0xD8, 0x15),  # fcom
        (0xD8, 0x1D),  # fcomp
        (0xD8, 0x25),  # fsub
        (0xD8, 0x2D),  # fsubr
        (0xD8, 0x35),  # fdiv
        (0xD8, 0x3D),  # fdivr
        (0xD9, 0x05),  # fld
    ]
)

DOUBLE_PRECISION_OPCODES = frozenset(
    [
        (0xDC, 0x05),  # fadd
        (0xDC, 0x0D),  # fmul
        (0xDC, 0x15),  # fcom
        (0xDC, 0x1D),  # fcomp
        (0xDC, 0x25),  # fsub
        (0xDC, 0x2D),  # fsubr
        (0xDC, 0x35),  # fdiv
        (0xDC, 0x3D),  # fdivr
        (0xDD, 0x05),  # fld
    ]
)

FLOAT_OPCODES = frozenset([*SINGLE_PRECISION_OPCODES, *DOUBLE_PRECISION_OPCODES])

# Capstone reports a disp32 as a signed value. Image addresses are unsigned.
_DISP32_MASK = 0xFFFFFFFF


@dataclass(frozen=True, slots=True)
class FloatInstruction:
    """One float instruction referencing an absolute address."""

    address: int  # VA of the instruction
    opcode: tuple[int, int]
    pointer: int  # absolute address of the operand
    disp_offset: int = 2  # byte offset of that disp32 within the instruction


@dataclass(frozen=True, slots=True)
class FloatConstant:
    """A constant float value discovered via a code reference."""

    address: int
    size: int  # 4 (single) or 8 (double)
    value: float


def find_float_instructions_in_buffer(buf: bytes, base_addr: int = 0) -> Iterator[FloatInstruction]:
    """Scan *buf* for float instructions with an absolute memory operand.

    Capstone (x86-32, ``detail=True``) decides instruction boundaries, operand
    form, and ``disp_offset`` (accounting for any segment or operand-size
    prefixes without manual prefix decoding).
    """
    if not buf:
        return
    from capstone.x86 import X86_OP_MEM, X86_REG_INVALID

    from rebrew.binary.analysis import capstone_for
    from rebrew.utils import try_parse_int

    for insn in capstone_for().disasm(buf, base_addr):
        if insn.id == 0:
            continue
        # try_parse_int: bare int() truncates a float disp and reads True as 1,
        # which would pull the wrong opcode bytes from the instruction.
        disp_offset = try_parse_int(getattr(insn, "disp_offset", 0)) or 0
        disp_size = try_parse_int(getattr(insn, "disp_size", 0)) or 0
        if disp_offset < 2 or disp_size != 4:
            continue
        raw = bytes(insn.bytes)
        if disp_offset > len(raw):
            continue
        opcode = (raw[disp_offset - 2], raw[disp_offset - 1])
        if opcode not in FLOAT_OPCODES:
            continue
        for op in insn.operands:
            mem = op.mem
            if op.type != X86_OP_MEM or mem.base != X86_REG_INVALID or mem.index != X86_REG_INVALID:
                continue
            yield FloatInstruction(insn.address, opcode, mem.disp & _DISP32_MASK, disp_offset)
            break


def find_float_consts(
    code_regions: Sequence[tuple[int, bytes]],
    const_regions: Sequence[tuple[int, int]],
    read_at: Callable[[int, int], bytes],
    reloc_sites: set[int] | None = None,
    byte_order: str = "<",
) -> Iterator[FloatConstant]:
    """Yield float constants referenced from code.

    *code_regions* — ``(va, bytes)`` pairs for each executable section.
    *const_regions* — ``(start_va, end_va)`` spans of read-only data; a
    pointer landing in one is a constant, not a variable.
    *read_at* — ``read_at(va, size) -> bytes`` image reader (data sections
    lie outside the code buffers).
    *reloc_sites* — relocation-site VAs; when given, the operand must sit in
    one (an address-like immediate is not a reference).
    *byte_order* — the image's ``struct`` byte-order prefix (``"<"`` little,
    ``">"`` big). The x87 image is little-endian, but a big-endian target
    stores constants big-endian; reading them little-endian byte-reverses
    the value.

    A constant must lie wholly inside one const region, and a short read
    from *read_at* (truncated image) skips it rather than raising.
    """
    # Sorted (start, end) index with prefix-max ends: each pointer probe
    # binary-searches instead of scanning every const region per
    # instruction. Sections rarely overlap, but the prefix-max keeps the
    # answer exact for overlapping spans too.
    ordered = sorted(const_regions)
    starts = [start for start, _end in ordered]
    prefix_max_end = [0]
    for _start, end in ordered:
        prefix_max_end.append(max(prefix_max_end[-1], end))

    def _in_const(pointer: int, size: int) -> bool:
        index = bisect.bisect_right(starts, pointer)
        return index > 0 and prefix_max_end[index] >= pointer + size

    seen: set[int] = set()
    for region_va, region_data in code_regions:
        for inst in find_float_instructions_in_buffer(region_data, region_va):
            pointer = inst.pointer
            if pointer in seen:
                continue
            if reloc_sites is not None and inst.address + inst.disp_offset not in reloc_sites:
                continue
            single = inst.opcode in SINGLE_PRECISION_OPCODES
            size = 4 if single else 8
            # VA space as checked by any region bound below excludes a
            # wrap: pointer+size must not wrap past 2**32.
            if pointer + size > 0x100000000:
                continue
            if not _in_const(pointer, size):
                continue
            raw = read_at(pointer, size)
            if len(raw) != size:
                continue
            seen.add(pointer)
            (value,) = struct.unpack(byte_order + ("f" if single else "d"), raw)
            yield FloatConstant(pointer, size, value)
