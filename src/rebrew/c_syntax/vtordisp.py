"""vtordisp.py — find multiple-inheritance thunk (vtordisp) functions.

Adapted from reccmp (isledecomp/reccmp, MIT License) ``analysis/vtordisp.py``.

An MSVC vtordisp thunk adjusts ``this`` (``sub ecx, <disp>``) and jumps to
the base-class implementation.  Three shapes exist:

- ``vtordisp{disp, 0}``        — 8 bytes  (``2B 49 d8`` + ``E9 rel32``)
- ``vtordisp{disp, addend}``   — 14 bytes (``2B 49 d8`` + ``81 C1 imm32`` + ``E9 rel32``)
- ``vtordisp{disp, -addend}``  — 11 bytes (``2B 49 d8`` + ``83 E9 imm8`` + ``E9 rel32``)

Scanning the raw code bytes (no disassembly) is both faster and safer than
linear disassembly: thunks are data-like 8-14 byte islands the linker may
place between functions.
"""

from __future__ import annotations

from dataclasses import dataclass
lazy import struct
lazy from collections.abc import Iterator

_VTOR_PREFIX = b"\x2b\x49"


@dataclass(frozen=True, slots=True)
class VtordispFunction:
    """One detected vtordisp thunk.

    ``disp`` is the ``this`` adjustment; ``addend`` an optional second
    adjustment (positive via ``add ecx``, negative via ``sub ecx``);
    ``func_addr`` the thunk target; ``size`` the thunk's byte length.
    """

    addr: int
    disp: int
    addend: int
    func_addr: int
    size: int


def find_vtordisps(code: bytes, base_addr: int = 0) -> Iterator[VtordispFunction]:
    """Yield every vtordisp thunk in *code* (``base_addr`` + offset = VA)."""
    n = len(code)
    if n < 8:
        return
    unpack_add = struct.Struct("<b2xi1xi").unpack_from
    unpack_sub = struct.Struct("<b2xb1xi").unpack_from
    unpack_plain = struct.Struct("<b1xi").unpack_from
    find = code.find
    pos = 0
    while (start := find(_VTOR_PREFIX, pos)) >= 0:
        pos = start + 2
        if start + 8 > n:
            break
        b3 = code[start + 3]
        # Checked in the same order as reccmp: the 14-byte shape before the 8-byte one.
        if b3 == 0x81 and start + 14 <= n and code[start + 4] == 0xC1 and code[start + 9] == 0xE9:
            disp, addend, jmp_rel = unpack_add(code, start + 2)
            addr = base_addr + start
            yield VtordispFunction(
                addr=addr, disp=disp, addend=addend, func_addr=addr + 14 + jmp_rel, size=14
            )
        elif b3 == 0x83 and start + 11 <= n and code[start + 4] == 0xE9 and code[start + 6] == 0xE9:
            disp, sub_imm, jmp_rel = unpack_sub(code, start + 2)
            addr = base_addr + start
            yield VtordispFunction(
                addr=addr, disp=disp, addend=-sub_imm, func_addr=addr + 11 + jmp_rel, size=11
            )
        elif b3 == 0xE9:
            disp, jmp_rel = unpack_plain(code, start + 2)
            addr = base_addr + start
            yield VtordispFunction(
                addr=addr, disp=disp, addend=0, func_addr=addr + 8 + jmp_rel, size=8
            )
