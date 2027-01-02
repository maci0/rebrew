"""Shared binary-analysis primitives for recon and visualization tools.

Architecture notes:

- Image scans take a parsed ``BinaryInfo`` so callers can reuse the image.
  Raw-buffer disassembly also works without a binary model.
- ``scan_references`` walks the code sections once with capstone and classifies
  every absolute reference: direct calls/jumps, IAT calls/jumps (``call
  [slot]`` / ``jmp [slot]``), ``push imm32``, ``mov reg, imm32``, ``cmp``
  against an address-valued immediate, ``lea`` /
  ``mov`` with an absolute memory operand, and a generic fallback for any
  absolute memory operand (no base/index register), e.g. ``and [abs], 0``.
  On an x86-32 PE it also reports ``call reg`` / ``jmp reg`` as an IAT
  call/jump when every path to it loads that register from one import slot
  (:class:`_RegisterImportCalls`).
- ``iter_strings`` extracts printable ASCII / UTF-16LE runs from data
  sections.  ``.text`` is skipped by default (embedded immediates are noise);
  pass ``section_names`` explicitly to scan it.
- ``disasm_insns`` / ``normalized_operands`` disassemble raw byte buffers
  (compiled objects, extracted target bytes) without a ``BinaryInfo``; the
  diff, clone, and climb tools share them.
"""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Protocol
lazy from array import array
lazy from bisect import bisect_left, bisect_right
lazy from collections.abc import Iterator
lazy from operator import attrgetter

lazy import capstone

from rebrew.errors import RebrewError
lazy from rebrew.binary.xref_cache import read_xrefs, store_xrefs, xref_entry
lazy from rebrew.formats.binary_loader import (
    X86_MAX_INSN_BYTES,
    capstone_config_for,
    iat_slot_vas,
    parse_branch_immediate,
)
lazy from rebrew.formats.binary_loader import (
    capstone_handle as capstone_handle,
)
lazy from rebrew.formats.binary_loader import (
    va_to_file_offset as va_to_file_offset,
)
lazy from rebrew.formats.binary_model import (
    BinaryInfo,
    SectionInfo,
    mapped_sections,
    published_section_index,
    section_at_va,
    section_by_name,
)
lazy from rebrew.utils import numpy_module


class CapstoneUnavailable(RebrewError, RuntimeError):
    """The optional ``capstone`` disassembler is not installed."""


DEFAULT_CS_ARCH = "CS_ARCH_X86"
DEFAULT_CS_MODE = "CS_MODE_32"
#: Resolved defaults for :func:`disasm_insns`, filled on first use (capstone
#: may be absent at import). Hoisted verbatim from ``resolve_capstone`` so the
#: default path skips two memo lookups per call.
_DEFAULT_CS_ARCH_INT: int | None = None
_DEFAULT_CS_MODE_INT: int | None = None
#: Guards the lazy fill above: ``disasm_insns`` runs on GA/verify pool threads
#: (via ``probe``/near-analysis) that can all reach the default constants
#: before any publishes, so the unlocked check-then-store tripled resolve
#: calls and races the publish under free-threaded builds.
_DEFAULT_CS_LOCK = threading.Lock()

#: ``unread`` reason: the section's scan raised, so the section is null.
SCAN_FAILED = "scan-failed"

#: ``unread`` reason: the file the section is read from does not exist, so the section is null.
MISSING = "missing"

#: MSVC x86 function-opening byte shapes, shared by discovery, inventory-merge
#: detection, and cross-import prologue tests so they cannot drift.
FUNCTION_OPENERS: tuple[bytes, ...] = (
    b"\x55\x8b\xec",  # push ebp; mov ebp, esp
    b"\x81\xec",  # sub esp, imm32
    b"\x83\xec",  # sub esp, imm8
    b"\x6a\xff\x68",  # push -1; push <seh handler>
    b"\x64\xa1\x00\x00\x00\x00",  # mov eax, fs:[0]
    b"\xa1",  # mov eax, [<absolute global>]
    b"\x8b\x44\x24\x04",  # mov eax, [esp+4]
    b"\x8b\x4c\x24\x04",  # mov ecx, [esp+4]
)


def is_function_opener(body: bytes) -> bool:
    """Whether *body* (padding already skipped) opens with an MSVC prologue.

    Covers :data:`FUNCTION_OPENERS`, the ``mov eax, imm32; ret`` leaf, and
    ``push <reg>; mov <same reg>, [esp+disp8]``.  Callers skip NOP/INT3
    padding and pass the remaining window, so a short window reads as no
    opener rather than raising.
    """
    if body.startswith(FUNCTION_OPENERS):
        return True
    # `mov eax, imm32; ret`: a bare `return <constant>`. Requiring the `ret`
    # is narrower than `b8` alone; mid-function `mov eax, ...` almost never
    # precedes one.
    if len(body) >= 6 and body[0] == 0xB8 and body[5] == 0xC3:
        return True
    # `push <reg>` then the SAME register loaded from `[esp+disp8]`; the
    # register varies, so this form is generated rather than listed.
    return (
        len(body) >= 4
        and 0x50 <= body[0] <= 0x57  # push eax..edi
        and body[1] == 0x8B  # mov r32, r/m32
        and body[3] == 0x24  # SIB: [esp+disp8]
        and (body[2] & 0xC0) == 0x40  # mod=01 -> [esp+disp8]
        and (body[2] & 0x07) == 0x04  # rm=100 -> SIB follows
        and ((body[2] >> 3) & 7) == (body[0] - 0x50)  # same register
    )


# x86 register names collapsed to ``R`` when comparing operands: GPRs,
# r8–r15, vector regs, MMX, x87 stack. ``st(i)`` ends on ``)``, which has no
# ``\b`` before a comma, so the bounds are "not a word char".
_REGISTER_RE = re.compile(
    r"(?<!\w)(?:"
    r"r(?:ax|bx|cx|dx|si|di|bp|sp)|"
    r"r(?:8|9|1[0-5])(?:d|w|b)?|"
    r"[xyz]mm\d+|"
    r"mm\d+|"
    r"eax|ebx|ecx|edx|esi|edi|ebp|esp|"
    r"ax|bx|cx|dx|si|di|bp|sp|"
    r"al|bl|cl|dl|ah|bh|ch|dh|sil|dil|spl|bpl|"
    r"st\(\d+\)"
    r")(?!\w)",
)

# ---------------------------------------------------------------------------
# Data types
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Xref:
    """A reference from one address to another inside the binary.

    ``kind`` is one of:
    - ``call`` / ``jmp``      — direct relative call/jump
    - ``iat_call`` / ``iat_jmp`` — ``call [slot]`` / ``jmp [slot]`` (IAT), or
      ``call reg`` / ``jmp reg`` with the register loaded from import slot
      ``to_va`` on every path (:func:`scan_references` on an x86-32 PE)
    - ``push``                — ``push imm32`` (string/address load)
    - ``push_mem``            — ``push [abs]`` (global read)
    - ``mov``                 — ``mov reg/[mem], imm32`` (address load/store)
    - ``cmp``                 — ``cmp reg/[mem], imm`` (possible pointer comparison)
    - ``lea``                 — ``lea reg, [abs]``
    - ``mov_mem``             — ``mov reg, [abs]`` (data read)
    - ``mov_mem_store``       — ``mov [abs], reg/imm`` (data write)
    - ``indexed_mem``         — indexed memory displacement (opt-in base candidate,
      not a resolved effective address or IAT call)
    - otherwise               — mnemonic + ``_mem`` (e.g. ``and_mem``)

    :func:`is_xref_kind` tells whether a reference can have a given kind.
    """

    kind: str
    from_va: int
    to_va: int


#: The fixed :attr:`Xref.kind` values; every other kind is a mnemonic plus ``_mem``.
XREF_KINDS = frozenset(
    {
        "call",
        "jmp",
        "iat_call",
        "iat_jmp",
        "push",
        "push_mem",
        "mov",
        "cmp",
        "lea",
        "mov_mem",
        "mov_mem_store",
        "indexed_mem",
    }
)

#: A capstone mnemonic (lowercase, with a prefix such as ``rep`` after a space)
#: plus ``_mem``.
_MEM_XREF_KIND = re.compile(r"[a-z][a-z0-9. ]*_mem")


def is_xref_kind(kind: str) -> bool:
    """Whether some :class:`Xref` can have *kind*."""
    return kind in XREF_KINDS or _MEM_XREF_KIND.fullmatch(kind) is not None


@dataclass(slots=True)
class Insn:
    """A decoded instruction, kept in a format-agnostic shape."""

    va: int
    size: int
    mnemonic: str
    op_str: str
    raw: bytes


def instruction_text(insn: Insn) -> str:
    """One decoded instruction as ``"mnemonic operands"`` text."""
    return f"{insn.mnemonic} {insn.op_str}".strip()


@dataclass(slots=True)
class StringEntry:
    """A printable string run in a data section."""

    va: int
    size: int  # bytes on disk (no NUL terminator; pascal includes its length prefix)
    text: str  # decoded text (without terminator)
    kind: str  # "ascii" | "utf16" | "pascal" (16-bit NE length-prefixed)
    section: str


#: How a report writes :attr:`StringEntry.kind`.
STRING_KIND_NAMES = {"ascii": "ASCII", "utf16": "UTF-16", "pascal": "Pascal"}


# Capstone ``Cs`` objects wrap a handle mutated by every ``disasm``, so no
# cross-thread sharing. ``iter_instructions`` runs per function over whole
# code sections; a per-thread cache skips repeated construction without
# races. Each table (one per ops-pool worker) is bounded so caller-chosen
# arch/mode combos cannot grow it; eviction is oldest-first and the victim
# is rebuilt on next request.
_capstone_tls = threading.local()
_CAPSTONE_TLS_MAX = 16


def capstone_for(info: BinaryInfo | None = None, *, detail: bool = True) -> Any:
    """Return a capstone ``Cs`` disassembler.

    Defaults to x86-32.  A ``BinaryInfo`` selects the arch, the x86 bitness
    (NE/MZ → 16-bit), and the image endianness through
    :func:`rebrew.formats.binary_loader.capstone_config_for`.  Undecodable bytes are
    emitted as ``.byte`` pseudo instructions instead of terminating the
    linear scan — required for real binaries whose code contains embedded data.

    Instances are cached per thread keyed on ``(arch, mode, detail)``.
    """
    try:
        from capstone import CS_ARCH_X86, CS_MODE_32, Cs
    except ImportError as exc:
        raise CapstoneUnavailable("capstone not installed") from exc

    if info is None:
        cs_arch, mode = CS_ARCH_X86, CS_MODE_32
    else:
        cs_arch, mode = capstone_config_for(info)
    cache = getattr(_capstone_tls, "cache", None)
    if cache is None:
        cache = {}
        _capstone_tls.cache = cache
    key = (cs_arch, mode, detail)
    md = cache.get(key)
    if md is None:
        md = Cs(cs_arch, mode)
        md.detail = detail
        md.skipdata = True
        md.skipdata_setup = ("db", None, None)
        cache[key] = md
        while len(cache) > _CAPSTONE_TLS_MAX:
            cache.pop(next(iter(cache)))
    return md


def cs_iter_state() -> tuple[Any, ...] | None:
    """Return per-thread reusable ``cs_disasm_iter`` buffers, or ``None``.

    Callers pass any Capstone handle's ``csh`` (from ``capstone_for`` or
    ``capstone_handle``) into ``disasm_iter(csh, c_code_ref, c_size_ref,
    c_addr_ref, insn_ref)`` for single-instruction decode loops without paying
    ``disasm_lite``'s per-call ``cs_malloc``/``cs_free``, ``ctypes.POINTER``
    factory, ``memoryview`` wrapper, and generator frame overhead.
    """
    state: Any = getattr(_capstone_tls, "iter_state", False)
    if state is not False:
        return state
    try:
        import ctypes

        cs_lib = getattr(capstone, "_cs", None)
        cs_insn_cls = getattr(capstone, "_cs_insn", None)
        disasm_iter = getattr(cs_lib, "cs_disasm_iter", None) if cs_lib is not None else None
    except ImportError:
        disasm_iter = None
        cs_insn_cls = None
    if disasm_iter is None or cs_insn_cls is None:
        _capstone_tls.iter_state = None
        return None
    insn = cs_insn_cls()
    insn_ref = ctypes.byref(insn)
    c_code = ctypes.c_char_p()
    c_size = ctypes.c_size_t()
    c_addr = ctypes.c_uint64()
    state = (
        disasm_iter,
        c_code,
        c_size,
        c_addr,
        ctypes.byref(c_code),
        ctypes.byref(c_size),
        ctypes.byref(c_addr),
        insn,
        insn_ref,
    )
    _capstone_tls.iter_state = state
    return state


# ``capstone_handle`` is re-exported from ``rebrew.formats.binary_loader``:
# one per-thread table serves every layer, so each distinct handle is
# constructed once per thread instead of once per layer (see the owner).

_X86_PAD_BYTES = frozenset({0xCC, 0x90})

_X86_MULTIBYTE_NOP_PREFIXES = frozenset({(0x0F, 0x1F), (0x0F, 0x0D), (0x66, 0x90), (0x66, 0x0F)})


def x86_multibyte_nop_len(raw: bytes | bytearray, i: int) -> int:
    """Length of the multi-byte x86 NOP at ``raw[i:]``, or 0.

    Arithmetic twin of the Capstone decode this replaced: a per-padding-byte
    ``disasm_lite`` call (plus a chunk copy) dominated the multi-megabyte
    ``.text`` sweeps that call this per alignment gap.  The unprefixed
    ``mod == 0b11`` rejection stays (not documented padding); the
    ``66``-prefixed hint-nop aliases Capstone decodes for ``0F 19``/``0F 1F``
    (and reg>=4 ``0F 18``) keep their mod=3 length, and ``0F 1C``/``0F 1D``/
    ``0F 1E`` keep theirs for memory operands only.  Prefetch accepts
    reg 0/1 only (``prefetchwt1`` and the ``0F 18`` prefetches are not in
    the old accepted set).  Differentially equal to the Capstone form over
    every prefix x ModRM x SIB x tail length that reaches the decode and
    200k random buffers.
    """
    n = len(raw)
    if i + 1 >= n or (raw[i], raw[i + 1]) not in _X86_MULTIBYTE_NOP_PREFIXES:
        return 0
    if raw[i] == 0x66 and raw[i + 1] == 0x90:
        return 2
    prefixed = raw[i] == 0x66
    if prefixed:
        if i + 2 >= n:
            return 0
        opcode = raw[i + 2]
        modrm_at = i + 3
    else:
        opcode = raw[i + 1]
        modrm_at = i + 2
    # kind: "nop" / "nop_mem" (memory operands only) / "pref" / "nop18".
    if opcode in (0x19, 0x1F):
        kind = "nop"
    elif opcode == 0x0D:
        kind = "pref"
    elif prefixed and opcode == 0x18:
        kind = "nop18"
    elif opcode in (0x1C, 0x1D, 0x1E):
        kind = "nop_mem" if prefixed else "nop"
    else:
        return 0
    if modrm_at >= n:
        return 0
    # The old gate read raw[i+2] (the opcode byte for 66-prefixed forms, the
    # ModRM byte otherwise) and rejected mod == 0b11 before decoding; keep
    # that rejection for the unprefixed forms it actually tested.
    if not prefixed and (raw[i + 2] >> 6) == 0b11:
        return 0
    modrm = raw[modrm_at]
    mod = modrm >> 6
    rm = modrm & 0x07
    if kind == "pref" and ((modrm >> 3) & 0x07) not in (0, 1):
        return 0
    if kind == "nop18" and ((modrm >> 3) & 0x07) < 4:
        return 0
    if mod == 0b11:
        # 66-prefixed nop aliases decode register-direct; 0F 1C/1D/1E and
        # prefetches do not, and the unprefixed gate above already returned.
        return modrm_at + 1 - i if kind in ("nop", "nop18") else 0
    pos = modrm_at + 1
    disp = 0
    if rm == 0b100:
        if pos >= n:
            return 0
        sib_base = raw[pos] & 0x07
        disp = 4 if mod == 0b10 or (mod == 0 and sib_base == 0b101) else 1 if mod == 0b01 else 0
        pos += 1
    elif mod == 0 and rm == 0b101:
        disp = 4
    elif mod == 0b01:
        disp = 1
    elif mod == 0b10:
        disp = 4
    pos += disp
    return pos - i if pos <= n else 0


def is_x86_padding_bytes(raw: bytes | bytearray) -> bool:
    """True when *raw* is nothing but x86 alignment fill.

    Single-byte INT3/NOP plus Capstone-decoded multi-byte NOP forms; a bare
    ``0x0F`` opcode is a real instruction, never padding.
    """
    # Long single-byte runs: one C strip decides the all-fill case (empty
    # remainder iff every byte is 0xCC/0x90). Short buffers keep the scalar
    # walk's O(1) reject on a leading non-padding byte; the strip is only
    # taken when the first byte already enters the pad run.
    if len(raw) >= 256 and raw[0] in _X86_PAD_BYTES and not raw.strip(b"\xcc\x90"):
        return True
    n = len(raw)
    i = 0
    while i < n:
        b = raw[i]
        if b in _X86_PAD_BYTES:
            i += 1
            continue
        if b in (0x0F, 0x66) and i + 1 < n:
            nop_len = x86_multibyte_nop_len(raw, i)
            if nop_len:
                i += nop_len
                continue
        return False
    return True


@lru_cache(maxsize=128)
def _resolve_capstone_name(value: str) -> int:
    try:
        return int(getattr(capstone, value))
    except AttributeError, TypeError:
        # A numeric string ("3" or "0x3") is a valid capstone constant.
        from rebrew.utils import parse_int_literal

        return parse_int_literal(value)


def resolve_capstone(value: str | int) -> int:
    """Resolve a capstone constant-name string ("CS_MODE_32") or int to an int."""
    if isinstance(value, int):
        return value
    return _resolve_capstone_name(value)


def disasm_insns(
    code: bytes,
    va: int,
    cs_arch: str | int = DEFAULT_CS_ARCH,
    cs_mode: str | int = DEFAULT_CS_MODE,
) -> list[Insn]:
    """Disassemble *code* into :class:`Insn` records.

    *cs_arch*/*cs_mode* accept capstone constant-name strings (the module
    defaults), the int constants that ``cfg.capstone_arch``/``cfg.capstone_mode``
    return, or a bare numeric string ("3") — both config styles must work.
    """
    global _DEFAULT_CS_ARCH_INT, _DEFAULT_CS_MODE_INT
    # Warm-path loads take the lock too: an unlocked read can observe the
    # published int before the store's release is visible under
    # free-threading (same barrier rule as ``docker_backed_profiles``).
    if cs_arch == DEFAULT_CS_ARCH:
        with _DEFAULT_CS_LOCK:
            if _DEFAULT_CS_ARCH_INT is None:
                _DEFAULT_CS_ARCH_INT = resolve_capstone(DEFAULT_CS_ARCH)
            arch_int = _DEFAULT_CS_ARCH_INT
    else:
        arch_int = resolve_capstone(cs_arch)
    if cs_mode == DEFAULT_CS_MODE:
        with _DEFAULT_CS_LOCK:
            if _DEFAULT_CS_MODE_INT is None:
                _DEFAULT_CS_MODE_INT = resolve_capstone(DEFAULT_CS_MODE)
            mode_int = _DEFAULT_CS_MODE_INT
    else:
        mode_int = resolve_capstone(cs_mode)
    md = capstone_handle(arch_int, mode_int)
    # disasm_lite: the fields of disasm with detail off, without a CsInsn each.
    return [
        Insn(address, size, mnemonic, op_str, code[address - va : address - va + size])
        for address, size, mnemonic, op_str in md.disasm_lite(code, va)
    ]


class _OperandCarrier(Protocol):
    """Anything with an operand string: the diff path's ``Insn`` or a view over one."""

    op_str: str


@lru_cache(maxsize=2048)
def _normalize_op_str(op_str: str) -> str:
    return _REGISTER_RE.sub("R", op_str)


def normalized_operands(insn: _OperandCarrier) -> str:
    """Operand string with register names stripped — detects register-alloc churn.

    ``mov eax, ebx`` vs ``mov ecx, edx`` both have normalized operands ``R, R``.

    Takes anything with an ``op_str`` (not just ``Insn``) because the codegen
    comparison surfaces share it: ``instruction_clones`` wraps a bare operand
    string in a namespace and masks immediates on top, and any future
    instruction-level matcher should normalise registers the same way rather
    than growing a second rule.
    """
    return _normalize_op_str(insn.op_str)


#: Direct calls whose target operand is an immediate address.  x86 uses
#: ``call``.  ARM, AArch64, and PPC use ``bl``/``blx``; MIPS uses ``jal``;
#: SH uses ``bsr``.  A register-indirect form (``jalr $t9``, ``blx lr``)
#: has no ``0x`` immediate, so :func:`direct_call_target` drops it.
DIRECT_CALL_MNEMONICS = frozenset(
    {"call", "jal", "jalrc", "bl", "blx", "bsr", "jsr", "bcl", "bctrl"}
)

#: Unconditional branches with an immediate address. Conditionals (``je``,
#: ``beq``) stay out: the reference scan records only x86 ``jmp``.
DIRECT_JUMP_MNEMONICS = frozenset({"jmp", "b", "j", "bra"})


def _immediate_address(op_str: str) -> int | None:
    """Absolute address printed as ``0xNNNN``/``#0xNNNN`` or below 10, or None.

    Capstone prints immediates of 9 or less in decimal (``5``, ARM ``#4``),
    so the sole token goes through :func:`parse_branch_immediate`; a
    comma-separated operand is not an immediate address.
    """
    op = op_str.strip()
    if op.startswith("#"):
        op = op[1:].strip()
    token = op.split(",", 1)[0].strip()
    if op != token:
        return None
    return parse_branch_immediate(token)


def direct_call_target(mnemonic: str, op_str: str) -> int | None:
    """Immediate target of a direct call, or None for anything else.

    ARM and AArch64 print the target as ``#0xNNNN``.  x86, MIPS, PPC, and
    SH print ``0xNNNN``.  A comma-separated operand is not an immediate
    address.
    """
    if mnemonic not in DIRECT_CALL_MNEMONICS:
        return None
    return _immediate_address(op_str)


def direct_jump_target(mnemonic: str, op_str: str) -> int | None:
    """Immediate target of an unconditional branch, or None."""
    if mnemonic not in DIRECT_JUMP_MNEMONICS:
        return None
    return _immediate_address(op_str)


_OP_CONSTANTS: tuple[Any, Any, Any] | None = None
_OP_CONSTANTS_LOCK = threading.Lock()


def _op_constants() -> tuple[Any, Any, Any]:
    """Return ``(CS_OP_REG, CS_OP_IMM, CS_OP_MEM)`` from capstone (cached).

    ``_classify_insn`` runs per disassembled instruction over whole code
    sections, so the warm path must not take the lock or re-import per call.
    The tuple is immutable and published by a single assignment under the
    lock, so an unlocked read that sees non-None sees the whole tuple;
    unlike ``numpy_module``'s (CHECKED, MOD) pair, no lock is needed to keep
    two stores together. A reset to None (tests) takes the locked slow path.
    """
    global _OP_CONSTANTS
    constants = _OP_CONSTANTS
    if constants is not None:
        return constants
    with _OP_CONSTANTS_LOCK:
        if _OP_CONSTANTS is None:
            try:
                from capstone import CS_OP_IMM, CS_OP_MEM, CS_OP_REG
            except ImportError as exc:
                raise CapstoneUnavailable("capstone not installed") from exc
            _OP_CONSTANTS = (CS_OP_REG, CS_OP_IMM, CS_OP_MEM)
        return _OP_CONSTANTS


def iter_instruction_stream(info: BinaryInfo, va: int, size: int) -> Iterator[Insn]:
    """Yield ``Insn`` records for *size* bytes at *va*, one at a time.

    Same scan as :func:`iter_instructions`, as a generator: a caller that only
    wants a few addresses out of a whole code section can stop early instead of
    paying for the full section's list.  Undecodable bytes are emitted as
    ``.byte`` rather than ending the scan.
    """
    if size <= 0:
        return
    raw = extract_bytes(info, va, size)
    md = capstone_for(info, detail=False)
    for address, insn_size, mnemonic, op_str in md.disasm_lite(raw, va):
        offset = address - va
        yield Insn(
            va=address,
            size=insn_size,
            mnemonic=mnemonic,
            op_str=op_str,
            raw=raw[offset : offset + insn_size],
        )


def iter_decoded(info: BinaryInfo, va: int, size: int) -> Iterator[tuple[int, int, str, str]]:
    """``(va, size, mnemonic, op_str)`` for each instruction in *size* bytes at *va*.

    The fields of :func:`iter_instruction_stream` without an ``Insn`` and a
    byte slice each, for scans that read only mnemonics and operands.
    """
    raw = extract_bytes(info, va, size)
    if not raw:
        return iter(())
    return capstone_for(info, detail=False).disasm_lite(raw, va)


def iter_instructions(info: BinaryInfo, va: int, size: int) -> list[Insn]:
    """Disassemble *size* bytes at *va*, returning ``Insn`` records.

    Undecodable bytes are emitted as ``.byte`` rather than ending the scan.
    """
    return list(iter_instruction_stream(info, va, size))


def extract_bytes(info: BinaryInfo, va: int, size: int) -> bytes:
    """Return *size* file bytes at virtual address *va*.

    Clamped to the containing section's file-backed span (``raw_size``) and to
    the file length: a section whose virtual size exceeds its raw size (an NE
    iterated segment with ``raw_size == 0``, a PE BSS-like tail) has no file
    bytes there, and returning the neighbouring data would fabricate content.
    """
    if size <= 0:
        return b""
    data = info.data
    # One section_at_va lookup serves both the offset and the raw clamp;
    # va_to_file_offset repeats it (lock + index + bisect per call), and
    # this runs once per function/disasm window over whole images.
    section = section_at_va(info, va)
    if section is not None:
        offset = section.file_offset + (va - section.va)
        avail = section.raw_size - (va - section.va)
    else:
        # Same .text fallback as va_to_file_offset when no section holds va.
        offset = va - info.text_va + info.text_raw_offset
        avail = len(data) - offset
    if offset < 0 or offset >= len(data):
        return b""
    return data[offset : offset + min(size, max(avail, 0))]


def section_range(info: BinaryInfo, name: str) -> tuple[int, int] | None:
    """Return ``(start_va, size)`` for the named section, or None."""
    section = section_by_name(info, name)
    if section is None:
        return None
    return section.va, section.size


def _merged_ranges(info: BinaryInfo) -> tuple[list[int], list[int]]:
    """Sorted, merged ``(starts, ends)`` for every mapped section.

    Share one sorted interval index across the scan so each candidate can
    test membership without walking every section.
    """
    spans = sorted(
        (section.va, section.va + section.size)
        for section in mapped_sections(info)
        if section.size > 0
    )
    starts: list[int] = []
    ends: list[int] = []
    for start, end in spans:
        if starts and start <= ends[-1]:
            ends[-1] = max(ends[-1], end)
        else:
            starts.append(start)
            ends.append(end)
    return starts, ends


#: An x86-32 instruction references the image only through an operand value,
#: and Intel syntax prints every value above 9 as a lowercase ``0x`` literal
#: (every in-image value of the 823k instructions in guild-rebrew's PE).
_HEX_LITERAL_RE = re.compile(r"0x([0-9a-f]+)")
#: Smallest value Intel syntax prints in hex rather than decimal.
_FIRST_HEX_PRINTED = 10


def _every_image_address_prints_hex(starts: list[int]) -> bool:
    """Whether every image address in *starts* prints in hex.

    *starts* comes from :func:`_merged_ranges`, sorted ascending, so the
    smallest address decides; checking any later start alone would pass
    an image that also holds a decimal-printed address below 10.
    """
    return bool(starts) and starts[0] >= _FIRST_HEX_PRINTED


def _screens_operands(info: BinaryInfo, starts: list[int]) -> bool:
    """Whether :func:`_prints_image_address` decides which instructions to decode.

    Only when every image address prints in hex: a relocatable ELF object has
    sections at address 0, whose values print in decimal.
    """
    return (
        info.arch in ("x86_32", "x86_64")
        and info.format != "ne"
        and _every_image_address_prints_hex(starts)
    )


def _prints_image_address(op_str: str, starts: list[int], ends: list[int]) -> bool:
    """Whether *op_str* prints a value inside the merged image ranges.

    An x86-64 RIP-relative operand prints its displacement (decimal below
    10), never the target, so any ``rip`` operand passes the screen and
    the classifier computes the target itself.
    """
    if "rip" in op_str:
        return True
    i = op_str.find("0x")
    if i < 0:
        # No lowercase literal: the regex below would find none either
        # (it matches only lowercase ``0x``), so the answer is False.
        return False
    j = i + 2
    n = len(op_str)
    while j < n and op_str[j] in "0123456789abcdef":
        j += 1
    # ``find`` from ``j`` (not a sliced suffix copy) keeps the per-instruction
    # scan allocation-free on the common single-literal path.
    if j == i + 2 or op_str.find("0x", j) >= 0:
        return any(
            _inside_ranges(starts, ends, int(h, 16)) for h in _HEX_LITERAL_RE.findall(op_str)
        )
    # The common case: exactly one hex literal, so no list allocation.
    return _inside_ranges(starts, ends, int(op_str[i + 2 : j], 16))


def _rip_relative_target(from_va: int, size: int, op_str: str) -> int | None:
    """Absolute target of a sole ``[rip + disp]`` operand in *op_str*, or None.

    Capstone prints the displacement in hex at magnitude >= 10 and in
    decimal below that (``[rip - 1]``, ``[rip]``); both parse here. Any
    other bracket content (a base/index register, a scale) returns None
    so the detail decoder decides. Wraps in 64 bits like
    :func:`_mem_absolute`.
    """
    lb = op_str.find("[")
    if lb < 0 or op_str.find("[", lb + 1) >= 0 or not op_str.endswith("]"):
        return None
    inner = op_str[lb + 1 : -1].strip()
    # A segment override (``fs:[rip + 0x10]``) sits outside the brackets.
    if inner == "rip":
        disp = 0
    elif inner.startswith(("rip + ", "rip - ")):
        token = inner[6:].strip()
        sign = -1 if inner[4] == "-" else 1
        try:
            disp = sign * (int(token, 16) if token.startswith("0x") else int(token))
        except ValueError:
            return None
    else:
        return None
    return (from_va + size + disp) & 0xFFFFFFFFFFFFFFFF


def _inside_ranges(starts: list[int], ends: list[int], va: int) -> bool:
    """Whether *va* falls in the merged ranges (binary search)."""
    if va < 0:
        return False
    index = bisect_right(starts, va) - 1
    return index >= 0 and va < ends[index]


def is_inside(info: BinaryInfo, va: int) -> bool:
    """Whether *va* falls inside any mapped section of the binary."""
    if va < 0:
        return False
    # Virtual size only (no raw fallback): a size-0 section maps nothing here,
    # unlike section_at_va's extent rule; binary-search the sorted starts,
    # walking back over overlaps like the section index does.
    starts, prefix_max_ends, rows = _section_index_rows(info)
    at = bisect_right(starts, va) - 1
    while at >= 0:
        if va >= prefix_max_ends[at]:
            break
        section = rows[at]
        if section is None or info.sections.get(section.name) is not section:
            starts, prefix_max_ends, rows = _section_index_rows(info)
            at = bisect_right(starts, va) - 1
            continue
        if va < section.va + section.size:
            return bool(section.va) or section in mapped_sections(info)
        at -= 1
    return False


def _section_index_rows(
    info: BinaryInfo,
) -> tuple[tuple[int, ...], tuple[int, ...], tuple[SectionInfo, ...]]:
    """Sorted ``(starts, ends, sections)`` for *info*, via ``section_at_va``'s index.

    Builds the same sorted index ``section_at_va`` caches, so ``is_inside``
    shares it instead of scanning every section per call.
    """
    section_at_va(info, info.text_va or 0)
    # Read under _section_index_lock like _section_index_for itself: an
    # unlocked load can observe the tuple reference before its body is
    # visible under free-threading (the barrier rule BinaryInfo.data states).
    published = published_section_index(info)
    if published is not None:
        return published
    ordered = tuple(sorted(info.sections.values(), key=lambda s: s.va))
    return (
        tuple(s.va for s in ordered),
        tuple(s.va + (s.size or s.raw_size) for s in ordered),
        ordered,
    )


# ---------------------------------------------------------------------------
# Cross-references
# ---------------------------------------------------------------------------


def _mem_absolute(mem: Any, insn: Any = None) -> int | None:
    """Return the absolute address for a capstone memory operand, or None.

    Only mod=00/rm=101-style operands (base and index absent) are absolute
    addresses; register-relative offsets (``[esi+0xd]``) are not, and an offset from
    FS or GS (``fs:[0x28]``) counts from the thread's block.  On x86-64 a
    RIP-relative operand (``[rip+disp]``) is absolute too: its target is
    ``insn.address + insn.size + disp``, so *insn* is required for that form.

    Capstone exposes ``disp`` as signed. Absolute 32-bit addresses in the high
    half (``0x81234567``) arrive negative on some encodings (modrm abs) while
    moffs stays unsigned; keep the low 32 bits like :func:`dispatch_operand_insn`
    and the ``indexed_mem`` path. RIP-relative wraps in 64 bits like the CPU
    (and ``asm``'s RIP resolver).
    """
    if mem is None or not hasattr(mem, "base"):
        # SH (any non-x86 mem operand) lacks ``base``/``index``; reading them
        # raised AttributeError and aborted the reference scan.
        return None
    from capstone.x86 import X86_REG_FS, X86_REG_GS, X86_REG_RIP

    # Only the x86 operand has a segment. The MIPS and PowerPC operands have no index.
    if getattr(mem, "segment", 0) in (X86_REG_FS, X86_REG_GS):
        return None
    index = getattr(mem, "index", 0)
    if mem.base != 0 or index != 0:
        if insn is not None and index == 0 and mem.base == X86_REG_RIP:
            return (int(insn.address) + int(insn.size) + int(mem.disp or 0)) & 0xFFFFFFFFFFFFFFFF
        return None
    disp = mem.disp
    if disp is None:
        return None
    return int(disp) & 0xFFFFFFFF


def _parse_pure_hex(token: str) -> int | None:
    """Parse a bare ``0x...`` hex literal, or return None."""
    if len(token) > 2 and token[0] == "0" and token[1] in "xX":
        try:
            return int(token, 16)
        except ValueError:
            return None
    return None


def _parse_abs_mem_hex(operand: str) -> int | None:
    """Parse a direct absolute memory operand ``... [0x...]`` (no segment/base/index), or None."""
    if ":" in operand or not operand.endswith("]"):
        return None
    lb = operand.find("[")
    if lb < 0:
        return None
    inner = operand[lb + 1 : -1]
    if len(inner) > 2 and inner[0] == "0" and inner[1] in "xX":
        try:
            return int(inner, 16)
        except ValueError:
            return None
    return None


def _parse_decimal_imm(token: str) -> int | None:
    """Parse a bare decimal immediate (Capstone prints values < 10 decimal).

    ASCII digits only: ``"²".isdigit()`` is true but ``int()`` raises on it,
    and Arabic-Indic digits parse to a value Capstone never printed.
    """
    if token and token.isascii() and token.isdigit():
        return int(token)
    return None


def _classify_x86_lite(
    from_va: int, mnemonic: str, op_str: str, size: int | None = None
) -> tuple[tuple[str, int, int], ...] | None:
    """Fast-path x86 reference classification from ``disasm_lite`` text.

    Returns the exact same tuple as :func:`_classify_insn` for the common
    forms, or ``None`` when full Capstone detail decoding is needed
    (indexed/base-relative/segmented operands or other mnemonics).
    ``size`` is the x86-64 instruction length, needed for RIP-relative
    targets; ``None`` selects x86-32 absolute addressing.
    """
    abs_mem = _parse_abs_mem_hex

    def mem_target(operand: str) -> int | None:
        if size is not None:
            return _rip_relative_target(from_va, size, operand) or abs_mem(operand)
        return abs_mem(operand)

    if mnemonic in ("call", "jmp"):
        imm = _parse_pure_hex(op_str)
        if imm is not None:
            return ((mnemonic, from_va, imm),)
        target = mem_target(op_str)
        if target is not None:
            return ((f"iat_{mnemonic}", from_va, target),)
        return None
    if mnemonic == "push":
        imm = _parse_pure_hex(op_str)
        if imm is not None:
            return (("push", from_va, imm),)
        # x86-64 lite claims only RIP-relative push; detail reports a bare
        # ``push`` for other memory operands, so those defer to Capstone.
        if size is not None:
            target = _rip_relative_target(from_va, size, op_str)
            if target is not None:
                return (("push_mem", from_va, target),)
            return None
        addr = abs_mem(op_str)
        if addr is not None:
            return (("push_mem", from_va, addr),)
        return None
    if mnemonic == "mov":
        sep = op_str.find(", ")
        if sep < 0 or op_str.find(", ", sep + 2) >= 0:
            return None
        lhs = op_str[:sep]
        rhs = op_str[sep + 2 :]
        if ":" in lhs or ":" in rhs:
            return None
        rhs_imm = _parse_pure_hex(rhs)
        if rhs_imm is not None:
            if "[" not in lhs:
                return (("mov", from_va, rhs_imm),)
            lhs_addr = mem_target(lhs)
            if lhs_addr is not None:
                return (("mov", from_va, rhs_imm), ("mov_mem_store", from_va, lhs_addr))
            return None
        if size is not None:
            rhs_dec = _parse_decimal_imm(rhs)
            if rhs_dec is not None and "[" in lhs:
                lhs_addr = _rip_relative_target(from_va, size, lhs)
                if lhs_addr is not None:
                    return (("mov", from_va, rhs_dec), ("mov_mem_store", from_va, lhs_addr))
                return None
        if "[" not in lhs:
            rhs_addr = mem_target(rhs)
            if rhs_addr is not None:
                return (("mov_mem", from_va, rhs_addr),)
            return None
        if "[" not in rhs:
            lhs_addr = mem_target(lhs)
            if lhs_addr is not None:
                return (("mov_mem_store", from_va, lhs_addr),)
        return None
    if mnemonic == "movabs" and size is not None:
        # moffs absolute load/store: detail masks the 64-bit displacement to
        # 32 bits; the immediate form has no memory operand, so detail is ().
        addr = abs_mem(op_str)
        if addr is not None:
            return (("movabs_mem", from_va, addr & 0xFFFFFFFF),)
        if "[" not in op_str:
            return ()
        return None
    if mnemonic == "lea":
        sep = op_str.find(", ")
        if sep < 0 or op_str.find(", ", sep + 2) >= 0:
            return None
        rhs = op_str[sep + 2 :]
        rhs_addr = mem_target(rhs)
        if rhs_addr is not None:
            return (("lea", from_va, rhs_addr),)
        return None
    if mnemonic == "cmp":
        sep = op_str.find(", ")
        if sep < 0 or op_str.find(", ", sep + 2) >= 0:
            return None
        lhs = op_str[:sep]
        rhs = op_str[sep + 2 :]
        if size is not None:
            if ":" in lhs or ":" in rhs:
                return None
            rhs_imm = _parse_pure_hex(rhs)
            if rhs_imm is not None:
                if "[" not in lhs:
                    return (("cmp", from_va, rhs_imm),)
                lhs_addr = _rip_relative_target(from_va, size, lhs)
                if lhs_addr is not None:
                    return (("cmp", from_va, rhs_imm), ("cmp_mem", from_va, lhs_addr))
                return None
            rhs_dec = _parse_decimal_imm(rhs)
            if rhs_dec is not None and "[" in lhs:
                lhs_addr = _rip_relative_target(from_va, size, lhs)
                if lhs_addr is not None:
                    return (("cmp", from_va, rhs_dec), ("cmp_mem", from_va, lhs_addr))
                return None
            if "[" not in lhs:
                rhs_addr = _rip_relative_target(from_va, size, rhs)
                if rhs_addr is not None:
                    return (("cmp_mem", from_va, rhs_addr),)
            if "[" not in rhs:
                lhs_addr = _rip_relative_target(from_va, size, lhs)
                if lhs_addr is not None:
                    return (("cmp_mem", from_va, lhs_addr),)
            return None
        if "[" not in lhs and ":" not in lhs:
            rhs_imm = _parse_pure_hex(rhs)
            if rhs_imm is not None:
                return (("cmp", from_va, rhs_imm),)
        return None
    # Generic absolute memory operand (add/and/inc/test/... [rip + disp]):
    # detail returns the first absolute mem operand's ``<mnemonic>_mem``.
    if size is not None and ":" not in op_str:
        target = _rip_relative_target(from_va, size, op_str)
        if target is not None:
            return ((f"{mnemonic}_mem", from_va, target),)
    return None


#: The reference kinds whose address is an immediate operand.
_IMMEDIATE_KINDS = frozenset({"push", "mov", "cmp"})


def _without_constants(info: BinaryInfo, refs: list[Xref]) -> list[Xref]:
    """*refs* without the immediates of a position-independent x86-64 ELF file.

    Its code reaches an address relative to RIP only, so ``cmp ecx, 0x4000`` compares
    a number, also where the file has a section at 0x4000.
    """
    if info.format != "elf" or info.arch != "x86_64" or info.image_base:
        return refs
    return [ref for ref in refs if ref.kind not in _IMMEDIATE_KINDS]


def scan_references(
    info: BinaryInfo,
    target_va: int | None = None,
    section_names: list[str] | None = None,
    *,
    include_indexed: bool = False,
) -> list[Xref]:
    """Scan code sections for absolute references.

    With *target_va* set, only references pointing at that address are kept.
    Without it, every absolute reference found is returned (in address order).
    The scan covers *section_names* (default: the NE code segments for NE
    binaries, else ``[".text"]``).
    *include_indexed* also reports x86 no-base indexed displacements as
    ``indexed_mem`` candidates; their effective address remains unknown.
    On an x86-32 PE, a ``call reg`` / ``jmp reg`` whose register holds one
    import slot's pointer on every path is an ``iat_call`` / ``iat_jmp`` to
    that slot (:class:`_RegisterImportCalls` names the rule and its limits).
    """
    names = section_names if section_names is not None else _default_scan_sections(info)
    starts, ends = _merged_ranges(info)
    slots: frozenset[int] = frozenset()
    if info.format == "pe" and info.arch == "x86_32":
        all_slots = iat_slot_vas(info.path)
        if target_va is None or target_va in all_slots:
            slots = all_slots
    if target_va is not None and not slots and not _inside_ranges(starts, ends, target_va):
        return []
    stored = (
        xref_entry(info, slots, include_indexed=include_indexed)
        if target_va is None and section_names is None
        else None
    )
    if stored is not None and (cached := read_xrefs(*stored)) is not None:
        return list(map(Xref, *cached, strict=True))
    md = capstone_for(info)
    screen = _screens_operands(info, starts)
    md_lite = capstone_for(info, detail=False) if screen else None
    target_hex = (
        f"0x{target_va:x}" if (target_va is not None and not slots and md_lite is not None) else ""
    )
    is_x86_64 = info.arch == "x86_64"
    xrefs: list[Xref] = []
    for name in names:
        rng = section_range(info, name)
        if rng is None:
            continue
        va, size = rng
        raw = extract_bytes(info, va, size)
        # NE code segments carry a 2-byte Borland index marker before the
        # instruction stream; skipping it keeps the disasm aligned.
        start = 2 if info.format == "ne" else 0
        held = _RegisterImportCalls(md, raw, va, slots, starts, ends) if slots else None

        def _append_refs(refs: tuple[tuple[str, int, int], ...]) -> None:
            for kind, from_va, to_va in refs:
                if target_va is not None and to_va != target_va:
                    continue
                if _inside_ranges(starts, ends, to_va):
                    xrefs.append(Xref(kind=kind, from_va=from_va, to_va=to_va))

        if md_lite is not None:
            # Two-phase: disasm_lite drops ~85% of instructions without detail
            # CsInsn allocation; common direct/abs/RIP-relative forms classify
            # directly from lite text, falling back to detail decode only for
            # complex ops.
            raw_view = memoryview(raw)
            code_slice = raw_view[start:] if start else raw_view
            if target_hex:
                for address, insn_size, mnemonic, op_str in md_lite.disasm_lite(
                    code_slice, va + start
                ):
                    if mnemonic != "db" and (target_hex in op_str or "rip" in op_str):
                        lite_refs = (
                            None
                            if include_indexed and "[" in op_str
                            else (
                                _classify_x86_lite(
                                    address,
                                    mnemonic,
                                    op_str,
                                    insn_size if is_x86_64 else None,
                                )
                            )
                        )
                        if lite_refs is not None:
                            for kind, from_va, to_va in lite_refs:
                                if to_va == target_va:
                                    xrefs.append(Xref(kind=kind, from_va=from_va, to_va=to_va))
                            continue
                        off = address - va
                        insn = next(
                            md.disasm(raw_view[off : off + insn_size], address, count=1), None
                        )
                        if insn is not None:
                            for kind, from_va, to_va in _classify_insn(
                                info, insn, include_indexed=include_indexed
                            ):
                                if to_va == target_va:
                                    xrefs.append(Xref(kind=kind, from_va=from_va, to_va=to_va))
            else:
                for address, insn_size, mnemonic, op_str in md_lite.disasm_lite(
                    code_slice, va + start
                ):
                    if mnemonic != "db" and _prints_image_address(op_str, starts, ends):
                        if not include_indexed or "[" not in op_str:
                            lite_refs = _classify_x86_lite(
                                address,
                                mnemonic,
                                op_str,
                                insn_size if is_x86_64 else None,
                            )
                            if lite_refs is not None:
                                if held is not None:
                                    held.observe_lite(address, mnemonic, op_str, lite_refs)
                                _append_refs(lite_refs)
                                continue
                        off = address - va
                        insn = next(
                            md.disasm(raw_view[off : off + insn_size], address, count=1), None
                        )
                        if insn is None:
                            if held is not None:
                                held.observe_lite(address, mnemonic, op_str)
                            continue
                        refs = _classify_insn(info, insn, include_indexed=include_indexed)
                        if held is not None:
                            held.observe(insn, mnemonic, refs, True)
                        _append_refs(refs)
                    elif held is not None:
                        held.observe_lite(address, mnemonic, op_str)
        else:
            raw_view = memoryview(raw)
            for insn in md.disasm(raw_view[start:] if start else raw_view, va + start):
                mnemonic = insn.mnemonic
                candidate = mnemonic != "db"
                refs = (
                    _classify_insn(info, insn, include_indexed=include_indexed) if candidate else ()
                )
                if held is not None:
                    held.observe(insn, mnemonic, refs, candidate)
                _append_refs(refs)
        if held is not None:
            xrefs.extend(
                Xref(kind=kind, from_va=from_va, to_va=to_va)
                for kind, from_va, to_va in held.references(info)
                if target_va is None or to_va == target_va
            )
    if info.format == "ne":
        from rebrew.formats.ne_analysis import NeImage, internal_far_calls

        selected = {info.sections[name].va for name in names if name in info.sections}
        for (segment, site), (callee, offset) in internal_far_calls(
            NeImage.from_bytes(info.path, info.data)
        ).items():
            base = (segment - 1) << 16
            destination = ((callee - 1) << 16) | offset
            if (
                base in selected
                and (target_va is None or target_va == destination)
                and _inside_ranges(starts, ends, destination)
            ):
                xrefs.append(Xref(kind="call", from_va=base + site, to_va=destination))
    xrefs = _without_constants(info, xrefs)
    xrefs.sort(key=lambda x: (x.from_va, x.to_va))
    if stored is not None:
        store_xrefs(
            *stored, ([x.kind for x in xrefs], [x.from_va for x in xrefs], [x.to_va for x in xrefs])
        )
    return xrefs


def references_to(info: BinaryInfo, target_va: int) -> list[Xref]:
    """References to *target_va*, indexed displacements included.

    A command that keeps scans selects them from the whole image's, so only its
    first query disassembles.
    """
    if xref_entry(info, frozenset()) is None:
        return scan_references(info, target_va, include_indexed=True)
    every = scan_references(info, include_indexed=True)
    return [xref for xref in every if xref.to_va == target_va]


def data_references(
    info: BinaryInfo, va: int, size: int, *, include_indexed: bool = False
) -> list[Xref]:
    """Absolute references from the instructions at *va*, per function.

    :func:`scan_references` sweeps whole code sections linearly; this is its
    per-function counterpart.  Only the function's own bytes are decoded, so
    filler between functions (a jump table, a data blob) cannot desynchronize
    the stream and swallow the references of everything after it.  ``to_va``
    may land in any section; the caller filters by target.
    *include_indexed* adds displacement-base candidates, as in ``scan_references``.
    """
    if size <= 0:
        return []
    raw = extract_bytes(info, va, size)
    if not raw:
        return []
    md = capstone_for(info)
    # NE code segments carry a 2-byte Borland index marker before the
    # instruction stream, the same offset scan_references skips.
    start = 2 if info.format == "ne" and len(raw) > 2 else 0
    starts, ends = _merged_ranges(info)
    screen = _screens_operands(info, starts)
    out: list[Xref] = []
    if screen:
        md_lite = capstone_for(info, detail=False)
        raw_view = memoryview(raw)
        for address, insn_size, mnemonic, op_str in md_lite.disasm_lite(
            raw_view[start:], va + start
        ):
            if mnemonic == "db" or not _prints_image_address(op_str, starts, ends):
                continue
            if not include_indexed or "[" not in op_str:
                lite_refs = _classify_x86_lite(
                    address,
                    mnemonic,
                    op_str,
                    insn_size if info.arch == "x86_64" else None,
                )
                if lite_refs is not None:
                    for kind, from_va, to_va in lite_refs:
                        if _inside_ranges(starts, ends, to_va):
                            out.append(Xref(kind=kind, from_va=from_va, to_va=to_va))
                    continue
            off = address - va
            insn = next(md.disasm(raw_view[off : off + insn_size], address, count=1), None)
            if insn is None:
                continue
            for kind, from_va, to_va in _classify_insn(info, insn, include_indexed=include_indexed):
                if _inside_ranges(starts, ends, to_va):
                    out.append(Xref(kind=kind, from_va=from_va, to_va=to_va))
        return _without_constants(info, out)
    for insn in md.disasm(raw[start:], va + start):
        if insn.mnemonic == "db":  # skipdata placeholder
            continue
        for kind, from_va, to_va in _classify_insn(info, insn, include_indexed=include_indexed):
            if _inside_ranges(starts, ends, to_va):
                out.append(Xref(kind=kind, from_va=from_va, to_va=to_va))
    return out


_REACHABLE_STOP_MNEMONICS = frozenset(
    {"ret", "retf", "retn", "iret", "iretd", "iretq", "int3", "ud2", "hlt"}
)


def reachable_code(
    info: BinaryInfo, va: int, size: int, *, include_indexed: bool = False
) -> tuple[list[Insn], list[Xref]]:
    """Decode reachable x86 instructions inside an independently established body.

    Direct internal branches are followed; calls, external tail jumps and
    indirect dispatch targets are not. Tables and padding skipped by control
    flow are never decoded. This does not discover or extend a function body.
    *include_indexed* adds displacement-base candidates, as in ``scan_references``.
    """
    if info.arch not in {"x86_32", "x86_64"}:
        raise ValueError("reachable code decoding requires x86_32 or x86_64")
    raw = extract_bytes(info, va, size)
    raw_len = len(raw)
    end = va + raw_len
    pending = [va]
    decoded: dict[int, Insn] = {}
    covered = bytearray(raw_len)
    refs: list[Xref] = []
    md_lite = capstone_for(info, detail=False)
    md_det: Any = None
    raw_mv = memoryview(raw)
    starts, ends = _merged_ranges(info)
    screen = _screens_operands(info, starts)
    while pending:
        pc = pending.pop()
        chunk = 256
        while va <= pc < end and pc not in decoded:
            offset = pc - va
            if covered[offset]:
                raise ValueError(f"branch target 0x{pc:x} overlaps an instruction")
            win_end = min(raw_len, offset + chunk)
            advanced = pc
            stopped = False
            for addr, insn_size, mnem, op_str in md_lite.disasm_lite(raw_mv[offset:win_end], pc):
                if addr in decoded:
                    stopped = True
                    break
                off = addr - va
                if mnem == "db":
                    if win_end < raw_len and off + X86_MAX_INSN_BYTES > win_end:
                        break
                    raise ValueError(f"cannot decode reachable instruction at 0x{addr:x}")
                if 1 in covered[off : off + insn_size]:
                    raise ValueError(f"instruction at 0x{addr:x} overlaps another instruction")
                covered[off : off + insn_size] = b"\x01" * insn_size
                raw_insn = raw[off : off + insn_size]
                decoded[addr] = Insn(addr, insn_size, mnem, op_str, raw_insn)
                advanced = addr + insn_size
                if not screen or _prints_image_address(op_str, starts, ends):
                    lite_refs = (
                        (
                            _classify_x86_lite(
                                addr,
                                mnem,
                                op_str,
                                insn_size if info.arch == "x86_64" else None,
                            )
                        )
                        if screen and (not include_indexed or "[" not in op_str)
                        else None
                    )
                    if lite_refs is not None:
                        for ref in lite_refs:
                            if _inside_ranges(starts, ends, ref[2]):
                                refs.append(Xref(*ref))
                    else:
                        if md_det is None:
                            md_det = capstone_for(info, detail=True)
                        det = next(md_det.disasm(raw_insn, addr, count=1), None)
                        if det is not None:
                            for ref in _classify_insn(info, det, include_indexed=include_indexed):
                                if _inside_ranges(starts, ends, ref[2]):
                                    refs.append(Xref(*ref))
                base_mnem = mnem.rsplit(" ", 1)[-1] if " " in mnem else mnem
                if base_mnem in _REACHABLE_STOP_MNEMONICS:
                    stopped = True
                    break
                if base_mnem[0] == "j" or base_mnem.startswith("loop") or base_mnem == "ljmp":
                    if (target := parse_branch_immediate(op_str)) is not None:
                        pending.append(target)
                    if mnem in {"jmp", "ljmp"}:
                        stopped = True
                        break
            if stopped:
                break
            if advanced == pc:
                raise ValueError(f"cannot decode reachable instruction at 0x{pc:x}")
            pc = advanced
            if win_end >= raw_len and pc < end and pc not in decoded:
                if covered[pc - va]:
                    raise ValueError(f"branch target 0x{pc:x} overlaps an instruction")
                raise ValueError(f"cannot decode reachable instruction at 0x{pc:x}")
            if chunk < 4096:
                chunk *= 4
    return [decoded[pc] for pc in sorted(decoded)], sorted(refs, key=lambda r: r.from_va)


def ne_code_segments(info: BinaryInfo) -> list[str]:
    """Section names of an NE binary's code segments (for scans)."""
    return [f"SEG{s.index}" for s in info.ne_segments if s.is_code]


def _default_scan_sections(info: BinaryInfo) -> list[str]:
    """Sections scanned for references: code segments for NE, else .text."""
    if info.format == "ne":
        return ne_code_segments(info)
    return [".text"]


def _ne_segment_of(info: BinaryInfo, va: int) -> int | None:
    """Segment index (1-based) containing a synthetic VA, or None.

    NE segments are appended in table order with ``index == i + 1`` and
    ``base_va == (index - 1) << 16`` (see ``ne_loader``), so the containing
    segment is a direct index, not a scan: this runs per instruction in
    :func:`_classify_insn`, and the linear walk cost one comparison per
    preceding segment on every NE instruction. The direct slot is verified
    against the segment's own range, and only a mismatch (a hand-built
    ``BinaryInfo`` whose segments are not in table order) falls back to
    the scan, so the result is identical either way.
    """
    segments = info.ne_segments
    if va >= 0:
        slot = va >> 16
        if slot < len(segments):
            seg = segments[slot]
            if seg.index == slot + 1 and seg.base_va <= va < seg.base_va + seg.length:
                return int(seg.index)
    for seg in segments:
        if seg.base_va <= va < seg.base_va + seg.length:
            return int(seg.index)
    return None


def _classify_insn(
    info: BinaryInfo, insn: Any, *, include_indexed: bool = False
) -> tuple[tuple[str, int, int], ...]:
    """Classify static references and optional indexed displacement candidates."""
    from_va = insn.address
    ops = insn.operands
    if not ops:
        return ()
    mnemonic = insn.mnemonic
    op_reg, op_imm, op_mem = _op_constants()
    if include_indexed and info.arch in {"x86_32", "x86_64"}:
        # Capstone's disp is signed; absolute scaled forms use a 32-bit
        # address, so high-half VAs (0x81234567) must not stay negative.
        indexed = tuple(
            ("indexed_mem", from_va, int(op.mem.disp) & 0xFFFFFFFF)
            for op in ops
            if op.type == op_mem and op.mem.base == 0 and op.mem.index != 0
        )
        if indexed:
            # Keep immediate references without treating the indexed operand as exact.
            return (*_classify_insn(info, insn), *indexed)

    # 16-bit NE: near call/jmp targets are relative within the segment;
    # absolute data reads/writes (e.g. ``mov ax, [imm16]``) address the DS
    # segment (the NE autodata segment).
    if info.format == "ne":
        seg_index = _ne_segment_of(info, from_va)
        if seg_index is None:
            return ()
        if mnemonic in ("call", "jmp"):
            op = ops[0]
            if op.type == op_imm:
                # capstone resolves 16-bit relative branches to the absolute
                # target already.
                return ((mnemonic, from_va, int(op.imm)),)
            return ()
        if mnemonic in ("push", "mov"):
            # `push 0x0D000` / `mov reg, 0x0D000` push/load a 16-bit absolute
            # (usually a string/global address in the autodata segment);
            # mirror the 32-bit path so NE string/global references are
            # found, not just [imm16] memory operands.
            op = ops[0] if mnemonic == "push" else (ops[1] if len(ops) >= 2 else None)
            if op is not None and op.type == op_imm:
                disp = int(op.imm)
                if 0 <= disp <= 0xFFFF:
                    autodata = getattr(info, "ne_header", None)
                    data_seg = autodata.autodata_segment if autodata is not None else 1
                    # Autodata_segment is NE's one-based segment number; the
                    # flat VA space is zero-based.
                    return ((mnemonic, from_va, (data_seg - 1) << 16 | disp),)
        # Absolute [imm16] operands: a1/a3 (mov), and generic [abs] memory ops.
        # Capstone may report offsets >= 0x8000 as signed negatives on some
        # encodings; keep the low 16 bits as the segment offset.
        for op in ops:
            if (
                op.type == op_mem
                and op.mem.base == 0
                and op.mem.index == 0
                and op.mem.disp is not None
            ):
                disp = int(op.mem.disp) & 0xFFFF
                autodata = getattr(info, "ne_header", None)
                data_seg = autodata.autodata_segment if autodata is not None else 1
                # Convert the one-based segment number into the zero-based VA space.
                to_va = ((data_seg - 1) << 16) | disp
                kind = "mov_mem" if mnemonic == "mov" else f"{mnemonic}_mem"
                return ((kind, from_va, to_va),)
        return ()

    # Non-x86 direct calls and unconditional branches.  The address is in
    # the operand text: SH ``bsr`` is not an immediate operand (its ``imm``
    # is the displacement), and ARM prints ``#0x``.  Kind stays ``call`` /
    # ``jmp`` so call-graph consumers do not grow a per-arch set.
    call_target = direct_call_target(mnemonic, insn.op_str)
    if call_target is not None:
        return (("call", from_va, call_target),)
    jump_target = direct_jump_target(mnemonic, insn.op_str)
    if jump_target is not None:
        return (("jmp", from_va, jump_target),)

    if mnemonic in ("call", "jmp"):
        op = ops[0]
        if op.type == op_imm:
            return ((mnemonic, from_va, op.imm),)
        if op.type == op_mem:
            addr = _mem_absolute(op.mem, insn)
            if addr is not None:
                return ((f"iat_{mnemonic}", from_va, addr),)
        return ()

    if mnemonic == "push":
        op = ops[0]
        if op.type == op_imm:
            return (("push", from_va, op.imm),)
        if op.type == op_mem:  # push [abs] — reads a global
            addr = _mem_absolute(op.mem, insn)
            if addr is not None:
                return (("push_mem", from_va, addr),)
        return ()

    if mnemonic == "lea":
        if len(ops) >= 2 and ops[1].type == op_mem:
            addr = _mem_absolute(ops[1].mem, insn)
            if addr is not None:
                return (("lea", from_va, addr),)
        return ()

    if mnemonic == "mov":
        if len(ops) < 2:
            return ()
        a, b = ops[0], ops[1]
        if a.type in (op_reg, op_mem) and b.type == op_imm:
            immediate = ("mov", from_va, int(b.imm))
            if a.type == op_mem:
                addr = _mem_absolute(a.mem, insn)
                if addr is not None:
                    return (immediate, ("mov_mem_store", from_va, addr))
            return (immediate,)
        if a.type == op_reg and b.type == op_mem:  # mov reg, [abs] — data read
            addr = _mem_absolute(b.mem, insn)
            if addr is not None:
                return (("mov_mem", from_va, addr),)
        if a.type == op_mem and b.type == op_reg:  # mov [abs], reg — data write
            addr = _mem_absolute(a.mem, insn)
            if addr is not None:
                return (("mov_mem_store", from_va, addr),)
        return ()

    # Like mov immediates, a cmp immediate inside the image is a possible
    # address reference, not proof that the value is a pointer.
    immediate_refs: tuple[tuple[str, int, int], ...] = ()
    if (
        info.arch in {"x86_32", "x86_64"}
        and mnemonic == "cmp"
        and len(ops) == 2
        and ops[1].type == op_imm
    ):
        immediate_refs = (("cmp", from_va, int(ops[1].imm)),)

    # Generic absolute memory operand (and/or/cmp/test/inc/... [abs]).
    for op in ops:
        if op.type == op_mem:
            addr = _mem_absolute(op.mem, insn)
            if addr is not None:
                return (*immediate_refs, (f"{mnemonic}_mem", from_va, addr))
    return immediate_refs


# ---------------------------------------------------------------------------
# Calls through a register holding an import pointer
# ---------------------------------------------------------------------------

_EAX, _ECX, _EDX, _EBX, _ESP, _EBP, _ESI, _EDI = (1 << bit for bit in range(8))
_ALL_GPRS = 0xFF

#: One bit per x86-32 general-purpose register, under every name capstone
#: prints for it: a write to ``si`` or ``al`` changes ``esi`` or ``eax``.
_GPR_BITS = {
    **dict.fromkeys(("eax", "ax", "al", "ah"), _EAX),
    **dict.fromkeys(("ecx", "cx", "cl", "ch"), _ECX),
    **dict.fromkeys(("edx", "dx", "dl", "dh"), _EDX),
    **dict.fromkeys(("ebx", "bx", "bl", "bh"), _EBX),
    **dict.fromkeys(("esp", "sp"), _ESP),
    **dict.fromkeys(("ebp", "bp"), _EBP),
    **dict.fromkeys(("esi", "si"), _ESI),
    **dict.fromkeys(("edi", "di"), _EDI),
}

#: Registers a ``call reg`` / ``jmp reg`` target is followed in.
_TRACKED_REGISTERS = {
    name: _GPR_BITS[name] for name in ("eax", "ecx", "edx", "ebx", "ebp", "esi", "edi")
}

#: Registers a callee may change under the Win32 x86 conventions (cdecl,
#: stdcall, fastcall, thiscall); ``ebx``, ``esi``, ``edi`` and ``ebp`` survive.
_CALLER_SAVED = _EAX | _ECX | _EDX

#: Mnemonics after which control never reaches the next swept instruction;
#: ``db`` is the skipdata placeholder for bytes that did not decode.
_NO_FALLTHROUGH = frozenset({"jmp", "ljmp", "ret", "retf", "iret", "iretd", "hlt", "ud2", "db"})

_IAT_KINDS = frozenset({"iat_call", "iat_jmp"})

#: Instructions one site's backward walk visits before it gives up (no edge).
_REGISTER_WALK_LIMIT = 4096

#: Entries read from a possible pointer table; the first entry outside the
#: section ends the read sooner.
_POINTER_TABLE_MAX_ENTRIES = 256
_X86_32_POINTER_BYTES = 4


class _RegisterImportCalls:
    """Import slots behind ``call reg`` / ``jmp reg`` in one x86-32 code section.

    MSVC loads an import pointer into a register once (``mov esi,
    [__imp__lstrlenW]``) and calls it several times (``call esi``).  Fed the
    section's linear sweep through :meth:`observe`, :meth:`references` walks
    back from each such site over the swept control flow and reports an
    ``iat_call`` / ``iat_jmp`` to the slot only when every path reaching the
    site loads the register from that one slot and nothing after the load
    writes it.  Each limit below gives no edge rather than a wrong one:

    - A predecessor is the previous swept instruction when it falls through,
      the source of a direct ``jmp``, ``jcc`` or ``loop``, or, for each entry
      of its table, a ``jmp [index*4 + table]`` switch dispatch.  A table is
      read until an entry leaves the section or after
      ``_POINTER_TABLE_MAX_ENTRIES`` entries.  The walk stops with no edge at
      an instruction with no predecessor (a function entry), at a direct call
      target, at an in-section address an instruction carries as a value
      (immediate or memory operand), and at an entry of any other possible
      pointer table (a memory operand with a register and an in-image
      displacement): control may arrive there from code the walk does not
      follow.
    - Any write to the register or a part of it (explicit or implicit, from
      capstone's register access) stops the walk, as does a call when the
      register is ``eax``, ``ecx`` or ``edx``, an interrupt, or an undecodable
      byte.  Callees are taken to keep ``ebx``, ``esi``, ``edi`` and ``ebp``.
    - Two slots on two paths, or more than ``_REGISTER_WALK_LIMIT`` visited
      instructions, give no edge.
    - Not followed: register copies and stack spills (no edge), and
      predecessors the sweep cannot see, which are taken to be absent: an
      indirect jump through a table whose address is not a displacement, an
      exception continuation, a branch into the middle of a swept instruction.
    """

    def __init__(
        self,
        md: Any,
        raw: bytes,
        base_va: int,
        slots: frozenset[int],
        starts: list[int],
        ends: list[int],
    ) -> None:
        self._md = md
        self._raw_view = memoryview(raw)
        self._base = base_va
        self._end = base_va + len(raw)
        self._slots = slots
        self._starts = starts
        self._ends = ends
        # Q (unsigned long long, always 64-bit), not I: unsigned int is
        # 32-bit on Windows (LLP64) and would overflow a VA past 4 GiB.
        self._vas = array("Q")
        self._falls_through = bytearray()
        self._branch_sources: dict[int, list[int]] = {}
        self._entries: set[int] = set()
        self._tables: set[int] = set()
        self._dispatch_tables: dict[int, list[int]] = {}
        self._sites: list[tuple[int, str, int]] = []
        self._effects: dict[int, tuple[int, int, int]] = {}
        self._op_mem = _op_constants()[2]

    def _observe_core(
        self,
        va: int,
        mnemonic: str,
        op_str: str,
        refs: tuple[tuple[str, int, int], ...],
    ) -> None:
        """Record fall-through, branch sources, entries and tracked call/jmp sites."""
        self._vas.append(va)
        self._falls_through.append(mnemonic not in _NO_FALLTHROUGH)
        for kind, _from_va, to_va in refs:
            if kind == "jmp":
                self._branch_sources.setdefault(to_va, []).append(va)
            elif kind not in _IAT_KINDS and self._base <= to_va < self._end:
                self._entries.add(to_va)
        if mnemonic in ("call", "jmp"):
            register = _TRACKED_REGISTERS.get(op_str)
            if register is not None:
                self._sites.append((va, mnemonic, register))
        elif mnemonic.startswith(("j", "loop")):
            target = _immediate_address(op_str)
            if target is not None:
                self._branch_sources.setdefault(target, []).append(va)

    def observe_lite(
        self,
        va: int,
        mnemonic: str,
        op_str: str,
        refs: tuple[tuple[str, int, int], ...] = (),
    ) -> None:
        """Record a ``disasm_lite`` instruction (and any lite-classified refs) without a CsInsn."""
        self._observe_core(va, mnemonic, op_str, refs)

    def observe(
        self,
        insn: Any,
        mnemonic: str,
        refs: tuple[tuple[str, int, int], ...],
        prints_image_address: bool,
    ) -> None:
        """Record one swept capstone instruction, its mnemonic and its classified references.

        *prints_image_address* is False when no operand value lies in the image,
        so no memory operand can name a table.
        """
        va = int(insn.address)
        op_str = insn.op_str
        self._observe_core(va, mnemonic, op_str, refs)
        if prints_image_address and "[" in op_str:
            for op in insn.operands:
                mem = op.mem if op.type == self._op_mem else None
                if mem is None or not (mem.base or mem.index):
                    continue
                # Capstone's disp is signed; absolute table VAs in the high
                # half arrive negative and would miss every image range.
                disp = int(mem.disp) & 0xFFFFFFFF
                if not _inside_ranges(self._starts, self._ends, disp):
                    continue
                if (
                    mnemonic == "jmp"
                    and not mem.base
                    and mem.index
                    and mem.scale == _X86_32_POINTER_BYTES
                ):
                    self._dispatch_tables.setdefault(disp, []).append(va)
                else:
                    self._tables.add(disp)

    def references(self, info: BinaryInfo) -> list[tuple[str, int, int]]:
        """``(kind, site VA, slot VA)`` for every site resolved to one import slot."""
        if not self._sites:
            return []
        self._read_tables(info)
        out: list[tuple[str, int, int]] = []
        for va, mnemonic, register in self._sites:
            slot = self._held_slot(va, register)
            if slot is not None:
                out.append((f"iat_{mnemonic}", va, slot))
        return out

    def _read_tables(self, info: BinaryInfo) -> None:
        """Enter each table entry as a dispatch's branch target or as an unknown entry."""
        for table, dispatches in self._dispatch_tables.items():
            for entry in self._table_entries(info, table):
                self._branch_sources.setdefault(entry, []).extend(dispatches)
        for table in self._tables:
            self._entries.update(self._table_entries(info, table))
        self._dispatch_tables.clear()
        self._tables.clear()

    def _table_entries(self, info: BinaryInfo, table: int) -> Iterator[int]:
        """The leading in-section pointers stored at *table*."""
        width = _X86_32_POINTER_BYTES
        raw = extract_bytes(info, table, _POINTER_TABLE_MAX_ENTRIES * width)
        for offset in range(0, len(raw) - width + 1, width):
            entry = int.from_bytes(raw[offset : offset + width], "little")
            if not self._base <= entry < self._end:
                return
            yield entry

    def _held_slot(self, site_va: int, register: int) -> int | None:
        """The one import slot *register* holds on every path into *site_va*, or None."""
        slot: int | None = None
        seen: set[int] = set()
        pending = [bisect_left(self._vas, site_va)]
        while pending:
            predecessors = self._predecessors(pending.pop())
            if predecessors is None:
                return None
            for index in predecessors:
                if index in seen:
                    continue
                seen.add(index)
                if len(seen) > _REGISTER_WALK_LIMIT:
                    return None
                loaded, loaded_slot, writes = self._effect(index)
                if loaded == register:
                    if slot is not None and slot != loaded_slot:
                        return None
                    slot = loaded_slot
                elif writes & register:
                    return None
                else:
                    pending.append(index)
        return slot

    def _predecessors(self, index: int) -> list[int] | None:
        """Swept instructions control enters instruction *index* from.

        None when control may also enter it from code the sweep does not show.
        """
        va = self._vas[index]
        if va in self._entries:
            return None
        found = [index - 1] if index > 0 and self._falls_through[index - 1] else []
        found.extend(bisect_left(self._vas, source) for source in self._branch_sources.get(va, ()))
        return found or None

    def _effect(self, index: int) -> tuple[int, int, int]:
        """``(register loaded from an import slot, the slot, registers written)``.

        The first two are 0 unless the instruction is ``mov reg32, [slot]``.
        """
        cached = self._effects.get(index)
        if cached is not None:
            return cached
        va = self._vas[index]
        offset = va - self._base
        code = self._raw_view[offset : offset + X86_MAX_INSN_BYTES]
        insn = next(self._md.disasm(code, va, count=1), None)
        effect = (0, 0, _ALL_GPRS)
        if insn is not None and insn.mnemonic != "db" and not insn.group(capstone.CS_GRP_INT):
            writes = 0
            for reg in insn.regs_access()[1]:
                writes |= _GPR_BITS.get(insn.reg_name(reg), 0)
            if insn.group(capstone.CS_GRP_CALL):
                writes |= _CALLER_SAVED
            loaded, slot = self._import_load(insn)
            effect = (loaded, slot, writes)
        self._effects[index] = effect
        return effect

    def _import_load(self, insn: Any) -> tuple[int, int]:
        """``(register bit, slot)`` for ``mov reg32, [slot]``, else ``(0, 0)``."""
        if insn.mnemonic != "mov" or len(insn.operands) != 2:
            return 0, 0
        op_reg, _, op_mem = _op_constants()
        dst, src = insn.operands
        if dst.type != op_reg or src.type != op_mem:
            return 0, 0
        register = _TRACKED_REGISTERS.get(insn.reg_name(dst.reg), 0)
        slot = _mem_absolute(src.mem)
        if register and slot is not None and slot in self._slots:
            return register, slot
        return 0, 0


# ---------------------------------------------------------------------------
# Strings
# ---------------------------------------------------------------------------

#: Match each section's maximal printable runs with a regex instead of
#: visiting every byte in Python.
_ASCII_RUN = re.compile(rb"[\x20-\x7e]{4,}")
_UTF16_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
_PRINTABLE_RUN = re.compile(rb"[\x20-\x7e]+")


@lru_cache(maxsize=64)
def _ascii_run(min_len: int) -> re.Pattern[bytes]:
    """Run matcher for ASCII strings."""
    return _ASCII_RUN if min_len == 4 else re.compile(rb"[\x20-\x7e]{%d,}" % min_len)


@lru_cache(maxsize=64)
def _utf16_run(min_len: int) -> re.Pattern[bytes]:
    """Run matcher for UTF-16LE strings."""
    return _UTF16_RUN if min_len == 4 else re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)


#: Threshold above which NumPy vectorized string scanning beats Python regex.
_NUMPY_STRING_SCAN_MIN_BYTES = 16 * 1024


def _scan_ascii_and_utf16_numpy(
    raw: bytes, va: int, section: str, min_len: int, out: list[StringEntry], np: Any = None
) -> None:
    """Append ASCII and UTF-16LE runs from *raw* using shared NumPy masks.

    Caller must have a live :func:`rebrew.utils.numpy_module` probe; the
    shared probe (not a bare ``import``) lets tests force the scalar path
    the same way as ``ne_compare`` / fingerprints. *np* is that probe's live
    result, passed by the caller so the probe is not taken twice per section.
    """
    if np is None:
        np = numpy_module()
    if np is None:
        return
    n = len(raw)
    if n < min_len:
        return
    arr = np.frombuffer(raw, dtype=np.uint8)
    # Single latin1 decode in C lets both ASCII and UTF-16LE slice directly
    # without per-match bytes.decode() overhead (bytes 0x20-0x7E are identical).
    text_all = raw.decode("latin1")
    entry_cls = StringEntry
    out_extend = out.extend

    # Shared printable mask padded with False sentinels at both ends.
    padded = np.empty(n + 2, dtype=np.bool_)
    padded[0] = False
    padded[-1] = False
    printable = padded[1:-1]
    np.bitwise_and(arr >= 0x20, arr <= 0x7E, out=printable)

    # Sentinel padding makes transitions alternate between a start and end.
    boundaries = np.flatnonzero(padded[1:] ^ padded[:-1])
    starts, ends = boundaries[::2], boundaries[1::2]
    keep = (ends - starts) >= min_len
    if keep.any():
        out_extend(
            entry_cls(va=va + s, size=e - s, text=text_all[s:e], kind="ascii", section=section)
            for s, e in zip(starts[keep].tolist(), ends[keep].tolist(), strict=True)
        )

    if n < min_len * 2 or b"\x00" not in raw:
        return
    is_zero = arr == 0
    for parity in (0, 1):
        pairs = (n - parity) // 2
        if pairs < min_len:
            continue
        end_byte = parity + pairs * 2
        u_padded = np.empty(pairs + 2, dtype=np.bool_)
        u_padded[0] = False
        u_padded[-1] = False
        np.bitwise_and(
            printable[parity:end_byte:2],
            is_zero[parity + 1 : end_byte : 2],
            out=u_padded[1:-1],
        )
        u_boundaries = np.flatnonzero(u_padded[1:] ^ u_padded[:-1])
        u_starts, u_ends = u_boundaries[::2], u_boundaries[1::2]
        u_keep = (u_ends - u_starts) >= min_len
        if u_keep.any():
            out_extend(
                entry_cls(
                    va=va + parity + s * 2,
                    size=(e - s) * 2,
                    text=text_all[parity + s * 2 : parity + e * 2 : 2],
                    kind="utf16",
                    section=section,
                )
                for s, e in zip(u_starts[u_keep].tolist(), u_ends[u_keep].tolist(), strict=True)
            )


def _section_string_entries(
    raw: bytes, va: int, name: str, min_len: int, *, is_ne: bool
) -> Iterator[StringEntry]:
    """Yield one section's strings in VA order, buffering only this section.

    ASCII/UTF-16/Pascal runs overlap in VA, so the per-section list is
    stable-sorted by VA (matching :func:`iter_strings`' global order)
    before yielding; retention is bounded by one section, not the binary.
    """
    # Prefer NumPy lanes on large sections; fall back to the regex
    # scanners when the shared probe has no numpy so string inventory
    # still matches the scalar reference (same contract as
    # ``ne_compare`` / fingerprints / ``data.scan``).
    buffered: list[StringEntry] = []
    buffered_extend = buffered.extend
    if len(raw) >= _NUMPY_STRING_SCAN_MIN_BYTES and (np := numpy_module()) is not None:
        _scan_ascii_and_utf16_numpy(raw, va, name, min_len, buffered, np)
    else:
        buffered_extend(_scan_ascii(raw, va, name, min_len))
        buffered_extend(_scan_utf16(raw, va, name, min_len))
    if is_ne:
        buffered_extend(_scan_pascal(raw, va, name, min_len))
    # Stable sort: ASCII/UTF-16/Pascal runs overlap in VA; this matches
    # iter_strings' global stable sort (ASCII, then UTF-16, then Pascal
    # within the section) while retaining only one section at a time.
    buffered.sort(key=attrgetter("va"))
    yield from buffered


def iter_strings_stream(
    info: BinaryInfo,
    min_len: int = 4,
    section_names: list[str] | None = None,
) -> Iterator[StringEntry]:
    """Yield printable strings in VA order, one section at a time.

    Same set and order as :func:`iter_strings`, but callers that filter or
    page (``collect_strings``) need not retain every ``StringEntry`` for a
    large binary: each section's entries are produced, consumed, and
    dropped before the next section's bytes are scanned. Sections are
    visited in VA order so the merged stream stays sorted without a
    whole-binary sort; overlapping sections fall back to the buffered
    :func:`iter_strings` order.
    """
    min_len = max(min_len, 1)
    names: list[str]
    if info.format == "ne":
        data_segs = [s for s in info.ne_segments if not s.is_code]
        names = section_names if section_names is not None else [f"SEG{s.index}" for s in data_segs]
    else:
        default: list[str] = [n for n in (".rdata", ".data", ".rodata") if n in info.sections]
        names = section_names if section_names is not None else default

    # Resolve (va, name) once, in VA order, dropping missing sections.
    ordered: list[tuple[int, str, int]] = []
    for name in names:
        section = section_by_name(info, name)
        if section is not None:
            shown = section.name if name == section.raw_name else name
            ordered.append((section.va, shown, section.size))
    ordered.sort(key=lambda row: row[0])
    is_ne = info.format == "ne"
    # Non-overlapping sections in VA order: yield section by section, so
    # only one section's entries (and bytes) are live at a time. Extraction
    # stays inside the loop so a paging caller that stops early never
    # scans later sections.
    if not any(
        ordered[i][0] < ordered[i - 1][0] + ordered[i - 1][2] for i in range(1, len(ordered))
    ):
        for va, name, size in ordered:
            yield from _section_string_entries(
                extract_bytes(info, va, size), va, name, min_len, is_ne=is_ne
            )
        return
    # Overlapping sections (or a duplicate name): buffer per section and
    # stable-sort the union, matching iter_strings' global order.
    buffered: list[StringEntry] = []
    for va, name, size in ordered:
        buffered.extend(
            _section_string_entries(extract_bytes(info, va, size), va, name, min_len, is_ne=is_ne)
        )
    buffered.sort(key=attrgetter("va"))
    yield from buffered


def iter_strings(
    info: BinaryInfo,
    min_len: int = 4,
    section_names: list[str] | None = None,
) -> list[StringEntry]:
    """Extract printable ASCII and UTF-16LE runs from data sections.

    *section_names* defaults to the data-ish sections (``.rdata``, ``.data``,
    ``.rodata``); pass an explicit list to include ``.text``.  For 16-bit NE
    binaries the default is the non-code segments, and Pascal (length-
    prefixed) strings are recognized in addition to plain ASCII runs —
    Borland Delphi stores its UI strings as Pascal strings.
    """
    return list(iter_strings_stream(info, min_len=min_len, section_names=section_names))


def _scan_pascal(raw: bytes, va: int, section: str, min_len: int) -> list[StringEntry]:
    """Scan for Pascal (length-prefixed) strings: ``len`` then *len* printable
    ASCII bytes.  Borland Delphi's RTL stores strings this way."""
    out: list[StringEntry] = []
    min_printable_length = max(min_len, 0x20)
    # A body is printable iff it lies inside one maximal printable run, so
    # only positions whose body overlaps such a run can match.  Scanning
    # candidates run-by-run (regex finds the runs in C) avoids a per-byte
    # Python loop over the whole segment; results are identical because a
    # match is exactly a run-contained body with a sufficient length byte.
    for match in _PRINTABLE_RUN.finditer(raw):
        s, e = match.start(), match.end()
        if e - s < min_len:
            continue
        i = max(s - 1, 0)
        # Except at the predecessor, the length byte is printable itself.
        last = max(s - 1, e - min_printable_length - 1)
        while i <= last:
            ln = raw[i]
            if min_len <= ln and i + 1 + ln <= e:
                out.append(
                    StringEntry(
                        va=va + i,
                        size=1 + ln,
                        text=raw[i + 1 : i + 1 + ln].decode("ascii"),
                        kind="pascal",
                        section=section,
                    )
                )
                i += 1 + ln
                continue
            i += 1
    return out


def _scan_ascii(raw: bytes, va: int, section: str, min_len: int) -> list[StringEntry]:
    pat = _ascii_run(min_len)
    return [
        StringEntry(
            va=va + m.start(),
            size=m.end() - m.start(),
            text=m.group().decode("ascii"),
            kind="ascii",
            section=section,
        )
        for m in pat.finditer(raw)
    ]


def _scan_utf16(raw: bytes, va: int, section: str, min_len: int) -> list[StringEntry]:
    pat = _utf16_run(min_len)
    return [
        StringEntry(
            va=va + m.start(),
            size=m.end() - m.start(),
            text=m.group()[::2].decode("ascii"),
            kind="utf16",
            section=section,
        )
        for m in pat.finditer(raw)
    ]


def string_refs(
    info: BinaryInfo, strings: list[StringEntry], all_refs: list[Xref] | None = None
) -> dict[int, list[Xref]]:
    """Map string VA -> references, using *strings* as the target set.

    *all_refs* is an already-computed unfiltered :func:`scan_references`
    result; passing it avoids a second full disassembly of every code
    section, which on a multi-megabyte ``.text`` costs seconds.
    """
    if not strings:
        return {}
    targets = {s.va for s in strings}
    refs: dict[int, list[Xref]] = {}
    for xref in all_refs if all_refs is not None else scan_references(info):
        if xref.to_va in targets:
            refs.setdefault(xref.to_va, []).append(xref)
    for xrefs_at_va in refs.values():
        xrefs_at_va.sort(key=lambda x: x.from_va)
    return refs
