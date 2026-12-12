"""Tests for rebrew.matcher.scoring, score_candidate, diff_functions."""

import difflib
import json
import random
import sys
from dataclasses import asdict

import capstone
import pytest

from rebrew.matcher import scoring
from rebrew.matcher.core import EXACT_SCORE_THRESHOLD, Score, StructuralSimilarity
from rebrew.matcher.scoring import (
    _register_mask_insn,
    _zero_reloc_fields,
    diff_functions,
    get_cs,
    precompute_target,
    score_candidate,
    structural_similarity,
)


def _mask_registers_x86_32(code: bytes) -> bytes:
    """Mask each instruction the way register-aware ``diff_functions`` does, returning a copy."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    out = bytearray()
    end = 0
    for address, size, _mnemonic, _op_str in md.disasm_lite(code, 0):
        raw = code[address : address + size]
        out += _register_mask_insn(raw, raw, capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        end = address + size
    return bytes(out) + code[end:]


def _normalize_reloc_x86_32(code: bytes) -> bytes:
    """Detail-walk normalization the combined scorer path must reproduce."""
    md = get_cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32, detail=True)
    out = bytearray(code)
    for insn in md.disasm(code, 0):
        _zero_reloc_fields(insn, out)
    return bytes(out)


# -------------------------------------------------------------------------
# _mask_registers_x86_32
# -------------------------------------------------------------------------


class TestMaskRegisters:
    def test_modrm_masking(self) -> None:
        # mov eax, ebx (8b c3) vs mov edx, ecx (8b d1)
        res1 = _mask_registers_x86_32(b"\x8b\xc3")
        res2 = _mask_registers_x86_32(b"\x8b\xd1")
        assert res1 == b"\x8b\xc0"
        assert res1 == res2

    def test_opcode_masking(self) -> None:
        # push eax (50) vs push ebx (53)
        res1 = _mask_registers_x86_32(b"\x50")
        res2 = _mask_registers_x86_32(b"\x53")
        assert res1 == b"\x50"
        assert res1 == res2

        # mov eax, 0 (b8 00 00 00 00) vs mov ecx, 0 (b9 00 00 00 00)
        res3 = _mask_registers_x86_32(b"\xb8\x00\x00\x00\x00")
        res4 = _mask_registers_x86_32(b"\xb9\x00\x00\x00\x00")
        assert res3 == b"\xb8\x00\x00\x00\x00"
        assert res3 == res4

    def test_matches_the_detail_disassembly_reference(self) -> None:
        """The cached per-instruction mask reproduces the capstone detail walk byte for byte.

        The mask sites are cached, so an error in them is invisible: the same
        bytes would mask the same way forever. The reference below is the
        detail-mode walk over a byte sweep that reaches prefixed opcodes,
        no-ModR/M opcodes, SIB forms and 0F two-byte opcodes.
        """
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        md.detail = True

        def reference(code: bytes) -> bytes:
            out = bytearray(code)
            for insn in md.disasm(code, 0):
                if insn.modrm_offset > 0 and insn.address + insn.modrm_offset < len(out):
                    out[insn.address + insn.modrm_offset] &= 0xC0
                if not insn.opcode:
                    continue
                op0 = insn.opcode[0]
                if 0x40 <= op0 <= 0x5F or 0x90 <= op0 <= 0x97 or 0xB8 <= op0 <= 0xBF:
                    for i in range(insn.size):
                        if out[insn.address + i] == op0:
                            out[insn.address + i] &= 0xF8
                            break
            return bytes(out)

        rng = random.Random(3)
        bodies = [
            bytes(range(256)),
            b"\x66\x8b\xc3" + b"\x0f\x1f\x84\x00\x00\x00\x00" + b"\xf3\xa4",
            b"\x8b\x45\xfc\x03\x45\x08\x89\x45\xf8\xc1\xe0\x02",
            b"\x55\x8b\xec\x83\xec\x20\x56\x57\xb9\x10\x00\x00\x00\x01\x4d\xfc\x49\x75\xfa",
        ]
        bodies += [
            bytes(rng.randrange(256) for _ in range(rng.randrange(1, 24))) for _ in range(300)
        ]
        for code in bodies:
            assert _mask_registers_x86_32(code) == reference(code), code.hex()


# -------------------------------------------------------------------------
# _normalize_reloc_x86_32
# -------------------------------------------------------------------------


class TestNormalizeReloc:
    def test_noop_on_empty(self) -> None:
        result = _normalize_reloc_x86_32(b"")
        assert result == b""

    def test_call_rel32_zeroed(self) -> None:
        # E8 xx xx xx xx  (call near)
        code = b"\xe8\xab\xcd\xef\x01"
        result = _normalize_reloc_x86_32(code)
        assert result[0] == 0xE8
        # The 4 displacement bytes should be zeroed
        assert result[1:5] == b"\x00\x00\x00\x00"

    def test_jmp_rel32_zeroed(self) -> None:
        # E9 xx xx xx xx  (jmp near)
        code = b"\xe9\xab\xcd\xef\x01"
        result = _normalize_reloc_x86_32(code)
        assert result[0] == 0xE9
        assert result[1:5] == b"\x00\x00\x00\x00"

    def test_sib_disp32_zeroed(self) -> None:
        # lea ecx, [eax*4 + 0x100358a0] -> 8d 0c 85 a0 58 03 10
        code = b"\x8d\x0c\x85\xa0\x58\x03\x10"
        result = _normalize_reloc_x86_32(code)
        assert result[0:3] == code[0:3]
        assert result[3:7] == b"\x00\x00\x00\x00"

    def test_non_reloc_unchanged(self) -> None:
        # push ebp; mov ebp, esp; sub esp, 10h
        code = b"\x55\x8b\xec\x83\xec\x10"
        result = _normalize_reloc_x86_32(code)
        assert result == code

    def test_fast_path_parity_with_detail(self) -> None:
        """The fast path (_normalize_and_mnems_x86_32) zeroes exactly the fields
        the detail path (_normalize_reloc_x86_32) does, including prefixed
        instructions and the SIB/disp32 fallback."""
        from rebrew.matcher.scoring import _normalize_and_mnems_x86_32

        cases = [
            b"\xe8\x00\x00\x00\x00\xc3",  # call rel32
            b"\xa1\x34\x12\x00\x10\xc3",  # mov eax,[abs]
            b"\x68\x78\x56\x34\x10\xc3",  # push imm32
            b"\x0f\x85\x00\x00\x00\x00\xc3",  # jnz rel32
            b"\x64\x8b\x05\x34\x12\x00\x10\xc3",  # mov eax, fs:[abs] (prefixed)
            b"\x8d\x85\x34\x12\x00\x10\xc3",  # lea eax,[ebp+disp32] (fallback)
            b"\x8b\x84\x9d\x34\x12\x00\x10\xc3",  # mov eax,[ebp*4+disp32] (SIB)
            b"\x83\x3d\x34\x12\x00\x10\x01\xc3",  # cmp [abs],1
            b"\xff\x15\x34\x12\x00\x10\xc3",  # call [abs]
            b"\x66\xa1\x34\x12\x00\x10\xc3",  # mov ax,[abs32] (prefixed moffs)
            b"\xf0\x08\x14\xf5\xab\xc2\x65\x8f",  # lock or [esi*8+disp32], dl
            b"\x55\x8b\xec\x83\xec\x10",  # non-reloc unchanged
            # Legacy prefixes must not hide the reloc field or clobber the opcode.
            b"\x2e\x0f\x85\x10\x00\x00\x00\xc3",  # cs: jnz rel32
            b"\xf2\x0f\x85\x10\x00\x00\x00\xc3",  # bnd jnz rel32
            b"\x2e\x68\x78\x56\x34\x10\xc3",  # cs: push imm32 (address-like)
            b"\x66\x83\x3d\x34\x12\x00\x10\x00\xc3",  # cmp word [abs], imm8
            b"\x66\xff\x15\x34\x12\x00\x10\xc3",  # call word [abs]
        ]
        for code in cases:
            detail = _normalize_reloc_x86_32(code)
            fast, mnems = _normalize_and_mnems_x86_32(code)
            assert fast == detail, f"parity mismatch for {code.hex()}"
            assert mnems, f"no mnemonics extracted for {code.hex()}"

    def test_prefixed_near_jcc_zeros_rel32(self) -> None:
        """A segment/bnd prefix before 0F 8x must still zero the rel32 field."""
        # cs: jnz rel32; MSVC often emits branch-hint/segment prefixes here.
        code = b"\x2e\x0f\x85\x10\x00\x00\x00"
        result = _normalize_reloc_x86_32(code)
        assert result[:3] == b"\x2e\x0f\x85"
        assert result[3:7] == b"\x00\x00\x00\x00"

    def test_prefixed_push_imm_zeros_imm_not_opcode(self) -> None:
        """push imm32 with a segment prefix must zero the imm, not the 0x68."""
        code = b"\x2e\x68\x78\x56\x34\x10"
        result = _normalize_reloc_x86_32(code)
        assert result[0:2] == b"\x2e\x68"
        assert result[2:6] == b"\x00\x00\x00\x00"

    def test_negative_reloc_offsets_skipped(self) -> None:
        """Negative offsets leave bytes untouched, matching
        _build_invalid_reloc_mask (a max(0, ro) clamp zeroed [0, pointer_size))."""
        from rebrew.matcher.scoring import normalize_with_reloc_offsets

        code = b"\x55\x8b\xec\x5d\xc3"
        assert normalize_with_reloc_offsets(code, [-5]) == code
        assert normalize_with_reloc_offsets(code, [-1]) == code
        assert normalize_with_reloc_offsets(code, {-3: "neg"}) == code
        # Non-negative offsets still zero their span.
        assert normalize_with_reloc_offsets(code, [0]) == b"\x00\x00\x00\x00\xc3"
        assert normalize_with_reloc_offsets(code, [100]) == code

    def test_mips_jal_target_is_reloc(self) -> None:
        """ROADMAP 0.2: a MIPS jal differing only in target26 is a relocation,
        judged on normalized bytes (reloc_score 0), not a byte mismatch."""
        import struct

        mips_be = capstone.CS_MODE_MIPS32 | capstone.CS_MODE_BIG_ENDIAN
        a = struct.pack(">I", 0x0C001000) + struct.pack(">I", 0x03E00008)
        b = struct.pack(">I", 0x0C002000) + struct.pack(">I", 0x03E00008)
        score = score_candidate(a, b, cs_arch=capstone.CS_ARCH_MIPS, cs_mode=mips_be)
        assert score.reloc_score == 0.0
        # A non-target diff (jr $ra encoding) still counts. ``reloc_score > 0``
        # also passes a scorer that only marked the jal while ignoring the jr
        # byte lane; pin both lanes the 4-byte jr encoding yields.
        c = struct.pack(">I", 0x0C001000) + struct.pack(">I", 0x03E00009)
        broken = score_candidate(a, c, cs_arch=capstone.CS_ARCH_MIPS, cs_mode=mips_be)
        assert (broken.byte_score, broken.reloc_score) == (3.0, 1.0)

    def test_ppc_bl_target_is_reloc_but_link_bit_kept(self) -> None:
        """PPC b/bl LI is relocatable; the LK bit (b vs bl) is opcode, kept."""
        import struct

        ppc_be = capstone.CS_MODE_32 | capstone.CS_MODE_BIG_ENDIAN
        bl1 = (18 << 26) | 0x100 | 1
        bl2 = (18 << 26) | 0x200 | 1
        b1 = (18 << 26) | 0x100
        tail = struct.pack(">I", 0x4E800020)
        kw = {"cs_arch": capstone.CS_ARCH_PPC, "cs_mode": ppc_be}
        pair = lambda w: struct.pack(">I", w) + tail  # ruff: ignore[lambda-assignment] -- pair builder stays a lambda in this packing fixture
        assert score_candidate(pair(bl1), pair(bl2), **kw).reloc_score == 0.0
        # LK flip must hit both the raw byte lane and the reloc residual;
        # ``reloc_score > 0`` alone also passes an LI-only false positive.
        flipped = score_candidate(pair(bl1), pair(b1), **kw)
        assert (flipped.byte_score, flipped.reloc_score) == (3.0, 1.0)

    def test_sh_bra_target_is_reloc(self) -> None:
        """SH bra/bsr disp12 is relocatable; the bra/bsr nibble is kept."""
        import struct

        sh_be = capstone.CS_MODE_SH2 | capstone.CS_MODE_BIG_ENDIAN
        kw = {"cs_arch": capstone.CS_ARCH_SH, "cs_mode": sh_be}
        a = struct.pack(">H", 0xA010) + struct.pack(">H", 0x000B)
        b = struct.pack(">H", 0xA020) + struct.pack(">H", 0x000B)
        c = struct.pack(">H", 0xB010) + struct.pack(">H", 0x000B)
        assert score_candidate(a, b, **kw).reloc_score == 0.0
        # bra→bsr keeps the disp but changes the opcode nibble; ``byte_score
        # > 0`` also passes a 1-byte under-count of the 16-bit insn.
        flipped = score_candidate(a, c, **kw)
        assert (flipped.byte_score, flipped.reloc_score) == (3.0, 1.0)


# -------------------------------------------------------------------------
# score_candidate
# -------------------------------------------------------------------------


class TestScoreCandidate:
    def test_perfect_match(self) -> None:
        # push ebp; mov ebp, esp; sub esp, 10h; ret
        code = b"\x55\x8b\xec\x83\xec\x10\xc3"
        score = score_candidate(code, code)
        assert isinstance(score, Score)
        assert score.length_diff == 0
        assert score.byte_score == 0.0
        assert score.reloc_score == 0.0
        assert score.mnemonic_score == 0.0
        # Identical bodies earn no prologue bonus; ``total <= 0`` also passes
        # a scorer that awarded an arbitrary negative bonus on a perfect match.
        assert score.prologue_bonus == 0.0
        assert score.total == 0.0

    def test_byte_lanes_match_scalar_count_on_random_and_edge_inputs(self) -> None:
        """The vectorised byte-diff lanes must equal the scalar count exactly."""
        rng = random.Random(11)
        cases: list[tuple[bytes, bytes]] = [
            (b"", b""),
            (b"\x00", b"\xff"),
            (b"", b"\xc3" * 5),
            (b"\xc3" * 5, b""),
            (b"\x90" * 19, b"\x90" * 19 + b"\x00"),
            (b"\x90" * 20, b"\x90" * 19 + b"\x00"),
            (b"\x90" * 21, b"\x90" * 20 + b"\x00"),
            (bytes(range(256)), bytes(range(256))),
        ]
        for _ in range(60):
            n = rng.randint(0, 300)
            t = bytes(rng.randrange(256) for _ in range(n))
            c = bytearray(t)
            for i in range(n):
                if rng.random() < 0.3:
                    c[i] = rng.randrange(256)
            if rng.random() < 0.5:
                c.extend(bytes(rng.randrange(256) for _ in range(rng.randint(0, 20))))
            cut = rng.randint(0, len(c)) if c else 0
            cases.append((t, bytes(c[:cut])))
        for target, cand in cases:
            if target == cand:
                continue
            min_len = min(len(target), len(cand))
            prologue = min(20, min_len)
            want = float(
                sum(target[i] != cand[i] for i in range(prologue)) * 3.0
                + sum(target[i] != cand[i] for i in range(prologue, min_len))
                + abs(len(target) - len(cand))
            )
            got = score_candidate(target, cand)
            assert got.byte_score == want, (len(target), len(cand), got.byte_score, want)
            assert got.length_diff == abs(len(target) - len(cand))

    def test_byte_lanes_forced_vector_and_fallback_match_scalar(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Forced NumPy and no-numpy byte/reloc lanes equal the scalar scores.

        ``score_candidate`` routes through ``numpy_module`` so tests can
        force each form; the random oracle above runs whichever lane the
        process already selected, so a prologue/body split or reloc-mask
        drift in the unused lane stays silent. Seeding the probe forces
        each form on short and long batches with and without reloc
        widths; under-scoring by one prologue weight is a planted fault
        the compare must reject.
        """
        import rebrew.utils as utils

        rng = random.Random(43)
        cases: list[tuple[bytes, bytes, list[int] | None, dict[int, int] | None]] = [
            (b"", b"", None, None),
            (b"\x90" * 19, b"\x90" * 18 + b"\x00", None, None),
            (b"\x90" * 24, b"\x90" * 20 + b"\x00" * 4, [4], None),
            (b"\xaa" * 40, b"\xaa" * 36 + b"\xbb" * 4, [0, 16], {0: 2, 16: 4}),
        ]
        for _ in range(30):
            n = rng.randint(0, 120)
            t = bytes(rng.randrange(256) for _ in range(n))
            c = bytearray(t)
            for i in range(n):
                if rng.random() < 0.3:
                    c[i] = rng.randrange(256)
            if rng.random() < 0.4:
                c.extend(bytes(rng.randrange(256) for _ in range(rng.randint(0, 12))))
            cut = rng.randint(0, len(c)) if c else 0
            cand = bytes(c[:cut])
            if t == cand:
                continue
            min_len = min(len(t), len(cand))
            if rng.random() < 0.5 and min_len:
                offs = [rng.randint(-1, min_len + 1) for _ in range(rng.randint(1, 4))]
                widths = (
                    {ro: rng.choice([1, 2, 4]) for ro in offs if ro >= 0}
                    if rng.random() < 0.5
                    else None
                )
                cases.append((t, cand, offs, widths))
            else:
                cases.append((t, cand, None, None))

        def _scalar_byte(
            target: bytes,
            cand: bytes,
            reloc_offsets: list[int] | None,
            reloc_widths: dict[int, int] | None,
            pointer_size: int = 4,
        ) -> float:
            if not target and not cand:
                return sys.float_info.max
            min_len = min(len(target), len(cand))
            prologue = min(20, min_len)
            masked: set[int] = set()
            if reloc_offsets is not None and min_len > 0:
                for ro in reloc_offsets:
                    if ro < 0 or ro >= min_len:
                        continue
                    width = (
                        reloc_widths.get(ro, pointer_size)
                        if reloc_widths is not None
                        else pointer_size
                    )
                    masked.update(range(ro, min(ro + width, min_len)))
            prologue_diffs = sum(
                1 for i in range(prologue) if i not in masked and target[i] != cand[i]
            )
            body_diffs = sum(
                1 for i in range(prologue, min_len) if i not in masked and target[i] != cand[i]
            )
            return float(prologue_diffs * 3.0 + body_diffs + abs(len(target) - len(cand)))

        monkeypatch.setattr(utils, "_NUMPY_CHECKED", True)
        monkeypatch.setattr(utils, "_NUMPY_MOD", None)
        for target, cand, offs, widths in cases:
            kwargs: dict = {}
            if offs is not None:
                kwargs["reloc_offsets"] = offs
            if widths is not None:
                kwargs["reloc_widths"] = widths
            got = score_candidate(target, cand, **kwargs)
            want = _scalar_byte(target, cand, offs, widths)
            assert got.byte_score == want, (len(target), len(cand), offs, widths)

        np = pytest.importorskip("numpy")
        monkeypatch.setattr(utils, "_NUMPY_MOD", np)
        for target, cand, offs, widths in cases:
            kwargs = {}
            if offs is not None:
                kwargs["reloc_offsets"] = offs
            if widths is not None:
                kwargs["reloc_widths"] = widths
            got = score_candidate(target, cand, **kwargs)
            want = _scalar_byte(target, cand, offs, widths)
            assert got.byte_score == want, (len(target), len(cand), offs, widths)
            # Planted fault: under-scoring by one prologue weight must fail.
            if (target or cand) and want >= 3.0:
                assert got.byte_score != want - 3.0

    def test_full_score_forced_lanes_match_on_random_code(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Forced NumPy and scalar lanes produce identical full Scores.

        The forced test above pins only ``byte_score`` against a scalar
        oracle, and the ``__debug__`` import check pins full ``Score``
        equality on four fixed mask/no-reloc cases, so a drift confined
        to the normalized-byte ``reloc_score`` lane or the reloc-masked
        mnemonic path on random code stays silent in pytest (and is absent
        entirely under ``-O``). Seed the shared probe to force each form
        on random valid-ish and fuzz bytes, with and without reloc
        offsets/widths, and compare every ``Score`` field bit for bit:
        the GA and flag sweep gate on ``total`` derived from these fields,
        so any lane reassociation that moves one field must fail here.
        Bumping one field by one is a planted fault the compare must reject.
        """
        from dataclasses import replace

        import rebrew.utils as utils

        rng = random.Random(2027)
        pool = [
            b"\x55\x8b\xec",
            b"\x83\xec\x10",
            b"\x90",
            b"\xb8\x01\x00\x00\x00",
            b"\xc3",
            b"\x31\xc0",
            b"\x89\xd8",
            b"\xe8\x00\x00\x00\x00",
        ]
        cases: list[tuple[bytes, bytes]] = [
            (b"", b""),
            (b"\x90", b"\x00"),
            (b"\x55\x8b\xec\xc3", b"\x55\x8b\xec\xc2"),
        ]
        for _ in range(50):
            target = b"".join(rng.choice(pool) for _ in range(rng.randint(1, 20)))
            cand = bytearray(target)
            for _ in range(rng.randint(0, 5)):
                if cand:
                    cand[rng.randrange(len(cand))] = rng.randrange(256)
            if rng.random() < 0.3:
                cand.extend(rng.choice(pool))
            cases.append((target, bytes(cand)))
        for _ in range(30):
            n = rng.randint(0, 80)
            target = bytes(rng.randrange(256) for _ in range(n))
            cand = bytes(rng.randrange(256) for _ in range(rng.randint(0, max(1, n))))
            cases.append((target, cand))

        reloc_forms: list[list[int] | dict[int, str] | None] = [None, [0, 4], {2: "x"}]

        monkeypatch.setattr(utils, "_NUMPY_CHECKED", True)
        monkeypatch.setattr(utils, "_NUMPY_MOD", None)
        scalar_scores = [
            score_candidate(target, cand, offsets)
            for target, cand in cases
            for offsets in reloc_forms
        ]

        np = pytest.importorskip("numpy")
        monkeypatch.setattr(utils, "_NUMPY_MOD", np)
        assert utils.numpy_module() is np
        vector_scores = [
            score_candidate(target, cand, offsets)
            for target, cand in cases
            for offsets in reloc_forms
        ]
        assert len(vector_scores) == len(scalar_scores)
        for want, got in zip(scalar_scores, vector_scores, strict=True):
            assert got == want
            # Planted fault: bumping any numeric field by one must fail.
            # (The both-empty pair saturates byte_score at float max,
            # where +1.0 is a no-op in float64.)
            if got.byte_score != sys.float_info.max:
                assert replace(got, byte_score=got.byte_score + 1.0) != want
            if got.reloc_score:
                assert replace(got, reloc_score=got.reloc_score + 1.0) != want

    def test_different_code(self) -> None:
        target = b"\x55\x8b\xec\x83\xec\x10\xc3"
        cand = b"\x55\x8b\xec\x83\xec\x20\xc3"
        score = score_candidate(target, cand)
        # One immediate byte differs (0x10 -> 0x20): exactly its weighted
        # byte cost, no mnemonic cost (same instructions).
        assert score.byte_score == 3.0
        assert score.reloc_score == 1.0
        assert score.mnemonic_score == 0.0
        assert score.length_diff == 0

    def test_different_length(self) -> None:
        target = b"\x55\x8b\xec\xc3"  # 4 bytes
        cand = b"\x55\x8b\xec\x83\xec\x10\xc3"  # 7 bytes
        score = score_candidate(target, cand)
        assert score.length_diff == 3
        # Shared push/mov, then sub+ret vs lone ret: three extra bytes, six
        # weighted prologue diffs, one reloc residual, and a mnemonic miss.
        # ``total > 0`` also passes a scorer that only charged the length term.
        assert (score.byte_score, score.reloc_score, score.mnemonic_score) == (
            6.0,
            1.0,
            25.0,
        )
        assert score.total == 11509.0

    def test_with_reloc_offsets(self) -> None:
        # call near with different displacement: scores better with relocs
        target = b"\x55\x8b\xec\xe8\x01\x02\x03\x04\xc3"
        cand = b"\x55\x8b\xec\xe8\xff\xfe\xfd\xfc\xc3"
        score_no_reloc = score_candidate(target, cand)
        score_with_reloc = score_candidate(target, cand, reloc_offsets=[4])
        # Four unmasked displacement bytes at prologue weight 3 each.
        # ``total > 0`` / a bare ``with < without`` also pass a scorer that
        # only charged one of those bytes without masking.
        assert (score_no_reloc.byte_score, score_no_reloc.reloc_score) == (12.0, 0.0)
        assert score_no_reloc.total == 12000.0
        assert score_with_reloc.total < score_no_reloc.total, (
            f"reloc masking should improve total score: "
            f"with={score_with_reloc.total}, without={score_no_reloc.total}"
        )
        assert score_with_reloc.byte_score == 0.0
        assert score_with_reloc.reloc_score == 0.0
        assert score_with_reloc.total == 0.0

    def test_reloc_only_match_scores_zero(self) -> None:
        """A candidate whose ONLY diffs are at known reloc sites must score
        ~0, the byte score excludes relocation bytes too, not just the
        reloc score.  Previously byte_score counted the 4 reloc bytes raw
        (floor of ~4000) so the GA/flag-sweep `exact: score < EXACT_SCORE_THRESHOLD` gate
        never accepted a RELOC match and kept mutating a perfect candidate."""
        target = b"\x55\x8b\xec\xe8\x01\x02\x03\x04\xc3"
        cand = b"\x55\x8b\xec\xe8\xff\xfe\xfd\xfc\xc3"
        score = score_candidate(target, cand, reloc_offsets=[4])
        assert score.byte_score == 0.0
        assert score.reloc_score == 0.0
        assert score.mnemonic_score == 0.0
        assert score.total < EXACT_SCORE_THRESHOLD

    def test_exact_threshold_separates_one_byte_diff(self) -> None:
        """Exact candidates (with and without the prologue bonus) score below
        the gate; one differing body byte past the prologue scores above it."""
        long_body = b"\x55\x8b\xec" + b"\x90" * 30 + b"\xc3"
        assert score_candidate(long_body, long_body).total < EXACT_SCORE_THRESHOLD
        short = b"\x55\x8b\xec\xc3"
        assert score_candidate(short, short).total < EXACT_SCORE_THRESHOLD
        one_off = long_body[:25] + b"\x91" + long_body[26:]
        assert score_candidate(long_body, one_off).total >= EXACT_SCORE_THRESHOLD

    def test_non_reloc_diff_still_counts(self) -> None:
        """Masking must not hide REAL mismatches: a plain byte diff outside
        the reloc sites still raises byte_score."""
        target = b"\x55\x8b\xec\xe8\x01\x02\x03\x04\xc3"
        cand = b"\x55\x8b\xec\xe8\x01\x02\x03\x04\x90"  # ret -> nop
        score = score_candidate(target, cand, reloc_offsets=[4])
        # The ret->nop byte accounts for the full byte cost; masking the
        # reloc site must not hide it, shrink it, or add a length diff.
        assert score.byte_score == 3.0
        assert score.reloc_score == 1.0
        assert score.mnemonic_score == 25.0
        assert score.length_diff == 0

    def test_empty(self) -> None:
        score = score_candidate(b"", b"")
        assert isinstance(score, Score)
        assert score.length_diff == 0
        assert score.byte_score == sys.float_info.max
        assert score.reloc_score == 0.0
        assert score.mnemonic_score == 0.0
        assert score.prologue_bonus == 0.0
        assert score.total == sys.float_info.max

    def test_prologue_bonus_for_matching_start(self) -> None:
        # First 20 bytes identical → prologue_bonus should be negative (bonus)
        code = b"\x55\x8b\xec\x83\xec\x40\x53\x56\x57\x89\x65\xe8\x89\x45\xfc\x8b\x45\x08\x89\x45\xf8\xc3"
        # Same first 20 bytes, different ending
        cand = b"\x55\x8b\xec\x83\xec\x40\x53\x56\x57\x89\x65\xe8\x89\x45\xfc\x8b\x45\x08\x89\x45\xf8\x90"
        score = score_candidate(code, cand)
        # First 20 bytes match; trailing ret→nop is the only charged miss.
        # ``prologue_bonus < 0`` also passes a half-strength (-50) reward.
        assert score.prologue_bonus == -100.0
        assert (score.byte_score, score.reloc_score) == (1.0, 1.0)

    def test_prologue_penalty_for_different_start(self) -> None:
        # Different first bytes → no prologue bonus
        code = b"\x55\x8b\xec\x83\xec\x10\xc3"
        cand = b"\x56\x8b\xf0\x83\xec\x10\xc3"
        score = score_candidate(code, cand)
        assert score.prologue_bonus == 0.0

    def test_total_is_sum_of_components(self) -> None:
        target = b"\x55\x8b\xec\x83\xec\x10\xc3"
        cand = b"\x55\x8b\xec\x83\xec\x20\xc3"
        score = score_candidate(target, cand)
        expected = (
            score.length_diff * 3.0
            + score.byte_score * 1000.0
            + score.reloc_score * 500.0
            + score.mnemonic_score * 200.0
            + score.prologue_bonus
        )
        assert score.total == pytest.approx(expected, abs=0.01)

    def test_negative_reloc_offsets_ignored(self) -> None:
        # The two sides differ at index 2, inside the span a negative offset
        # would have kept ([-1, 0, 1, 2] for pointer_size 4), so an
        # unfiltered offset list would mask the difference and score the
        # candidate clean. The identical-bytes fast path must not short-circuit
        # this either, or the mask is never built at all.
        target = b"\x55\x8b\xec\xe8\x01\x02\x03\x04\xc3"
        cand = b"\x55\x8b\xad\xe8\x01\x02\x03\x04\xc3"
        score = score_candidate(target, cand, reloc_offsets=[-1])
        empty = score_candidate(target, cand, reloc_offsets=[])
        assert score == empty
        # ``mov ebp,esp`` → ``mov ebp,ebp``: one prologue byte, one reloc
        # residual, two mnemonic edits. ``byte_score > 0`` also passes a
        # scorer that only charged the residual and ignored the opcode lane.
        assert (score.byte_score, score.reloc_score, score.mnemonic_score) == (
            3.0,
            1.0,
            50.0,
        )
        assert score.total == 13500.0

    def test_negative_reloc_offset_does_not_mask_low_bytes(self) -> None:
        """A negative offset must not excuse real byte diffs: ro=-2 with
        pointer_size 4 yields indices [-2,-1,0,1], and the vectorized mask kept
        0 and 1 (the in-range tail of a span that ends before the function)."""
        target = b"\x55\x8b\xec\x83\xec\x10\xc3"
        cand = b"\x90\x90\xec\x83\xec\x10\xc3"
        with_neg = score_candidate(target, cand, reloc_offsets=[-2])
        without = score_candidate(target, cand, reloc_offsets=None)
        assert with_neg.byte_score == without.byte_score
        # Two leading nops vs push/mov: six weighted bytes, two reloc
        # residuals, three mnemonic edits. ``byte_score > 0`` also passes a
        # scorer that masked the first byte via the clipped negative span.
        assert (with_neg.byte_score, with_neg.reloc_score, with_neg.mnemonic_score) == (
            6.0,
            2.0,
            60.0,
        )
        assert with_neg.total == 19000.0

    def test_reloc_widths_mask_matches_scalar_normalization(self) -> None:
        """The vectorized per-width span mask equals scalar span zeroing.

        ``score_candidate`` builds the reloc mask with a broadcast
        ``offsets[:, None] + arange(max_w)`` index build; the scalar
        reference is :func:`normalize_with_reloc_offsets` applied to both
        sides, whose differing bytes are exactly the unmasked diffs the
        byte/reloc scores must count. Cases span width 0, a width past
        the end, a missing width (default 4), duplicates, an offset at
        the end, and a negative offset, so a span clipping or width
        lookup drift fails here instead of masking a real diff (or
        failing a RELOC-only candidate) in the GA gate.
        """
        from rebrew.matcher.scoring import normalize_with_reloc_offsets

        rng = random.Random(7)
        cases: list[tuple[list[int], dict[int, int] | None, int]] = [
            ([5, 5], None, 4),
            ([10], None, 2),
            ([25], None, 8),
            ([0], {0: 0}, 4),
            ([0], {0: 100}, 4),
            ([-3], {-3: 4}, 4),
            ([5], {6: 2}, 4),
        ]
        for _ in range(60):
            n = rng.randint(1, 60)
            offsets = rng.sample(range(-2, n + 2), k=min(6, n + 3))
            widths = {o: rng.choice([0, 1, 2, 4, 8]) for o in offsets if rng.random() < 0.7}
            cases.append((offsets, widths or None, rng.choice([2, 4, 8])))
        for offsets, widths, pointer_size in cases:
            # 40 bytes: flips hit both the x3 prologue lane (<20) and the
            # x1 body lane, so a mask drift in either lane changes the score.
            target = bytes(rng.randrange(256) for _ in range(40))
            cand = bytearray(target)
            for i in (*range(5, 10), *range(25, 30)):
                cand[i] ^= 0xFF
            score = score_candidate(
                target,
                bytes(cand),
                reloc_offsets=offsets,
                pointer_size=pointer_size,
                reloc_widths=widths,
            )
            norm_t = normalize_with_reloc_offsets(target, offsets, pointer_size, widths)
            norm_c = normalize_with_reloc_offsets(bytes(cand), offsets, pointer_size, widths)
            diffs = [i for i in range(40) if norm_t[i] != norm_c[i]]
            want_byte = float(sum(3 if i < 20 else 1 for i in diffs))
            assert score.byte_score == want_byte, (offsets, widths, pointer_size)
            assert score.reloc_score == float(len(diffs)), (offsets, widths, pointer_size)
            assert score.length_diff == 0

    def test_deletion_not_rewarded(self) -> None:
        """A correct-length candidate with some wrong bytes MUST score better
        than a truncated candidate with no wrong bytes in the overlap.

        This is the core anti-deletion invariant: the GA should never be
        able to improve its score by simply removing valid C code.
        """
        # 100-byte target
        target = b"\x55\x8b\xec" + bytes(range(97))  # 100B
        # Candidate A: correct length, 10 wrong bytes
        cand_a = bytearray(target)
        for i in range(10):
            cand_a[50 + i] ^= 0xFF
        cand_a = bytes(cand_a)
        # Candidate B: only first 50 bytes (perfect match in overlap, but half deleted)
        cand_b = target[:50]

        score_a = score_candidate(target, cand_a)
        score_b = score_candidate(target, cand_b)
        # Full-length with errors MUST beat truncated
        assert score_a.total < score_b.total, (
            f"Deletion rewarded: full({score_a.total:.1f}) >= truncated({score_b.total:.1f})"
        )

    def test_missing_bytes_penalized(self) -> None:
        """byte_score must include penalty for missing bytes (len_diff)."""
        target = b"\x55\x8b\xec\x83\xec\x10\xc3"  # 7 bytes
        cand = target[:4]  # 4 bytes, 3 missing
        score = score_candidate(target, cand)
        # Exactly the 3 missing bytes at weight 1.0 each: a `>=` here would
        # pass if the penalty double-counted or leaked into other terms.
        assert score.byte_score == 3.0
        assert score.length_diff == 3
        assert score.reloc_score == 0.0

    def test_mnemonic_coverage_penalty(self) -> None:
        """A very short candidate shouldn't get a good mnemonic score
        against a much longer target, even if all its mnemonics match."""
        # Long target: 20 NOPs + ret
        target = b"\x90" * 20 + b"\xc3"
        # Short candidate: 2 NOPs (subset of target mnemonics)
        cand = b"\x90" * 2
        score = score_candidate(target, cand)
        # 19 of 21 target instructions uncovered: the coverage penalty is
        # exactly 100 * (1 - 2/21) here, not merely "positive": a candidate
        # scored as if coverage were free would read 0, one penalised for
        # every byte would read far higher.
        assert score.mnemonic_score == pytest.approx(100 * (1 - 2 / 21))
        assert score.byte_score == 19.0
        assert score.length_diff == 19


# -------------------------------------------------------------------------
# diff_functions
# -------------------------------------------------------------------------


class TestDiffFunctions:
    def test_identical_code(self) -> None:
        code = b"\x55\x8b\xec\xc3"
        result = diff_functions(code, code, as_dict=True)
        assert isinstance(result, dict)
        assert "instructions" in result
        assert "summary" in result
        # Byte-identical inputs must be exact matches, never reloc/structural.
        for line in result["instructions"]:
            assert line["match"] == "==", (
                f"Expected exact match for identical code, got {line['match']}"
            )
        # push ebp; mov ebp, esp; ret — three exact rows.
        assert result["summary"] == {
            "exact": 3,
            "reloc": 0,
            "reg": 0,
            "structural": 0,
            "invalid": 0,
            "total": 3,
        }

    def test_different_code(self) -> None:
        # sub esp, 0x10 vs sub esp, 0x20: structural, not relocation
        target = b"\x55\x8b\xec\x83\xec\x10\xc3"
        cand = b"\x55\x8b\xec\x83\xec\x20\xc3"
        result = diff_functions(target, cand, as_dict=True)
        assert isinstance(result, dict)
        matches = [line["match"] for line in result["instructions"]]
        # Only the sub differs, and structurally (not as a relocation)
        assert matches == ["==", "==", "**", "=="]
        assert result["summary"]["structural"] == 1
        assert result["summary"]["reloc"] == 0

    def test_mismatched_length(self) -> None:
        target = b"\x55\x8b\xec\xc3"
        cand = b"\x55\x8b\xec\x83\xec\x10\xc3"
        result = diff_functions(target, cand, as_dict=True)
        assert isinstance(result, dict)
        assert result["target_size"] == 4
        assert result["candidate_size"] == 7
        # ret vs sub, then the unpaired trailing ret, both count as structural
        assert [line["match"] for line in result["instructions"]] == ["==", "==", "**", "**"]
        assert result["summary"]["structural"] == 2

    def test_empty_inputs(self) -> None:
        result = diff_functions(b"", b"", as_dict=True)
        assert isinstance(result, dict)
        assert len(result["instructions"]) == 0

    def test_unresolved_inline_table_does_not_create_structural_diffs(self) -> None:
        target = b"\xc3" + bytes.fromhex("39780110 15780110") + b"\x90\xc3"
        candidate = b"\xc3" + bytes(8) + b"\x90\xc3"
        result = diff_functions(target, candidate, [1, 5], as_dict=True)
        assert result is not None
        assert result["summary"] == {
            "exact": 2,
            "reloc": 2,
            "reg": 0,
            "structural": 0,
            "invalid": 0,
            "total": 4,
        }
        assert (
            b"".join(bytes.fromhex(r["candidate"]["bytes"]) for r in result["instructions"])
            == candidate
        )
        assert structural_similarity(target, candidate, [1, 5]).structural == 0
        assert score_candidate(target, candidate, [1, 5]).total == 0.0

        invalid = diff_functions(target, candidate, [1, 5], invalid_relocs=[5], as_dict=True)
        assert invalid is not None
        assert invalid["summary"]["invalid"] == 1
        changed = diff_functions(target, candidate[:-2] + b"\x40\xc3", [1, 5], as_dict=True)
        assert changed is not None
        assert changed["summary"]["structural"] == 6
        assert score_candidate(target, candidate[:-2] + b"\x40\xc3", [1, 5]).byte_score == 3.0

    def test_disp32_zeroed_general(self) -> None:
        # A1 00 00 00 10 is mov eax, dword ptr [0x10000000]
        # The A0-A3 check catches that; test a general form, 8b 0d:
        # mov ecx, dword ptr [0x100358a0] -> 8b 0d a0 58 03 10
        code = b"\x8b\x0d\xa0\x58\x03\x10"
        result = _normalize_reloc_x86_32(code)
        # Should be caught by 8B check:
        assert result[0:2] == code[0:2]
        assert result[2:6] == b"\x00\x00\x00\x00"


# -------------------------------------------------------------------------
# structural_similarity
# -------------------------------------------------------------------------


class TestStructuralSimilarity:
    def test_identical_code(self) -> None:
        code = b"\x55\x8b\xec\x83\xec\x10\xc3"
        sim = structural_similarity(code, code)
        assert isinstance(sim, StructuralSimilarity)
        assert sim.structural == 0
        assert sim.register_only == 0
        assert sim.structural_ratio == 0.0
        assert sim.mnemonic_match_ratio == 1.0
        assert sim.flag_sensitive is False

    def test_structural_diff_detected(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # sub esp, 0x10 vs sub esp, 0x20, structural difference
        target = b"\x55\x8b\xec\x83\xec\x10\xc3"
        cand = b"\x55\x8b\xec\x83\xec\x20\xc3"

        def unexpected_alignment(*args: object) -> None:
            pytest.fail("identical mnemonic streams were realigned")

        monkeypatch.setattr(difflib.SequenceMatcher, "get_matching_blocks", unexpected_alignment)
        sim = structural_similarity(target, cand)
        assert sim.mnemonic_match_ratio == 1.0
        # One ``sub`` imm differs; ``structural > 0`` / ``total_insns >= 4``
        # also pass a double-count or a dropped ret that still left a mismatch.
        assert (sim.exact, sim.structural, sim.total_insns) == (3, 1, 4)
        assert sim.structural_ratio == 0.25

    def test_reloc_only_not_structural(self) -> None:
        # call near with different displacement, reloc only
        target = b"\x55\x8b\xec\xe8\x01\x02\x03\x04\xc3"
        cand = b"\x55\x8b\xec\xe8\xff\xfe\xfd\xfc\xc3"
        sim = structural_similarity(target, cand)
        # ``reloc_only > 0`` also passes classifying the call as structural.
        assert (sim.exact, sim.reloc_only, sim.structural, sim.total_insns) == (3, 1, 0, 4)
        assert sim.flag_sensitive is False

    def test_register_diff_not_structural(self) -> None:
        # push eax; pop eax vs push ebx; pop ebx: register-only difference
        target = b"\x50\x58"
        cand = b"\x53\x5b"
        sim = structural_similarity(target, cand)
        # Both insns differ only in register; ``register_only > 0`` also
        # passes counting one of them as structural.
        assert (sim.register_only, sim.structural, sim.total_insns) == (2, 0, 2)
        assert sim.flag_sensitive is False

    def test_empty_inputs(self) -> None:
        sim = structural_similarity(b"", b"")
        assert sim.total_insns == 0
        assert sim.structural_ratio == 0.0
        assert sim.flag_sensitive is False

    def test_flag_sensitive_round_trips_through_json(self) -> None:
        """The flag rides along verbatim; stored ratios stay floored 4-decimal.

        Stored ratios are floored, never rounded to nearest, so a
        below-cut share stays below its cut in the record too.  The
        flag is still decided on exact counts / raw ratio; the record
        carries the counts, so a consumer can recompute it exactly.
        """
        target = b"\x90" * 7 + b"\x40\x40\x40"
        cand = b"\x90" * 7 + b"\x48\x48\x48"
        sim = structural_similarity(target, cand)
        reloaded = StructuralSimilarity(**json.loads(json.dumps(asdict(sim))))
        assert reloaded.flag_sensitive == sim.flag_sensitive
        assert reloaded.structural_ratio == sim.structural_ratio
        assert reloaded.mnemonic_match_ratio == sim.mnemonic_match_ratio
        from rebrew.utils import floor_places

        assert sim.structural_ratio == floor_places(sim.structural_ratio, 4)
        assert sim.mnemonic_match_ratio == floor_places(sim.mnemonic_match_ratio, 4)
        assert reloaded.structural_ratio == floor_places(reloaded.structural_ratio, 4)

    def test_flag_sensitive_decided_on_exact_ratio_not_rounded(self) -> None:
        # 9999 structural of 20000 insns: raw 0.49995 < 0.5 qualifies.
        # Stored floored is 0.4999 (below cut, agreeing with the flag);
        # round-to-nearest stored 0.5, contradicting flag_sensitive.
        # Same-mnemonic mov-immediates keep the mnemonic ratio at 1.0.
        target = b"\x90" * 10001 + b"\xb8\x01\x00\x00\x00" * 9999
        cand = b"\x90" * 10001 + b"\xb8\x02\x00\x00\x00" * 9999
        sim = structural_similarity(target, cand)
        assert sim.total_insns == 20000
        assert sim.structural == 9999
        assert sim.structural_ratio == 0.4999  # stored, floored
        assert sim.flag_sensitive is True

    def test_near_perfect_mnemonic_ratio_never_rounds_to_one(self) -> None:
        # 1 differing mnemonic of 20000: raw ~0.99995. Round-to-nearest
        # stored 1.0, claiming identical sequences; floored is 0.9999.
        target = b"\x90" * 19999 + b"\x40"
        cand = b"\x90" * 19999 + b"\x48"
        sim = structural_similarity(target, cand)
        assert sim.total_insns == 20000
        assert sim.structural == 1
        # 1/20000 structural floors to 0.0 at 4dp; mnemonic must not.
        assert sim.structural_ratio == 0.0
        assert sim.mnemonic_match_ratio == 0.9999

    def test_flag_sensitive_structural_cut_is_the_named_constant(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # 3 of 10 instructions differ structurally (mov eax, 1 vs mov eax, 2)
        # with every mnemonic equal: under the 1/2 cut, above a 1/4 cut.
        from fractions import Fraction

        target = b"\x90" * 7 + b"\xb8\x01\x00\x00\x00" * 3
        cand = b"\x90" * 7 + b"\xb8\x02\x00\x00\x00" * 3
        sim = structural_similarity(target, cand)
        assert (sim.structural, sim.total_insns) == (3, 10)
        assert sim.flag_sensitive is True
        monkeypatch.setattr(scoring, "_FLAG_SENSITIVE_STRUCTURAL", Fraction(1, 4))
        assert structural_similarity(target, cand).flag_sensitive is False

    def test_flag_sensitive_moderate_structural(self) -> None:
        # 7 identical nops + 3 inc eax (40) vs dec eax (48): masking 0xF8
        # keeps 40 vs 48 (inc 0x40-0x47, dec 0x48-0x4F) → structural
        target = b"\x90" * 7 + b"\x40\x40\x40"
        cand = b"\x90" * 7 + b"\x48\x48\x48"
        sim = structural_similarity(target, cand)
        assert sim.mnemonic_match_ratio == 0.7
        assert sim.flag_sensitive is False
        # Seven nops match; three inc/dec pairs are structural. ``exact >= 7``
        # / ``structural > 0`` also pass dropping one nop into the structural
        # bucket or under-counting the total.
        assert (sim.exact, sim.structural, sim.total_insns) == (7, 3, 10)
        assert sim.structural_ratio == 0.3


# -------------------------------------------------------------------------
# Fuzzing and Edge Cases
# -------------------------------------------------------------------------


class TestScoringFuzzing:
    def test_fuzz_random_noise(self) -> None:
        """Fuzz with completely random byte sequences of various lengths."""
        import random

        rng = random.Random(42)  # fixed seed for deterministic CI runs
        # 100 iterations of random lengths and bytes
        for _ in range(100):
            len1 = rng.randint(0, 200)
            len2 = rng.randint(0, 200)
            b1 = rng.randbytes(len1)
            b2 = rng.randbytes(len2)

            # Score and similarity must not crash on malformed/random
            # bytes, and their verdicts must stay exact: ``>= 0`` / type
            # checks alone pass a scorer that charges nothing for a real
            # diff (or accepts empty inputs at the exact gate).
            score = score_candidate(b1, b2)
            assert isinstance(score, Score)
            assert score.length_diff == abs(len1 - len2)
            assert score.byte_score >= 0.0
            assert isinstance(score.total, float)
            if not b1 and not b2:
                assert score.total == sys.float_info.max
                assert not score.total < EXACT_SCORE_THRESHOLD
            elif b1 == b2:
                assert (score.byte_score, score.reloc_score, score.mnemonic_score) == (
                    0.0,
                    0.0,
                    0.0,
                )
                assert score.total < EXACT_SCORE_THRESHOLD
            else:
                assert (
                    score.length_diff
                    or score.byte_score
                    or score.reloc_score
                    or score.mnemonic_score
                ), (len1, len2, score)
                assert not score.total < EXACT_SCORE_THRESHOLD, (len1, len2, score.total)
                expected = (
                    score.length_diff * 3.0
                    + score.byte_score * 1000.0
                    + score.reloc_score * 500.0
                    + score.mnemonic_score * 200.0
                    + score.prologue_bonus
                )
                assert score.total == pytest.approx(expected, abs=0.01)

            sim = structural_similarity(b1, b2)
            assert isinstance(sim, StructuralSimilarity)
            assert sim.total_insns >= 0
            assert 0.0 <= sim.mnemonic_match_ratio <= 1.0
            assert 0.0 <= sim.structural_ratio <= 1.0
            assert (
                sim.exact + sim.reloc_only + sim.register_only + sim.structural == sim.total_insns
            ), sim
            if b1 == b2 and b1:
                # Identical buffers: every decoded instruction is exact, and
                # the mnemonic ratio is 1.0 iff anything decoded (0.0 for
                # undecodable bytes, where total_insns is also 0). The
                # disjunction must not hide both wrong: ratio < 1.0 with
                # decoded instructions, or ratio == 1.0 with none.
                assert sim.exact == sim.total_insns, sim
                assert sim.structural == 0, sim
                assert (sim.mnemonic_match_ratio == 1.0) == (sim.total_insns > 0), sim

    def test_extreme_edge_cases(self) -> None:
        """Test with extreme edge cases (all zeros, all 0xFF, size mismatches)."""
        cases = [
            b"",
            b"\x00" * 100,
            b"\x01" * 100,
            b"\xff" * 100,
            b"\x90" * 50,  # NOPs
            b"\xcc" * 20,  # INT 3
        ]

        for tgt in cases:
            for cand in cases:
                score = score_candidate(tgt, cand)
                assert isinstance(score, Score)
                assert score.length_diff == abs(len(tgt) - len(cand))
                assert score.byte_score >= 0.0
                assert isinstance(score.total, float)
                if not tgt and not cand:
                    assert score.total == sys.float_info.max
                elif tgt == cand:
                    assert (score.byte_score, score.reloc_score, score.mnemonic_score) == (
                        0.0,
                        0.0,
                        0.0,
                    ), tgt[:1]
                else:
                    # Differing inputs must charge a concrete component and
                    # keep total as their weighted sum; ``total > 0`` alone
                    # also passes a synthetic total with zeroed lanes.
                    assert (
                        score.length_diff
                        or score.byte_score
                        or score.reloc_score
                        or score.mnemonic_score
                    ), (tgt[:1], cand[:1], score)
                    expected = (
                        score.length_diff * 3.0
                        + score.byte_score * 1000.0
                        + score.reloc_score * 500.0
                        + score.mnemonic_score * 200.0
                        + score.prologue_bonus
                    )
                    assert score.total == pytest.approx(expected, abs=0.01)

                sim = structural_similarity(tgt, cand)
                assert isinstance(sim, StructuralSimilarity)
                assert sim.total_insns >= 0
                assert 0.0 <= sim.mnemonic_match_ratio <= 1.0
                assert 0.0 <= sim.structural_ratio <= 1.0

                if tgt == cand:
                    assert score.byte_score == (0.0 if tgt else sys.float_info.max)
                    assert sim.structural == 0
                    assert score.length_diff == 0


class TestPrecomputedTarget:
    """The GA hot path precomputes target normalization + mnemonics once per
    function; the _pre_* kwargs must produce byte-identical scores."""

    def test_precompute_target_shape(self) -> None:
        code = bytes(range(0x90, 0x90 + 64))  # NOPs + count
        norm, mnems = precompute_target(code)
        assert norm == _normalize_reloc_x86_32(code)
        assert mnems[:3] == ["nop", "xchg", "xchg"]
        assert mnems[-1] == "ret"
        assert len(mnems) == 28

    def test_precomputed_equals_fresh_no_relocs(self) -> None:
        target = b"\x55\x8b\xec\x83\xec\x10\xa1\x00\x00\x40\x00\x5d\xc3"
        cand = b"\x55\x8b\xec\x83\xec\x10\xa1\x10\x00\x40\x00\x5d\xc3"
        norm, mnems = precompute_target(target)
        fresh = score_candidate(target, cand, reloc_offsets=None)
        hot = score_candidate(
            target,
            cand,
            reloc_offsets=None,
            _pre_norm_target=norm,
            _pre_target_mnems=mnems,
        )
        assert hot.total == fresh.total
        assert hot.mnemonic_score == fresh.mnemonic_score

    def test_merged_normalize_and_mnems_equals_separate(self) -> None:
        """The hot-path merge (_normalize_and_mnems_x86_32) must produce the
        same bytes as _normalize_reloc_x86_32 and the same mnemonics as a
        plain disassembly, one detail pass replacing two."""
        from rebrew.matcher.scoring import _normalize_and_mnems_x86_32

        # call rel32, mov abs32, push imm32-lookalike, cmp [abs32],imm8
        code = bytes.fromhex("e8 00000000 a1 00004000 68 00100000 833d 00004000 01 c3")
        norm, mnems = _normalize_and_mnems_x86_32(code)
        assert norm == _normalize_reloc_x86_32(code)
        import capstone

        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        assert mnems == [i.mnemonic for i in md.disasm(code, 0)]
        assert mnems  # non-empty

    def test_merged_score_matches_precomputed(self) -> None:
        """score_candidate's merged fallback (no relocs, no precompute) must
        score identically to the precomputed hot path."""
        target = bytes.fromhex("558bec83ec10e800000000a1000040005dc3")
        cand = bytes.fromhex("558bec83ec10e805000000a1100040005dc3")
        norm, mnems = precompute_target(target)
        fresh = score_candidate(target, cand, reloc_offsets=None)
        hot = score_candidate(
            target, cand, reloc_offsets=None, _pre_norm_target=norm, _pre_target_mnems=mnems
        )
        assert fresh.total == hot.total
        assert fresh.reloc_score == hot.reloc_score
        assert fresh.mnemonic_score == hot.mnemonic_score

    def test_precomputed_ignored_in_reloc_path(self) -> None:
        """With explicit reloc offsets the _pre_* kwargs are not used."""
        target = b"\x55\x8b\xec\xa1\x00\x00\x40\x00\x5d\xc3"
        cand = b"\x55\x8b\xec\xa1\xff\xff\x40\x00\x5d\xc3"
        relocs = [4]
        norm, mnems = precompute_target(target)
        fresh = score_candidate(target, cand, reloc_offsets=relocs)
        hot = score_candidate(
            target,
            cand,
            reloc_offsets=relocs,
            _pre_norm_target=norm,
            _pre_target_mnems=mnems,
        )
        assert hot.total == fresh.total


class TestScoreFastPaths:
    """Identical-bytes and mnemonic-equality fast paths in score_candidate.

    Both must produce exactly the scores the full computation would, the
    fast paths only skip work, never approximate.
    """

    def test_identical_bytes_zero_metrics_plus_prologue(self) -> None:
        from rebrew.matcher.scoring import _PROLOGUE_BONUS, _PROLOGUE_LEN, Score, score_candidate

        target = b"\x55\x8b\xec" + b"\x90" * 64  # prologue + body
        relocs = {8: "x", 16: "y"}
        s = score_candidate(target, target, relocs)
        assert isinstance(s, Score)
        assert s.length_diff == 0
        assert s.byte_score == 0.0
        assert s.reloc_score == 0.0
        assert s.mnemonic_score == 0.0
        expected_bonus = _PROLOGUE_BONUS if len(target) >= _PROLOGUE_LEN else 0.0
        assert s.prologue_bonus == expected_bonus
        assert s.total == expected_bonus

    def test_identical_bytes_matches_full_path(self) -> None:
        """The identical-bytes shortcut must match the full computation.

        A hand-built expected Score can drift from the slow path after a
        flag or normalizer change; forcing ``_identical_fast_path=False``
        re-runs the reference every time.
        """
        from rebrew.matcher.scoring import score_candidate

        target = b"\x55\x8b\xec" + b"\x90" * 64
        relocs = {8: "x", 16: "y"}
        fast = score_candidate(target, target, relocs)
        full = score_candidate(target, target, relocs, _identical_fast_path=False)
        assert fast == full

    def test_identical_bytes_short_matches_full_path(self) -> None:
        from rebrew.matcher.scoring import score_candidate

        target = b"\x55\x8b\xec\xc3"  # 4 bytes < _PROLOGUE_LEN
        fast = score_candidate(target, target, {1: "x"})
        full = score_candidate(target, target, {1: "x"}, _identical_fast_path=False)
        assert fast == full

    def test_sabotaged_identical_shortcut_fails_full_path_parity(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A planted wrong identical shortcut must diverge from the full path.

        Proves the parity assert would catch a fast path that invents metrics.
        """
        import rebrew.matcher.scoring as scoring

        target = b"\x55\x8b\xec" + b"\x90" * 64
        real = scoring.score_candidate
        full = real(target, target, {}, _identical_fast_path=False)

        def sabotaged(
            target_bytes: bytes,
            candidate_bytes: bytes,
            *args: object,
            _identical_fast_path: bool = True,
            **kwargs: object,
        ) -> object:
            if _identical_fast_path and target_bytes == candidate_bytes:
                return scoring.Score(0, 7.0, 0.0, 0.0, full.prologue_bonus)
            return real(
                target_bytes,
                candidate_bytes,
                *args,
                _identical_fast_path=False,
                **kwargs,
            )

        monkeypatch.setattr(scoring, "score_candidate", sabotaged)
        planted = scoring.score_candidate(target, target, {})
        assert planted != full

    def test_identical_bytes_short_function(self) -> None:
        from rebrew.matcher.scoring import score_candidate

        target = b"\x55\x8b\xec\xc3"  # 4 bytes < _PROLOGUE_LEN
        s = score_candidate(target, target, {1: "x"})
        assert s.prologue_bonus == 0.0
        assert s.total == 0.0

    def test_total_saturates_huge_length_diff(self) -> None:
        """A length_diff past float range saturates instead of raising."""
        import sys

        from rebrew.matcher.scoring import Score

        huge = 10**400
        assert Score(huge, 0.0, 0.0, 0.0, 0.0).total == sys.float_info.max
        assert Score(-huge, 0.0, 0.0, 0.0, 0.0).total == sys.float_info.max

    def test_total_below_bonus_floor_saturates(self) -> None:
        """A negative component is corrupt, not better-than-exact.

        ``length_diff=-1`` alone totals -3.0, below EXACT_SCORE_THRESHOLD,
        so the exact-match gate would accept a mismatch. The floor is the
        prologue bonus alone: a real exact score (-100.0) still passes.
        """
        import sys

        from rebrew.matcher.core import EXACT_SCORE_THRESHOLD
        from rebrew.matcher.scoring import Score

        assert Score(0, 0.0, 0.0, 0.0, -100.0).total == -100.0
        corrupt = Score(-1, 0.0, 0.0, 0.0, 0.0)
        assert corrupt.total == sys.float_info.max
        assert not corrupt.total < EXACT_SCORE_THRESHOLD
        assert Score(0, -1.0, 0.0, 0.0, 0.0).total == sys.float_info.max

    def test_mnemonic_equal_immediates_only(self) -> None:
        """Different immediates → same mnemonics → mnemonic_score must be 0.0,
        exactly what the SequenceMatcher walk yields on equal sequences."""
        import difflib

        from rebrew.matcher.scoring import get_cs, score_candidate

        # Two functions differing only in immediate bytes.
        a = b"\x55\x8b\xec\xb8\x10\x00\x00\x00\x5d\xc3"  # mov eax, 0x10
        b = b"\x55\x8b\xec\xb8\x20\x00\x00\x00\x5d\xc3"  # mov eax, 0x20
        s = score_candidate(a, b, {})
        assert s.mnemonic_score == 0.0

        # Reference: SequenceMatcher on the mnemonic lists (identical).
        md = get_cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        mnems_a = [i.mnemonic for i in md.disasm(a, 0x1000)]
        mnems_b = [i.mnemonic for i in md.disasm(b, 0x1000)]
        assert mnems_a == mnems_b
        opcodes = difflib.SequenceMatcher(None, mnems_a, mnems_b).get_opcodes()
        total_diffed = sum(
            max(i2 - i1, j2 - j1) for tag, i1, i2, j1, j2 in opcodes if tag != "equal"
        )
        assert total_diffed == 0

    def test_mnemonic_equal_matches_full_edits_path(self) -> None:
        """Equal-mnemonic shortcut must match ``_mnemonic_edits`` on the same lists."""
        from rebrew.matcher.scoring import score_candidate

        a = b"\x55\x8b\xec\xb8\x10\x00\x00\x00\x5d\xc3"  # mov eax, 0x10
        b = b"\x55\x8b\xec\xb8\x20\x00\x00\x00\x5d\xc3"  # mov eax, 0x20
        fast = score_candidate(a, b, {})
        full = score_candidate(a, b, {}, _mnemonic_equal_fast_path=False)
        assert fast == full

    def test_mnemonic_differing_still_diffed(self) -> None:
        """The fast path must not fire when mnemonics actually differ."""
        from rebrew.matcher.scoring import score_candidate

        a = b"\x55\x8b\xec\xb8\x10\x00\x00\x00\x5d\xc3"  # mov eax, 0x10
        c = b"\x55\x8b\xec\x33\xc0\x5d\xc3"  # xor eax, eax (shorter)
        s = score_candidate(a, c, {})
        # mov->xor plus the dropped immediate: exactly 20.0, with byte and
        # length terms agreeing; a fast path that zeroed the mnemonic term
        # (or double-counted the byte diff) fails here.
        assert s.mnemonic_score == 20.0
        assert s.byte_score == 15.0
        assert s.length_diff == 3


class TestLongMnemonicStreams:
    """difflib's autojunk heuristic against a real-length function.

    ``autojunk`` marks any mnemonic occurring more than ``len // 100 + 1``
    times in the second sequence as popular and refuses to anchor on it, so
    past 200 instructions a stream of ``push``/``mov``/``cmp`` stops aligning
    and every instruction reads as a diff.
    """

    @staticmethod
    def _long_pair() -> tuple[bytes, bytes]:
        rng = random.Random(3)
        encodings = {
            "push": b"\x53",
            "mov": b"\x89\xe8",
            "add": b"\x05\x01\x00\x00\x00",
            "cmp": b"\x81\xfa\x02\x00\x00\x00",
            "jne": b"\x75\xf0",
            "lea": b"\x8d\x40\x01",
            "xor": b"\x33\xc0",
            "call": b"\xe8\x00\x00\x00\x00",
            "pop": b"\x5b",
            "sub": b"\x83\xec\x08",
        }
        keys = list(encodings)
        body = b"".join(encodings[rng.choice(keys)] for _ in range(300))
        target = b"\x55\x8b\xec" + body + b"\x5d\xc3"
        candidate = bytearray(target)
        for off in (100, 300, 500, 700):
            candidate[off] = 0x90  # four instructions replaced by nops
        return target, bytes(candidate)

    def test_four_nops_in_300_instructions_cost_no_mnemonic_score(self) -> None:
        target, candidate = self._long_pair()
        s = score_candidate(target, candidate, {})
        assert s.mnemonic_score == 0.0
        assert s.byte_score == 4.0  # the four nops are the only real difference

    def test_mnemonic_ratio_survives_a_long_stream(self) -> None:
        target, candidate = self._long_pair()
        sim = structural_similarity(target, candidate)
        # Four 0x90 overwrites on a 304-insn stream: exactly the decoded
        # mnemonics at those offsets differ (see mnemonic_score above).
        assert sim.total_insns == 304
        assert sim.mnemonic_match_ratio == 0.9768


# -------------------------------------------------------------------------
# code_similarity (optional `resembl` scoring core)
# -------------------------------------------------------------------------


class TestCodeSimilarity:
    """code_similarity delegates to refinements of the `resembl` scoring core.

    Skipped when the optional ``resembl`` dependency (the ``similarity``
    dependency group) is not installed, plain rebrew installs must stay green.
    """

    # mov eax,[ebp+8]; add eax,1 (the base function under test).
    FUNC_A = bytes.fromhex("55 8b ec 8b 45 08 83 c0 01 5d c3")
    # Same logic, registers renamed: mov ecx,[ebp+8]; add ecx,1.
    FUNC_REG = bytes.fromhex("55 8b ec 8b 4d 08 83 c1 01 5d c3")
    # Same logic, immediate changed: add eax,100 (0x64) instead of add eax,1.
    FUNC_IMM = bytes.fromhex("55 8b ec 8b 45 08 83 c0 64 5d c3")
    # Genuinely different function body (no shared prologue/epilogue shape).
    FUNC_UNRELATED = bytes.fromhex("8b 45 08 3d 78 56 34 12 0f 85 05 00 00 00 c3")

    @pytest.fixture(autouse=True)
    def _skip_if_no_resembl(self) -> None:
        import importlib.util

        if importlib.util.find_spec("resembl") is None:
            pytest.skip("optional `resembl` dependency not installed")

    def test_identical_is_100(self) -> None:
        from rebrew.matcher.scoring import code_similarity

        assert code_similarity(TestCodeSimilarity.FUNC_A, TestCodeSimilarity.FUNC_A) == 100.0

    def test_identical_matches_full_scorer_path(self) -> None:
        """Byte-identical shortcut must match the Resembl scorer on the same bytes."""
        from rebrew.matcher.scoring import code_similarity

        fast = code_similarity(TestCodeSimilarity.FUNC_A, TestCodeSimilarity.FUNC_A)
        full = code_similarity(
            TestCodeSimilarity.FUNC_A,
            TestCodeSimilarity.FUNC_A,
            _identical_fast_path=False,
        )
        assert fast == full == 100.0

    def test_sabotaged_identical_code_similarity_fails_parity(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A planted wrong identical shortcut must diverge from the full scorer."""
        import rebrew.matcher.scoring as scoring

        real = scoring.code_similarity
        full = real(
            TestCodeSimilarity.FUNC_A,
            TestCodeSimilarity.FUNC_A,
            _identical_fast_path=False,
        )

        def sabotaged(
            target_bytes: bytes,
            candidate_bytes: bytes,
            *args: object,
            _identical_fast_path: bool = True,
            **kwargs: object,
        ) -> float:
            if _identical_fast_path and target_bytes == candidate_bytes:
                return 87.5
            return real(
                target_bytes,
                candidate_bytes,
                *args,
                _identical_fast_path=False,
                **kwargs,
            )

        monkeypatch.setattr(scoring, "code_similarity", sabotaged)
        planted = scoring.code_similarity(TestCodeSimilarity.FUNC_A, TestCodeSimilarity.FUNC_A)
        assert planted != full

    def test_register_insensitive(self) -> None:
        """Register allocation differences must not tank the score."""
        from rebrew.matcher.scoring import code_similarity

        s = code_similarity(TestCodeSimilarity.FUNC_A, TestCodeSimilarity.FUNC_REG)
        assert s >= 85.0

    def test_immediate_insensitive(self) -> None:
        """Immediate-value differences (e.g. different constants) stay high."""
        from rebrew.matcher.scoring import code_similarity

        s = code_similarity(TestCodeSimilarity.FUNC_A, TestCodeSimilarity.FUNC_IMM)
        assert s >= 85.0

    def test_unrelated_is_clearly_lower(self) -> None:
        """Two genuinely different functions score meaningfully below the
        near-identical register/immediate variants."""
        from rebrew.matcher.scoring import code_similarity

        close = code_similarity(TestCodeSimilarity.FUNC_A, TestCodeSimilarity.FUNC_REG)
        far = code_similarity(TestCodeSimilarity.FUNC_A, TestCodeSimilarity.FUNC_UNRELATED)
        assert far < close - 30.0
        assert far < 90.0

    def test_score_is_not_quantized_to_one_decimal(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The blended score is returned unrounded.

        The value is persisted (verify cache ``code_similarity``, the coverage
        document's ``similarity``), and a 1-decimal round lifted 94.96 to 95.0
        before anything downstream ever saw the real number.  Display formats
        the value (``Sim %`` is ``:.1f``).
        """
        import resembl.scoring

        monkeypatch.setattr(resembl.scoring, "score_hybrid", lambda *a, **k: 94.962, raising=True)

        from rebrew.matcher.scoring import code_similarity

        s = code_similarity(TestCodeSimilarity.FUNC_A, TestCodeSimilarity.FUNC_UNRELATED)
        assert s == 94.962


# -------------------------------------------------------------------------
# diff_functions with register masking and relocation offsets
# -------------------------------------------------------------------------


class TestDiffRegisterAwareWithRelocs:
    """`diff_functions(reloc_offsets=..., register_aware=True)` crashed with
    ``CsError: Details are unavailable (CS_ERR_DETAIL)``: the reloc path
    disassembled WITHOUT detail, but the register mask needs modrm/opcode
    detail attributes.  The reloc path now uses a detail disassembler when
    register_aware is set."""

    def test_register_aware_with_relocs_does_not_crash(self) -> None:
        from rebrew.matcher.scoring import diff_functions

        target = bytes.fromhex("8b 44 24 04 8b 4c 24 08 03 c1 83 c0 05 c3")
        cand = bytes.fromhex("8b 44 24 04 8b 4c 24 08 03 c1 83 c0 06 c3")
        result = diff_functions(target, cand, reloc_offsets=[5], register_aware=True, as_dict=True)
        assert result is not None
        # Immediate `add eax,5` vs `add eax,6` stays structural; ``exact >= 4``
        # also passes when that miss is reclassified as reloc/reg while exact
        # still clears four.
        assert result["summary"] == {
            "exact": 4,
            "reloc": 0,
            "reg": 0,
            "structural": 1,
            "invalid": 0,
            "total": 5,
        }

    def test_register_aware_with_relocs_masks_register_diffs(self) -> None:
        """A register-only diff (mov eax vs mov ecx) at a NON-reloc site must
        be masked when register_aware, proving the mask ran on detail insns."""
        from rebrew.matcher.scoring import diff_functions

        target = bytes.fromhex("8b 44 24 04 8b 4c 24 08 03 c1 c3")  # mov eax,[..] mov ecx,[..] add
        cand = bytes.fromhex("8b 44 24 04 8b 4c 24 08 03 c8 c3")  # ... add eax,ecx vs add ecx,eax
        result = diff_functions(target, cand, reloc_offsets=[1], register_aware=True, as_dict=True)
        assert result is not None
        # Exactly the one register-only diff is masked as 'reg'; the other
        # three instructions match exactly and nothing is structural. Looser
        # (>0 / is-not-None) accepted a mask that also swallowed real diffs.
        assert result["summary"] == {
            "exact": 3,
            "reloc": 0,
            "reg": 1,
            "structural": 0,
            "invalid": 0,
            "total": 4,
        }
        assert [insn["match"] for insn in result["instructions"]] == ["==", "==", "RR", "=="]

    def test_summary_reuse_matches_fresh(self) -> None:
        """Passing a display summary via _summary must equal the fresh run."""
        from rebrew.matcher.scoring import diff_functions

        target = b"\x55\x8b\xec\x83\xec\x10\xc3"
        cand = b"\x55\x8b\xec\x83\xec\x20\xc3"
        fresh = structural_similarity(target, cand)
        disp = diff_functions(target, cand, None, register_aware=True, as_dict=True)
        assert disp is not None
        reused = structural_similarity(target, cand, None, _summary=disp)
        assert reused == fresh

    def test_print_diff_summary_matches_direct_print(self) -> None:
        """print_diff_summary over an as_dict payload renders byte-identical
        output to the direct print path (lets callers disassemble once)."""
        import io
        from contextlib import redirect_stdout

        from rebrew.matcher.scoring import diff_functions, print_diff_summary

        target = b"\x55\x8b\xec\x83\xec\x10\x83\xc0\x01\xc3"
        cand = b"\x55\x8b\xec\x83\xec\x20\x83\xc0\x02\xc3"
        for mismatches_only in (False, True):
            old_buf = io.StringIO()
            with redirect_stdout(old_buf):
                diff_functions(target, cand, None, mismatches_only=mismatches_only)
            payload = diff_functions(
                target, cand, None, mismatches_only=mismatches_only, as_dict=True
            )
            assert payload is not None
            new_buf = io.StringIO()
            with redirect_stdout(new_buf):
                print_diff_summary(payload, mismatches_only=mismatches_only)
            assert new_buf.getvalue() == old_buf.getvalue()

    def test_print_diff_summary_write_sink_keeps_stdout_clean(self) -> None:
        """``write=`` receives the table line by line, so a CLI can send the
        human report to stderr and leave stdout to --json / --csv."""
        import io
        from contextlib import redirect_stdout

        from rebrew.matcher.scoring import diff_functions, print_diff_summary

        target = b"\x55\x8b\xec\x83\xec\x10\x83\xc0\x01\xc3"
        cand = b"\x55\x8b\xec\x83\xec\x20\x83\xc0\x02\xc3"
        payload = diff_functions(target, cand, None, as_dict=True)
        assert payload is not None
        lines: list[str] = []
        buf = io.StringIO()
        with redirect_stdout(buf):
            print_diff_summary(payload, write=lines.append)
        assert buf.getvalue() == ""
        assert lines[0] == "\nTarget (10B) vs Candidate (10B)"
        # ``startswith("Summary: ")`` also passes a summary that dropped
        # structural/exact counts or swapped the two structural immediates
        # for register diffs.
        assert lines[-1] == (
            "Summary: 2 structural diff(s), 0 register diff(s), 0 reloc "
            "diff(s), 0 invalid reloc(s), 3 exact match(es)"
        )
