"""Tests for rebrew.compare.near_analysis: NEAR_MATCHING delta classification."""

import re
from pathlib import Path
from typing import Any

import pytest
from cli_json import cli_payload
from source_util import write_source

import rebrew.compare.near_analysis as nd
from rebrew.metadata.bindings import SourceBinding

# Hand-crafted 32-bit x86 encodings.
MOV_EAX_EBX = b"\x89\xd8"  # mov eax, ebx
MOV_EAX_ECX = b"\x89\xc8"  # mov eax, ecx
MOV_EAX_1 = b"\xb8\x01\x00\x00\x00"  # mov eax, 1
MOV_EAX_2 = b"\xb8\x02\x00\x00\x00"  # mov eax, 2
LEA_EAX_ECX = b"\x8d\x41\x00"  # lea eax, [ecx]
ADD_EAX_1 = b"\x83\xc0\x01"  # add eax, 1
XOR_EAX_EAX = b"\x31\xc0"  # xor eax, eax
RET = b"\xc3"
# mov esi, eax in both opcode forms: 89 /r (mov r/m32, r32) and 8b /r
# (mov r32, r/m32) — identical disassembly, different bytes.
MOV_ESI_EAX_89 = b"\x89\xc6"
MOV_ESI_EAX_8B = b"\x8b\xf0"
# add eax, edx in both opcode forms: 03 /r (add r32, r/m32) vs 01 /r
# (add r/m32, r32) — MSVC6 picks 03 C2 where NASM defaults to 01 D0.
ADD_EAX_EDX_03 = b"\x03\xc2"
ADD_EAX_EDX_01 = b"\x01\xd0"


def _insn(mnemonic: str, op_str: str, raw: bytes) -> nd.Insn:
    return nd.Insn(va=0x1000, size=len(raw), mnemonic=mnemonic, op_str=op_str, raw=raw)


class TestClassifyPair:
    def test_identical_is_match(self) -> None:
        assert (
            nd.classify_pair(
                _insn("mov", "eax, ebx", MOV_EAX_EBX), _insn("mov", "eax, ebx", MOV_EAX_EBX)
            )
            == "match"
        )

    def test_register_difference(self) -> None:
        a = _insn("mov", "eax, ebx", MOV_EAX_EBX)
        b = _insn("mov", "eax, ecx", MOV_EAX_ECX)
        assert nd.classify_pair(a, b) == "register"

    def test_register_difference_x86_64(self) -> None:
        # 64-bit GPR churn must classify as register, not structural.
        a = _insn("mov", "rax, rbx", b"\x01")
        b = _insn("mov", "rcx, rdx", b"\x02")
        assert nd.classify_pair(a, b) == "register"

    def test_register_difference_64bit_byte_regs(self) -> None:
        """sil/dil/spl/bpl are the 64-bit low-byte GPRs: a pure register swap
        must classify as register, not structural."""
        a = _insn("mov", "sil, al", b"\x40\x88\xc6")
        b = _insn("mov", "dil, al", b"\x40\x88\xc7")
        assert nd.classify_pair(a, b) == "register"

    def test_r15_and_vector_registers_normalize(self) -> None:
        a = _insn("movd", "r15d, xmm0", b"\x01")
        b = _insn("movd", "r8d, xmm1", b"\x02")
        assert nd.classify_pair(a, b) == "register"

    def test_x87_stack_slot_is_register(self) -> None:
        """An x87 stack slot is a register, including the explicit ``st(0)`` form.

        MSVC 6 keeps floats in ``st(i)``. The normalizer left those names in
        the operand text, so ``fadd st(1)`` versus ``fadd st(2)`` was
        structural.
        """
        one = nd.disasm_insns(b"\xd8\xc1", 0x1000, "CS_ARCH_X86", "CS_MODE_32")[0]
        two = nd.disasm_insns(b"\xd8\xc2", 0x1000, "CS_ARCH_X86", "CS_MODE_32")[0]
        pair_a = nd.disasm_insns(b"\xdc\xc2", 0x1000, "CS_ARCH_X86", "CS_MODE_32")[0]
        pair_b = nd.disasm_insns(b"\xdc\xc3", 0x1000, "CS_ARCH_X86", "CS_MODE_32")[0]
        assert (one.mnemonic, one.op_str) == ("fadd", "st(1)")
        assert (two.mnemonic, two.op_str) == ("fadd", "st(2)")
        assert nd.classify_pair(one, two) == "register"
        assert (pair_a.op_str, pair_b.op_str) == ("st(2), st(0)", "st(3), st(0)")
        assert nd.classify_pair(pair_a, pair_b) == "register"

    def test_mmx_register_difference(self) -> None:
        """MMX ``mm0``–``mm7`` are registers. ``movq mm0, mm1`` versus
        ``movq mm2, mm3`` was structural because the normalizer skipped them."""
        a = nd.disasm_insns(b"\x0f\x6f\xc1", 0x1000, "CS_ARCH_X86", "CS_MODE_32")[0]
        b = nd.disasm_insns(b"\x0f\x6f\xd3", 0x1000, "CS_ARCH_X86", "CS_MODE_32")[0]
        assert (a.mnemonic, a.op_str) == ("movq", "mm0, mm1")
        assert (b.mnemonic, b.op_str) == ("movq", "mm2, mm3")
        assert nd.classify_pair(a, b) == "register"

    def test_encoding_difference(self) -> None:
        # Same instruction, same operands, different opcode bytes: mov esi,eax
        # as 89 c6 (mov r/m32, r32) vs 8b f0 (mov r32, r/m32).
        a = _insn("mov", "esi, eax", MOV_ESI_EAX_89)
        b = _insn("mov", "esi, eax", MOV_ESI_EAX_8B)
        assert nd.classify_pair(a, b) == "encoding"

    def test_operand_value_change_is_structural(self) -> None:
        a = _insn("mov", "eax, ebx", MOV_EAX_EBX)
        b = _insn("mov", "eax, 1", MOV_EAX_1)
        assert nd.classify_pair(a, b) == "structural"

    def test_equivalent_family(self) -> None:
        a = _insn("lea", "eax, [ecx]", LEA_EAX_ECX)
        b = _insn("mov", "eax, ecx", MOV_EAX_ECX)
        assert nd.classify_pair(a, b) == "equivalent"

    def test_semantically_different_is_structural(self) -> None:
        a = _insn("mov", "eax, 1", MOV_EAX_1)
        b = _insn("xor", "eax, eax", XOR_EAX_EAX)
        assert nd.classify_pair(a, b) == "structural"


class TestAutoPins:
    def test_ordered_pins_unchanged(self) -> None:
        # Normal input: anchors already monotonic — behavior preserved.
        target = [_insn("mov", "eax, ebx", MOV_EAX_EBX), _insn("ret", "", RET)]
        compiled = [_insn("mov", "eax, ebx", MOV_EAX_EBX), _insn("ret", "", RET)]
        assert nd._auto_pins(target, compiled) == [(0, 0), (1, 1)]

    def test_crossing_reorder_pins_dropped(self) -> None:
        # Instruction-reorder hunks pair byte-identical anchors crosswise;
        # the crossing anchor is dropped instead of aborting the diff.
        target = [_insn("mov", "eax, ebx", MOV_EAX_EBX), _insn("mov", "eax, 1", MOV_EAX_1)]
        compiled = [_insn("mov", "eax, 1", MOV_EAX_1), _insn("mov", "eax, ebx", MOV_EAX_EBX)]
        assert nd._auto_pins(target, compiled) == [(1, 0)]

    def test_monotonic_pins_passthrough(self) -> None:
        assert nd._monotonic_pins([(10, 20), (30, 25)]) == [(10, 20), (30, 25)]


class TestAlignAndClassify:
    def _run(
        self, target: bytes, compiled: bytes, relocs: set[int] | None = None
    ) -> dict[str, int]:
        counts, _first = nd.align_and_classify(
            nd.disasm_insns(target, 0x1000, "CS_ARCH_X86", "CS_MODE_32"),
            nd.disasm_insns(compiled, 0x1000, "CS_ARCH_X86", "CS_MODE_32"),
            relocs or set(),
        )
        return counts

    def _run_first(
        self, target: bytes, compiled: bytes, relocs: set[int] | None = None
    ) -> dict[str, Any] | None:
        _counts, first = nd.align_and_classify(
            nd.disasm_insns(target, 0x1000, "CS_ARCH_X86", "CS_MODE_32"),
            nd.disasm_insns(compiled, 0x1000, "CS_ARCH_X86", "CS_MODE_32"),
            relocs or set(),
        )
        return first

    def test_identical_blobs_all_match(self) -> None:
        counts = self._run(MOV_EAX_EBX + RET, MOV_EAX_EBX + RET)
        assert counts["match"] == 3
        assert counts["register"] == counts["structural"] == counts["equivalent"] == 0

    def test_reorder_hunks_produce_a_verdict(self) -> None:
        # Reordered instructions: crossing byte-identical anchors must not
        # abort (was ValueError "Pins are not monotonous"). The crossing mov
        # is the reorder hunk; the other mov and the ret stay pinned.
        counts = self._run(MOV_EAX_EBX + MOV_EAX_1 + RET, MOV_EAX_1 + MOV_EAX_EBX + RET)
        assert counts["match"] == len(MOV_EAX_1) + len(RET)
        assert counts["structural"] == 2 * len(MOV_EAX_EBX)
        assert counts["register"] == counts["equivalent"] == counts["encoding"] == 0

    def test_pin_uses_compiled_index_for_the_compiled_stream(self) -> None:
        """A unique instruction later in the target is still that instruction's pin.

        ``_auto_pins`` yields ``(target index, compiled index)``. The matcher
        reads the first component as an index into the compiled stream, so
        passing the pair through anchored the compiled ``ret`` on the target
        ``add`` and counted the identical ``mov`` as structural.
        """
        counts = self._run(ADD_EAX_1 + MOV_EAX_1 + RET, MOV_EAX_1 + RET)
        assert counts["match"] == len(MOV_EAX_1) + len(RET)
        assert counts["structural"] == len(ADD_EAX_1)
        assert counts["register"] == counts["equivalent"] == counts["encoding"] == 0

    def test_register_alloc_detected(self) -> None:
        counts = self._run(MOV_EAX_EBX + RET, MOV_EAX_ECX + RET)
        assert counts["register"] == 2  # the mov
        assert counts["match"] == 1  # the ret

    def test_encoding_choice_detected(self) -> None:
        # 89 c6 (mov r/m32, r32) vs 8b f0 (mov r32, r/m32) — same instruction,
        # same operands, different bytes.
        counts = self._run(MOV_ESI_EAX_89 + RET, MOV_ESI_EAX_8B + RET)
        assert counts["encoding"] == 2  # the mov
        assert counts["match"] == 1  # the ret
        assert counts["register"] == 0

    def test_equivalent_selection_detected(self) -> None:
        counts = self._run(LEA_EAX_ECX + RET, MOV_EAX_ECX + RET)
        assert counts["equivalent"] == 3
        assert counts["match"] == 1

    def test_structural_extra_instruction(self) -> None:
        counts = self._run(MOV_EAX_1 + RET, MOV_EAX_1 + XOR_EAX_EAX + RET)
        assert counts["structural"] == 2  # the extra xor

    def test_reloc_span_neutralised(self) -> None:
        # mov eax, 1 (5 bytes) at offset 0 with offset 1 flagged as a reloc site.
        counts = self._run(MOV_EAX_1 + RET, MOV_EAX_1 + RET, relocs={1})
        assert counts["reloc"] == 5
        assert counts["match"] == 1

    def test_reloc_sites_are_read_at_the_compiled_instruction(self) -> None:
        """Reloc offsets are positions in the compiled bytes; after an inserted
        instruction the paired target instruction sits elsewhere."""
        call = b"\xe8\x00\x00\x00\x00"  # call rel32, relocation field at +1
        # The extra mov shifts the compiled call to +5, its relocation to +6.
        counts = self._run(call + RET, MOV_EAX_1 + call + RET, relocs={6})
        assert counts["reloc"] == len(call)
        assert counts["structural"] == len(MOV_EAX_1)
        # The target mov covers compiled offset 6, its paired compiled mov
        # does not: an ordinary match.
        counts = self._run(XOR_EAX_EAX + MOV_EAX_1 + RET, MOV_EAX_1 + call + RET, relocs={6})
        assert counts["reloc"] == 0
        assert counts["match"] == len(MOV_EAX_1) + len(RET)

    def test_first_mismatch_register_pair(self) -> None:
        # The diagnosis names the FIRST differing instruction (dtk dol
        # diff-style): the mov at 0x1000, register, with both sides' text.
        first = self._run_first(MOV_EAX_EBX + RET, MOV_EAX_ECX + RET)
        assert first is not None
        assert first["offset"] == 0x1000
        assert first["category"] == "register"
        assert "ebx" in first["target"]
        assert "ecx" in first["compiled"]

    def test_first_mismatch_none_when_identical(self) -> None:
        assert self._run_first(MOV_EAX_EBX + RET, MOV_EAX_EBX + RET) is None

    def test_same_bytes_but_different_register_alias_is_reported(self) -> None:
        # In 32-bit mode EAX and AX share this load's encoding despite
        # different disassembled operands.
        raw = b"\xa1\x00\x10\x00\x00"
        target = nd.Insn(va=0x1000, size=5, mnemonic="mov", op_str="eax, [0x1000]", raw=raw)
        compiled = nd.Insn(va=0x1000, size=5, mnemonic="mov", op_str="ax, [0x1000]", raw=raw)
        counts, first = nd.align_and_classify([target], [compiled], set())
        assert counts["register"] == 0
        assert counts["match"] == 5
        assert first is not None
        assert first["category"] == "register"
        assert "eax" in first["target"]
        assert "ax" in first["compiled"]

    def test_first_mismatch_extra_instruction(self) -> None:
        # Insertion: the extra compiled instruction is the first mismatch,
        # with no target counterpart.
        first = self._run_first(MOV_EAX_1 + RET, MOV_EAX_1 + XOR_EAX_EAX + RET)
        assert first is not None
        assert first["category"] == "structural"
        assert first["target"] == ""
        assert "xor" in first["compiled"]


class TestAnalyzeVerdict:
    def test_all_match_verdict(self) -> None:
        result = nd.analyze(MOV_EAX_EBX + RET, MOV_EAX_EBX + RET, None, 0x1000)
        assert result["verdict"] == "MATCH"
        assert result["categories"]["match"]["bytes"] == 3

    def test_explain_defs_unpaired_instruction(self) -> None:
        pytest.importorskip("angr")
        original = MOV_EAX_1 + RET
        compiled = MOV_EAX_1 + XOR_EAX_EAX + RET
        trace = nd.analyze(original, compiled, None, 0x1000, explain_defs=True)[
            "reaching_definitions"
        ]
        assert trace["target"] == {"reason": "No aligned instruction on this side."}
        assert trace["compiled"]["offset"] == len(MOV_EAX_1)
        assert trace["compiled"]["effects"] == [
            {"offset": len(compiled) - 1, "instruction": "ret", "kind": "eax at return"}
        ]

    def test_register_verdict_mentions_register(self) -> None:
        # Register-dominant WITH structural churn → REGISTER verdict (the
        # register-only case is the EFFECTIVE verdict, tested separately).
        # ``"REGISTER" in verdict`` also passes EFFECTIVE / ENCODING labels
        # that merely mention registers in the parenthetical.
        result = nd.analyze(MOV_EAX_EBX + RET, MOV_EAX_ECX + XOR_EAX_EAX + RET, None, 0x1000)
        assert result["verdict"] == "REGISTER (50% of delta)"
        assert result["categories"]["register"]["bytes"] == 2
        assert result["categories"]["structural"]["bytes"] == 2
        assert "Register allocation differs" in result["suggestion"]
        assert "Also: control flow / block layout differs." in result["suggestion"]

    def test_register_only_is_effective(self) -> None:
        """Name the register-allocation delta and suggest register mutations."""
        result = nd.analyze(MOV_EAX_EBX + RET, MOV_EAX_ECX + RET, None, 0x1000)
        # ``startswith("EFFECTIVE")`` also passes a truncated label that
        # dropped the register-allocation clause, or an EFFECTIVE wrapper
        # around a structural share.
        assert result["verdict"] == "EFFECTIVE (matches modulo register allocation)"
        assert result["categories"]["register"]["bytes"] == 2
        assert result["categories"]["match"]["bytes"] == 1
        assert result["categories"]["structural"]["bytes"] == 0
        assert result["suggestion"] == (
            "Register-allocation differences remain. Run 'rebrew prove' for "
            "PROVEN, or try reordering expressions or swapping loop counters "
            "for byte identity."
        )
        assert result["mutations"] == nd.mutation_suggestions("register")

    def test_register_dominant_mixed_is_not_effective(self) -> None:
        """Register-dominant with structural churn is a REGISTER verdict, not
        EFFECTIVE — real bytes differ structurally."""
        # mov eax,ebx; ret  vs  mov eax,ecx; xor eax,eax; ret  (extra xor)
        result = nd.analyze(MOV_EAX_EBX + RET, MOV_EAX_ECX + XOR_EAX_EAX + RET, None, 0x1000)
        assert result["verdict"] == "REGISTER (50% of delta)"
        assert result["categories"]["register"]["bytes"] == 2
        assert result["categories"]["structural"]["bytes"] == 2
        assert result["suggestion"] == (
            "Register allocation differs; try reordering expressions, swapping "
            "loop counters, or splitting/merging statements. Register gaps are "
            "usually PROVEN-able: run 'rebrew prove' to establish semantic "
            "equivalence without byte changes. Also: control flow / block layout "
            "differs."
        )
        assert result["mutations"] == (
            nd.mutation_suggestions("register") + nd.mutation_suggestions("structural")
        )

    @pytest.mark.parametrize(
        ("target", "compiled", "verdict"),
        [
            (MOV_EAX_EBX + RET, MOV_EAX_ECX + XOR_EAX_EAX + RET, "REGISTER"),
            (MOV_EAX_EBX + RET, MOV_EAX_ECX + RET, "EFFECTIVE"),
            (MOV_ESI_EAX_89 + RET, MOV_ESI_EAX_8B + RET, "ENCODING-ONLY"),
        ],
    )
    def test_prove_is_named_for_32_bit_x86_only(
        self, target: bytes, compiled: bytes, verdict: str
    ) -> None:
        """The prover models the x86-32 ABI: elsewhere the advice led to an error."""
        for mode, named in (("CS_MODE_32", True), ("CS_MODE_64", False)):
            result = nd.analyze(target, compiled, None, 0x1000, cs_mode=mode)
            assert result["verdict"].startswith(verdict)
            assert ("rebrew prove" in result["suggestion"]) is named, result["suggestion"]

    def test_equivalent_only_is_not_effective(self) -> None:
        """Instruction-selection swaps (lea vs mov) are equivalent, not
        register allocation — no EFFECTIVE verdict."""
        result = nd.analyze(LEA_EAX_ECX + RET, MOV_EAX_ECX + RET, None, 0x1000)
        assert result["verdict"] == "EQUIVALENT (100% of delta)"
        assert result["categories"]["equivalent"]["bytes"] == 3
        assert result["categories"]["register"]["bytes"] == 0
        assert result["categories"]["structural"]["bytes"] == 0
        assert result["first_mismatch"]["category"] == "equivalent"

    def test_encoding_only_is_encoding_verdict(self) -> None:
        """A delta that is ENTIRELY encoding choice gets its own verdict —
        same instructions, same registers, different opcode bytes.  No C
        mutation fixes it (compiler-version artifact), so the mutation list
        is empty."""
        result = nd.analyze(MOV_ESI_EAX_89 + RET, MOV_ESI_EAX_8B + RET, None, 0x1000)
        # ``startswith("ENCODING-ONLY")`` also passes a label that kept the
        # name but dropped the empty-mutation / 100% encoding share.
        assert result["verdict"] == "ENCODING-ONLY (same instructions, different opcode bytes)"
        assert "different opcode" in result["suggestion"].lower()
        assert "the bytes are not" in result["suggestion"].lower()
        assert result["categories"]["encoding"]["bytes"] == 2
        assert result["categories"]["register"]["bytes"] == 0
        assert result["categories"]["structural"]["bytes"] == 0
        assert result["mutations"] == []

    def test_encoding_with_register_is_effective(self) -> None:
        """Encoding deltas riding along with register churn stay under the
        EFFECTIVE verdict — still same-instructions modulo registers."""
        # mov esi,eax (89 c6) vs mov edi,eax (8b f8): register-only.
        # add eax,edx (01 d0) vs add eax,edx (03 c2): encoding-only.
        target = MOV_ESI_EAX_89 + ADD_EAX_EDX_01 + RET
        compiled = b"\x8b\xf8" + ADD_EAX_EDX_03 + RET  # mov edi,eax; add eax,edx; ret
        result = nd.analyze(target, compiled, None, 0x1000)
        assert result["verdict"] == "EFFECTIVE (matches modulo register allocation)"
        assert result["categories"]["encoding"]["bytes"] == 2
        assert result["categories"]["register"]["bytes"] == 2
        assert result["categories"]["match"]["bytes"] == 1
        assert result["categories"]["structural"]["bytes"] == 0
        assert result["mutations"] == nd.mutation_suggestions("register")

    def test_json_shape(self) -> None:
        result = nd.analyze(MOV_EAX_EBX + RET, MOV_EAX_EBX + RET, None, 0x1000)
        assert result["va"] == "0x00001000"
        assert {"match", "register", "equivalent", "reloc", "structural"} <= set(
            result["categories"]
        )
        assert result["target_insns"] == 2
        assert result["compiled_insns"] == 2

    def test_frame_field_present(self) -> None:
        """analyze() must carry the stack-frame comparison (rebrew diagnose stack) as a
        best-effort frame dict — no stack ops → frames match."""
        result = nd.analyze(MOV_EAX_EBX + RET, MOV_EAX_ECX + RET, None, 0x1000)
        frame = result["frame"]
        assert isinstance(frame, dict)
        assert frame["frame_match"] is True
        assert frame["slots"]["target"] == []

    def test_cfg_field_present(self) -> None:
        """analyze() must carry the CFG structural similarity (cfg_ged) as a
        best-effort cfg dict."""
        result = nd.analyze(MOV_EAX_EBX + RET, MOV_EAX_ECX + RET, None, 0x1000)
        cfg = result["cfg"]
        assert isinstance(cfg, dict)
        assert "overall" in cfg
        assert cfg["overall"] == 100.0  # straight-line flow, register swap only

    def test_catalog_markdown_has_all_categories(self) -> None:
        md = nd.catalog_markdown()
        heads = re.findall(r"^## `(\w+)`$", md, re.MULTILINE)
        assert heads == [
            "register",
            "encoding",
            "equivalent",
            "structural",
            "reloc",
            "effective",
            "match",
        ]
        # A list per category: one table cell held up to 16 operator names.
        assert "- `mut_reorder_register_vars`\n- `mut_swap_register_keywords`" in md
        assert "|" not in md and "—" not in md and "'rebrew" not in md
        for category, ops in nd.MUTATION_SUGGESTIONS.items():
            section = md.split(f"## `{category}`\n", 1)[1].split("\n## ", 1)[0]
            assert re.findall(r"^- `(\w+)`$", section, re.MULTILINE) == ops
            assert ("No mutation helps." in section) == (not ops)

    def test_catalog_json_emits_one_document(self) -> None:
        from typer.testing import CliRunner

        from rebrew.compare.near_diag import app

        result = CliRunner().invoke(app, ["--catalog", "--json"])
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert list(payload) == ["catalog"]
        assert "`register`" in payload["catalog"]


class TestAnalyzeDegenerate:
    def test_empty_target_bytes(self) -> None:
        result = nd.analyze(b"", b"\xc3", None, 0x1000)
        assert result["target_insns"] == 0
        assert result["bytes"] == 1  # the compiled ret is structural

    def test_both_empty(self) -> None:
        result = nd.analyze(b"", b"", None, 0x1000)
        assert result["bytes"] == 0
        assert result["verdict"] == "NO INSTRUCTIONS"
        assert all(c["bytes"] == 0 for c in result["categories"].values())

    def test_undecodable_bytes(self) -> None:
        # 0xFF... may not disassemble; must not crash.
        result = nd.analyze(b"\xff\xff\xff\xff", b"\xc3", None, 0x1000)
        assert result["target_insns"] == 0
        assert result["compiled_insns"] == 1
        assert result["bytes"] == 1
        assert result["categories"]["structural"]["bytes"] == 1
        assert result["verdict"] == "STRUCTURAL (100% of delta)"


class TestSecondarySuggestion:
    """A significant secondary category (>=25% of the delta) is mentioned in
    the suggestion alongside the dominant one."""

    def test_secondary_category_adds_hint(self) -> None:
        # Register-dominant with a negligible structural component (1 nop) →
        # dominant register, secondary below the 25% threshold → no hint.
        result = nd.analyze(
            MOV_EAX_EBX + MOV_EAX_EBX + RET,
            MOV_EAX_ECX + MOV_EAX_ECX + b"\x90" + RET,
            None,
            0x1000,
        )
        # ``"REGISTER" in verdict`` also passes when the secondary structural
        # byte tips the label to STRUCTURAL while the suggestion still omits
        # "Also:" — pin the share and the absent secondary clause.
        assert result["verdict"] == "REGISTER (80% of delta)"
        assert result["categories"]["register"]["bytes"] == 4
        assert result["categories"]["structural"]["bytes"] == 1
        assert "Also:" not in result["suggestion"]

    def test_dominant_only_no_secondary(self) -> None:
        result = nd.analyze(MOV_EAX_EBX + RET, MOV_EAX_EBX + b"\x90" + RET, None, 0x1000)
        # structural (extra instruction) dominates; register share < 25% → no hint.
        assert result["verdict"] == "STRUCTURAL (100% of delta)"
        assert result["categories"]["structural"]["bytes"] == 1
        assert result["categories"]["register"]["bytes"] == 0
        assert "Also:" not in result["suggestion"]

    def test_counts_only_dominant_and_match(self) -> None:
        label, suggestion = nd._verdict({"match": 10, "structural": 5}, 15)
        assert label == "STRUCTURAL (100% of delta)"
        assert "Also:" not in suggestion

    def test_share_floors_not_rounds_to_100(self) -> None:
        # 199/200 floored is 99%; ``:.0f`` nearest read it as 100% with one
        # byte still differing elsewhere. 101/200 (50.5%) floors to 50.
        from rebrew.compare.near_analysis import _verdict

        label, _ = _verdict({"match": 0, "structural": 199, "register": 1}, 200)
        assert label == "STRUCTURAL (99% of delta)"
        label, _ = _verdict({"match": 0, "structural": 101, "register": 99}, 200)
        assert label == "STRUCTURAL (50% of delta)"


class TestRelocVerdictHonesty:
    """A RELOC-dominant verdict must not claim "RELOC-level" when real
    (invalid-reloc) bytes differ — the canonical status is then NEAR_MATCHING."""

    def _verdict(self, counts: dict[str, int], total: int) -> tuple[str, str]:
        from rebrew.compare.near_analysis import _verdict

        return _verdict(counts, total)

    def test_reloc_with_real_bytes_names_them(self) -> None:
        label, suggestion = self._verdict(
            {"match": 0, "register": 0, "equivalent": 0, "reloc": 90, "structural": 10},
            100,
        )
        assert "RELOC" in label
        assert "so this is not a RELOC match." in suggestion
        # The function can be SIZE_MISMATCH as well, so the text names no status.
        assert "NEAR_MATCHING" not in suggestion
        assert "RELOC-level" not in suggestion
        assert "10 real bytes differ" in suggestion

    def test_the_largest_part_is_not_most_of_the_delta(self) -> None:
        """``RELOC (45% of delta)`` stood beside "Most of the delta"."""
        label, suggestion = self._verdict(
            {"match": 0, "register": 5, "equivalent": 0, "reloc": 9, "structural": 6}, 20
        )
        assert label == "RELOC (45% of delta)"
        assert suggestion.startswith("The largest part of the delta sits at relocation sites")

    def test_first_sentence_keeps_an_abbreviation(self) -> None:
        """The blocker text ended in "alternative C constructs (e."."""
        from rebrew.compare.near_analysis import _VERDICT_SUGGESTIONS, first_sentence

        whole = _VERDICT_SUGGESTIONS["equivalent"]
        assert "(e.g. " in whole
        assert first_sentence(whole) == whole
        assert first_sentence("Bytes differ. Run it again.") == "Bytes differ."

    def test_reloc_without_real_bytes_stays_reloc_level(self) -> None:
        _, suggestion = self._verdict(
            {"match": 0, "register": 0, "equivalent": 0, "reloc": 100, "structural": 0},
            100,
        )
        assert "RELOC-level" in suggestion

    def test_reloc_with_equivalent_bytes_names_them(self) -> None:
        """``equivalent`` bytes are real deltas too (canonically
        NEAR_MATCHING), so a reloc-dominant verdict must not claim RELOC-level."""
        _, suggestion = self._verdict(
            {
                "match": 0,
                "register": 0,
                "encoding": 0,
                "equivalent": 10,
                "reloc": 90,
                "structural": 0,
            },
            100,
        )
        assert "so this is not a RELOC match." in suggestion
        assert "RELOC-level" not in suggestion
        assert "10 real bytes differ" in suggestion


class TestNonX86ArchGate:
    """Capstone mode values are arch-scoped (CS_MODE_32 == CS_MODE_MIPS32), so
    the x86-only frame/CFG analyzers must also check the arch."""

    def test_mode_value_from_another_arch_is_not_x86(self) -> None:
        assert nd._is_x86_16_or_32("CS_ARCH_X86", "CS_MODE_32") is True
        assert nd._is_x86_16_or_32("CS_ARCH_X86", "CS_MODE_16") is True
        assert nd._is_x86_16_or_32("CS_ARCH_MIPS", "CS_MODE_MIPS32") is False

    def test_analyze_omits_frame_and_cfg_for_another_arch(self) -> None:
        out = nd.analyze(
            b"\xc3",
            b"\xc3",
            None,
            0x1000,
            cs_arch="CS_ARCH_MIPS",
            cs_mode="CS_MODE_MIPS32",
        )
        assert out["frame"] is None
        assert out["cfg"] is None


class TestSecondarySuggestionBoundary:
    """The >=25% threshold fires at exactly 25%."""

    def test_exactly_25_percent_fires(self) -> None:
        from rebrew.compare.near_analysis import _verdict

        # structural dominates (9/12), register is exactly 25% (3/12) →
        # the secondary hint fires.
        counts = {"match": 0, "register": 3, "equivalent": 0, "reloc": 0, "structural": 9}
        label, suggestion = _verdict(counts, 12)
        assert "Also:" in suggestion
        assert "register" in suggestion.lower()

    def test_below_25_percent_no_hint(self) -> None:
        from rebrew.compare.near_analysis import _verdict

        # register is 20% (2/10) → below threshold, no hint.
        counts = {"match": 0, "register": 2, "equivalent": 0, "reloc": 0, "structural": 8}
        _, suggestion = _verdict(counts, 10)
        assert "Also:" not in suggestion


class TestMutationSuggestions:
    """Check category mappings, operator registration, and suggestion selection."""

    def test_operators_exist_in_mutator(self) -> None:
        """Every suggested operator must be a real registered mutation."""
        from rebrew.compare.near_analysis import MUTATION_SUGGESTIONS
        from rebrew.matcher.mutator import ALL_MUTATIONS

        defined = {fn.__name__ for fn in ALL_MUTATIONS}
        # Non-vacuity: an empty MUTATION_SUGGESTIONS (or all-empty ops)
        # passed both loops unchecked.
        assert defined, "ALL_MUTATIONS is empty"
        suggested = [op for ops in MUTATION_SUGGESTIONS.values() for op in ops]
        assert suggested, "MUTATION_SUGGESTIONS names no operators"
        for category, ops in MUTATION_SUGGESTIONS.items():
            for op in ops:
                assert op in defined, f"{op} (for {category}) not in ALL_MUTATIONS"

    def test_analyze_returns_mutations(self) -> None:
        from rebrew.compare.near_analysis import MUTATION_SUGGESTIONS, analyze

        target = bytes.fromhex("55 8b ec 8b 45 08 5d c3")  # mov eax, [ebp+8]
        compiled = bytes.fromhex("55 8b ec 8b 45 0c 5d c3")  # mov eax, [ebp+0xc]
        result = analyze(target, compiled, {}, 0x401000)
        # A real delta must return operators in any category. Pin the
        # verdict and exact operator set: truthiness also passes when every
        # category dumps its list (register ops for a structural delta
        # mislead the user).
        assert result["verdict"] == "STRUCTURAL (100% of delta)"
        assert result["categories"]["structural"]["bytes"] == 3
        assert result["mutations"] == MUTATION_SUGGESTIONS["structural"]
        assert not set(result["mutations"]) & set(MUTATION_SUGGESTIONS["register"])

    def test_secondary_category_adds_operators(self) -> None:
        """A structural-dominant delta with a >=15% register component must
        suggest BOTH categories' operators — the register fix is otherwise
        invisible."""
        from rebrew.compare.near_analysis import analyze, mutation_suggestions

        target = MOV_EAX_1 * 3 + MOV_EAX_EBX * 2 + RET
        compiled = MOV_EAX_2 * 3 + MOV_EAX_ECX * 2 + RET
        result = analyze(target, compiled, {}, 0x1000)
        # 3x mov eax,1 vs mov eax,2 → structural (immediates differ); the
        # register pair is the 2 same-mnemonic movs with different registers.
        # ``startswith("STRUCTURAL")`` / ``any(...)`` also pass when the
        # secondary register share is dropped or when every category dumps
        # its full list for a structural-only delta.
        assert result["verdict"] == "STRUCTURAL (78% of delta)"
        assert result["categories"]["structural"]["bytes"] == 15
        assert result["categories"]["register"]["bytes"] == 4
        assert result["mutations"] == (
            mutation_suggestions("structural") + mutation_suggestions("register")
        )


def _patch_near_diag_cli(monkeypatch: Any, tmp_path: Path, *, size: int) -> Path:
    """Set up one stub for ``rebrew diagnose near`` and return its source path.

    The byte and object-parse boundaries stay with the caller, since each
    scenario matches different bytes.
    """
    from types import SimpleNamespace as NS

    cfg = NS(
        root=tmp_path,
        reversed_dir=tmp_path,
        metadata_dir=tmp_path,
        module="S",
        source_ext=".c",
        target_name="S",
        target_binary=tmp_path / "x.exe",
    )
    monkeypatch.setattr(
        "rebrew.compare.near_diag.require_config", lambda target=None, json_mode=False: cfg
    )
    monkeypatch.setattr("rebrew.cli.resolve_source_arg", lambda cfg, s: s)
    src = tmp_path / "f.c"
    write_source(
        src,
        "/* ADDRESS: S 0x1000 */\n\nint f(void) { return 0; }\n",
        encoding="utf-8",
        metadata_fields={"S.0x1000": {"kind": "FUNCTION", "size": size}},
        metadata_dir=tmp_path,
    )
    monkeypatch.setattr(
        "rebrew.metadata.bindings.read_source_bindings",
        lambda *a, **k: [NS(va=0x1000, size=size, symbol="_f", module="S", cflags="")],
    )
    monkeypatch.setattr(
        "rebrew.compiler.compile.compile_to_obj", lambda *a, **k: (Path("o.obj"), "")
    )
    return src


def _invoke_fix_blocker(
    tmp_path: Path,
    monkeypatch: Any,
    *extra_args: str,
    verdict: str = "STRUCTURAL (90% of delta)",
    suggestion: str = "Different layout.",
    existing_entry: dict[str, str] | None = None,
) -> tuple[Any, list[object]]:
    """Run ``--fix-blocker`` on one stub; return the CLI result and the writes."""
    from typer.testing import CliRunner

    from rebrew.compare.near_diag import app

    src = _patch_near_diag_cli(monkeypatch, tmp_path, size=8)
    writes: list[object] = []
    monkeypatch.setattr("rebrew.metadata.functions.update_field", lambda *a, **k: writes.append(a))
    if existing_entry is not None:
        monkeypatch.setattr("rebrew.metadata.functions.get_entry", lambda *a, **k: existing_entry)
    monkeypatch.setattr(
        "rebrew.compare.near_diag.analyze",
        lambda *a, **k: {
            "verdict": verdict,
            "suggestion": suggestion,
            "mutations": [],
            "categories": {},
        },
    )
    monkeypatch.setattr(
        "rebrew.formats.binary_loader.extract_raw_bytes",
        lambda *a, **k: b"\x55\x8b\xec\x5d\xc3",
    )
    monkeypatch.setattr(
        "rebrew.matcher.parsers.parse_obj_symbol_and_relocs",
        lambda *a, **k: (b"\x90" * 8, {}, []),
    )
    result = CliRunner().invoke(app, ["--fix-blocker", *extra_args, str(src)])
    assert result.exit_code == 0, result.output
    return result, writes


class TestFixBlocker:
    """rebrew diagnose near --fix-blocker writes the verdict as BLOCKER metadata."""

    def testblocker_text_non_match(self) -> None:
        from rebrew.compare.near_analysis import blocker_text

        text = blocker_text(
            {"verdict": "REGISTER (90% of delta)", "suggestion": "Register allocation differs."}
        )
        # ``startswith("NEAR_MATCHING: REGISTER")`` also passes when the
        # percent share or suggestion body is dropped from the stored line.
        assert text == ("NEAR_MATCHING: REGISTER (90% of delta): Register allocation differs.")

    def testblocker_text_short(self) -> None:
        from rebrew.compare.near_analysis import blocker_text

        # Exact: a 500-char single-sentence suggestion has no ``.`` head
        # within budget, so only the verdict line survives. ``<= 200``
        # alone also passes if the suggestion is dropped entirely or the
        # verdict is truncated to any short string.
        assert blocker_text({"verdict": "STRUCTURAL", "suggestion": "x" * 500}) == (
            "NEAR_MATCHING: STRUCTURAL"
        )
        # A first sentence that fits is kept verbatim after the verdict.
        assert (
            blocker_text(
                {"verdict": "STRUCTURAL", "suggestion": "First sentence here. " + "x" * 500}
            )
            == "NEAR_MATCHING: STRUCTURAL: First sentence here."
        )

    def testblocker_text_includes_mutations(self) -> None:
        from rebrew.compare.near_analysis import blocker_text

        text = blocker_text(
            {
                "verdict": "REGISTER (75% of delta)",
                "suggestion": "Register allocation differs.",
                "mutations": ["mut_swap_register_keywords", "mut_add_register_keyword"],
            }
        )
        # ``"try: …" in text`` also passes when the suggestion or share is
        # dropped; pin the full stored BLOCKER line.
        assert text == (
            "NEAR_MATCHING: REGISTER (75% of delta); try: "
            "mut_swap_register_keywords, mut_add_register_keyword: "
            "Register allocation differs."
        )
        assert len(text) <= 200

    def testblocker_text_truncation_keeps_grapheme_whole(self) -> None:
        from rebrew.compare.near_analysis import blocker_text

        family = "\U0001f468\u200d\U0001f469\u200d\U0001f467"
        text = blocker_text(
            {
                "verdict": "STRUCTURAL",
                "suggestion": "",
                "mutations": ["m" * 160, family + "zzzz"],
            }
        )
        assert len(text) <= 200
        assert not text.endswith("\u200d")
        assert not text.endswith("\U0001f468")

    def testblocker_text_mutations_outrank_suggestion_tail(self) -> None:
        from rebrew.compare.near_analysis import blocker_text

        # Huge mutation list + long suggestion: keep the mutations and the
        # suggestion's first sentence (or drop the tail); never exceed 200.
        text = blocker_text(
            {
                "verdict": "STRUCTURAL (99% of delta)",
                "suggestion": "Control flow / block layout differs. " + "x" * 400,
                "mutations": [f"mut_m{i}" for i in range(16)],
            }
        )
        assert "try: mut_m0, mut_m1, mut_m2, mut_m3, mut_m4" in text
        assert len(text) <= 200

    def test_cli_writes_blocker(self, tmp_path: Path, monkeypatch) -> None:
        _, writes = _invoke_fix_blocker(
            tmp_path,
            monkeypatch,
            verdict="REGISTER (90% of delta)",
            suggestion="Register allocation differs.",
        )
        assert len(writes) == 1
        args = writes[0]
        assert args[1] == 0x1000  # va
        assert args[2] == "blocker"
        assert args[3] == ("NEAR_MATCHING: REGISTER (90% of delta): Register allocation differs.")


class TestAllBatch:
    """rebrew diagnose near --all classifies every NEAR_MATCHING function."""

    def _invoke(
        self,
        monkeypatch,
        tmp_path: Path,
        args: list[str],
        annos,
        compile_fn=None,
        capture_batch: bool = True,
    ) -> Any:
        from types import SimpleNamespace as NS

        from typer.testing import CliRunner

        from rebrew.compare.near_diag import app

        cfg = NS(
            root=tmp_path,
            reversed_dir=tmp_path,
            metadata_dir=tmp_path,
            module="S",
            source_ext=".c",
            target_name="S",
            target_binary=tmp_path / "x.exe",
        )
        monkeypatch.setattr(
            "rebrew.compare.near_diag.require_config", lambda target=None, json_mode=False: cfg
        )
        monkeypatch.setattr(
            "rebrew.source.discovery.iter_sources", lambda *a, **k: [tmp_path / "f.c"]
        )
        monkeypatch.setattr("rebrew.metadata.bindings.read_source_bindings", lambda *a, **k: annos)
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes",
            lambda *a, **k: b"\x55\x8b\xec\x5d\xc3",
        )
        monkeypatch.setattr(
            "rebrew.compiler.compile.compile_to_obj",
            compile_fn or (lambda *a, **k: (Path("o.obj"), "")),
        )
        monkeypatch.setattr(
            "rebrew.matcher.parsers.parse_obj_symbol_and_relocs",
            lambda *a, **k: (b"\x90" * 8, {}, []),
        )
        monkeypatch.setattr(
            "rebrew.compare.near_diag.analyze",
            lambda *a, **k: {
                "verdict": "REGISTER (90% of delta)",
                "suggestion": "Register allocation differs.",
                "mutations": ["mut_swap_register_keywords"],
                "categories": {"register": {"bytes": 7, "percent": 90.0}},
            },
        )
        # The batch path flushes every BLOCKER + STATUS pair in one store
        # write; record flushes, not rows.
        calls: list[list[dict[str, object]]] = []

        def fake_batch(*a, **k):
            calls.append(list(a[1]))
            return len(a[1])

        if capture_batch:
            monkeypatch.setattr("rebrew.metadata.functions.update_statuses_batch", fake_batch)
        result = CliRunner().invoke(app, args)
        return result, calls

    @pytest.mark.parametrize(
        ("args", "needle"),
        [
            (["--all", "somefile.c"], "cannot be combined with --all"),
            (["--all", "--va", "0x1000"], "--va cannot be combined with --all"),
        ],
    )
    def test_all_rejects_combined_selectors(
        self, monkeypatch, tmp_path: Path, args: list[str], needle: str
    ) -> None:
        result, _ = self._invoke(monkeypatch, tmp_path, args, annos=[], capture_batch=False)
        assert result.exit_code == 2
        assert needle in result.output

    def test_batch_writes_blockers_for_each(self, monkeypatch, tmp_path: Path) -> None:
        annos = [
            SourceBinding(
                kind="FUNCTION",
                va=0x1000,
                size=8,
                symbol="_f",
                module="S",
                status="NEAR_MATCHING",
            ),
            SourceBinding(
                kind="FUNCTION",
                va=0x2000,
                size=8,
                symbol="_g",
                module="S",
                status="NEAR_MATCHING",
            ),
        ]
        result, calls = self._invoke(
            monkeypatch, tmp_path, ["--all", "--fix-blocker", "--json"], annos
        )
        assert result.exit_code == 0, result.output
        assert len(calls) == 1  # every blocker lands in one store write
        updates = calls[0]
        assert [u["va"] for u in updates] == [0x1000, 0x2000]
        assert updates[0]["new_status"] == "NEAR_MATCHING"
        assert "blocker" in updates[0]["fields"]

        payload = cli_payload(result)
        assert payload["total"] == 2
        assert payload["classified"] == 2
        assert payload["failed"] == 0
        assert payload["results"][0]["blocker_written"] is True

    def test_batch_includes_size_mismatch(self, monkeypatch, tmp_path: Path) -> None:
        """--all must also classify SIZE_MISMATCH functions (mirror prove --all)."""

        annos = [
            SourceBinding(
                kind="FUNCTION",
                va=0x1000,
                size=8,
                symbol="_f",
                module="S",
                status="NEAR_MATCHING",
            ),
            SourceBinding(
                kind="FUNCTION",
                va=0x2000,
                size=8,
                symbol="_g",
                module="S",
                status="SIZE_MISMATCH",
            ),
        ]
        result, calls = self._invoke(
            monkeypatch, tmp_path, ["--all", "--fix-blocker", "--json"], annos
        )
        assert result.exit_code == 0, result.output
        assert len(calls) == 1
        assert [u["va"] for u in calls[0]] == [0x1000, 0x2000]
        payload = cli_payload(result)
        assert payload["total"] == 2
        assert payload["classified"] == 2
        assert payload["results"][1]["blocker_written"] is True

    def test_batch_writes_blocker_and_status_to_store(self, monkeypatch, tmp_path: Path) -> None:
        """The one batched write lands both the BLOCKER field and NEAR_MATCHING."""
        from rebrew.metadata.functions import clear_metadata_cache, load_metadata

        annos = [
            SourceBinding(
                kind="FUNCTION",
                va=0x1000,
                size=8,
                symbol="_f",
                module="S",
                status="SIZE_MISMATCH",
            )
        ]
        result, _ = self._invoke(
            monkeypatch,
            tmp_path,
            ["--all", "--fix-blocker", "--json"],
            annos,
            capture_batch=False,
        )
        assert result.exit_code == 0, result.output
        clear_metadata_cache()
        entry = load_metadata(tmp_path, deepcopy=False)[("S", 0x1000)]
        assert entry["status"] == "NEAR_MATCHING"
        # Batch analyze stub includes one mutation; the stored BLOCKER must
        # keep that try-list, not only the NEAR_MATCHING: REGISTER prefix.
        assert entry["blocker"] == (
            "NEAR_MATCHING: REGISTER (90% of delta); try: "
            "mut_swap_register_keywords: Register allocation differs."
        )

    def test_batch_no_candidates(self, monkeypatch, tmp_path: Path) -> None:
        # Only a STUB annotation — nothing NEAR_MATCHING to diagnose.
        annos = [
            SourceBinding(
                kind="FUNCTION",
                va=0x1000,
                size=8,
                symbol="_f",
                module="S",
                status="STUB",
            )
        ]
        result, calls = self._invoke(monkeypatch, tmp_path, ["--all", "--json"], annos)
        assert result.exit_code == 0, result.output
        assert calls == []

        payload = cli_payload(result)
        assert payload["total"] == 0
        assert payload["results"] == []

    def test_batch_compile_error_continues(self, monkeypatch, tmp_path: Path) -> None:
        annos = [
            SourceBinding(
                kind="FUNCTION",
                va=0x1000,
                size=8,
                symbol="_f",
                module="S",
                status="NEAR_MATCHING",
            ),
            SourceBinding(
                kind="FUNCTION",
                va=0x2000,
                size=8,
                symbol="_g",
                module="S",
                status="NEAR_MATCHING",
            ),
        ]
        # The FIRST function fails to compile; the batch still diagnoses the
        # second.
        failures = {"fail": True}

        def fake_compile(*a, **k):
            if failures["fail"]:
                failures["fail"] = False
                return None, "syntax error"
            return Path("o.obj"), ""

        result, calls = self._invoke(
            monkeypatch,
            tmp_path,
            ["--all", "--fix-blocker", "--json"],
            annos,
            compile_fn=fake_compile,
        )
        assert result.exit_code == 0, result.output
        assert len(calls) == 1  # only the second function got its blocker
        assert [u["va"] for u in calls[0]] == [0x2000]

        payload = cli_payload(result)
        assert payload["total"] == 2
        assert payload["classified"] == 1
        assert payload["failed"] == 1
        assert payload["results"][0]["error"] == "Compile error: syntax error"
        assert payload["results"][0]["va"] == "0x00001000"
        assert payload["results"][0]["symbol"] == "_f"
        assert payload["results"][0]["verdict"] is None
        # The batch fixture stubs analyze to this exact label; ``startswith``
        # also passes when the stub loses its percent share.
        assert payload["results"][1]["verdict"] == "REGISTER (90% of delta)"


class TestValidatedRelocMasking:
    """``rebrew diagnose near`` masks sites that pass the same DIR32/REL32
    address validation as test and verify. Masking extra sites previously
    produced "RELOC-level" for functions test classifies as NEAR_MATCHING."""

    MOV_EAX_1 = b"\xb8\x01\x00\x00\x00"  # mov eax, 1
    MOV_EAX_2 = b"\xb8\x02\x00\x00\x00"  # mov eax, 2
    MOV_EAX_3 = b"\xb8\x03\x00\x00\x00"  # mov eax, 3

    def _invoke_diag(
        self, monkeypatch, tmp_path: Path, compiled: bytes, target: bytes, reloc_fn=None
    ) -> dict:
        from typer.testing import CliRunner

        from rebrew.compare.near_diag import app

        src = _patch_near_diag_cli(monkeypatch, tmp_path, size=10)
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes", lambda *a, **k: target
        )
        monkeypatch.setattr(
            "rebrew.matcher.parsers.parse_obj_symbol_and_relocs",
            lambda *a, **k: (compiled, {0: "_g", 5: "_h"}, []),
        )
        monkeypatch.setattr(
            "rebrew.compare.coff_reloc.build_name_to_va", lambda cfg, **kw: {"_g": 0x5000}
        )
        monkeypatch.setattr(
            "rebrew.compare.coff_reloc.smart_reloc_compare",
            reloc_fn or (lambda *a, **k: (False, 0, 10, [0], [5])),
        )
        result = CliRunner().invoke(app, ["--json", str(src)])
        assert result.exit_code == 0, result.output
        return cli_payload(result)

    def test_invalid_reloc_classified_as_structural(self, monkeypatch, tmp_path: Path) -> None:
        # Compiled bytes 1,2 vs target 1,3: site 0 validates (masked), site 5
        # does not — the second mov must be classified (structural), not masked.
        payload = self._invoke_diag(
            monkeypatch,
            tmp_path,
            self.MOV_EAX_1 + self.MOV_EAX_2,
            self.MOV_EAX_1 + self.MOV_EAX_3,
        )
        cats = payload["categories"]
        assert cats["reloc"]["bytes"] == 5
        assert cats["structural"]["bytes"] == 5

    def test_valid_reloc_still_masked(self, monkeypatch, tmp_path: Path) -> None:
        # Both sites validate → both instructions masked → reloc dominates.
        payload = self._invoke_diag(
            monkeypatch,
            tmp_path,
            self.MOV_EAX_1 + self.MOV_EAX_2,
            self.MOV_EAX_1 + self.MOV_EAX_3,
            reloc_fn=lambda *a, **k: (False, 0, 10, [0, 5], []),
        )
        cats = payload["categories"]
        assert cats["reloc"]["bytes"] == 10
        assert cats["structural"]["bytes"] == 0

    def test_analyze_accepts_set_offsets(self) -> None:
        # The widened reloc_offsets annotation must accept a plain set.
        result = nd.analyze(MOV_EAX_1 + RET, MOV_EAX_1 + RET, {1}, 0x1000)
        assert result["categories"]["reloc"]["bytes"] == 5
        assert result["categories"]["match"]["bytes"] == 1


class TestFixBlockerDryRun:
    """rebrew diagnose near --fix-blocker --dry-run previews the write without touching
    metadata (project convention: every file-modifying CLI honors --dry-run)."""

    def test_dry_run_skips_write(self, tmp_path: Path, monkeypatch) -> None:
        _, writes = _invoke_fix_blocker(tmp_path, monkeypatch, "--dry-run")
        assert writes == []  # update_field never invoked under --dry-run

    def test_dry_run_reports_would_write_in_json(self, tmp_path: Path, monkeypatch) -> None:
        result, _ = _invoke_fix_blocker(tmp_path, monkeypatch, "--dry-run", "--json")
        data = cli_payload(result)
        assert data["blocker_written"] is True  # would write, but dry-run skipped it

    def test_dry_run_human_output_says_would_write(self, tmp_path: Path, monkeypatch) -> None:
        """`--dry-run` is documented as "Preview changes without writing", so the
        human output must not claim it wrote the field."""
        result, writes = _invoke_fix_blocker(tmp_path, monkeypatch, "--dry-run")
        assert "Dry run: would set BLOCKER" in result.output
        assert "Set BLOCKER" not in result.output
        assert writes == []


class TestFixBlockerStatus:
    """`rebrew diagnose near --fix-blocker` must also promote STATUS to NEAR_MATCHING —
    a blocker note implies the classification, and leaving the status
    missing/STUB made status reports count documented functions as stubs."""

    def _invoke_fix(self, monkeypatch, tmp_path: Path, *extra_args: str) -> None:
        from typer.testing import CliRunner

        from rebrew.compare.near_diag import app

        src = _patch_near_diag_cli(monkeypatch, tmp_path, size=10)
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes", lambda *a, **k: b"\x01\x03"
        )
        monkeypatch.setattr(
            "rebrew.matcher.parsers.parse_obj_symbol_and_relocs",
            lambda *a, **k: (b"\x01\x02", {}, []),
        )
        result = CliRunner().invoke(app, ["--fix-blocker", *extra_args, "--json", str(src)])
        assert result.exit_code == 0, result.output

    def test_fix_blocker_writes_status(self, monkeypatch, tmp_path: Path) -> None:
        self._invoke_fix(monkeypatch, tmp_path)
        meta = (tmp_path / "rebrew-functions.toml").read_text(encoding="utf-8")
        assert 'status = "NEAR_MATCHING"' in meta
        assert "blocker" in meta

    def test_fix_blocker_dry_run_skips_status(self, monkeypatch, tmp_path: Path) -> None:
        self._invoke_fix(monkeypatch, tmp_path, "--dry-run")
        meta_path = tmp_path / "rebrew-functions.toml"
        assert 'status = "STUB"' in meta_path.read_text(encoding="utf-8")


class TestFixBlockerPreservesGaCeiling:
    """rebrew diagnose near --fix-blocker must NOT overwrite a GA_CEILING marker — the
    terminal register-only classification that excludes the function from the
    GA loop (a plain verdict would silently reopen it)."""

    def test_ceiling_blocker_not_clobbered(self, tmp_path: Path, monkeypatch) -> None:
        _, writes = _invoke_fix_blocker(
            tmp_path,
            monkeypatch,
            verdict="REGISTER (90% of delta)",
            suggestion="Register allocation differs.",
            existing_entry={"blocker": "GA_CEILING: register-only byte delta (effective match)"},
        )
        assert writes == []  # GA_CEILING marker preserved


class TestDecoratedNameSelection:
    """A C name on a multi-function file diagnoses that function."""

    def test_decorated_symbol_selects_the_c_name(self, tmp_path: Path, monkeypatch: Any) -> None:
        """Asking for ``foo`` diagnoses ``foo``, not the earlier ``_foo``.

        ``lstrip("_")`` turned the symbol ``__foo`` into ``foo``. Asking
        ``_foo`` still diagnoses that function. A file named ``hook.c``
        still diagnoses ``__vectorcall hook`` rather than ``other``.
        """
        from types import SimpleNamespace

        from typer.testing import CliRunner

        from rebrew.compare.near_diag import _DiagnoseError, app

        cfg = SimpleNamespace(
            root=tmp_path,
            reversed_dir=tmp_path,
            metadata_dir=tmp_path,
            source_ext=".c",
            module="GAME",
        )
        monkeypatch.setattr(
            "rebrew.compare.near_diag.require_config", lambda target=None, json_mode=False: cfg
        )
        write_source(
            tmp_path / "_foo.c",
            "/* ADDRESS: GAME 0x3000 */\nint _foo(void) { return 0; }\n\n/* ADDRESS: GAME 0x4000 */\nint foo(void) { return 1; }\n",
            encoding="utf-8",
            metadata_fields={
                "GAME.0x3000": {"kind": "FUNCTION"},
                "GAME.0x4000": {"kind": "FUNCTION"},
            },
            metadata_dir=tmp_path,
        )
        write_source(
            tmp_path / "hook.c",
            "/* ADDRESS: GAME 0x1000 */\nint other(void) { return 1; }\n\n/* ADDRESS: GAME 0x2000 */\nint __vectorcall hook(int a, int b, int c) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={
                "GAME.0x1000": {"kind": "FUNCTION"},
                "GAME.0x2000": {"kind": "FUNCTION"},
            },
            metadata_dir=tmp_path,
        )
        seen: dict[str, int] = {}

        def _stop(*_args: Any, **_kwargs: Any) -> None:
            ann = _args[2]
            seen["va"] = ann.va
            raise _DiagnoseError("stop")

        monkeypatch.setattr("rebrew.compare.near_diag._diagnose_one", _stop)
        runner = CliRunner()
        runner.invoke(app, ["--size", "4", "--json", "foo"])
        assert seen["va"] == 0x4000
        runner.invoke(app, ["--size", "4", "--json", "_foo"])
        assert seen["va"] == 0x3000
        runner.invoke(app, ["--size", "4", "--json", "hook"])
        assert seen["va"] == 0x2000
