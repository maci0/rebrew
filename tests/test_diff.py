"""Tests for rebrew.compare.diff: blocker classification and similarity printing."""

from io import StringIO
from types import SimpleNamespace
from typing import Any
lazy from pathlib import Path

import pytest
from rich.console import Console
from source_util import write_source

from rebrew.compare.diff import classify_blockers
from rebrew.matching.sweep import print_structural_similarity


def _row(match: str, t_asm: str, c_asm: str) -> dict[str, Any]:
    return {"match": match, "target": {"disasm": t_asm}, "candidate": {"disasm": c_asm}}


class TestClassifyBlockers:
    def test_empty_summary(self) -> None:
        assert classify_blockers({}) == []

    def test_non_list_instructions(self) -> None:
        assert classify_blockers({"instructions": "nope"}) == []

    def test_register_allocation(self) -> None:
        blockers = classify_blockers({"instructions": [_row("RR", "mov eax, ebx", "mov eax, ecx")]})
        assert blockers == ["register allocation"]

    def test_jump_condition_swap(self) -> None:
        blockers = classify_blockers({"instructions": [_row("**", "jz 0x100", "je 0x100")]})
        assert blockers == ["jump condition swap"]

    def test_loop_rotation_with_jmp(self) -> None:
        blockers = classify_blockers({"instructions": [_row("**", "jz 0x100", "jmp 0x100")]})
        assert blockers == ["loop rotation / branch layout"]

    def test_xor_vs_mov_zeroing(self) -> None:
        blockers = classify_blockers({"instructions": [_row("**", "xor eax, eax", "mov eax, 0")]})
        assert blockers == ["zero-extend pattern (xor vs mov)"]

    def test_cmp_direction_swap(self) -> None:
        blockers = classify_blockers({"instructions": [_row("**", "cmp eax, ebx", "cmp ebx, eax")]})
        assert blockers == ["comparison direction swap"]

    def test_push_vs_sub_esp(self) -> None:
        blockers = classify_blockers({"instructions": [_row("**", "push eax", "sub esp, 4")]})
        assert blockers == ["stack frame choice (push vs sub esp)"]

    def test_lea_vs_mov_folding(self) -> None:
        blockers = classify_blockers(
            {"instructions": [_row("**", "lea eax, [ecx]", "mov eax, ecx")]}
        )
        assert blockers == ["instruction folding (lea vs mov)"]

    def test_unrecognized_star_star_no_blockers(self) -> None:
        blockers = classify_blockers({"instructions": [_row("**", "int3", "nop")]})
        assert blockers == []

    def test_non_dict_row_skipped(self) -> None:
        blockers = classify_blockers({"instructions": [42, {"match": "ok"}]})
        assert blockers == []


class TestPrintStructuralSimilarity:
    def test_flag_sensitive_wording(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.matching.sweep as match_mod

        buf = StringIO()
        monkeypatch.setattr(
            match_mod,
            "console",
            Console(file=buf, force_terminal=True, width=120, no_color=True, highlight=False),
        )
        sim = SimpleNamespace(
            flag_sensitive=True,
            exact=10,
            reloc_only=2,
            register_only=3,
            structural=1,
            total_insns=16,
            mnemonic_match_ratio=0.75,
            structural_ratio=0.25,
        )
        print_structural_similarity(sim)
        out = buf.getvalue()
        assert "(other flags may help)" in out
        assert "10 exact" in out
        assert "2 relocation" in out
        assert "3 register" in out
        assert "1 structural" in out
        assert "16 instructions: " in out
        assert "75.0%" in out
        assert "25.0%" in out

    def test_flag_insensitive_wording(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.matching.sweep as match_mod

        buf = StringIO()
        monkeypatch.setattr(
            match_mod,
            "console",
            Console(file=buf, force_terminal=True, width=120, no_color=True, highlight=False),
        )
        sim = SimpleNamespace(
            flag_sensitive=False,
            exact=0,
            reloc_only=0,
            register_only=0,
            structural=1,
            total_insns=1,
            mnemonic_match_ratio=0.0,
            structural_ratio=1.0,
        )
        print_structural_similarity(sim)
        out = buf.getvalue()
        assert "(other flags are unlikely to help)" in out
        assert "1 instruction: 1 structural\n" in out
        assert "0.0%" in out

        # Flags cannot change what already matches.
        buf.truncate(0)
        sim.exact, sim.structural = 1, 0
        print_structural_similarity(sim)
        assert not buf.getvalue()


# ---------------------------------------------------------------------------
# Source-argument resolution (VA / symbol → .c path)
# ---------------------------------------------------------------------------


class TestDiffSourceResolution:
    @pytest.mark.parametrize(
        ("source_arg", "resolved"),
        [("0x1000", True), ("no_such_thing_anywhere", False)],
        ids=["va-resolves-to-source-file", "unresolvable-passthrough"],
    )
    def test_source_argument_resolution(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        source_arg: str,
        resolved: bool,
    ) -> None:
        """A VA resolves to its source file; other seed arguments pass through."""
        from typer.testing import CliRunner

        cfg = SimpleNamespace(
            root=tmp_path,
            reversed_dir=tmp_path,
            metadata_dir=tmp_path,
            module="GAME",
            source_ext=".c",
            compile_timeout=30,
        )
        src = tmp_path / "target_func.c"
        if resolved:
            write_source(
                src,
                "/* ADDRESS: GAME 0x1000 */\n\nint f(void) { return 0; }\n",
                encoding="utf-8",
                metadata_fields={"GAME.0x1000": {"kind": "FUNCTION"}},
                metadata_dir=tmp_path,
            )
        monkeypatch.setattr(
            "rebrew.compare.diff.require_config", lambda target=None, json_mode=False: cfg
        )
        captured: dict[str, object] = {}

        def fake_resolve_build_params(*args: object, **kwargs: object) -> object:
            captured["seed_c"] = args[1]
            return SimpleNamespace(
                seed_src=args[1],
                cl="cl",
                inc="inc",
                cflags="/O2",
                symbol="_f",
                msvc_env={},
                cc=None,
                cfg=cfg,
                seed_c=args[1],
                target_bytes=b"\x00" * 8,
                va_int=0x1000 if resolved else 0,
            )

        monkeypatch.setattr("rebrew.matching.sweep.resolve_build_params", fake_resolve_build_params)
        monkeypatch.setattr("rebrew.compare.diff.run_diff", lambda *a, **k: None)

        from rebrew.compare.diff import app

        result = CliRunner().invoke(app, [source_arg])
        assert result.exit_code == 0
        expected = str(src) if resolved else source_arg
        assert captured["seed_c"] == expected


def test_cs_mode_for_16bit_target() -> None:
    """Diff uses the target's x86 decoding mode. Byte 0x4A is `dec dx` in
    16-bit mode and `dec edx` in 32-bit mode."""
    import capstone

    from rebrew.formats.binary_loader import capstone_mode_for_arch

    assert capstone_mode_for_arch("x86_16") == capstone.CS_MODE_16
    assert capstone_mode_for_arch("x86_32") == capstone.CS_MODE_32
    # x86_64 decodes in 64-bit mode (REX prefixes, 8-byte operands), the
    # same table binary_loader.capstone_config_for uses.
    assert capstone_mode_for_arch("x86_64") == capstone.CS_MODE_64


def test_unresolved_call_row_carries_the_candidate_relocation_symbol() -> None:
    """An XX call row must name the symbol it failed to resolve.

    Without it the source call behind an ``XX e8 00 00 00 00`` row is invisible
    to a JSON consumer; ten guild-rebrew rows were blocked on that.
    """
    from rebrew.compare.diff import _annotate_candidate_relocations

    summary: dict[str, Any] = {
        "instructions": [
            {"match": "==", "candidate": {"bytes": "55"}},
            {"match": "XX", "candidate": {"bytes": "e800000000"}},
        ]
    }
    bindings: list[dict[str, Any]] = [
        {"offset": 2, "symbol": "_gm_FindNextFilteredEntity", "status": "UNRESOLVED"}
    ]
    _annotate_candidate_relocations(summary, bindings)
    instructions: list[dict[str, Any]] = summary["instructions"]
    second: dict[str, Any] = instructions[1]["candidate"]
    assert second["relocations"] == [
        {"offset": 2, "symbol": "_gm_FindNextFilteredEntity", "status": "UNRESOLVED"}
    ]
    assert "relocations" not in instructions[0]["candidate"]


class TestAddressesOfTheFunction:
    """Both sides are decoded at the function's VA; only the text of a branch depends on it."""

    VA = 0x401290
    #: ja out (backward), call out, mov from a global, jmp to its own start, ret.
    TARGET = bytes.fromhex("77cc" + "e8d9ffffff" + "a100404000" + "ebf2" + "c3")

    def _both(self, candidate: bytes, **options: Any) -> tuple[dict[str, Any], dict[str, Any]]:
        from rebrew.matcher.scoring import diff_functions

        at_zero = diff_functions(self.TARGET, candidate, as_dict=True, **options)
        placed = diff_functions(self.TARGET, candidate, as_dict=True, va=self.VA, **options)
        assert at_zero is not None
        assert placed is not None
        return at_zero, placed

    @pytest.mark.parametrize(
        ("candidate", "options"),
        [
            (TARGET, {}),
            # The object before linking: the fields of the call and of the global are relocations.
            (bytes.fromhex("77cce800000000a100000000ebf2c3"), {"reloc_offsets": [3, 8]}),
            (
                bytes.fromhex("77cce800000000a100000000ebf2c3"),
                {"reloc_offsets": [3, 8], "invalid_relocs": [3]},
            ),
            # Another register, one instruction more, one less, another branch.
            (bytes.fromhex("77cce8d9ffffff8b0d00404000ebf1c3"), {"register_aware": True}),
            (bytes.fromhex("9077cce8d9ffffffa100404000ebf2c3"), {}),
            (bytes.fromhex("77cce8d9ffffff"), {}),
            (bytes.fromhex("72cce8d9ffffffa100404000ebf2c3"), {}),
        ],
    )
    def test_only_the_text_changes(self, candidate: bytes, options: dict[str, Any]) -> None:
        at_zero, placed = self._both(candidate, **options)
        for rows in (at_zero["instructions"], placed["instructions"]):
            for row in rows:
                target, other = row["target"], row["candidate"]
                if target and other and target["bytes"] == other["bytes"]:
                    assert target["disasm"] == other["disasm"]
        for row in (*at_zero["instructions"], *placed["instructions"]):
            for side in ("target", "candidate"):
                (row[side] or {}).pop("disasm", None)
        assert placed == at_zero

    def test_a_branch_names_its_address(self) -> None:
        candidate = bytes.fromhex("77cce800000000a100000000ebf2c3")
        at_zero, placed = self._both(candidate, reloc_offsets=[3, 8])
        assert at_zero["instructions"][0]["target"]["disasm"] == "ja 0xffffffce"
        assert [row["match"] for row in placed["instructions"]] == ["==", "~~", "~~", "==", "=="]
        assert [row["target"]["disasm"] for row in placed["instructions"]] == [
            "ja 0x40125e",
            "call 0x401270",
            "mov eax, dword ptr [0x404000]",
            "jmp 0x401290",
            "ret",
        ]
        assert [row["candidate"]["disasm"] for row in placed["instructions"]] == [
            "ja 0x40125e",
            "call 0x401297",
            "mov eax, dword ptr [0]",
            "jmp 0x401290",
            "ret",
        ]

    def test_a_backward_branch_of_a_64_bit_function_names_its_address(self) -> None:
        import capstone

        from rebrew.matcher.scoring import diff_functions

        # cmp esi, 5; ja 0x4010a0 at 0x4013d0. Decoded at 0 it read 0xfffffffffffffcd0.
        target = bytes.fromhex("83fe05" + "0f87c7fcffff")
        placed = diff_functions(
            target,
            b"\xc3",
            as_dict=True,
            cs_mode=capstone.CS_MODE_64,
            pointer_size=8,
            va=0x4013D0,
        )
        assert placed is not None
        branch = placed["instructions"][1]
        assert branch["target"]["disasm"] == "ja 0x4010a0"
        assert branch["candidate"] is None

    def test_a_relocation_before_linking_gets_no_name(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The empty field of a call points behind the call, where the next function may start."""
        import rebrew.compare.diff as diff

        _at_zero, placed = self._both(bytes.fromhex("77cce800000000a100000000ebf2c3"))
        rows = placed["instructions"]
        diff._annotate_candidate_relocations(placed, [{"offset": 3, "symbol": "_cast_spell"}])
        names = {0x401270: "cast_spell", 0x401297: "next_function", self.VA: "tick"}
        monkeypatch.setattr(diff, "_global_name_map", lambda _cfg: names)
        diff._resolve_global_names(rows, None)
        assert rows[1]["target"]["disasm"] == "call cast_spell"
        assert rows[1]["candidate"]["disasm"] == "call 0x401297"
        assert rows[3]["target"]["disasm"] == rows[3]["candidate"]["disasm"] == "jmp tick"
