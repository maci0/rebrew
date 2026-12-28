"""Stack-frame analysis and the stack comparison command."""

import re
from types import SimpleNamespace
lazy from pathlib import Path

import pytest
from cli_json import cli_payload
from source_util import write_source
from typer.testing import CliRunner

from rebrew.cli import EXIT_ERROR, EXIT_MISMATCH
from rebrew.compare.stack_analysis import (
    _parse_bp_slot_fast,
    analyze_frame,
    compare_frames,
    frame_base,
)
from rebrew.compare.stack_cmp import app

# Hand-crafted 32-bit x86 encodings.
# push ebp; mov ebp,esp; sub esp,0x28; mov [ebp-4],eax; mov eax,[ebp-4]; leave; ret
EBP_FRAME_0X28 = bytes.fromhex("55 8b ec 83 ec 28 89 45 fc 8b 45 fc c9 c3")
# push esi; sub esp,0x20; mov [esp],eax; pop eax; add esp,0x20; pop esi; ret  (esp-based /Oy)
ESP_FRAME_0X20 = bytes.fromhex("56 83 ec 20 89 04 24 58 83 c4 20 5e c3")
# push ebp; mov ebp,esp; sub esp,0x28; mov [ebp-8],eax; leave; ret 4  (stdcall)
EBP_STDCALL_RET4 = bytes.fromhex("55 8b ec 83 ec 28 89 45 f8 c9 c2 04 00")
RET = b"\xc3"
NOFRAME = b"\x90\x90\xc3"  # nop; nop; ret — no stack activity


class TestParseBpSlotFast:
    def test_leading_zero_decimal_displacement_parses(self) -> None:
        # Bare int(tail, 0) raised on "08"; Capstone-style decimal must keep
        # the slot instead of forcing a detail-path fallback that can miss it.
        assert _parse_bp_slot_fast("dword ptr [ebp - 08]") == (True, -8)

    def test_underscore_displacement_is_refused(self) -> None:
        # int("1_0", 0) invented slot -10; underscores are not Capstone output.
        assert _parse_bp_slot_fast("dword ptr [ebp - 1_0]") == (False, None)


class TestAnalyzeFrame:
    @pytest.mark.parametrize(
        ("mode", "prefix", "expected"),
        [(2, b"", 16), (4, b"", 32), (2, b"\x66", 32), (4, b"\x66", 16)],
    )
    def test_push_all_pop_all_use_decoded_operand_width(
        self, mode: int, prefix: bytes, expected: int
    ) -> None:
        code = prefix + b"\x60" + prefix + b"\x61\x50\xc3"
        assert analyze_frame(code, 0x1000, mode)["frame_size"] == expected

    @pytest.mark.parametrize(
        ("mode", "code", "expected"),
        [
            (2, "6650c3", 4),
            (4, "6650c3", 2),
            (8, "6650c3", 2),
            (2, "666a01c3", 4),
            (4, "666a01c3", 2),
            (8, "666a01c3", 2),
            (2, "665883ec08c3", 4),
            (4, "665883ec08c3", 6),
            (8, "66584883ec08c3", 6),
            (2, "66c8100000c3", 20),
            (4, "66c8100000c3", 18),
            (8, "66c8100000c3", 18),
            (2, "0fa0c3", 2),
            (4, "0fa0c3", 4),
            (8, "0fa0c3", 8),
            (2, "6750c3", 2),
            (4, "6750c3", 4),
            (8, "6750c3", 8),
            (8, "664850c3", 8),
        ],
    )
    def test_stack_delta_follows_operand_size_not_address_size(
        self, mode: int, code: str, expected: int
    ) -> None:
        assert analyze_frame(bytes.fromhex(code), 0x1000, mode)["frame_size"] == expected

    @pytest.mark.parametrize(
        ("mode", "prefix", "word"),
        [(2, "", 2), (4, "", 4), (8, "", 8), (2, "66", 4), (4, "66", 2), (8, "66", 2)],
    )
    @pytest.mark.parametrize(
        ("encoded_level", "saved_frames"), [(0, 1), (1, 2), (2, 3), (32, 1), (33, 2), (255, 32)]
    )
    def test_enter_counts_nested_frame_pointers(
        self, mode: int, prefix: str, word: int, encoded_level: int, saved_frames: int
    ) -> None:
        code = bytes.fromhex(prefix + "c81000") + bytes([encoded_level, 0xC3])
        frame = analyze_frame(code, 0x1000, mode)
        assert frame["frame_size"] == 16 + word * saved_frames
        assert frame["frame_pointer"] is True

    def test_ebp_frame_size_and_slots(self) -> None:
        f = analyze_frame(EBP_FRAME_0X28, 0x1000, 4)
        assert f["frame_size"] == 0x2C  # push ebp (4) + sub esp 0x28 (40)
        assert f["frame_pointer"] is True
        assert f["ret_popping"] == 0
        assert f["slots"] == [-4]

    def test_esp_based_frame(self) -> None:
        f = analyze_frame(ESP_FRAME_0X20, 0x1000, 4)
        assert f["frame_size"] == 0x24  # push esi (4) + sub esp 0x20 (32)
        assert f["frame_pointer"] is False
        assert f["slots"] == []

    def test_stdcall_ret_popping(self) -> None:
        f = analyze_frame(EBP_STDCALL_RET4, 0x1000, 4)
        assert f["ret_popping"] == 4
        assert f["frame_pointer"] is True

    def test_no_frame(self) -> None:
        f = analyze_frame(NOFRAME, 0x1000, 4)
        assert f["frame_size"] == 0
        assert f["frame_pointer"] is False
        assert f["ret_popping"] == 0

    def test_push_pop_net_zero(self) -> None:
        # push eax; push ecx; pop ecx; pop eax; ret: net frame 0.
        code = bytes.fromhex("50 51 59 58 c3")
        f = analyze_frame(code, 0x1000, 4)
        assert f["frame_size"] == 8  # peak depth, not net
        assert f["frame_pointer"] is False

    def test_enter_instruction(self) -> None:
        # enter 0x10, 0 ; leave ; ret
        code = bytes.fromhex("c8 10 00 00 c9 c3")
        f = analyze_frame(code, 0x1000, 4)
        assert f["frame_size"] == 0x14  # saved bp (4) + 0x10
        assert f["frame_pointer"] is True

    def test_16bit_word_size(self) -> None:
        # push bp; mov bp,sp; sub sp,0x10; mov [bp-4],ax; leave; ret
        code = bytes.fromhex("55 89 e5 83 ec 10 89 46 fc c9 c3")
        f = analyze_frame(code, 0x1000, 2)
        assert f["frame_size"] == 0x12  # push bp (2) + sub sp 0x10 (16)
        assert f["frame_pointer"] is True
        assert f["slots"] == [-4]

    def test_64bit_word_size_and_rbp_slots(self) -> None:
        # push rbp; mov rbp,rsp; sub rsp,0x20; mov eax,[rbp-4]; pop rbp; ret
        code = bytes.fromhex("55 48 89 e5 48 83 ec 20 8b 45 fc 5d c3")
        f = analyze_frame(code, 0x1000, 8)  # CS_MODE_64
        assert f["frame_pointer"] is True
        assert f["slots"] == [-4]
        assert f["frame_size"] == 0x28  # push rbp (8) + sub rsp 0x20

    def test_garbage_does_not_raise(self) -> None:
        f = analyze_frame(b"\xff\xff\xff\xff\xff", 0x1000, 4)
        assert f == {
            "frame_size": 0,
            "frame_pointer": False,
            "ret_popping": 0,
            "slots": [],
        }

    def test_worker_threads_match_sequential(self) -> None:
        # near-diag calls analyze_frame from GA/match worker threads; a
        # process-wide capstone handle would be shared (and raced) there.
        from concurrent.futures import ThreadPoolExecutor

        # Expected values are spelled out, not re-derived through analyze_frame:
        # a stubbed analyze_frame must not satisfy this test.
        table = [
            (
                EBP_FRAME_0X28,
                {"frame_size": 0x2C, "frame_pointer": True, "ret_popping": 0, "slots": [-4]},
            ),
            (
                ESP_FRAME_0X20,
                {"frame_size": 0x24, "frame_pointer": False, "ret_popping": 0, "slots": []},
            ),
            (
                EBP_STDCALL_RET4,
                {"frame_size": 0x2C, "frame_pointer": True, "ret_popping": 4, "slots": [-8]},
            ),
            (NOFRAME, {"frame_size": 0, "frame_pointer": False, "ret_popping": 0, "slots": []}),
        ]
        inputs = [code for code, _ in table] * 50
        expected = [frame for _, frame in table] * 50
        with ThreadPoolExecutor(max_workers=8) as pool:
            got = list(pool.map(lambda code: analyze_frame(code, 0x1000, 4), inputs))
        assert got == expected


class TestCompareFrames:
    def test_match(self) -> None:
        a = analyze_frame(EBP_FRAME_0X28, 0x1000, 4)
        b = analyze_frame(EBP_FRAME_0X28, 0x1000, 4)  # identical frame usage
        r = compare_frames(a, b)
        assert r["frame_match"] is True
        assert r["diffs"] == []

    def test_frame_size_diff(self) -> None:
        r = compare_frames(
            analyze_frame(EBP_FRAME_0X28, 0x1000, 4),
            analyze_frame(ESP_FRAME_0X20, 0x1000, 4),
        )
        assert r["frame_match"] is False
        assert any("frame size" in d for d in r["diffs"])
        assert any("frame pointer" in d for d in r["diffs"])
        assert r["hints"]  # flag-focused hints accompany the diffs

    def test_only_an_msvc_profile_reads_msvc_flags(self) -> None:
        frames = analyze_frame(EBP_FRAME_0X28, 0x1000, 4), analyze_frame(ESP_FRAME_0X20, 0x1000, 4)
        msvc = compare_frames(*frames)
        gcc = compare_frames(*frames, posix_style=True)
        assert "esp-based (/Oy)" in " ".join(msvc["diffs"])
        assert "/Oy on one side only" in " ".join(msvc["hints"])
        assert "vs compiled esp-based" in " ".join(gcc["diffs"])
        assert not re.search(r"/(Oy|O1|Gs)", " ".join(gcc["diffs"] + gcc["hints"]))
        assert len(gcc["hints"]) == len(msvc["hints"])

    @pytest.mark.parametrize(
        ("word", "with_frame", "without"),
        [
            (2, "bp frame", "sp-based (/Oy)"),
            (4, "ebp frame", "esp-based (/Oy)"),
            (8, "rbp frame", "rsp-based"),
        ],
    )
    def test_the_registers_have_the_width_of_the_code(
        self, word: int, with_frame: str, without: str
    ) -> None:
        frames = analyze_frame(EBP_FRAME_0X28, 0x1000, 4), analyze_frame(ESP_FRAME_0X20, 0x1000, 4)
        assert [frame_base(frame, word=word) for frame in frames] == [with_frame, without]
        assert f"target {with_frame} vs compiled {without}" in " ".join(
            compare_frames(*frames, word=word)["diffs"]
        )

    def test_slot_diff_with_fp(self) -> None:
        a = analyze_frame(EBP_FRAME_0X28, 0x1000, 4)  # [ebp-4]
        b = analyze_frame(EBP_STDCALL_RET4, 0x1000, 4)  # [ebp-8], ret 4
        r = compare_frames(a, b)
        assert r["frame_match"] is False
        assert any("stack slots" in d for d in r["diffs"])
        assert any("ret-popping" in d for d in r["diffs"])

    def test_slot_diff_without_fp_skipped(self) -> None:
        # esp-based sides have no comparable displacement set, so no slot diff.
        a = analyze_frame(ESP_FRAME_0X20, 0x1000, 4)
        b = analyze_frame(NOFRAME, 0x1000, 4)
        r = compare_frames(a, b)
        assert not any("stack slots" in d for d in r["diffs"])


class TestRunStackCmp:
    @pytest.mark.parametrize("arch", ["arm32", "mips32", "ppc32"])
    @pytest.mark.parametrize("json_mode", [False, True])
    def test_non_x86_is_refused_before_resolving_or_compiling(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, arch: str, json_mode: bool
    ) -> None:
        cfg = SimpleNamespace(arch=arch)
        source = tmp_path / "f.c"
        params = SimpleNamespace(
            cfg=cfg,
            seed_c=source,
            seed_src="void f(void) {}",
            cl="cl",
            inc="",
            cflags="",
            symbol="f",
            msvc_env=None,
            cc=None,
            target_bytes=bytes.fromhex("10d04de2"),
            va_int=0x1000,
        )
        calls = []

        def resolve(*args: object, **kwargs: object) -> SimpleNamespace:
            calls.append("resolve")
            return params

        def compile_(*args: object, **kwargs: object) -> SimpleNamespace:
            calls.append("compile")
            return SimpleNamespace(ok=True, obj_bytes=bytes.fromhex("20d04de2"), error_msg="")

        monkeypatch.setattr("rebrew.compare.stack_cmp.require_config", lambda **kwargs: cfg)
        monkeypatch.setattr("rebrew.matching.sweep.resolve_arg_params", resolve)
        monkeypatch.setattr("rebrew.matcher.compiler.build_candidate_obj_only", compile_)
        args = (["--json"] if json_mode else []) + [str(source)]
        result = CliRunner().invoke(app, args)
        assert result.exit_code == EXIT_ERROR, result.output
        assert arch in result.stderr and "x86" in result.stderr
        assert calls == []

    def _patch(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, obj_bytes: bytes) -> Path:
        import rebrew.matching.sweep

        cfg = SimpleNamespace(arch="x86_32", compile_timeout=None)
        src = tmp_path / "f.c"
        write_source(
            src,
            "/* ADDRESS: SERVER 0x1000 */\nint f(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
        )
        monkeypatch.setattr("rebrew.compare.stack_cmp.require_config", lambda **kw: cfg)
        params = SimpleNamespace(
            cfg=cfg,
            seed_c=src,
            seed_src="f",
            cl="cl",
            inc="",
            cflags="/O2",
            symbol="_f",
            target_bytes=EBP_FRAME_0X28,
            va_int=0x1000,
            target_size=len(EBP_FRAME_0X28),
            msvc_env=None,
            cc=None,
        )
        # run_stack_cmp imports these inside the function; patch the modules
        # they are imported from.
        monkeypatch.setattr(rebrew.matching.sweep, "resolve_build_params", lambda *a, **k: params)

        res_cls = type("_Res", (), {"ok": True, "obj_bytes": obj_bytes, "error_msg": ""})
        monkeypatch.setattr(
            "rebrew.matcher.compiler.build_candidate_obj_only", lambda *a, **k: res_cls()
        )
        return src

    def test_frames_match_exit_zero(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        src = self._patch(monkeypatch, tmp_path, EBP_FRAME_0X28)
        result = CliRunner().invoke(app, [str(src)])
        assert result.exit_code == 0
        assert "frames match" in result.stderr.lower()
        assert "  target:   44 B (0x2c), ebp frame, ret 0" in result.stderr

    def test_frames_differ_exit_mismatch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        src = self._patch(monkeypatch, tmp_path, ESP_FRAME_0X20)
        result = CliRunner().invoke(app, [str(src)])
        assert result.exit_code == EXIT_MISMATCH
        assert "stack frame 0x00001000" in result.stderr.lower()

    def test_json_output(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:

        src = self._patch(monkeypatch, tmp_path, EBP_FRAME_0X28)
        result = CliRunner().invoke(app, ["--json", str(src)])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["frame_match"] is True
        assert data["target"]["frame_size"] == 0x2C
        assert data["va"] == "0x00001000"

    def test_build_failure_exits_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.matcher.compiler

        src = self._patch(monkeypatch, tmp_path, b"")

        bad_cls = type("_Bad", (), {"ok": False, "obj_bytes": None, "error_msg": "cl.exe failed"})
        monkeypatch.setattr(
            rebrew.matcher.compiler, "build_candidate_obj_only", lambda *a, **k: bad_cls()
        )
        result = CliRunner().invoke(app, [str(src)])
        assert result.exit_code == EXIT_ERROR
        # Exit code alone also passes when the CLI blames the wrong step
        # (e.g. frame analysis on empty bytes): pin the compiler failure.
        assert "cl.exe failed" in result.stderr


class TestLeaDestination:
    def test_lea_to_other_register_does_not_adjust(self) -> None:
        """`lea eax, [esp - 0x10]` computes an address; only `lea esp, ...`
        moves the stack pointer (the old guard was `"sp" in op_str`)."""
        code = bytes.fromhex("83 ec 20 8d 44 24 f0 c3")  # sub esp,0x20; lea eax,[esp-0x10]; ret
        assert analyze_frame(code, 0x1000, 4)["frame_size"] == 0x20

    def test_lea_to_esp_still_adjusts(self) -> None:
        code = bytes.fromhex("8d 64 24 f0 c3")  # lea esp,[esp-0x10]; ret
        assert analyze_frame(code, 0x1000, 4)["frame_size"] == 0x10
