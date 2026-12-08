"""Tests for rebrew.binary.asm: NASM conversion and disassembly helpers (no nasm/r2 needed)."""

from types import SimpleNamespace
from typing import Any
lazy from pathlib import Path

import pytest

from rebrew.binary.asm import capstone_to_nasm, disassemble_to_nasm, verify_roundtrip


class TestCapstoneToNasm:
    def test_with_operands(self) -> None:
        assert capstone_to_nasm("mov", "dword ptr [eax]") == "mov dword [eax]"

    def test_no_operands(self) -> None:
        assert capstone_to_nasm("ret", "") == "ret"

    def test_ptr_only_stripped(self) -> None:
        assert capstone_to_nasm("call", "ptr 0x1000") == "call 0x1000"


class TestDisassembleToNasm:
    def test_ret_function(self) -> None:
        src, stats = disassemble_to_nasm(b"\xc3", 0x1000, label="func_ret")
        assert "ret" in src
        assert stats["total_instructions"] == 1
        assert stats["pct_nasm"] == 100.0

    def test_pct_nasm_floored_not_rounded(self) -> None:
        # 1999/2000 must read 99.9, not round-to-nearest 100.0, while a
        # fallback remains. Exercised through the shared floor helper the
        # stats dict now uses, plus the ret-only 100.0 boundary above.
        from rebrew.utils import floor_pct

        assert floor_pct(1999, 2000, 1) == 99.9
        assert floor_pct(2000, 2000, 1) == 100.0
        assert floor_pct(0, 0, 1) == 0.0

    def test_label_sanitized(self) -> None:
        src, _stats = disassemble_to_nasm(b"\xc3", 0x1000, label="my-func!name")
        # Special chars replaced; "func_" prefix only added for non-alpha starts.
        assert "my_func_name:" in src

    def test_label_leading_digit_prefixed(self) -> None:
        src, _stats = disassemble_to_nasm(b"\xc3", 0x1000, label="1bad")
        assert "func_1bad" in src

    def test_decorated_label_is_the_c_name(self) -> None:
        """A decorated symbol is a NASM label of the C name.

        ``lstrip("_")`` then turned ``@`` into ``_``, so ``hook@@12``
        was ``hook__12`` and ``@keeps@4`` was ``keeps_4``. ``__foo``
        was ``foo``. A cdecl ``_bar`` is still ``bar``.
        """
        src, _stats = disassemble_to_nasm(b"\xc3", 0x1000, label="hook@@12")
        assert "hook:" in src
        assert "hook__12:" not in src
        src, _stats = disassemble_to_nasm(b"\xc3", 0x1000, label="@keeps@4")
        assert "keeps:" in src
        assert "keeps_4:" not in src
        src, _stats = disassemble_to_nasm(b"\xc3", 0x1000, label="_sleepish@4")
        assert "sleepish:" in src
        src, _stats = disassemble_to_nasm(b"\xc3", 0x1000, label="__foo")
        assert "_foo:" in src
        src, _stats = disassemble_to_nasm(b"\xc3", 0x1000, label="_bar")
        assert "bar:" in src

    def test_no_label(self) -> None:
        src, _stats = disassemble_to_nasm(b"\xc3", 0x1000)
        assert "ret" in src

    def test_instruction_stats(self) -> None:
        # mov eax, 1; ret
        code = b"\xb8\x01\x00\x00\x00\xc3"
        _src, stats = disassemble_to_nasm(code, 0x1000)
        assert stats["total_instructions"] == 2
        assert stats["total_bytes"] == 6


class TestVerifyRoundtrip:
    def test_verified_roundtrip(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.binary.asm as asm_mod

        monkeypatch.setattr(asm_mod, "_nasm_on_path", lambda: True)
        monkeypatch.setattr(asm_mod, "_run_nasm", lambda _src, tmpdir=None: b"\x55\x89\xe5")
        ok, msg = verify_roundtrip("push ebp\nmov ebp, esp\n", b"\x55\x89\xe5")
        assert ok
        assert msg == "PASS: 3 bytes identical"

    def test_mismatch_reported(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.binary.asm as asm_mod

        monkeypatch.setattr(asm_mod, "_nasm_on_path", lambda: True)
        monkeypatch.setattr(asm_mod, "_run_nasm", lambda _src, tmpdir=None: b"\x55\x90\x90")
        ok, msg = verify_roundtrip("push ebp\n", b"\x55\x89\xe5")
        assert not ok
        assert msg == "FAIL: 2 byte diffs at offsets [1, 2]"

    def test_size_mismatch_reported(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.binary.asm as asm_mod

        monkeypatch.setattr(asm_mod, "_nasm_on_path", lambda: True)
        monkeypatch.setattr(asm_mod, "_run_nasm", lambda _src, tmpdir=None: b"\x55")
        ok, msg = verify_roundtrip("push ebp\n", b"\x55\x89\xe5")
        assert not ok
        assert msg == "FAIL: size mismatch (nasm=1, original=3)"

    def test_nasm_unavailable(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.binary.asm as asm_mod

        monkeypatch.setattr(asm_mod, "_nasm_on_path", lambda: True)
        monkeypatch.setattr(asm_mod, "_run_nasm", lambda _src, tmpdir=None: None)
        ok, msg = verify_roundtrip("push ebp\n", b"\x55")
        assert not ok
        assert msg == "NASM assembly failed"

    def test_nasm_not_on_path(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.binary.asm as asm_mod

        def _explode(_src: object, tmpdir: object = None) -> None:
            raise AssertionError("_run_nasm must not run when nasm is absent from PATH")

        monkeypatch.setattr(asm_mod, "_nasm_on_path", lambda: False)
        monkeypatch.setattr(asm_mod, "_run_nasm", _explode)
        ok, msg = verify_roundtrip("push ebp\n", b"\x55")
        assert not ok
        assert msg.startswith("nasm not on PATH")


class TestListSizeFor:
    def test_returns_list_size(self, tmp_path: Path) -> None:
        import json as _json

        from rebrew.binary.asm import _list_size_for

        cfg = SimpleNamespace(reversed_dir=tmp_path)
        (tmp_path / "function_structure.json").write_text(
            _json.dumps([{"va": 0x10001000, "size": 42, "name": "fcn.10001000"}]),
            encoding="utf-8",
        )
        assert _list_size_for(cfg, 0x10001000) == 42
        assert _list_size_for(cfg, 0x2000) is None

    def test_missing_list_returns_none(self, tmp_path: Path) -> None:
        from rebrew.binary.asm import _list_size_for

        cfg = SimpleNamespace()
        assert _list_size_for(cfg, 0x1000) is None


class TestCallingConvention:
    """``rebrew binary asm show`` infers the per-function calling convention from the
    epilogue + this-pointer usage — the answer every manual decompilation
    pass re-derives from the disassembly."""

    @staticmethod
    def _i(mnemonic: str, op: str = "") -> Any:
        from types import SimpleNamespace as NS

        return NS(mnemonic=mnemonic, op_str=op)

    def test_plain_ret_is_cdecl(self) -> None:
        from rebrew.binary.asm import calling_convention

        insns = [self._i("mov", "eax, [esp+4]"), self._i("ret")]
        assert calling_convention(insns) == "cdecl"

    def test_ret_n_without_ecx_is_stdcall(self) -> None:
        from rebrew.binary.asm import calling_convention

        insns = [
            self._i("mov", "eax, [esp+4]"),
            self._i("mov", "ecx, [esp+8]"),
            self._i("ret", "8"),
        ]
        assert calling_convention(insns) == "stdcall"

    def test_ecx_pointer_deref_is_thiscall(self) -> None:
        from rebrew.binary.asm import calling_convention

        insns = [
            self._i("mov", "esi, ecx"),
            self._i("mov", "eax, [ecx+0xd4]"),
            self._i("test", "eax, eax"),
            self._i("ret", "4"),
        ]
        assert calling_convention(insns) == "thiscall"

    def test_ecx_save_is_thiscall_no_stack_args(self) -> None:
        from rebrew.binary.asm import calling_convention

        insns = [
            self._i("push", "esi"),
            self._i("mov", "esi, ecx"),
            self._i("mov", "eax, [esi+0x6c]"),
            self._i("ret"),
        ]
        assert calling_convention(insns) == "thiscall (no stack args)"

    def test_mov_ecx_from_mem_first_is_not_thiscall(self) -> None:
        """mov ecx,[esp+4] passes an ARGUMENT in ecx — not the this pointer."""
        from rebrew.binary.asm import calling_convention

        insns = [
            self._i("mov", "ecx, [esp+4]"),
            self._i("mov", "eax, ecx"),
            self._i("idiv", "esi"),
            self._i("ret", "4"),
        ]
        assert calling_convention(insns) == "stdcall"

    @pytest.mark.parametrize(
        ("definition", "operands"),
        [
            ("lea", "ecx, [edx - 4]"),
            ("mov", "ecx, [esp + 8]"),
            ("xor", "ecx, ecx"),
            ("pop", "ecx"),
            ("mov", "cl, 4"),
            ("xchg", "eax, ecx"),
        ],
    )
    def test_locally_defined_ecx_is_not_thiscall(self, definition: str, operands: str) -> None:
        """A local pointer or partial register write cannot prove incoming this."""
        from rebrew.binary.asm import calling_convention

        insns = [
            self._i("push", "esi"),
            self._i(definition, operands),
            self._i("mov", "eax, [ecx]"),
            self._i("mov", "esi, ecx"),
            self._i("ret"),
        ]
        assert calling_convention(insns) == "cdecl"

    def test_call_clobbers_unsaved_incoming_ecx(self) -> None:
        from rebrew.binary.asm import calling_convention

        insns = [self._i("call", "0x2000"), self._i("mov", "eax, [ecx]"), self._i("ret")]
        assert calling_convention(insns) == "cdecl"

    def test_read_only_ecx_use_preserves_this_pointer(self) -> None:
        from rebrew.binary.asm import calling_convention

        insns = [
            self._i("test", "ecx, ecx"),
            self._i("cmp", "ecx, 0"),
            self._i("push", "ecx"),
            self._i("mov", "eax, [ecx]"),
            self._i("ret", "4"),
        ]
        assert calling_convention(insns) == "thiscall"

    def test_saved_this_pointer_survives_later_clobber(self) -> None:
        from rebrew.binary.asm import calling_convention

        insns = [
            self._i("mov", "esi, ecx"),
            self._i("mov", "ecx, [esp + 4]"),
            self._i("call", "0x2000"),
            self._i("ret", "4"),
        ]
        assert calling_convention(insns) == "thiscall"

    def test_dereference_before_ecx_reassignment_is_thiscall(self) -> None:
        from rebrew.binary.asm import calling_convention

        insns = [self._i("mov", "ecx, [ecx + 4]"), self._i("ret", "4")]
        assert calling_convention(insns) == "thiscall"

    def test_ctor_thunk(self) -> None:
        from rebrew.binary.asm import calling_convention

        insns = [self._i("mov", "ecx, 0x103d9f8"), self._i("jmp", "0x1014469")]
        assert calling_convention(insns) == "thiscall (ctor thunk)"

    def test_eh_guard_thunk(self) -> None:
        from rebrew.binary.asm import calling_convention

        insns = [self._i("mov", "ecx, [ebp-0x10]"), self._i("jmp", "0x102f79c")]
        assert calling_convention(insns) == "thiscall (EH-guard thunk)"

    def test_real_body_ending_in_tail_jmp_is_tail_call(self) -> None:
        """A function with a real body (>2 insns) ending in an unconditional
        jmp is a forwarding tail call, not a pure thunk — the jmp IS the
        body only for 1-2 instruction thunks."""
        from rebrew.binary.asm import calling_convention

        insns = [
            self._i("call", "dword ptr [0x1001d0c]"),
            self._i("mov", "ecx, dword ptr [0x103dfd8]"),
            self._i("test", "ecx, ecx"),
            self._i("je", "0x10194d7"),
            self._i("mov", "eax, dword ptr [ecx]"),
            self._i("push", "1"),
            self._i("call", "dword ptr [eax + 4]"),
            self._i("and", "dword ptr [0x103dfd8], 0"),
            self._i("jmp", "0x1009c76"),
        ]
        assert calling_convention(insns) == "tail call"

    def test_two_insn_jmp_sequence_still_thunk(self) -> None:
        """`push X; jmp Y` (2 insns) is still a pure thunk."""
        from rebrew.binary.asm import calling_convention

        insns = [self._i("push", "0x10"), self._i("jmp", "0x1014469")]
        assert calling_convention(insns) == "tail-call thunk"

    def test_internal_jmp_before_ret_is_not_thunk(self) -> None:
        """An internal branch (jmp L2) is not a tail call — the LAST ret ends."""
        from rebrew.binary.asm import calling_convention

        insns = [
            self._i("cmp", "[esp+4], 0"),
            self._i("je", "L1"),
            self._i("mov", "eax, [0x103c794]"),
            self._i("jmp", "L2"),
            self._i("mov", "eax, [ecx+0x24]"),
            self._i("push", "eax"),
            self._i("call", "0x101495b"),
            self._i("ret", "4"),
        ]
        assert calling_convention(insns) == "thiscall"

    def test_extraction_past_ret_uses_last_ret(self) -> None:
        """The disassembly can run past the function into the next one."""
        from rebrew.binary.asm import calling_convention

        insns = [
            self._i("push", "esi"),
            self._i("mov", "esi, ecx"),
            self._i("ret"),
            self._i("push", "ebp"),
            self._i("mov", "ebp, esp"),
            self._i("sub", "esp, 0x428"),
        ]
        assert calling_convention(insns) == "thiscall (no stack args)"

    def test_hex_ret_operand(self) -> None:
        from rebrew.binary.asm import calling_convention

        insns = [
            self._i("mov", "eax, [esp+4]"),
            self._i("ret", "0x10"),
        ]
        assert calling_convention(insns) == "stdcall"

    def test_empty_unknown(self) -> None:
        from rebrew.binary.asm import calling_convention

        assert calling_convention([]) == "unknown"

    def test_next_va_trims_neighbor_ret(self) -> None:
        """A bleed window ending in the neighbor's `ret 8` must not report
        the neighbor's stdcall — the function's own plain ret is cdecl."""
        from rebrew.binary.asm import calling_convention

        insns = [
            self._i("mov", "eax, [esp+4]"),
            self._i("ret"),
            self._i("mov", "eax, [esp+4]"),
            self._i("ret", "8"),
        ]
        for insn, va in zip(insns, (0x1000, 0x1003, 0x1004, 0x1008), strict=True):
            insn.address = va
        assert calling_convention(insns) == "stdcall"  # untrimmed: last ret wins
        assert calling_convention(insns, next_va=0x1004) == "cdecl"

    def test_end_va_trims_neighbor_ret(self) -> None:
        from rebrew.binary.asm import calling_convention

        insns = [
            self._i("mov", "eax, [esp+4]"),
            self._i("ret"),
            self._i("mov", "eax, [esp+4]"),
            self._i("ret", "8"),
        ]
        for insn, va in zip(insns, (0x1000, 0x1003, 0x1004, 0x1008), strict=True):
            insn.address = va
        assert calling_convention(insns, end_va=0x1004) == "cdecl"


class TestDetectFunctionPattern:
    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        return SimpleNamespace(arch="x86_32", target_binary=tmp_path / "x.exe")

    def test_import_thunk(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.binary.asm import detect_function_pattern

        (tmp_path / "x.exe").write_bytes(b"MZ")
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes",
            lambda p, va, n: bytes.fromhex("ff 25 c8 30 41 00"),
        )
        p = detect_function_pattern(self._cfg(tmp_path), 0x1000)
        # Exact string: substring "import thunk" also passes for a mislabelled
        # switch/forwarder string that merely mentions the words.
        assert p == "import thunk (jmp [IAT]) — linker glue, not a decomp target"

    def test_eh_ctor(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.binary.asm import detect_function_pattern

        (tmp_path / "x.exe").write_bytes(b"MZ")
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes",
            lambda p, va, n: bytes.fromhex("b8 1e 3d 03 01 e8 ce 74 02 00"),
        )
        p = detect_function_pattern(self._cfg(tmp_path), 0x1000)
        assert p == "EH-ctor prolog (__eh_ctor) — not C-reproducible"

    def test_iat_forwarder(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.binary.asm import detect_function_pattern

        (tmp_path / "x.exe").write_bytes(b"MZ")
        code = bytes.fromhex("8b 44 24 10 50 8b 44 24 10 50 8b 44 24 10 50 ff 15 5c 12 00 01 c3")
        monkeypatch.setattr("rebrew.formats.binary_loader.extract_raw_bytes", lambda p, va, n: code)
        p = detect_function_pattern(self._cfg(tmp_path), 0x1000)
        # 3 pushes: exact arg count, not substring "forwarder" (any count passes).
        assert p == "IAT forwarder (3-arg) — stdcall callee; the forwarder is cdecl"

    def test_iat_forwarder_eight_args_beyond_twelve(self, tmp_path: Path, monkeypatch) -> None:
        # Eight mov+push pairs need 16 lookback slots; the 12-slot window
        # dropped the outermost arguments and reported 6-arg.
        from rebrew.binary.asm import detect_function_pattern

        (tmp_path / "x.exe").write_bytes(b"MZ")
        code = bytes.fromhex("8b 44 24 10 50 " * 8 + "ff 15 5c 12 00 01 c3")
        monkeypatch.setattr("rebrew.formats.binary_loader.extract_raw_bytes", lambda p, va, n: code)
        p = detect_function_pattern(self._cfg(tmp_path), 0x1000)
        assert p == "IAT forwarder (8-arg) — stdcall callee; the forwarder is cdecl"

    def test_plain_code_none(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.binary.asm import detect_function_pattern

        (tmp_path / "x.exe").write_bytes(b"MZ")
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes",
            lambda p, va, n: bytes.fromhex("55 8b ec 83 ec 08 b8 01 00 00 00 c9 c3"),
        )
        assert detect_function_pattern(self._cfg(tmp_path), 0x1000) is None


class TestListingRendererProbes:
    def test_concurrent_callers_probe_once(self) -> None:
        """Expired probes serialize: one ``nasm -v`` for all concurrent callers."""
        import threading
        import time

        from rebrew.binary import asm

        probes = 0
        original = asm.run_process_group

        def counting(*args: Any, **kwargs: Any) -> Any:
            nonlocal probes
            probes += 1
            time.sleep(0.02)
            return original(*args, **kwargs)

        asm.run_process_group = counting  # type: ignore[assignment]
        asm._listing_renderer_cached.cache_clear()
        asm._nasm_present.cache_clear()
        asm._listing_renderer_at = 0.0
        asm._nasm_present_at = 0.0
        try:
            barrier = threading.Barrier(8)
            values: set[str] = set()
            errors: list[BaseException] = []

            def worker() -> None:
                try:
                    barrier.wait(timeout=30)
                    values.add(asm.listing_renderer())
                except BaseException as exc:  # surfaced below, not swallowed in threads
                    errors.append(exc)

            threads = [threading.Thread(target=worker) for _ in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=30)
            assert not any(thread.is_alive() for thread in threads), "probe worker wedged"
            assert errors == []
            assert len(values) == 1
            assert probes == 1
        finally:
            # Restore the probe caches, not just the wrapper: leaving the
            # counting wrapper's result (or the zero timestamps) behind
            # would leak a stale renderer and a forced-negative probe into
            # every later test in the worker.
            asm.run_process_group = original  # type: ignore[assignment]
            asm._listing_renderer_cached.cache_clear()
            asm._nasm_present.cache_clear()
            asm._listing_renderer_at = None
            asm._nasm_present_at = None
