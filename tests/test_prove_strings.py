"""String import models for x86 equivalence proofs."""

from __future__ import annotations

from typing import Any
lazy from pathlib import Path

import pytest

from rebrew.matching.prove_simprocs import get_win32_simprocs

angr = pytest.importorskip("angr")
claripy = angr.claripy


@pytest.fixture
def state() -> Any:
    project = angr.load_shellcode(b"\xc3", arch="x86")
    return project.factory.blank_state(add_options={angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY})


def _run(state: Any, name: str, *args: Any) -> Any:
    return get_win32_simprocs()[name]().execute(state, arguments=list(args)).ret_expr


class TestStringImports:
    @pytest.mark.parametrize(
        ("name", "arg", "expected"),
        [
            ("strlen", None, 4),
            ("strrchr", ord("a"), 0x1002),
            ("_strrchr", 0, 0x1004),
            ("strrchr", ord("z"), 0),
            ("strspn", 0x2000, 3),
            ("strcspn", 0x2000, 0),
            ("strpbrk", 0x2000, 0x1000),
        ],
    )
    def test_concrete_import(  # type: ignore[misc]
        self, state: Any, name: str, arg: int | None, expected: int
    ) -> None:
        state.memory.store(0x1000, b"abac\x00")
        state.memory.store(0x2000, b"ba\x00")
        args = [claripy.BVV(value, 32) for value in ([0x1000] if arg is None else [0x1000, arg])]
        assert state.solver.eval_one(_run(state, name, *args)) == expected

    def test_win32_wide_length_pops_its_argument(self, tmp_path: Path) -> None:
        from bin_util import make_import_call_pe

        from rebrew.matching.prove import prove_equivalence

        def body(slot: int, unused: int) -> str:
            # Push L"ba" and its address, call lstrlenW, then drop the string.
            return "6a00686200610089e050ff15" + slot.to_bytes(4, "little").hex() + "83c408c3"

        binary, slot, _ = make_import_call_pe(tmp_path, body)
        proven, message = prove_equivalence(
            bytes.fromhex(body(slot, 0)),
            bytes.fromhex("b802000000c3"),
            None,
            "int length(void)",
            binary_path=binary,
        )
        assert proven, message

    def test_unmodelled_pointer_write_is_inconclusive(self, tmp_path: Path) -> None:
        """``lstrcpyA`` writes its destination, which the model cannot: no proof, not PROVEN."""
        from bin_util import make_import_call_pe

        from rebrew.matching.prove import prove_equivalence

        def body(slot: int, unused: int) -> str:
            # lstrcpyA(0, 0), drop both arguments, return 0.
            return "6a006a00ff15" + slot.to_bytes(4, "little").hex() + "83c40831c0c3"

        binary, slot, _ = make_import_call_pe(tmp_path, body, names=("lstrcpyA", "LocalAlloc"))
        code = bytes.fromhex(body(slot, 0))
        proven, message = prove_equivalence(code, code, None, "int f(void)", binary_path=binary)
        assert not proven
        assert message.startswith("INCONCLUSIVE")
        assert "lstrcpyA writes through a pointer argument" in message

    def test_wm_gettext_through_send_message_is_inconclusive(self, tmp_path: Path) -> None:
        """``SendMessageA(0, WM_GETTEXT, 16, 0)`` fills its lParam buffer, which a
        return-only model never writes: no proof, not PROVEN (D-engines10-045)."""
        from bin_util import make_import_call_pe

        from rebrew.matching.prove import prove_equivalence

        def body(slot: int, unused: int) -> str:
            # SendMessageA(0, WM_GETTEXT, 16, 0), drop the four arguments, return 0.
            return "6a006a106a0d6a00ff15" + slot.to_bytes(4, "little").hex() + "83c41031c0c3"

        binary, slot, _ = make_import_call_pe(tmp_path, body, names=("SendMessageA", "LocalAlloc"))
        code = bytes.fromhex(body(slot, 0))
        proven, message = prove_equivalence(code, code, None, "int f(void)", binary_path=binary)
        assert not proven
        assert message.startswith("INCONCLUSIVE")
        assert "SendMessageA writes through a pointer argument" in message

    def test_an_unmodelled_import_is_inconclusive_and_named(self, tmp_path: Path) -> None:
        """``Beep`` has no model: its effects are unknown, so equal bodies are not PROVEN."""
        from bin_util import make_import_call_pe

        from rebrew.matching.prove import prove_equivalence

        def body(slot: int, unused: int) -> str:
            # Beep(0, 0), drop both arguments, return 0.
            return "6a006a00ff15" + slot.to_bytes(4, "little").hex() + "83c40831c0c3"

        binary, slot, _ = make_import_call_pe(tmp_path, body, names=("Beep", "LocalAlloc"))
        code = bytes.fromhex(body(slot, 0))
        proven, message = prove_equivalence(code, code, None, "int f(void)", binary_path=binary)
        assert not proven
        assert message.startswith("INCONCLUSIVE")
        assert "Beep is an import prove has no model for" in message

    def test_an_unmodelled_import_called_through_its_thunk_is_inconclusive(
        self, tmp_path: Path
    ) -> None:
        """A compiled ``call _Beep`` (the import's jump thunk) is refused like its IAT slot."""
        from bin_util import make_import_call_pe

        from rebrew.matching.prove import prove_equivalence

        binary, _slot, _ = make_import_call_pe(
            tmp_path, lambda a, b: "31c0c3", names=("Beep", "LocalAlloc")
        )
        # Beep(0, 0) through a direct call out of the blob, drop both arguments, return 0.
        code = bytes.fromhex("6a006a00e8" + (0x1000).to_bytes(4, "little").hex() + "83c40831c0c3")
        proven, message = prove_equivalence(
            code, code, {5: "_Beep"}, "int f(void)", binary_path=binary
        )
        assert not proven
        assert message.startswith("INCONCLUSIVE")
        assert "Beep is an import prove has no model for" in message

    @pytest.mark.parametrize(
        "name",
        [
            "timeGetTime",
            "GetVersion",
            "GetFileType",
            "GetStdHandle",
            "TlsGetValue",
            "GetPrivateProfileIntA",
            "GetPrivateProfileIntW",
            "GetCurrentProcess",
        ],
    )
    def test_query_imports_return_a_value_without_writing(  # type: ignore[misc]
        self, state: Any, name: str
    ) -> None:
        """Frequent imports that only return a value are modelled, not refused."""
        assert _run(state, name).size() == 32

    @pytest.mark.parametrize(
        "name",
        [
            "SendMessageA",
            "SendMessageW",
            "SendDlgItemMessageA",
            "SendDlgItemMessageW",
            "DefWindowProcA",
            "DefWindowProcW",
            "CallWindowProcA",
            "CallWindowProcW",
            "SendMessageTimeoutA",
            "SendMessageTimeoutW",
            "SendNotifyMessageA",
            "SendNotifyMessageW",
            "UpdateWindow",
            "ShowWindow",
            "DestroyWindow",
            "EnableWindow",
            "SetWindowTextA",
            "SetWindowTextW",
            "SetDlgItemTextA",
            "SetDlgItemTextW",
            "SetDlgItemInt",
            "SetFocus",
            "SetActiveWindow",
            "MoveWindow",
            "SetWindowPos",
            "CreateWindowExA",
            "CreateWindowExW",
            "CreateDialogParamA",
            "CreateDialogParamW",
            "DialogBoxParamA",
            "DialogBoxParamW",
            "DialogBoxIndirectParamA",
            "DialogBoxIndirectParamW",
            "DefDlgProcA",
            "DefDlgProcW",
            "DispatchMessageA",
            "DispatchMessageW",
            "GetMessageA",
            "GetMessageW",
            "PeekMessageA",
            "PeekMessageW",
            "IsDialogMessageA",
            "IsDialogMessageW",
            "MessageBoxA",
            "MessageBoxW",
            "MessageBoxExA",
            "MessageBoxExW",
            "MessageBoxIndirectA",
            "MessageBoxIndirectW",
            "TrackPopupMenu",
            "TrackPopupMenuEx",
        ],
    )
    def test_message_calls_refuse_the_buffer_they_may_fill(  # type: ignore[misc]
        self, state: Any, name: str
    ) -> None:
        """A message can write through lParam (WM_GETTEXT) or run a window procedure; the
        other calls send one, call a procedure, or run a modal loop before returning."""
        with pytest.raises(angr.errors.SimProcedureError, match="writes through a pointer"):
            _run(state, name)

    @pytest.mark.parametrize(
        "name",
        [
            "CreateFileA",
            "CreateFileW",
            "_lopen",
            "_lcreat",
            "FlushFileBuffers",
            "SetEndOfFile",
            "DeleteFileA",
            "DeleteFileW",
            "RegSetValueExA",
            "RegSetValueExW",
            "RegDeleteKeyA",
            "RegDeleteValueA",
            "PostMessageA",
            "PostMessageW",
            "InvalidateRect",
            "WinHelpA",
            "WinHelpW",
            "SetLastError",
            "LoadLibraryA",
            "LoadLibraryW",
            "FreeLibrary",
            "CloseHandle",
            "RegCloseKey",
            "GetDC",
            "GetWindowDC",
            "ReleaseDC",
            "CreateCompatibleDC",
            "CreateDCW",
            "DeleteDC",
            "GlobalUnlock",
        ],
    )
    def test_calls_with_an_external_effect_refuse(  # type: ignore[misc]
        self, state: Any, name: str
    ) -> None:
        """A file, registry, message-queue, last-error, DLL, handle-close, device-context or
        global-memory-lock effect is not compared, so two calls with different effects must not
        prove equal."""
        with pytest.raises(angr.errors.SimProcedureError, match="effect outside process memory"):
            _run(state, name)

    @pytest.mark.parametrize(
        "name", ["HeapFree", "VirtualFree", "LocalFree", "GlobalFree", "free", "_free"]
    )
    def test_frees_refuse(self, state: Any, name: str) -> None:  # type: ignore[misc]
        """A dropped free proves a function that leaks or frees twice equal to one that
        frees once (D-engines17-907)."""
        with pytest.raises(angr.errors.SimProcedureError, match="releases memory"):
            _run(state, name)

    @pytest.mark.parametrize(
        "name", ["HeapAlloc", "VirtualAlloc", "malloc", "realloc", "LocalAlloc", "GlobalLock"]
    )
    def test_an_allocation_may_fail(self, tmp_path: Path, name: str) -> None:  # type: ignore[misc]
        """An allocator may return NULL, so a function that handles the failure differs from
        one that assumes success (D-engines17-910, D-engines17-911)."""
        from bin_util import make_import_call_pe

        from rebrew.matching.prove import prove_equivalence

        def body(slot: int, unused: int) -> str:
            # call [slot]; test eax, eax; jz fail; mov eax, 1; ret; fail: xor eax, eax; ret
            return "ff15" + slot.to_bytes(4, "little").hex() + "85c07406b801000000c331c0c3"

        binary, slot, _ = make_import_call_pe(tmp_path, body, names=(name, "lstrlenW"))
        proven, message = prove_equivalence(
            bytes.fromhex(body(slot, 0)),
            bytes.fromhex("b801000000c3"),
            None,
            "int f(void)",
            binary_path=binary,
        )
        assert not proven
        assert "EAX=0 vs 1" in message, message

    def test_critical_section_calls_write_the_section(self, state: Any) -> None:
        """The same calls on a section leave equal memory; another order, an extra call or
        another call differs, and Initialize overwrites what it held (D-engines17-909)."""
        state.memory.store(0x1000, claripy.BVS("held", 32))

        def section_after(*names: str) -> Any:
            local = state.copy()
            for name in names:
                _run(local, f"{name}CriticalSection", claripy.BVV(0x1000, 32))
            return local.memory.load(0x1000, 4, endness="Iend_LE")

        def can_differ(a: Any, b: Any) -> bool:
            return bool(state.solver.satisfiable(extra_constraints=[a != b]))

        assert not can_differ(section_after("Enter", "Leave"), section_after("Enter", "Leave"))
        assert can_differ(section_after("Enter", "Leave"), section_after("Enter", "Enter"))
        assert can_differ(section_after("Enter"), section_after())
        assert can_differ(section_after("Leave"), section_after("Delete"))
        assert not can_differ(section_after("Initialize"), section_after("Enter", "Initialize"))

    def test_critical_sections_compare_by_section(self, tmp_path: Path) -> None:
        """Entering the same section proves; entering another, or leaving it instead, is a
        watched-memory difference (D-engines17-909)."""
        from bin_util import make_import_call_pe

        from rebrew.matching.prove import prove_equivalence

        def call(slot: int, section: int) -> str:
            # push section; call [slot] (stdcall: it pops the section); ret
            push = "68" + section.to_bytes(4, "little").hex()
            return push + "ff15" + slot.to_bytes(4, "little").hex() + "c3"

        binary, enter, leave = make_import_call_pe(
            tmp_path,
            lambda a, b: call(a, 0x3000),
            names=("EnterCriticalSection", "LeaveCriticalSection"),
        )

        def prove(compiled: str) -> tuple[bool, str]:
            return prove_equivalence(
                bytes.fromhex(call(enter, 0x3000)),
                bytes.fromhex(compiled),
                None,
                "void f(void)",
                binary_path=binary,
                watched_vas=[0x3000],
            )

        proven, message = prove(call(enter, 0x3000))
        assert proven, message
        for compiled in (call(enter, 0x3004), call(leave, 0x3000)):
            proven, message = prove(compiled)
            assert not proven
            assert "mem[0x3000]" in message, message

    def test_wide_length_counts_utf16_units(self, state: Any) -> None:
        state.memory.store(0x1000, "a\u0100\0".encode("utf-16le"))
        assert state.solver.eval_one(_run(state, "_wcslen", claripy.BVV(0x1000, 32))) == 2

    def test_symbolic_contents_preserve_both_lengths(self, state: Any) -> None:
        char = claripy.BVS("first", 8)
        state.memory.store(0x1000, char)
        state.memory.store(0x1001, b"z\0")
        size = _run(state, "strlen", claripy.BVV(0x1000, 32))
        assert not state.solver.satisfiable(
            extra_constraints=(
                size != claripy.If(char == 0, claripy.BVV(0, 32), claripy.BVV(2, 32)),
            )
        )

    @pytest.mark.parametrize(
        "name",
        [
            "strrchr",
            "strrchr-nul",
            "strspn",
            "strcspn",
            "strpbrk",
            "strspn-empty",
            "strcspn-empty",
            "strpbrk-empty",
        ],
    )
    def test_a_byte_that_may_be_nul_ends_the_search(  # type: ignore[misc]
        self, state: Any, name: str
    ) -> None:
        """A symbolic first byte before ``"a\\0"`` ends the string when it is 0: no model may
        read the ``a`` after it then, with an empty charset too (D-engines12-003)."""
        char = claripy.BVS("first", 8)
        state.memory.store(0x1000, char)
        state.memory.store(0x1001, b"a\0")
        state.memory.store(0x2000, b"a\0")
        state.memory.store(0x3000, b"\0")
        s = claripy.BVV(0x1000, 32)

        def pick(cond: Any, yes: int, no: Any) -> Any:
            return claripy.If(cond, claripy.BVV(yes, 32), no)

        nul, is_a = char == 0, char == ord("a")
        expected = {
            "strrchr": pick(nul, 0, claripy.BVV(0x1001, 32)),
            "strrchr-nul": pick(nul, 0x1000, claripy.BVV(0x1002, 32)),
            "strspn": pick(is_a, 2, claripy.BVV(0, 32)),
            "strcspn": pick(claripy.Or(nul, is_a), 0, claripy.BVV(1, 32)),
            "strpbrk": pick(nul, 0, pick(is_a, 0x1000, claripy.BVV(0x1001, 32))),
            "strspn-empty": claripy.BVV(0, 32),
            "strcspn-empty": pick(nul, 0, claripy.BVV(2, 32)),
            "strpbrk-empty": claripy.BVV(0, 32),
        }[name]
        function, _, variant = name.partition("-")
        arg = {"strrchr": ord("a"), "nul": 0, "empty": 0x3000}.get(variant or function, 0x2000)
        result = _run(state, function, s, claripy.BVV(arg, 32))
        assert not state.solver.satisfiable(extra_constraints=(result != expected,))

    def test_missing_terminator_does_not_become_zero_filled(self, state: Any) -> None:
        state.memory.store(0x1000, b"abc")
        with pytest.raises(angr.errors.SimMemoryError):
            _run(state, "strlen", claripy.BVV(0x1000, 32))

    def test_strlen_prefetch_does_not_initialize_adjacent_bytes(self, state: Any) -> None:
        state.memory.store(0x1000, b"a\0")
        assert state.solver.eval_one(_run(state, "strlen", claripy.BVV(0x1000, 32))) == 1
        with pytest.raises(angr.errors.SimMemoryError):
            _run(state, "strlen", claripy.BVV(0x1002, 32))

    def test_scan_cap_cannot_prove_a_truncated_result(self, state: Any) -> None:
        state.libc.max_str_len = 3
        state.memory.store(0x1000, b"abc\0")
        with pytest.raises(angr.errors.SimProcedureError, match="no definite NUL"):
            _run(state, "strrchr", claripy.BVV(0x1000, 32), claripy.BVV(0, 32))

    def test_symbolic_charset_is_inconclusive(self, state: Any) -> None:
        state.memory.store(0x1000, b"abc\0")
        state.memory.store(0x2000, claripy.BVS("charset", 8))
        state.memory.store(0x2001, b"\0")
        with pytest.raises(angr.errors.SimProcedureError, match="symbolic bytes"):
            _run(state, "strcspn", claripy.BVV(0x1000, 32), claripy.BVV(0x2000, 32))
