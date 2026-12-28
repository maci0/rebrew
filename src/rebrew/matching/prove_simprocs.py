"""prove_simprocs.py — Win32 SimProcedure models for the equivalence prover.

The symbolic models for the Win32 APIs prove.py simulates (heap allocation,
string/memory copies, path calls), plus the bounded-copy helpers that keep a
symbolic length sound: a copy the model cannot cover fails closed instead of
comparing only a prefix.  Imported lazily by prove.py because angr is optional.
"""

from __future__ import annotations

import logging
import threading
lazy from collections.abc import Callable
lazy from typing import TYPE_CHECKING, Any, Never, cast, override

lazy from rebrew.utils import byte_size

_WIN32_SIMPROCS: dict[str, type] | None = None  # lazily populated
_SIMPROCS_LOCK = threading.Lock()


_MEMCPY_MAX_LEN = 1024

#: Each critical-section call's step, mixed into the section's first dword.
CRITICAL_SECTION_STEPS = {
    "InitializeCriticalSection": 1,
    "EnterCriticalSection": 2,
    "LeaveCriticalSection": 3,
    "DeleteCriticalSection": 4,
}
#: The FNV-1 32-bit prime: odd, so the mix keeps distinct call sequences distinct.
_CRITICAL_SECTION_MIX = 0x01000193

log = logging.getLogger(__name__)


if TYPE_CHECKING:
    from angr.state_plugins.heap.heap_brk import SimHeapBrk


def _copy_length_or_none(solver: Any, n: Any) -> int | None:
    """Bounded copy length for a symbolic ``memcpy``/``memset`` length.

    Returns ``None`` when the copy cannot be modelled in full — either *n* is
    symbolic and unconstrained above the copy cap, or *n* is a concrete value
    above the cap — because copying only the admissible prefix then silently
    dropping the rest would prove the compared prefix (P0: claiming PROVEN for
    bytes that differ past the cap is unsound).  Otherwise returns the length
    the SimProc may copy, at most ``_MEMCPY_MAX_LEN``: a concrete length at or
    below the cap is honoured exactly. For a symbolic length within the cap,
    the model uses the solver's maximum as a concrete length. This can write
    bytes that a shorter admissible length would leave untouched.
    """
    if not n.symbolic:
        length = (
            int(n.concrete_value) if hasattr(n, "concrete_value") else int(solver.eval(n, 1)[0])
        )
        # A negative length is not a copy size: honouring it as "copy
        # nothing" (``if length > 0`` below) would equate both sides on an
        # empty write while the real memcpy used a huge unsigned size.
        if length < 0 or length > _MEMCPY_MAX_LEN:
            # Only the prefix fits the model; the tail would be left
            # unconstrained on both sides (the unsound-prefix case).
            return None
        return length
    from angr import claripy

    try:
        hi = int(solver.max(n))
    except Exception as exc:
        # A solver blow-up must not read as the modelled "unbounded" case:
        # both fail closed, but only one of them is a proof-time bug.
        log.warning("solver cannot bound the copy length: %s", exc, exc_info=True)
        return None
    if hi < 0:
        return None
    if hi > _MEMCPY_MAX_LEN and solver.satisfiable(
        extra_constraints=(claripy.UGT(n, _MEMCPY_MAX_LEN),)
    ):
        return None
    return min(hi, _MEMCPY_MAX_LEN)


def _raise_unbounded_copy() -> Never:
    """Abort the state on a copy length the model cannot cover (fail closed).

    Raises so angr marks the state errored and excludes it from the terminal
    states: the proof then reports no/incomplete states (INCONCLUSIVE)
    instead of equating two prefixes.
    """
    raise RuntimeError(
        f"memcpy/memset length exceeds the {byte_size(_MEMCPY_MAX_LEN)} copy cap "
        "(symbolic and unbounded, or a concrete value above it); cannot prove "
        "equivalence over the whole copy (bound the length via "
        "prove_constraints or refactor to a bounded copy)"
    )


def get_win32_simprocs() -> dict[str, type]:
    """Build and cache the Win32 SimProcedure registry (requires angr).

    Hold the lock for the read too: an unlocked outer ``None`` check is a
    data race under free threading, and two missers would both run
    ``_build_win32_simprocs`` (angr class construction) before one store
    won. Same discipline as lint's ``_LazyPathSet`` and binsync's query map.
    """
    global _WIN32_SIMPROCS
    with _SIMPROCS_LOCK:
        if _WIN32_SIMPROCS is not None:
            return _WIN32_SIMPROCS
        _WIN32_SIMPROCS = _build_win32_simprocs()
        return _WIN32_SIMPROCS


def _build_win32_simprocs() -> dict[str, type]:
    import angr
    from angr import claripy

    class _SymbolicReturn(angr.SimProcedure):
        """Parameterized SimProcedure returning a fresh, constrained 32-bit BVS per call.

        Every call, in each of the two compared functions, gets its own value:
        nothing tells two calls apart by their arguments (angr hands a
        ``run(*args)`` procedure none), so equating them could prove functions
        that pass different arguments equivalent.  The constraint applies to each.
        """

        _bvs_prefix: str = "api_retval"
        _constraint_fn: Callable[[Any, Any], None] | None = None

        @override
        def run(self, *args: Any, **kwargs: Any) -> Any:
            bv = self.state.solver.BVS(self._bvs_prefix, 32)
            if self._constraint_fn is not None:
                self._constraint_fn(self.state.solver, bv)
            return bv

    def _make_symbolic_return(
        name: str,
        bvs_prefix: str,
        *,
        constraint_fn: Callable[[Any, Any], None] | None = None,
        doc: str = "",
    ) -> type:
        return type(
            name,
            (_SymbolicReturn,),
            {
                "__doc__": doc,
                "_bvs_prefix": bvs_prefix,
                "_constraint_fn": staticmethod(constraint_fn)
                if constraint_fn is not None
                else None,
            },
        )

    def _constrain_bool(solver: Any, b: Any) -> None:
        solver.add(claripy.ULE(b, 1))

    ReturnSymbolicDword = _make_symbolic_return(
        "ReturnSymbolicDword", "api_retval", doc="Generic: return a 32-bit symbolic value."
    )
    ReturnSymbolicBool = _make_symbolic_return(
        "ReturnSymbolicBool",
        "bool_ret",
        constraint_fn=_constrain_bool,
        doc="Return 0 or 1 (symbolic BOOL).",
    )

    def string_state(state: Any) -> Any:
        # strlen may prefetch past NUL. A fresh memory prevents those reads filling the caller's pages.
        local = state.project.factory.blank_state(
            add_options={angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY}
        )
        local.register_plugin("libc", state.libc.copy({}))
        local.add_constraints(*state.solver.constraints)
        return local

    def checked_string(
        state: Any, local: Any, ptr: Any, *, width: int = 1, concrete: bool = False
    ) -> Any:
        """Require initialized input and a definite NUL within every upstream scan limit."""
        try:
            addr = state.solver.eval_one(ptr)
        except angr.errors.SimValueError as exc:
            raise angr.errors.SimProcedureError(
                "string pointer has multiple feasible values"
            ) from exc
        if addr == 0:
            raise angr.errors.SimProcedureError("null CRT string pointer")
        limit = min(
            state.libc.max_str_len, state.libc.max_buffer_size, state.libc.buf_symbolic_bytes
        )
        for offset in range(0, limit - width + 1, width):
            unit = state.memory.load(addr + offset, width, fill_missing=False)
            if concrete and unit.symbolic:
                raise angr.errors.SimProcedureError("string character set contains symbolic bytes")
            local.memory.store(addr + offset, unit)
            if state.solver.is_true(unit == 0):
                return claripy.BVV(addr, state.arch.bits)
        raise angr.errors.SimProcedureError(f"string has no definite NUL within {limit:,} bytes")

    def string_result(state: Any, local: Any, name: str, args: list[Any], **kwargs: Any) -> Any:
        call = angr.SIM_PROCEDURES["libc"][name](**kwargs).execute(local, arguments=args)
        state.add_constraints(*local.solver.constraints)
        return call.ret_expr

    class SimStrlen(angr.SimProcedure):
        width = 1

        @override
        def run(self, ptr: Any, *, null_is_empty: bool = False) -> Any:
            if null_is_empty and self.state.solver.is_true(ptr == 0):
                return 0
            local = string_state(self.state)
            addr = checked_string(self.state, local, ptr, width=self.width)
            size = string_result(self.state, local, "strlen", [addr], wchar=self.width == 2)
            return size // self.width

    class SimWcslen(SimStrlen):
        width = 2

    def _resolve_string_addr(state: Any, ptr: Any) -> int:
        try:
            addr = state.solver.eval_one(ptr)
        except angr.errors.SimValueError as exc:
            raise angr.errors.SimProcedureError(
                "string pointer has multiple feasible values"
            ) from exc
        if addr == 0:
            raise angr.errors.SimProcedureError("null CRT string pointer")
        return int(addr)

    def _string_bytes(state: Any, ptr: Any) -> tuple[int, list[Any]]:
        """Load bytes of *ptr* up to its definite NUL, returning ``(addr, bytes_before_nul)``."""
        addr = _resolve_string_addr(state, ptr)
        limit = min(
            state.libc.max_str_len, state.libc.max_buffer_size, state.libc.buf_symbolic_bytes
        )
        raw: list[Any] = []
        mem_load = state.memory.load
        is_true = state.solver.is_true
        for offset in range(limit):
            unit = mem_load(addr + offset, 1, fill_missing=False)
            if not unit.symbolic:
                if int(unit.concrete_value) == 0:
                    return addr, raw
            elif is_true(unit == 0):
                return addr, raw
            raw.append(unit)
        raise angr.errors.SimProcedureError(f"string has no definite NUL within {limit:,} bytes")

    def _concrete_charset(state: Any, ptr: Any) -> list[int]:
        """Load concrete non-NUL byte values from *ptr*."""
        addr = _resolve_string_addr(state, ptr)
        limit = min(
            state.libc.max_str_len, state.libc.max_buffer_size, state.libc.buf_symbolic_bytes
        )
        chars: list[int] = []
        seen: set[int] = set()
        mem_load = state.memory.load
        for offset in range(limit):
            unit = mem_load(addr + offset, 1, fill_missing=False)
            if unit.symbolic:
                raise angr.errors.SimProcedureError("string character set contains symbolic bytes")
            val = int(unit.concrete_value)
            if val == 0:
                return chars
            if val not in seen:
                seen.add(val)
                chars.append(val)
        raise angr.errors.SimProcedureError(f"string has no definite NUL within {limit:,} bytes")

    class StringSearch(angr.SimProcedure):
        """strrchr, strspn, strcspn, strpbrk over the bytes before *ptr*'s definite NUL.

        A symbolic byte before it that may be 0 ends the string where it is 0: every
        result is folded with that condition, so it is exact, never a scan past the end.
        """

        function: str

        @override
        def run(self, ptr: Any, arg: Any) -> Any:
            bits = self.state.arch.bits
            addr, raw = _string_bytes(self.state, ptr)
            if self.function == "strrchr":
                target = arg[7:0]
                res = claripy.BVV(0, bits)
                inside = claripy.true()  # no byte before this one is 0
                for offset, unit in enumerate(raw):
                    hit = claripy.And(inside, unit == target)
                    res = claripy.If(hit, claripy.BVV(addr + offset, bits), res)
                    inside = claripy.And(inside, unit != 0)
                end = claripy.BVV(addr + len(raw), bits)
                for offset in range(len(raw) - 1, -1, -1):
                    end = claripy.If(raw[offset] == 0, claripy.BVV(addr + offset, bits), end)
                return claripy.If(target == 0, end, res)
            charset = _concrete_charset(self.state, arg)
            res = claripy.BVV(0 if self.function == "strpbrk" else len(raw), bits)
            for offset in range(len(raw) - 1, -1, -1):
                unit = raw[offset]
                in_set = claripy.Or(*(unit == ch for ch in charset)) if charset else claripy.false()
                # The charset holds no 0, so a 0 byte is never in_set and ends each scan.
                if self.function == "strspn":
                    res = claripy.If(in_set, res, claripy.BVV(offset, bits))
                elif self.function == "strcspn":
                    res = claripy.If(claripy.Or(in_set, unit == 0), claripy.BVV(offset, bits), res)
                else:
                    res = claripy.If(
                        in_set,
                        claripy.BVV(addr + offset, bits),
                        claripy.If(unit == 0, claripy.BVV(0, bits), res),
                    )
            return res

    class RefusePointerWrite(angr.SimProcedure):
        """An API that writes through a pointer argument: the model cannot write what
        it writes, so the state errors (the proof is INCONCLUSIVE) instead of comparing
        memory the call would have set."""

        @override
        def run(self, *args: Any, **kwargs: Any) -> Never:
            raise angr.errors.SimProcedureError(
                f"{type(self).__name__} writes through a pointer argument the prover does not model"
            )

    class RefuseExternalEffect(angr.SimProcedure):
        """An API whose effect lies outside process memory (a file, the registry, a message
        queue): the prover cannot compare it, so the state errors (the proof is
        INCONCLUSIVE) instead of proving two calls with different effects equal."""

        @override
        def run(self, *args: Any, **kwargs: Any) -> Never:
            raise angr.errors.SimProcedureError(
                f"{type(self).__name__} has an effect outside process memory "
                "the prover does not compare"
            )

    class RefuseMemoryRelease(angr.SimProcedure):
        """A free: the prover does not track which blocks are live, so the state errors (the
        proof is INCONCLUSIVE) instead of proving a leak or a double free equal to one free."""

        @override
        def run(self, *args: Any, **kwargs: Any) -> Never:
            raise angr.errors.SimProcedureError(
                f"{type(self).__name__} releases memory the prover does not track"
            )

    class SimCriticalSection(angr.SimProcedure):
        """A critical-section call writes the section's first dword from the value it held and
        the call's step (Initialize ignores the old value). The same calls on the same section
        leave equal memory; another section, order, or an extra or missing call differs. The
        value stands for the section's state; it is not Windows' CRITICAL_SECTION layout."""

        step: int
        initializes: bool

        @override
        def run(self, section: Any) -> None:
            held = (
                claripy.BVV(0, 32)
                if self.initializes
                else self.state.memory.load(section, 4, endness="Iend_LE")
            )
            self.state.memory.store(
                section, held * _CRITICAL_SECTION_MIX + self.step, endness="Iend_LE"
            )

    class SimAllocZeroed(angr.SimProcedure):
        """LocalAlloc/GlobalLock: return a freshly zeroed 256-byte block, or NULL when the
        call fails."""

        @override
        def run(self, *args: Any, **kwargs: Any) -> Any:
            ptr = cast("SimHeapBrk", self.state.heap).allocate(256)
            self.state.memory.store(ptr, claripy.BVV(0, 256 * 8))
            failed = self.state.solver.BVS("alloc_failed", 1)
            # allocate() returns the break as an int.
            return claripy.If(failed == 1, claripy.BVV(0, 32), claripy.BVV(ptr, 32))

    class SimMemcpy(angr.SimProcedure):
        """Model memcpy: copy src→dst symbolically, return dst."""

        @override
        def run(self, dst: Any, src: Any, n: Any) -> Any:
            # Copy the full admissible length, capped at _MEMCPY_MAX_LEN.
            # A symbolic length unbounded above the cap refuses the proof
            # (fail closed): copying one concretised length would only prove
            # the compared prefix while claiming the whole copy.
            length = _copy_length_or_none(self.state.solver, n)
            if length is None:
                _raise_unbounded_copy()
            if length > 0:
                data = self.state.memory.load(src, length)
                self.state.memory.store(dst, data)
            return dst

    class SimMemset(angr.SimProcedure):
        """Model memset: fill dst with byte value, return dst."""

        @override
        def run(self, dst: Any, val: Any, n: Any) -> Any:
            # Same fail-closed policy as SimMemcpy: an unbounded symbolic
            # length errors the state rather than no-op'ing the memset on
            # both sides (which could fake equivalence).
            length = _copy_length_or_none(self.state.solver, n)
            if length is None:
                _raise_unbounded_copy()
            if length > 0:
                byte_val = claripy.Extract(7, 0, val)
                if length == 1:
                    self.state.memory.store(dst, byte_val)
                elif (
                    not byte_val.symbolic and (concrete_byte := byte_val.concrete_value) is not None
                ):
                    self.state.memory.store(dst, bytes([int(concrete_byte)]) * length)
                else:
                    self.state.memory.store(dst, claripy.Concat(*([byte_val] * length)))
            return dst

    # Registry: map Win32/CRT names to SimProcedure classes
    procs: dict[str, type] = {}

    # --- CRT functions with semantic models ---
    for name in ("memcpy", "_memcpy"):
        procs[name] = SimMemcpy
    for name in ("memset", "_memset"):
        procs[name] = SimMemset
    for name in ("strlen", "_strlen", "lstrlenA"):
        procs[name] = SimStrlen

    for name in ("strrchr", "strspn", "strcspn", "strpbrk"):
        procs[name] = procs[f"_{name}"] = type(name, (StringSearch,), {"function": name})

    # --- Memory allocation ---
    for name in (
        "HeapAlloc",
        "HeapReAlloc",
        "GlobalAlloc",
        "LocalReAlloc",
        "GlobalReAlloc",
        "VirtualAlloc",
        "malloc",
        "_malloc",
        "calloc",
        "_calloc",
        "realloc",
        "_realloc",
    ):
        procs[name] = ReturnSymbolicDword  # a pointer, or NULL when the allocation fails
    for name in ("HeapFree", "LocalFree", "GlobalFree", "VirtualFree", "free", "_free"):
        procs[name] = type(name, (RefuseMemoryRelease,), {})

    # --- Window / GDI ---
    for name in ("IsWindow", "IsWindowVisible", "IsWindowEnabled"):
        procs[name] = ReturnSymbolicBool
    for name in ("GetDlgItem", "GetDlgCtrlID", "ChildWindowFromPoint"):
        procs[name] = ReturnSymbolicDword

    # --- String ---
    for name in (
        "lstrcmpA",
        "lstrcmpW",
        "lstrcmpiA",
        "lstrcmpiW",
        "CompareStringA",
        "CompareStringW",
    ):
        procs[name] = ReturnSymbolicDword
    for name in ("lstrlenW", "wcslen", "_wcslen"):
        procs[name] = SimWcslen

    # --- Synchronisation ---
    for name, step in CRITICAL_SECTION_STEPS.items():
        procs[name] = type(
            name,
            (SimCriticalSection,),
            {"step": step, "initializes": name == "InitializeCriticalSection"},
        )

    # --- Misc OS ---
    for name in (
        "GetLastError",
        "GetTickCount",
        "GetCurrentThreadId",
        "GetCurrentProcessId",
        "GetModuleHandleA",
        "GetModuleHandleW",
        "GetProcAddress",
        "LoadCursorA",
        "LoadCursorW",
        "LoadIconA",
        "LoadIconW",
        "GetStockObject",
        "GetSystemMetrics",
        "GetDeviceCaps",
        # Queries that return a value and write no process memory (D-engines17-905).
        "timeGetTime",
        "GetVersion",
        "GetFileType",
        "GetStdHandle",
        "TlsGetValue",
        "GetPrivateProfileIntA",
        "GetPrivateProfileIntW",
        "GetCurrentProcess",
    ):
        procs[name] = ReturnSymbolicDword

    # --- Writes through a pointer argument (unmodelled: fail closed) ---
    for name in (
        "ReadFile",
        "WriteFile",
        "SetFilePointer",
        "GetDlgItemInt",
        "GetDlgItemTextA",
        "GetDlgItemTextW",
        # A message can fill lParam (WM_GETTEXT) or run a window procedure.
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
        # To a window of the calling thread these call its procedure before returning.
        "SendNotifyMessageA",
        "SendNotifyMessageW",
        # These send messages (WM_PAINT, WM_SHOWWINDOW, WM_DESTROY, WM_ENABLE, WM_SETTEXT,
        # WM_SETFOCUS, WM_WINDOWPOSCHANGED, WM_CREATE), call a procedure, or run a modal
        # loop that dispatches the thread's messages, before they return: the window
        # procedure's writes are unmodelled.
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
        "GetCursorPos",
        "ScreenToClient",
        "GetSaveFileNameA",
        "GetSaveFileNameW",
        "RegOpenKeyExA",
        "RegOpenKeyExW",
        "RegQueryValueExA",
        "RegQueryValueExW",
        "RegCreateKeyExA",
        "RegCreateKeyExW",
        "lstrcpyA",
        "lstrcpyW",
        "lstrcatA",
        "lstrcatW",
        "wsprintfA",
        "wsprintfW",
        "sprintf",
        "_sprintf",
        "wvsprintfA",
        "wvsprintfW",
        "_snprintf",
    ):
        procs[name] = type(name, (RefusePointerWrite,), {})

    # --- Effects outside process memory (unmodelled: fail closed) ---
    for name in (
        # The file system: create, truncate, flush, delete.
        "CreateFileA",
        "CreateFileW",
        "_lopen",
        "_lcreat",
        "FlushFileBuffers",
        "SetEndOfFile",
        "DeleteFileA",
        "DeleteFileW",
        # The registry.
        "RegSetValueExA",
        "RegSetValueExW",
        "RegDeleteKeyA",
        "RegDeleteValueA",
        # A window's message queue and update region, and the help program.
        "PostMessageA",
        "PostMessageW",
        "InvalidateRect",
        "WinHelpA",
        "WinHelpW",
        # The thread's last-error value, which GetLastError's model does not read back.
        "SetLastError",
        # Loading or unloading a DLL runs its DllMain.
        "LoadLibraryA",
        "LoadLibraryW",
        "FreeLibrary",
        # Closing a kernel object's or registry key's handle.
        "CloseHandle",
        "RegCloseKey",
        # Creating, getting, releasing or deleting a device context, and unlocking a
        # global memory object: objects outside process memory.
        "GetDC",
        "GetWindowDC",
        "ReleaseDC",
        "CreateCompatibleDC",
        "CreateDCW",
        "DeleteDC",
        "GlobalUnlock",
    ):
        procs[name] = type(name, (RefuseExternalEffect,), {})

    for name in ("GlobalLock", "LocalAlloc"):
        procs[name] = SimAllocZeroed
    return procs
