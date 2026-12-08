"""test_prove_soundness.py — Soundness regression tests for rebrew.matching.prove.

The optional prove extra is used to check these soundness cases:

1. Timeout fail-closed: ``prove_equivalence`` must never report PROVEN when
   either side's symbolic execution timed out with incomplete path cover.
   Tested by patching ``_run_simulation`` with crafted (states, timed_out)
   pairs and letting the real ``prove_equivalence`` comparison path run.
2. Bounded symbolic copy length: ``_copy_length_or_none`` must return None
   (refuse) for a symbolic length unbounded above the copy cap, and the
   exact/bounded length otherwise.  Tested with real claripy (declared in
   the ``prove`` extra, bundled with angr).
3. Offset-map mismatch: ``prove_equivalence`` must return INCONCLUSIVE when
   original call-site counts and compiled reloc-call counts differ, instead
   of patching the original blob at compiled offsets.
4. Per-call-site stub returns: ``_fingerprint_args`` must distinguish
   distinct symbolic argument formulas and equate identical ones across
   projects (real claripy ASTs).
"""

from __future__ import annotations

import importlib.util
import sys
import types
from typing import Any, override

import pytest

import rebrew.matching.prove as prove_mod
import rebrew.matching.prove_simprocs as simprocs_mod

has_claripy = importlib.util.find_spec("angr") is not None


def _install_fake_angr(monkeypatch: pytest.MonkeyPatch) -> types.ModuleType:
    """Install a fake ``angr`` module so ``prove_equivalence`` body runs.

    Only the names touched before ``_run_simulation`` matter: ``Project``
    (project construction), ``options`` (state-setup flags), and
    ``SimProcedure`` (the ``SharedReturnStub`` class definition).  Calling
    ``AngrUnavailable`` anywhere means the test setup is incomplete.
    """

    class AngrUnavailable(Exception):
        pass

    def _unavailable(*args: Any, **kwargs: Any) -> Any:
        raise AngrUnavailable("fake angr: unexpected call")

    class _FakeRegs:
        esp = 0x7FFF0000

        @override
        def __setattr__(self, name: str, value: Any) -> None:
            pass

    class _FakeMemory:
        def store(self, *args: Any, **kwargs: Any) -> None:
            pass

    class _FakeState:
        def __init__(self) -> None:
            self.regs = _FakeRegs()
            self.memory = _FakeMemory()
            self.solver = types.SimpleNamespace(add=lambda *a, **k: None)
            self.globals: dict[Any, Any] = {}

    from angr import claripy

    fake = types.ModuleType("angr")
    fake.claripy = claripy  # ty: ignore[missing-attribute]

    class _FakeProject:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.arch = object()
            self.factory = types.SimpleNamespace(
                blank_state=lambda *a, **k: _FakeState(),
                call_state=lambda *a, **k: _FakeState(),
                simgr=_unavailable,
            )

        def hook(self, *args: Any, **kwargs: Any) -> None:
            pass

    real_simulation = prove_mod._run_simulation

    class _FakeSimProcedure:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

    fake.Project = _FakeProject  # ty: ignore[missing-attribute]
    fake.SimProcedure = _FakeSimProcedure  # ty: ignore[missing-attribute]
    sim_stubs = {"ReturnUnconstrained": _FakeSimProcedure, "PathTerminator": _FakeSimProcedure}
    fake.SIM_PROCEDURES = {"stubs": sim_stubs}  # ty: ignore[missing-attribute]
    fake.exploration_techniques = types.SimpleNamespace(  # ty: ignore[missing-attribute]
        LoopSeer=lambda *a, **k: object()
    )
    fake.calling_conventions = types.SimpleNamespace(  # ty: ignore[missing-attribute]
        SimCCCdecl=lambda arch: object(),
        SimCCStdcall=lambda arch: object(),
        SimCCMicrosoftThiscall=lambda arch: object(),
        SimCCMicrosoftFastcall=lambda arch: object(),
    )
    fake.sim_type = types.SimpleNamespace(  # ty: ignore[missing-attribute]
        SimTypeFunction=lambda args, ret: object(),
        SimTypeInt=lambda signed=True: object(),
    )
    fake.options = types.SimpleNamespace(  # ty: ignore[missing-attribute]
        ZERO_FILL_UNCONSTRAINED_MEMORY=1, ZERO_FILL_UNCONSTRAINED_REGISTERS=2
    )
    fake.factory = _unavailable  # ty: ignore[missing-attribute]
    monkeypatch.setitem(sys.modules, "angr", fake)
    monkeypatch.setattr(prove_mod, "_run_simulation", real_simulation)
    monkeypatch.setattr(simprocs_mod, "_WIN32_SIMPROCS", None)
    monkeypatch.setattr(prove_mod, "get_win32_simprocs", dict)
    return fake


def _fake_run_simulation(
    monkeypatch: pytest.MonkeyPatch,
    first: tuple[list[Any], str | None],
    second: tuple[list[Any], str | None],
) -> None:
    """Patch ``_run_simulation`` to return crafted (states, timed_out) pairs."""
    calls = {"n": 0}

    def _fake(proj: object, state: object, **kw: object) -> tuple[list[Any], str | None]:
        calls["n"] += 1
        return first if calls["n"] == 1 else second

    monkeypatch.setattr(prove_mod, "_run_simulation", _fake)


# ---------------------------------------------------------------------------
# 1. Timeout fail-closed
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not has_claripy, reason="claripy not installed")
class TestTimeoutFailClosed:
    """A timed-out side must yield INCONCLUSIVE (never PROVEN), even when the
    partial terminal states happen to compare equal."""

    def _equal_states(self) -> tuple[Any, Any]:
        from angr import claripy

        def _state(val: int) -> Any:
            st = types.SimpleNamespace()
            st.regs = types.SimpleNamespace()
            st.regs.eax = claripy.BVV(val, 32)
            st.regs.edx = claripy.BVV(0, 32)
            st.solver = types.SimpleNamespace()
            st.solver.constraints = []
            return st

        return _state(7), _state(7)

    def _prove_no_relocs(self, monkeypatch: pytest.MonkeyPatch) -> tuple[bool, str]:
        _install_fake_angr(monkeypatch)
        return prove_mod.prove_equivalence(b"\xc3", b"\xc3", None, "int __cdecl foo(void)")

    def test_timeout_orig_side_is_inconclusive(self, monkeypatch: pytest.MonkeyPatch) -> None:
        o, c = self._equal_states()
        _fake_run_simulation(monkeypatch, ([o], "timed out"), ([c], None))
        proven, msg = self._prove_no_relocs(monkeypatch)
        assert proven is False
        assert "INCONCLUSIVE" in msg
        assert "timed out" in msg

    def test_timeout_comp_side_is_inconclusive(self, monkeypatch: pytest.MonkeyPatch) -> None:
        o, c = self._equal_states()
        _fake_run_simulation(monkeypatch, ([o], None), ([c], "timed out"))
        proven, msg = self._prove_no_relocs(monkeypatch)
        assert proven is False
        assert "INCONCLUSIVE" in msg

    def test_no_timeout_still_proves_equal_states(self, monkeypatch: pytest.MonkeyPatch) -> None:
        o, c = self._equal_states()
        _fake_run_simulation(monkeypatch, ([o], None), ([c], None))
        proven, msg = self._prove_no_relocs(monkeypatch)
        assert proven is True, msg

    def test_clock_reaches_both_simulations(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A replayed proof bounds both sides by the injected virtual clock.

        ``_run_simulation`` already accepted ``clock=``; without forwarding
        it from ``prove_equivalence`` every proof read the wall clock, so
        the same bytes could prove on a fast machine and time out on a
        slow one — not replayable from any seed.
        """
        o, c = self._equal_states()
        _fake_run_simulation(monkeypatch, ([o], None), ([c], None))
        seen: list[Any] = []
        real_fake = prove_mod._run_simulation

        def _capture(proj: object, state: object, **kw: object) -> tuple[list[Any], str | None]:
            seen.append(kw.get("clock"))
            fn: Any = real_fake
            return fn(proj, state, **kw)

        _install_fake_angr(monkeypatch)
        monkeypatch.setattr(prove_mod, "_run_simulation", _capture)
        clock = lambda: 0.0  # noqa: E731
        proven, msg = prove_mod.prove_equivalence(
            b"\xc3", b"\xc3", None, "int __cdecl foo(void)", clock=clock
        )
        assert proven is True, msg
        assert seen == [clock, clock]


# ---------------------------------------------------------------------------
# 2. Bounded symbolic copy length
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not has_claripy, reason="claripy not installed")
class TestCopyLengthBound:
    """``_copy_length_or_none`` refuses unbounded symbolic lengths (None)
    and honours concrete / solver-bounded lengths up to the cap."""

    def test_concrete_length_honoured(self) -> None:
        from angr import claripy

        solver = claripy.Solver()
        assert simprocs_mod._copy_length_or_none(solver, claripy.BVV(17, 32)) == 17

    def test_concrete_length_above_cap_refused(self) -> None:
        """A concrete copy longer than the cap cannot be modelled in full:
        copying the prefix and leaving the tail unconstrained on both sides
        would prove only the compared prefix (P0), so it is refused like an
        unbounded symbolic length."""
        from angr import claripy

        solver = claripy.Solver()
        assert simprocs_mod._copy_length_or_none(solver, claripy.BVV(5000, 32)) is None
        # At the cap exactly, the whole copy fits the model.
        assert (
            simprocs_mod._copy_length_or_none(solver, claripy.BVV(simprocs_mod._MEMCPY_MAX_LEN, 32))
            == simprocs_mod._MEMCPY_MAX_LEN
        )

    def test_unbounded_symbolic_length_refused(self) -> None:
        from angr import claripy

        solver = claripy.Solver()
        n = claripy.BVS("n", 32)
        assert simprocs_mod._copy_length_or_none(solver, n) is None

    def test_bounded_symbolic_length_honoured_at_max(self) -> None:
        from angr import claripy

        solver = claripy.Solver()
        n = claripy.BVS("n", 32)
        solver.add(claripy.ULE(n, 64))
        assert simprocs_mod._copy_length_or_none(solver, n) == 64

    def test_zero_length_copies_nothing(self) -> None:
        from angr import claripy

        solver = claripy.Solver()
        assert simprocs_mod._copy_length_or_none(solver, claripy.BVV(0, 32)) == 0

    def test_unbounded_copy_raises(self) -> None:
        with pytest.raises(RuntimeError, match="exceeds the .* copy cap"):
            simprocs_mod._raise_unbounded_copy()


# ---------------------------------------------------------------------------
# 3. Offset-map mismatch is INCONCLUSIVE
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not has_claripy, reason="claripy not installed")
class TestOffsetMismatchInconclusive:
    """Call-site count mismatch must refuse the proof instead of patching
    the original blob at compiled offsets."""

    def test_mismatch_returns_inconclusive(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Call-site counting is pure capstone logic: the assertion pins the
        # real counting decision, and the prove call pins the refusal that
        # follows it (no original-blob patching at compiled offsets).
        orig = bytes.fromhex("E8 FB FF FF 00 C3")
        comp = bytes.fromhex("90 C3")
        assert prove_mod._find_call_sites(orig) == [0]
        assert prove_mod._find_call_sites(comp) == []
        _install_fake_angr(monkeypatch)
        proven, msg = prove_mod.prove_equivalence(orig, comp, {1: "_ext"}, "int __cdecl foo(void)")
        assert proven is False
        assert "INCONCLUSIVE" in msg
        assert "call-site" in msg

    def test_mismatch_never_proves(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _install_fake_angr(monkeypatch)
        # Two external calls in the original, one reloc'd call compiled.
        orig = bytes.fromhex("E8 FB FF FF FF E8 F6 FF FF FF C3")
        comp = bytes.fromhex("E8 00 00 00 00 C3")
        proven, msg = prove_mod.prove_equivalence(orig, comp, {1: "_ext"}, "int __cdecl foo(void)")
        assert proven is False
        assert "INCONCLUSIVE" in msg


# ---------------------------------------------------------------------------
# 4. Per-call-site stub return fingerprinting
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not has_claripy, reason="claripy not installed")
class TestStubArgFingerprint:
    """``_fingerprint_args`` equates identical formulas across projects but
    distinguishes distinct call sites / argument formulas."""

    def test_same_formula_same_fingerprint(self) -> None:
        from angr import claripy

        s1, s2 = claripy.Solver(), claripy.Solver()
        a = claripy.BVS("arg", 32)
        b = claripy.BVS("arg", 32)
        assert prove_mod._fingerprint_args(s1, (a,)) == prove_mod._fingerprint_args(s2, (b,))

    def test_distinct_formulas_differ(self) -> None:
        from angr import claripy

        solver = claripy.Solver()
        a = claripy.BVS("x", 32)
        b = claripy.BVS("y", 32)
        assert prove_mod._fingerprint_args(solver, (a,)) != prove_mod._fingerprint_args(
            solver, (b,)
        )

    def test_concrete_args_hash_by_value(self) -> None:
        from angr import claripy

        solver = claripy.Solver()
        v1 = prove_mod._fingerprint_args(solver, (claripy.BVV(5, 32),))
        v2 = prove_mod._fingerprint_args(solver, (claripy.BVV(5, 32),))
        v3 = prove_mod._fingerprint_args(solver, (claripy.BVV(6, 32),))
        assert v1 == v2
        assert v1 != v3

    def test_empty_args_stable(self) -> None:
        from angr import claripy

        solver = claripy.Solver()
        fp1 = prove_mod._fingerprint_args(solver, ())
        fp2 = prove_mod._fingerprint_args(solver, ())
        assert fp1 == fp2
        assert isinstance(fp1, str)


# ---------------------------------------------------------------------------
# 5. Import returns are not shared between the two functions
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not has_claripy, reason="angr not installed")
class TestImportReturnsAreNotShared:
    """Two calls to one import with different arguments may return different values."""

    def test_a_wrapper_passing_another_argument_is_not_proven(self, tmp_path: Any) -> None:
        from bin_util import make_import_call_pe

        def body(argument_offset: int) -> Any:
            # mov eax, [esp+N]; push eax; call [unknown cdecl import]; add esp,4; ret
            return lambda slot_a, _slot_b: (
                f"8b4424{argument_offset:02x}50ff15{slot_a.to_bytes(4, 'little').hex()}83c404c3"
            )

        binary, slot, _ = make_import_call_pe(tmp_path, body(4))
        binary.write_bytes(binary.read_bytes().replace(b"lstrlenW", b"OtherApi"))
        original = bytes.fromhex(body(4)(slot, 0))
        compiled = bytes.fromhex(body(8)(slot, 0))
        proven, message = prove_mod.prove_equivalence(
            original, compiled, None, "int __cdecl f(int a, int b)", binary_path=binary, timeout=60
        )
        assert not proven, message
        assert "import" in message and "not shared" in message


@pytest.mark.skipif(not has_claripy, reason="requires the prove extra")
class TestReturnCoverage:
    @staticmethod
    def _score(k: int) -> bytes:
        # Count down n; return k for n > 3, otherwise zero.
        return (
            bytes.fromhex("8b 4c 24 04 31 c0 85 c9 74 0f 49 75 fd 83 7c 24 04 03 76 05 b8")
            + k.to_bytes(4, "little")
            + b"\xc3"
        )

    def test_loop_bound_cannot_hide_a_different_return(self) -> None:
        args = (self._score(1), self._score(2), None, "int score(unsigned n)")
        proven, reason = prove_mod.prove_equivalence(*args, loop_bound=1)
        assert not proven and "loop bound" in reason
        proven, reason = prove_mod.prove_equivalence(*args, loop_bound=8)
        assert not proven and "EAX=1 vs 2" in reason

    def test_deadend_outside_return_is_inconclusive(self) -> None:
        # HLT ends execution without returning to the caller.
        proven, reason = prove_mod.prove_equivalence(b"\xf4", b"\xf4", None, "int f(void)")
        assert not proven and "INCONCLUSIVE" in reason

    def test_void_path_with_no_observable_value(self) -> None:
        from types import SimpleNamespace

        from angr import claripy

        def missing(va: int, size: int) -> None:
            from angr.errors import SimMemoryMissingError

            raise SimMemoryMissingError(va, size)  # type: ignore[no-untyped-call]

        state = SimpleNamespace(solver=claripy.Solver(), memory=SimpleNamespace(load=missing))
        proven, reason = prove_mod._compare_state_pairs(
            [state], [state], False, [1], check_eax=False
        )
        assert not proven and "no observable" in reason

    def test_failed_watch_read_cannot_prove_matching_registers(self) -> None:
        o, c = TestTimeoutFailClosed()._equal_states()

        def unreadable(*args: Any) -> None:
            raise RuntimeError("memory backend failed")

        o.memory = c.memory = types.SimpleNamespace(load=unreadable)
        proven, reason = prove_mod._compare_state_pairs([o], [c], False, [0x2000])
        assert not proven and "INCONCLUSIVE" in reason and "0x2000" in reason


# ---------------------------------------------------------------------------
# 6. A reloc call shares its return only between calls with equal arguments
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not has_claripy, reason="angr not installed")
class TestRelocCallReturnsFollowTheArguments:
    """Order-paired reloc calls share a return only when their arguments can be read and match."""

    @staticmethod
    def _wrapper(argument_offset: int) -> bytes:
        # mov eax, [esp+N]; push eax; call <external>; add esp, 4; ret
        return bytes.fromhex(f"8b4424{argument_offset:02x}50e80001000083c404c3")

    @pytest.mark.parametrize("symbol", ["_g", "_g@4"])
    def test_a_wrapper_passing_another_argument_is_not_proven(self, symbol: str) -> None:
        proven, message = prove_mod.prove_equivalence(
            self._wrapper(4),
            self._wrapper(8),
            {6: symbol},
            "int __cdecl f(int a, int b)",
            timeout=60,
        )
        assert not proven, message
        # Only a call without readable arguments gets an unshared return.
        assert ("not shared" in message) == (symbol == "_g"), message

    def test_a_stdcall_wrapper_passing_the_same_argument_is_proven(self) -> None:
        proven, message = prove_mod.prove_equivalence(
            self._wrapper(4),
            self._wrapper(4),
            {6: "_g@4"},
            "int __cdecl f(int a, int b)",
            timeout=60,
        )
        assert proven, message

    @staticmethod
    def _buffer_wrapper(value: int) -> bytes:
        # sub esp, 4; mov dword [esp], value; push esp; call <external>;
        # add esp, 8; ret
        return (
            bytes.fromhex("83ec04c70424")
            + value.to_bytes(4, "little")
            + bytes.fromhex("54e80001000083c408c3")
        )

    def test_the_same_buffer_address_with_other_contents_is_not_proven(self) -> None:
        """Equal pointer arguments do not make equal calls (D-engines14-805).

        Both functions pass the address of their local to ``_g@4``, which
        may read it; the locals hold 1 and 2, so the calls may return
        different values.
        """
        proven, message = prove_mod.prove_equivalence(
            self._buffer_wrapper(1),
            self._buffer_wrapper(2),
            {12: "_g@4"},
            "int __cdecl f(void)",
            timeout=60,
        )
        assert not proven and "EAX differs" in message, message

    @pytest.mark.parametrize("unbounded", ["address", "width"])
    def test_an_unbounded_store_leaves_no_memory_key(self, unbounded: str) -> None:
        """A store with more targets than ``_MAX_WRITE_TARGETS``, or a
        symbolic width, leaves the readable memory unknown: the fingerprint
        is None, and the stdcall stub then returns a fresh value per side."""
        angr = pytest.importorskip("angr")
        from angr import claripy

        p = angr.load_shellcode(b"\xc3", arch="x86")
        state = p.factory.call_state(0, ret_addr=prove_mod._RETURN_SENTINEL)
        state.inspect.b(
            angr.state_plugins.inspect.EventType.MEM_WRITE,
            when=angr.BP_BEFORE,
            action=prove_mod._record_write,
        )
        state.memory.store(0x3000, claripy.BVV(1, 32))
        assert prove_mod._fingerprint_memory(state, ()) is not None
        if unbounded == "address":
            ptr = claripy.BVS("ptr", 32)
            state.solver.add(claripy.UGE(ptr, 0x4000), claripy.ULE(ptr, 0x4000 + 99))
            state.memory.store(ptr, claripy.BVV(1, 8))
        else:
            width = claripy.BVS("width", 32)
            state.solver.add(claripy.ULE(width, 8))
            state.memory.store(0x4000, claripy.BVV(0, 64), size=width)
        assert prove_mod._fingerprint_memory(state, ()) is None

    @pytest.mark.parametrize(("first", "second"), [(1, 2), (1, 1)])
    def test_a_symbolic_argument_that_may_alias_the_frame_keys_on_it(
        self, first: int, second: int
    ) -> None:
        """An input pointer has no concrete stack subterm but may equal the
        local's address, so ``_g@4`` may read the local through it."""

        def blob(value: int) -> bytes:
            # sub esp, 4; mov dword [esp], value; push dword [esp+8];
            # call <external>; add esp, 8; ret
            return (
                bytes.fromhex("83ec04c70424")
                + value.to_bytes(4, "little")
                + bytes.fromhex("ff742408e80001000083c408c3")
            )

        proven, message = prove_mod.prove_equivalence(
            blob(first), blob(second), {15: "_g@4"}, "int __cdecl f(int *p)", timeout=60
        )
        assert proven == (first == second), message

    @pytest.mark.parametrize(("first", "second"), [(1, 2), (1, 1)])
    def test_a_global_stored_before_the_call_keys_its_return(self, first: int, second: int) -> None:
        """``_g@0`` may read a global the functions stored before calling it."""

        def blob(value: int) -> bytes:
            # mov dword [0x3000], value; call <external>; ret
            return (
                bytes.fromhex("c70500300000")
                + value.to_bytes(4, "little")
                + bytes.fromhex("e800010000c3")
            )

        proven, message = prove_mod.prove_equivalence(
            blob(first), blob(second), {11: "_g@0"}, "int __cdecl f(void)", timeout=60
        )
        assert proven == (first == second), message

    def test_the_same_buffer_address_with_equal_contents_is_proven(self) -> None:
        proven, message = prove_mod.prove_equivalence(
            self._buffer_wrapper(1),
            self._buffer_wrapper(1),
            {12: "_g@4"},
            "int __cdecl f(void)",
            timeout=60,
        )
        assert proven, message
