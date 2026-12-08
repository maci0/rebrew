"""Address selection must preserve all feasible inputs before proof can succeed."""

from __future__ import annotations

import pytest

from rebrew.matching.prove import _RETURN_SENTINEL, _run_simulation


class TestAddressCoverage:
    def test_fully_enumerated_symbolic_addresses(self) -> None:
        angr = pytest.importorskip("angr")
        from angr import claripy

        # movzx eax, byte [ecx]; ret: one load through a pointer with two feasible targets.
        p = angr.load_shellcode(bytes.fromhex("0f b6 01 c3"), arch="x86")
        p.hook(_RETURN_SENTINEL, angr.SIM_PROCEDURES["stubs"]["PathTerminator"](), length=0)
        state = p.factory.call_state(0, ret_addr=_RETURN_SENTINEL)
        ptr = claripy.BVS("ptr", 32)
        state.solver.add(claripy.Or(ptr == 0x3000, ptr == 0x3004))
        state.regs.ecx = ptr
        state.memory.store(0x3000, b"A")
        state.memory.store(0x3004, b"B")
        returns, reason = _run_simulation(p, state, loop_bound=2, timeout=30)
        assert reason is None
        loaded = {v for s in returns for v in s.solver.eval_upto(s.regs.eax, 3)}
        assert loaded == {ord("A"), ord("B")}

    def test_store_through_unconstrained_pointer_is_inconclusive(self) -> None:
        pytest.importorskip("angr")
        from rebrew.matching.prove import prove_equivalence

        # The original writes 1 through p, which may alias the watched global. Both return 0.
        original = bytes.fromhex("8b 4c 24 04 c7 01 01 00 00 00 31 c0 c3")
        compiled = bytes.fromhex("31 c0 c3")
        proven, reason = prove_equivalence(
            original, compiled, None, "int store(int *p)", watched_vas=[0x3000]
        )
        assert not proven
        assert "address concretization" in reason and "INCONCLUSIVE" in reason
