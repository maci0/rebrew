"""Address selection must preserve all feasible inputs before proof can succeed."""

from __future__ import annotations

import pytest

from rebrew.matching.prove_coverage import track_address_coverage


class TestAddressCoverage:
    def test_fully_enumerated_symbolic_addresses(self) -> None:
        angr = pytest.importorskip("angr")
        from angr import claripy

        p = angr.load_shellcode(b"\xc3", arch="x86")
        state = p.factory.blank_state()
        ptr = claripy.BVS("ptr", 32)
        state.solver.add(claripy.Or(ptr == 0x3000, ptr == 0x3004))
        state.memory.store(0x3000, b"A")
        state.memory.store(0x3004, b"B")
        incomplete: list[str] = []
        track_address_coverage(state, incomplete)
        value = state.memory.load(ptr, 1)
        assert set(state.solver.eval_upto(value, 2)) == {ord("A"), ord("B")}
        assert not incomplete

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
