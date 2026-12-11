"""Watched-address memory comparisons in the prover.

The comparison loop is exercised two ways:
1. A minimal fake ``claripy`` module (no dependency): with concrete int
   values, ``BVV`` is identity, ``Or`` is ``any``, and the solver's
   satisfiability is simply whether the last diff term is true.
2. Real claripy + Z3 when installed (see TestCompareStatePairsRealClaripy).
"""

import importlib.util
import sys
import types
from types import SimpleNamespace
from typing import Any
lazy from pathlib import Path

import pytest

import rebrew.matching.prove as prove_mod
from rebrew.compare.coff_reloc import CoffRelocRecord

has_claripy = importlib.util.find_spec("angr") is not None


def _install_fake_claripy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make ``from angr import claripy`` inside rebrew.matching.prove resolve to a minimal fake."""

    class _Solver:
        def __init__(self) -> None:
            self.constraints: list[bool] = []

        def add(self, expr: bool) -> None:
            self.constraints.append(expr)

        def satisfiable(self) -> bool:
            return bool(self.constraints[-1])

        def eval(self, e: Any, n: int = 1) -> tuple[Any, ...]:
            """Return up to n concrete values, matching the solver API."""
            return tuple(e for _ in range(n))

        def batch_eval(self, exprs: list[Any], n: int = 1) -> list[tuple[Any, ...]]:
            """Return one solution tuple holding each expr's concrete value."""
            return [tuple(exprs)]

    fake = types.ModuleType("claripy")
    fake.BVV = lambda value, bits=0: value
    fake.BoolV = lambda value: bool(value)
    fake.Or = lambda *terms: any(terms)
    fake.Solver = _Solver
    fake_angr = types.ModuleType("angr")
    fake_angr.errors = SimpleNamespace(SimMemoryMissingError=KeyError)
    fake_angr.claripy = fake
    monkeypatch.setitem(sys.modules, "angr", fake_angr)


def _make_state(eax: int, edx: int, mem: dict[int, int], mapped: set[int]) -> Any:
    """Build a mock angr state with concrete registers and a scripted memory."""

    class _Mem:
        def __init__(self) -> None:
            self.mem = mem
            self.mapped = mapped

        def load(self, va: int, size: int) -> int:
            if va not in self.mapped:
                raise KeyError(va)
            return self.mem[va]

    state = SimpleNamespace()
    state.regs = SimpleNamespace(eax=eax, edx=edx)
    state.solver = SimpleNamespace(constraints=[])
    state.memory = _Mem()
    return state


class TestMemValue:
    def test_mapped_returns_value(self) -> None:
        s = _make_state(1, 0, {0x1000: 7}, {0x1000})
        assert prove_mod._mem_value(s, 0x1000) == 7

    def test_unmapped_returns_none(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _install_fake_claripy(monkeypatch)
        s = _make_state(1, 0, {}, set())
        assert prove_mod._mem_value(s, 0x1000) is None


class TestCompareStatePairs:
    def test_memory_match_proven(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _install_fake_claripy(monkeypatch)
        orig = _make_state(eax=42, edx=0, mem={0x1000: 5}, mapped={0x1000})
        comp = _make_state(eax=42, edx=0, mem={0x1000: 5}, mapped={0x1000})
        proven, msg = prove_mod._compare_state_pairs([orig], [comp], False, [0x1000])
        assert proven
        assert "mem(1 VA)" in msg

    def test_memory_differs_not_proven(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _install_fake_claripy(monkeypatch)
        orig = _make_state(eax=42, edx=0, mem={0x1000: 5}, mapped={0x1000})
        comp = _make_state(eax=42, edx=0, mem={0x1000: 9}, mapped={0x1000})
        proven, msg = prove_mod._compare_state_pairs([orig], [comp], False, [0x1000])
        assert not proven
        assert "mem(1 VA)" in msg
        # Registers agree, so the counterexample pinpoints the differing VA
        assert "mem[0x1000]=5 vs 9" in msg

    def test_unmapped_both_skipped(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _install_fake_claripy(monkeypatch)
        orig = _make_state(eax=42, edx=0, mem={}, mapped=set())
        comp = _make_state(eax=42, edx=0, mem={}, mapped=set())
        proven, _msg = prove_mod._compare_state_pairs([orig], [comp], False, [0x2000])
        assert proven  # nothing to compare — no difference

    def test_unmapped_one_side_is_difference(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _install_fake_claripy(monkeypatch)
        orig = _make_state(eax=42, edx=0, mem={0x1000: 5}, mapped={0x1000})
        comp = _make_state(eax=42, edx=0, mem={}, mapped=set())
        proven, msg = prove_mod._compare_state_pairs([orig], [comp], False, [0x1000])
        assert not proven
        assert "mapped on one side only" in msg

    def test_registers_still_checked_with_memory(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _install_fake_claripy(monkeypatch)
        orig = _make_state(eax=42, edx=0, mem={0x1000: 5}, mapped={0x1000})
        comp = _make_state(eax=99, edx=0, mem={0x1000: 5}, mapped={0x1000})
        proven, msg = prove_mod._compare_state_pairs([orig], [comp], False, [0x1000])
        assert not proven
        assert "EAX" in msg
        assert "EAX=42 vs 99" in msg  # counterexample detail from the model

    def test_edx_counterexample_in_message(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _install_fake_claripy(monkeypatch)
        orig = _make_state(eax=42, edx=7, mem={}, mapped=set())
        comp = _make_state(eax=42, edx=99, mem={}, mapped=set())
        proven, msg = prove_mod._compare_state_pairs([orig], [comp], True, [])
        assert not proven
        assert "EAX+EDX" in msg
        assert "EDX=7 vs 99" in msg

    def test_no_watched_vas_message_unchanged(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _install_fake_claripy(monkeypatch)
        orig = _make_state(eax=42, edx=0, mem={}, mapped=set())
        comp = _make_state(eax=42, edx=0, mem={}, mapped=set())
        proven, msg = prove_mod._compare_state_pairs([orig], [comp], False, [])
        assert proven
        assert "mem(" not in msg  # no memory label when nothing is watched


class TestResolveWatchedDir32:
    def _patch_sources(self, monkeypatch: pytest.MonkeyPatch, name_to_va: dict[str, int]) -> None:
        monkeypatch.setattr(prove_mod, "build_name_to_va", lambda cfg: name_to_va)

        def fake_relocs(_path: str | Path, _symbol: str) -> list[Any]:
            return [
                CoffRelocRecord(offset=10, type=0x06, symbol="_g_data"),  # DIR32
                CoffRelocRecord(offset=14, type=0x14, symbol="_g_call"),  # REL32
                # IMAGE_REL_PPC_REL24 shares DIR32's number
                CoffRelocRecord(offset=18, type=0x06, symbol="_g_data", format="coff-ppc"),
            ]

        monkeypatch.setattr(prove_mod, "parse_obj_relocs_full", fake_relocs)

    def test_resolves_underscore_symbol(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """MSVC '_g_data' resolves to watched VA via underscore-stripped lookup."""
        self._patch_sources(monkeypatch, {"g_data": 0x10123456})
        out = prove_mod._resolve_watched_dir32("f.obj", "_f", object(), {0x10123456})
        assert out == {10: 0x10123456}

    def test_ignores_non_dir32_and_unwatched(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._patch_sources(monkeypatch, {"g_data": 0x10123456, "g_other": 0x10222222})
        out = prove_mod._resolve_watched_dir32("f.obj", "_f", object(), {0x10222222})
        assert out == {}  # REL32 at 14 excluded; g_data VA not in watched set

    def test_empty_watched_set_short_circuits(self, monkeypatch: pytest.MonkeyPatch) -> None:
        called: list[str] = []

        def boom(_path: str | Path, _symbol: str) -> list[Any]:
            called.append("relocs")
            raise AssertionError("must not be called")

        monkeypatch.setattr(prove_mod, "parse_obj_relocs_full", boom)
        out = prove_mod._resolve_watched_dir32("f.obj", "_f", object(), set())
        assert out == {}
        assert called == []

    def test_name_resolution_failure_logs_warning(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A failed name map must not silently disable watched DIR32 patches."""

        def boom(_cfg: Any) -> dict[str, int]:
            raise RuntimeError("catalog missing")

        monkeypatch.setattr(prove_mod, "build_name_to_va", boom)
        with caplog.at_level("WARNING", logger="rebrew.matching.prove"):
            out = prove_mod._resolve_watched_dir32("f.obj", "_f", object(), {0x10123456})
        assert out == {}
        assert any("watched-VA name resolution failed" in r.message for r in caplog.records)

    def test_decorated_symbol_resolves_to_the_c_name(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """``hook@@12`` watches ``hook``. ``__foo`` watches ``_foo``, not ``foo``."""

        def fake_relocs(_path: str | Path, _symbol: str) -> list[Any]:
            return [
                CoffRelocRecord(offset=10, type=0x06, symbol="hook@@12"),
                CoffRelocRecord(offset=14, type=0x06, symbol="@keeps@4"),
                CoffRelocRecord(offset=18, type=0x06, symbol="__foo"),
                CoffRelocRecord(offset=22, type=0x06, symbol="_bar"),
            ]

        monkeypatch.setattr(prove_mod, "parse_obj_relocs_full", fake_relocs)
        out = prove_mod._resolve_watched_dir32(
            "f.obj",
            "_f",
            object(),
            {0x2000, 0x2100, 0x3000, 0x4000, 0x5000},
            {
                "hook": 0x2000,
                "keeps": 0x2100,
                "_foo": 0x3000,
                "foo": 0x4000,
                "bar": 0x5000,
            },
        )
        assert out == {10: 0x2000, 14: 0x2100, 18: 0x3000, 22: 0x5000}


@pytest.mark.skipif(not has_claripy, reason="claripy not installed")
class TestCompareStatePairsRealClaripy:
    """Exercise _compare_state_pairs against real claripy + Z3 solving."""

    def _make_state(self, eax: int, edx: int, mem: dict[int, int] | None) -> Any:
        from angr import claripy

        if mem is None:
            mem = {}

        class _Mem:
            def load(self, va: int, size: int) -> Any:
                if va not in mem:
                    raise RuntimeError("unmapped")
                return claripy.BVV(mem[va], 32)

        state = SimpleNamespace()
        state.regs = SimpleNamespace(eax=claripy.BVV(eax, 32), edx=claripy.BVV(edx, 32))
        state.solver = SimpleNamespace(constraints=[])
        state.memory = _Mem()
        return state

    def test_memory_match_proven(self) -> None:
        orig = self._make_state(42, 0, {0x1000: 5})
        comp = self._make_state(42, 0, {0x1000: 5})
        proven, msg = prove_mod._compare_state_pairs([orig], [comp], False, [0x1000])
        assert proven
        assert "mem(1 VA)" in msg

    def test_memory_differs_not_proven(self) -> None:
        orig = self._make_state(42, 0, {0x1000: 5})
        comp = self._make_state(42, 0, {0x1000: 9})
        proven, _msg = prove_mod._compare_state_pairs([orig], [comp], False, [0x1000])
        assert not proven

    def test_register_difference_still_rejected(self) -> None:
        orig = self._make_state(42, 0, {0x1000: 5})
        comp = self._make_state(99, 0, {0x1000: 5})  # memory equal, EAX differs
        proven, msg = prove_mod._compare_state_pairs([orig], [comp], False, [0x1000])
        assert not proven
        assert "EAX" in msg

    def test_mixed_width_memory_is_inconclusive(self) -> None:
        """An unexpected memory width cannot silently prove a four-byte watch."""
        from angr import claripy

        orig = self._make_state(42, 0, {})
        comp = self._make_state(42, 0, {0x1000: 5})
        orig.memory = SimpleNamespace(load=lambda va, size: claripy.BVV(5, 8))
        proven, message = prove_mod._compare_state_pairs([orig], [comp], False, [0x1000])
        assert not proven
        assert "Unable to compare terminal states" in message

    def test_symbolic_memory_equality(self) -> None:
        """Symbolic watched values that are constrained equal must prove."""
        from angr import claripy

        sym = claripy.BVS("shared", 32)
        orig = self._make_state(42, 0, {})
        comp = self._make_state(42, 0, {})

        class _Mem:
            def load(self, va: int, size: int) -> Any:
                return sym

        orig.memory = _Mem()
        comp.memory = _Mem()
        proven, msg = prove_mod._compare_state_pairs([orig], [comp], False, [0x1000])
        assert proven, msg  # same symbolic value on both sides — Z3 can't distinguish
        assert "Proven equivalent (EAX+mem(1 VA)" in msg

        # Contrast: distinct unconstrained symbols at the same VA must not
        # prove — otherwise the assertion above passes even if the solver
        # check is stubbed to always say proven.
        orig2 = self._make_state(42, 0, {})
        comp2 = self._make_state(42, 0, {})

        class _Mem2:
            def __init__(self, value: Any) -> None:
                self.value = value

            def load(self, va: int, size: int) -> Any:
                return self.value

        orig2.memory = _Mem2(claripy.BVS("orig_mem", 32))
        comp2.memory = _Mem2(claripy.BVS("comp_mem", 32))
        proven2, msg2 = prove_mod._compare_state_pairs([orig2], [comp2], False, [0x1000])
        assert not proven2, msg2
        assert "mem[0x1000]=" in msg2


@pytest.mark.skipif(not has_claripy, reason="requires the prove extra")
class TestWatchSuggestions:
    def test_void_reports_relocated_store_and_symbolic_destination(self) -> None:
        from rebrew.matching.prove_writes import WriteObservations

        base = 0x402000

        # Write g[1] on both sides; only the original also writes through its parameter.
        def store(operand: int) -> bytes:
            return b"\xc7\x05" + operand.to_bytes(4, "little") + bytes.fromhex("01000000")

        orig = store(base + 4) + bytes.fromhex("8b4c2404c70101000000c3")
        comp = store(4) + b"\xc3"
        events = WriteObservations()
        proven, message = prove_mod.prove_equivalence(
            orig,
            comp,
            None,
            "void f(int *p)",
            check_eax=False,
            dir32_watched={2: base},
            write_observations=events,
        )
        assert not proven
        assert not events.completed
        assert "INCONCLUSIVE" in message
        assert events.suggestions({base: ("g", 8)}) == [
            {
                "name": "g",
                "global_va": "0x00402000",
                "offset": 4,
                "watch_va": "0x00402004",
                "original": True,
                "compiled": True,
            }
        ]
        assert events.unresolved == {"original": 1, "compiled": 0}

    def test_only_the_side_that_wrote_is_marked(self) -> None:
        from rebrew.matching.prove_writes import WriteObservations

        events = WriteObservations()
        base = 0x402000
        orig = bytes.fromhex("c7050020400001000000c3")
        proven, _message = prove_mod.prove_equivalence(
            orig, b"\xc3", None, "void f(void)", check_eax=False, write_observations=events
        )
        assert not proven
        assert events.completed
        assert [
            (row["original"], row["compiled"]) for row in events.suggestions({base: ("g", 4)})
        ] == [(True, False)]

    @pytest.mark.parametrize("batch", [False, True])
    def test_cli_diagnostic_leaves_status_untouched(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, batch: bool
    ) -> None:
        import json

        from source_util import write_source
        from typer.testing import CliRunner

        from rebrew.metadata.functions import get_entry, update_source_status

        src = tmp_path / "f.c"
        write_source(
            src,
            "/* ADDRESS: GAME 0x1000 */\nvoid f(void) {}\n",
            metadata_fields={"GAME.0x1000": {"kind": "FUNCTION", "size": 1}},
            metadata_dir=tmp_path,
        )
        update_source_status(tmp_path, "NEAR_MATCHING" if batch else "EXACT", "GAME", 0x1000)
        cfg = SimpleNamespace(
            root=tmp_path,
            reversed_dir=tmp_path,
            metadata_dir=tmp_path,
            source_ext=".c",
            module="GAME",
            target_binary=tmp_path / "game.exe",
        )
        monkeypatch.setattr(prove_mod, "require_config", lambda **_: cfg)
        monkeypatch.setattr(prove_mod, "global_ranges", lambda _: {0x402000: ("score", 4)})

        def prepare(*_: Any, **kwargs: Any) -> Any:
            assert kwargs["observed_globals"] == {0x402000: ("score", 4)}
            return SimpleNamespace(
                target_bytes=bytes.fromhex("c7050020400001000000c3"),
                obj_bytes=b"\xc3",
                prototype="void f(void)",
                skip_regs=True,
                reloc_offsets=None,
                arg_constraints=None,
                dir32_watched={},
            )

        monkeypatch.setattr(prove_mod, "_prepare_prove_inputs", prepare)
        before = get_entry(tmp_path, 0x1000, "GAME").copy()
        monkeypatch.setattr(prove_mod, "build_name_to_va", lambda *args, **kw: {})
        result = CliRunner().invoke(
            prove_mod.app, ["--suggest-watch", "--json", "--all" if batch else str(src)]
        )
        assert result.exit_code == 0, (result.exception, result.output)
        report = json.loads(result.stdout)
        if batch:
            assert report["total"] == 1
            report = report["items"][0]
        assert report["mode"] == "suggest-watch" and report["action"] == "none"
        assert report["items"][0]["name"] == "score"
        assert report["items"][0]["original"] and not report["items"][0]["compiled"]
        assert get_entry(tmp_path, 0x1000, "GAME") == before


def test_watch_suggestions_include_overlapping_stores() -> None:
    from rebrew.matching.prove_writes import WriteObservations

    events = WriteObservations(original={(0x1000, 4)}, compiled={(0x1002, 2)})
    rows = events.suggestions({0x1000: ("buffer", 16)})
    assert [(row["offset"], row["original"], row["compiled"]) for row in rows] == [
        (0, True, False),
        (2, True, True),
    ]
