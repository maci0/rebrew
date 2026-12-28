"""Tests for rebrew.binary.discover: chained function discovery."""

from __future__ import annotations

import logging
import shutil
import struct
from pathlib import Path
from types import SimpleNamespace
lazy from collections.abc import Iterator

import pytest
from cli_json import cli_payload

from rebrew.binary.analysis import x86_multibyte_nop_len
from rebrew.binary.discover import _is_padding, _rizin_functions, discover_functions


class TestRizinFunctions:
    def test_disallowed_command_refused_at_sink(self, tmp_path: Path) -> None:
        # The rizin -c join is a command-language sink: caller text must never reach it.
        binary = tmp_path / "app.exe"
        binary.write_bytes(b"MZ")
        assert _rizin_functions(binary, ["aaa;evil"]) == []
        assert _rizin_functions(binary, []) == []

    def test_missing_rizin_is_named_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Both analyses miss the same program; the reader needs one line and what is left."""
        binary = tmp_path / "game"
        shutil.copy(Path(__file__).parent / "fixtures" / "mini.elf", binary)
        monkeypatch.setenv("PATH", str(tmp_path))
        with caplog.at_level(logging.WARNING, logger="rebrew.binary.discover"):
            discover_functions(binary, min_size=1)
        lines = [r.getMessage() for r in caplog.records if "rizin" in r.getMessage()]
        assert len(lines) == 1, lines
        assert lines[0].startswith("rizin is not installed, so functions come from ")
        assert "[" not in lines[0] and "Errno" not in lines[0]


class TestIsPadding:
    def test_int3_padding(self) -> None:
        # extract_bytes is mocked by the autouse fixture; test the byte logic
        assert _is_padding(_mk_info(b"\xcc\xcc\xcc"), 0, 3) is True

    def test_nop_padding(self) -> None:
        assert _is_padding(_mk_info(b"\x90\x90\x90"), 0, 3) is True

    def test_code_is_not_padding(self) -> None:
        assert _is_padding(_mk_info(b"\x55\x8b\xec"), 0, 3) is False

    def test_documented_multibyte_nop_is_padding(self) -> None:
        # 0F 1F 00: 3-byte NOP (ModRM mod=00, no disp)
        assert _is_padding(_mk_info(b"\x0f\x1f\x00"), 0, 3) is True
        # 0F 1F 40 00: 4-byte NOP (ModRM mod=01 disp8)
        assert _is_padding(_mk_info(b"\xcc\x0f\x1f\x40\x00"), 0, 5) is True

    def test_bare_0f_is_not_padding(self) -> None:
        # 0F 85 xx xx xx xx: jnz rel32, a real opcode, never padding.
        assert _is_padding(_mk_info(b"\x0f\x85\x10\x00\x00\x00"), 0, 6) is False
        # Truncated 0F 1F with no ModRM byte: not a valid NOP.
        assert _is_padding(_mk_info(b"\x0f\x1f"), 0, 2) is False
        # Register-direct 0F 1F C0: not documented padding.
        assert _is_padding(_mk_info(b"\x0f\x1f\xc0"), 0, 3) is False

    def test_66_90_nop_is_padding(self) -> None:
        assert _is_padding(_mk_info(b"\x66\x90"), 0, 2) is True


class TestMultibyteNopLen:
    def test_sib_disp_forms(self) -> None:
        # 0F 1F 44 00 00: ModRM mod=01 rm=100 (SIB) disp8
        assert x86_multibyte_nop_len(bytes([0x0F, 0x1F, 0x44, 0x00, 0x00]), 0) == 5
        # 0F 1F 84 00 + disp32: ModRM mod=10 rm=100 (SIB) disp32
        assert x86_multibyte_nop_len(bytes([0x0F, 0x1F, 0x84, 0x00, 0, 0, 0, 0]), 0) == 8
        # 0F 1F 05 + disp32: ModRM mod=00 rm=101 (disp32, no base)
        assert x86_multibyte_nop_len(bytes([0x0F, 0x1F, 0x05, 0, 0, 0, 0]), 0) == 7

    def test_truncated_returns_zero(self) -> None:
        assert x86_multibyte_nop_len(bytes([0x0F, 0x1F]), 0) == 0
        assert x86_multibyte_nop_len(bytes([0x0F, 0x1F, 0x44]), 0) == 0


def _mk_info(raw: bytes):
    class Fake:
        pass

    info = Fake()
    info.data = raw
    return info


@pytest.fixture(autouse=True)
def _patch_extract(monkeypatch):
    """Route rebrew.binary.analysis.extract_bytes to the fake info's raw bytes."""
    import rebrew.binary.analysis

    def _extract(info, va, size):
        return info.data[va : va + size]

    monkeypatch.setattr(rebrew.binary.analysis, "extract_bytes", _extract)


class TestDiscoverFunctions:
    def test_ne_uses_native_loader(self, tmp_path: Path, monkeypatch) -> None:
        """Regression: a 16-bit NE binary must route through the native NE
        loader's linear sweep, not rizin — rizin emits garbage file-offset
        "functions" (the 233-function false enumeration that polluted the
        SkiFree intake before the fix)."""
        from bin_util import make_ne

        code = (
            b"\x01\x00"
            + bytes.fromhex("55 8b ec 5d c3")  # fn @ 0x2
            + b"\x00" * 8
            + bytes.fromhex("55 8b ec 5d c3")  # fn @ 0x10
            + b"\x00" * 8
        )
        raw = make_ne(segments=[(code, 0x00)])
        p = tmp_path / "app.ne"
        p.write_bytes(raw)
        # rizin must not even be invoked for NE targets.
        called: list = []
        monkeypatch.setattr(
            "rebrew.binary.discover._rizin_functions", lambda *a, **k: called.append(1) or []
        )
        d = discover_functions(p, min_size=1)
        assert d.sources == {"ne loader": 2}
        # zero-based VA space: segment 1 starts at 0x00000
        assert [va for va, _s, _n in d.functions] == [0x0002, 0x000F]
        assert not called

    def test_merge_and_validation(self, monkeypatch) -> None:
        # rizin aaa gives one garbled huge function; aap gives the real set;
        # the sweep adds an interior false positive that must be dropped.
        aaa = [(0x401000, 1000, "fcn.00401000"), (0x401300, 50, "fcn.00401300")]
        aap = [
            (0x401000, 40, "fcn.00401000"),
            (0x401028, 20, "fcn.00401028"),
            (0x401040, 30, "fcn.00401040"),
            (0x401300, 50, "fcn.00401300"),
        ]
        monkeypatch.setattr(
            "rebrew.binary.discover._rizin_functions", lambda b, c: aaa if c == ["aaa"] else aap
        )
        monkeypatch.setattr(
            "rebrew.binary.discover._capstone_sweep",
            lambda b: [(0x401000, 0, "x"), (0x401034, 0, "y")],
        )

        # Mock load_binary + iter_decoded for the validation pass: every
        # function ends in a ret right before the next start.
        def _iter_decoded(info, va, size):
            # one code instruction filling the span, then a ret at the end
            yield (va, max(size - 1, 1), "code", "")
            yield (va + max(size - 1, 1), 1, "ret", "")

        monkeypatch.setattr("rebrew.binary.discover.load_binary", lambda b: _mk_info(b""))
        monkeypatch.setattr("rebrew.binary.discover.iter_decoded", _iter_decoded)
        monkeypatch.setattr("rebrew.binary.discover._is_padding", lambda info, va, end: True)

        d = discover_functions(Path("x.exe"))
        # merged candidate VAs: aaa(0x401000,0x401300) + aap(+0x401028,0x401040)
        # + sweep(0x401034 interior), all present after merge. Exact ordered
        # list: membership alone accepts dropping 0x401040 or inventing a VA.
        assert [va for va, _s, _n in d.functions] == [
            0x401000,
            0x401028,
            0x401034,
            0x401040,
            0x401300,
        ]
        assert all(size > 0 for _va, size, _n in d.functions)


class TestImportAddressTable:
    def test_a_candidate_inside_the_import_address_table_is_dropped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Win2k notepad opens .text with its IAT: the sweep named the table's start
        (0x1001000, 708 bytes of import pointers) and rizin a slot near its end as
        functions, which listed as three garbage instructions and decompiled to
        "external symbol -- no code at this address"."""
        from bin_util import make_pe

        from rebrew.formats.binary_loader import iat_slot_vas

        code = bytes.fromhex("55 8b ec 5d c3") + b"\xcc" * 11
        binary = tmp_path / "app.exe"
        binary.write_bytes(
            make_pe(code, imports=[("kernel32.dll", ["ExitProcess", "GetTickCount", "Sleep"])])
        )
        slots = sorted(iat_slot_vas(binary))
        assert len(slots) == 3
        monkeypatch.setattr(
            "rebrew.binary.discover._rizin_functions",
            lambda b, c: [(slots[0], 0x40, "fcn.iat"), (slots[-1], 0x10, "fcn.slot")],
        )
        monkeypatch.setattr("rebrew.binary.discover._capstone_sweep", lambda b: [])
        found = discover_functions(binary, min_size=1)
        assert [va for va, _size, _name in found.functions if slots[0] <= va <= slots[-1]] == []


class TestDiscovererPlugins:
    """Third-party discoverers join every branch via rebrew.discoverers."""

    def test_one_discovery_retains_its_provider_generation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.binary.discover as disc
        import rebrew.formats.binary_loader as binary_loader

        def _first(binary: Path) -> list[tuple[int, int, str]]:
            disc._DISCOVERER_MAP = {
                "ne loader": lambda binary: [(0x1000, 10, "new-first")],
                "plugin": lambda binary: [(0x2000, 10, "new-plugin")],
            }
            return [(0x1000, 10, "old-first")]

        monkeypatch.setattr(
            disc,
            "_DISCOVERER_MAP",
            {
                "ne loader": _first,
                "plugin": lambda binary: [(0x2000, 10, "old-plugin")],
            },
        )
        monkeypatch.setattr(binary_loader, "is_ne", lambda binary: True)
        result = disc.discover_functions(tmp_path / "test.ne", min_size=0)
        assert result.functions == [(0x1000, 10, "old-first"), (0x2000, 10, "old-plugin")]

    def test_plugin_results_merge(self, monkeypatch) -> None:
        import rebrew.binary.discover as disc

        monkeypatch.setattr("rebrew.binary.discover._rizin_functions", lambda b, c: [])
        monkeypatch.setattr("rebrew.binary.discover._capstone_sweep", lambda b: [])
        monkeypatch.setitem(disc._DISCOVERER_MAP, "ghidra", lambda b: [(0x401000, 40, "main")])
        monkeypatch.setattr("rebrew.binary.discover.load_binary", lambda b: _mk_info(b""))
        monkeypatch.setattr(
            "rebrew.binary.discover._validate_and_refine", lambda info, funcs: funcs
        )
        d = disc.discover_functions(Path("x.exe"))
        assert d.sources["ghidra"] == 1
        assert (0x401000, 40, "main") in d.functions

    def test_threaded_providers_match_serial_merge(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Concurrent providers must merge exactly as the serial order does.

        ``discover_functions`` starts the rizin pair and the capstone sweep
        on a pool, so completion order is timing.  ``_merge_union`` keeps the
        larger size per VA (first name wins ties), so feeding results in
        completion order instead of the fixed provider order would let
        thread timing pick names.  Gate the providers so they finish in
        reverse order, and require the threaded result — functions and
        per-source counts — to equal the serial run byte for byte.
        """
        import threading

        import rebrew.binary.discover as disc

        # The shared VA ties at size 40 between the rizin pair: the merge
        # keeps the first name in provider order on a tie (``size > cur``
        # only), so completion order must not decide the winner.
        rows: dict[str, list[tuple[int, int, str]]] = {
            "rizin aaa": [(0x401000, 40, "aaa-name")],
            "rizin aa;aap": [(0x401000, 40, "aap-name"), (0x401200, 30, "aap-only")],
            "capstone sweep": [(0x401000, 0, "sweep-name"), (0x401300, 0, "sweep-only")],
        }
        finished = {name: threading.Event() for name in rows}
        release = {name: threading.Event() for name in rows}
        overlapped: list[str] = []
        lock = threading.Lock()

        def _provider(name: str):
            def _run(binary: Path) -> list[tuple[int, int, str]]:
                with lock:
                    overlapped.append(name)
                assert release[name].wait(timeout=10), f"{name} never released"
                finished[name].set()
                return list(rows[name])

            return _run

        def _install_map() -> None:
            monkeypatch.setattr(
                disc,
                "_DISCOVERER_MAP",
                {name: _provider(name) for name in rows},
            )

        monkeypatch.setattr(disc, "available_cpus", lambda: 3)
        monkeypatch.setattr("rebrew.binary.discover.load_binary", lambda b: _mk_info(b""))
        monkeypatch.setattr(
            "rebrew.binary.discover._validate_and_refine", lambda info, funcs: funcs
        )
        monkeypatch.setattr("rebrew.formats.binary_loader.iat_slot_vas", lambda b: [])
        monkeypatch.setattr("rebrew.formats.import_table.find_import_stubs", lambda b: set())
        monkeypatch.setattr("rebrew.binary.discover.find_import_stubs", lambda b: set())

        def _run(release_order: list[str]):
            """Run discovery with providers gated to finish in *release_order*."""
            for event in (*finished.values(), *release.values()):
                event.clear()
            overlapped.clear()
            _install_map()
            outcome: dict[str, object] = {}

            def _target() -> None:
                outcome["result"] = disc.discover_functions(Path("x.exe"), min_size=1)

            worker = threading.Thread(target=_target)
            worker.start()
            # All three providers must be inside the pool before any finishes;
            # otherwise this compares the serial path with itself.
            tick = threading.Event()
            for _ in range(1000):
                with lock:
                    if len(overlapped) == len(rows):
                        break
                tick.wait(0.01)
            else:
                for name in rows:
                    release[name].set()
                worker.join(timeout=10)
                raise AssertionError("concurrent providers never overlapped")
            for name in release_order:
                release[name].set()
                assert finished[name].wait(timeout=10), f"{name} never finished"
                # The provider sets ``finished`` just before returning; give
                # its future a tick to complete before releasing the next
                # provider, so completion order is the release order.
                tick.wait(0.05)
            worker.join(timeout=10)
            assert not worker.is_alive()
            return outcome["result"]

        # Reference: providers finish in provider (merge) order.  Threaded:
        # the exact reverse — sweep first, rizin aaa last.
        serial = _run(list(rows))
        threaded = _run(list(reversed(list(rows))))
        assert threaded.functions == serial.functions  # type: ignore[attr-defined]
        assert threaded.sources == serial.sources  # type: ignore[attr-defined]
        # Planted fault: dropping the first merged function must fail equality.
        assert threaded.functions != serial.functions[1:]  # type: ignore[attr-defined]

    def test_concurrent_pool_caps_at_available_cpus_and_runs_each_once(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The provider pool must not exceed affinity, and start each job once.

        ``discover_functions`` sizes its pool from
        ``utils.available_cpus`` (affinity-aware), capped at the three
        concurrent providers.  A pinned process (one CPU) must run a
        one-worker pool yet still start every provider exactly once —
        dropping the cap check would let a second thread run on a core
        the process may not use, and a dropped ``submit`` would silently
        lose a provider's candidates from the merge.
        """
        import threading

        import rebrew.binary.discover as disc

        max_workers_seen: list[int] = []
        from rebrew.utils import ContextThreadPoolExecutor as _RealPool

        class _RecordingPool(_RealPool):  # type: ignore[misc, valid-type]
            def __init__(self, *args: object, **kwargs: object) -> None:
                max_workers_seen.append(int(kwargs.get("max_workers", 0)))  # type: ignore[arg-type]
                super().__init__(*args, **kwargs)

        calls: list[str] = []
        lock = threading.Lock()

        def _counter(name: str):
            def _run(binary: Path) -> list[tuple[int, int, str]]:
                with lock:
                    calls.append(name)
                return []

            return _run

        names = list(disc._CONCURRENT_PROVIDERS)
        monkeypatch.setattr(disc, "context_thread_pool", lambda n: _RecordingPool(max_workers=n))
        monkeypatch.setattr(disc, "available_cpus", lambda: 1)
        monkeypatch.setattr(
            disc,
            "_DISCOVERER_MAP",
            {name: _counter(name) for name in names},
        )
        monkeypatch.setattr("rebrew.binary.discover.load_binary", lambda b: _mk_info(b""))
        monkeypatch.setattr(
            "rebrew.binary.discover._validate_and_refine", lambda info, funcs: funcs
        )
        monkeypatch.setattr("rebrew.formats.binary_loader.iat_slot_vas", lambda b: [])
        monkeypatch.setattr("rebrew.formats.import_table.find_import_stubs", lambda b: set())
        monkeypatch.setattr("rebrew.binary.discover.find_import_stubs", lambda b: set())

        disc.discover_functions(Path("x.exe"), min_size=1)

        assert max_workers_seen == [1]
        assert sorted(calls) == sorted(names)
        assert len(calls) == len(names)
        # Planted fault: dropping the first provider must fail the every-job compare.
        assert sorted(calls) != sorted(names[1:])

    def test_broken_plugin_skipped(self, monkeypatch) -> None:
        import rebrew.binary.discover as disc

        def _boom(binary: Path) -> list:
            raise RuntimeError("no backend here")

        monkeypatch.setattr("rebrew.binary.discover._rizin_functions", lambda b, c: [])
        monkeypatch.setattr("rebrew.binary.discover._capstone_sweep", lambda b: [])
        monkeypatch.setitem(disc._DISCOVERER_MAP, "broken", _boom)
        monkeypatch.setattr("rebrew.binary.discover.load_binary", lambda b: _mk_info(b""))
        monkeypatch.setattr(
            "rebrew.binary.discover._validate_and_refine", lambda info, funcs: funcs
        )
        d = disc.discover_functions(Path("x.exe"))
        assert d.sources["broken"] == 0
        assert d.functions == []

    @pytest.mark.parametrize(
        "result",
        [None, "fcn", [(0x401000, 40)], [("0x401000", 40, "f")], [(0x401000, -1, "f")]],
    )
    def test_malformed_plugin_result_skipped(self, monkeypatch, result: object) -> None:
        """A plugin returning the wrong shape is skipped, not a crash in the merge."""
        import rebrew.binary.discover as disc

        monkeypatch.setattr("rebrew.binary.discover._rizin_functions", lambda b, c: [])
        monkeypatch.setattr("rebrew.binary.discover._capstone_sweep", lambda b: [])
        monkeypatch.setitem(disc._DISCOVERER_MAP, "bad", lambda b: result)
        monkeypatch.setattr("rebrew.binary.discover.load_binary", lambda b: _mk_info(b""))
        monkeypatch.setattr(
            "rebrew.binary.discover._validate_and_refine", lambda info, funcs: funcs
        )
        d = disc.discover_functions(Path("x.exe"))
        assert d.sources["bad"] == 0
        assert d.functions == []

    def test_plugin_entry_point_merge(self, monkeypatch) -> None:
        """Entry-point registrations join the map; conflicts are skipped."""
        import rebrew.binary.discover as disc
        from rebrew.registry import Registration

        reg = Registration(
            name="mine",
            module="nope",
            attr="",
            group="rebrew.discoverers",
            origin="test",
        )
        monkeypatch.setattr("rebrew.registry.entry_point_registrations", lambda group: [reg])
        monkeypatch.setattr(
            "rebrew.registry.load_registration_optional", lambda r, log: lambda b: []
        )
        merged = disc.discoverer_map()
        assert "mine" in merged
        assert "rizin aaa" in merged  # packaged set intact


class TestDiscoverMZ:
    """Plain DOS MZ binaries short-circuit to the 16-bit capstone sweep
    (rizin cannot analyze MZ): the DOS-game discovery path."""

    def test_mz_detection(self) -> None:
        from rebrew.formats.binary_loader import is_mz

        fixture = Path(__file__).parent / "fixtures" / "tc16_hello.exe"
        assert fixture.exists()
        assert is_mz(fixture) is True
        assert is_mz(Path(__file__).parent / "fixtures" / "tg_msvc16.obj") is False

    def test_mz_sweep_finds_entry_and_functions(self) -> None:
        from rebrew.binary.discover import discover_functions

        fixture = Path(__file__).parent / "fixtures" / "tc16_hello.exe"
        d = discover_functions(fixture)
        assert d.sources == {"mz sweep": 43}
        assert len(d.functions) == 43
        vas = {va for va, _size, _name in d.functions}
        # The CS:IP entry is always a candidate; the fixture's tiny-model
        # header has e_cs=0 (entry at image start), so its entry VA is 0.
        assert 0 in vas
        assert (0, 348, "fcn.0000") in d.functions
        assert all(size > 0 for _va, size, _name in d.functions)
        assert len(vas) == 43


class TestInteriorFalsePositiveDrop:
    def test_boundary_membership_uses_one_lookup_per_candidate(self, monkeypatch) -> None:
        from collections import Counter

        from rebrew.binary.discover import _validate_and_refine

        lookups = []

        class CountingCounter(Counter[int]):
            def __contains__(self, key) -> bool:
                lookups.append(key)
                return super().__contains__(key)

        monkeypatch.setattr("rebrew.binary.discover.Counter", CountingCounter)
        monkeypatch.setattr(
            "rebrew.binary.discover.iter_decoded",
            lambda _info, va, _size: [(va, 1, "ret", "")],
        )
        monkeypatch.setattr("rebrew.binary.discover._function_start", lambda *_args: 990)
        monkeypatch.setattr("rebrew.binary.discover._is_padding", lambda *_args: False)
        funcs = [(i * 10, 0, f"f{i}") for i in range(100)]
        assert len(_validate_and_refine(None, funcs)) == 100
        assert lookups == [990] * 100

    def test_a_run_of_call_targets_is_decoded_once(self, monkeypatch) -> None:
        """``call next`` repeated makes a candidate every 5 bytes, each dropped as interior.

        Each drop decoded the function again from its start over the grown gap, so N calls cost
        N x N / 2 instructions; the decoded prefix cannot change, so the decode resumes.
        """

        from rebrew.binary import discover
        from rebrew.binary.discover import _validate_and_refine

        calls = 400
        ret_at = calls * 5
        handed = [0]

        def decode(_info: object, va: int, size: int) -> Iterator[tuple[int, int, str, str]]:
            at = va
            while True:
                # The calls end in a ret; int3 padding runs to the last candidate, also a ret.
                mnemonic, width = (
                    ("call", 5)
                    if at < ret_at
                    else ("ret", 1)
                    if at in (ret_at, ret_at + 16)
                    else ("int3", 1)
                )
                if at + width > va + size:
                    return
                handed[0] += 1
                yield (at, width, mnemonic, "")
                at += width

        monkeypatch.setattr("rebrew.binary.discover.iter_decoded", decode)
        monkeypatch.setattr("rebrew.binary.discover._function_start", lambda *_args: None)
        monkeypatch.setattr("rebrew.binary.discover._is_padding", lambda *_args: True)
        funcs = [(k * 5, 0, f"f{k}") for k in range(calls)] + [(ret_at + 16, 0, "after")]
        assert _validate_and_refine(None, funcs) == [
            (0, ret_at + 1, "f0"),
            (ret_at + 16, 1, "after"),
        ]
        # The calls, then the last candidate's unbounded window (it has no successor).
        assert handed[0] <= 2 * calls + discover._UNBOUNDED_WINDOW

    def test_disassembly_failure_keeps_raw_gap(self, monkeypatch) -> None:
        from rebrew.binary.discover import _validate_and_refine

        def fail(*_args):
            raise ValueError("bad instruction")

        monkeypatch.setattr("rebrew.binary.discover.iter_decoded", fail)
        assert _validate_and_refine(None, [(10, 0, "first"), (20, 0, "last")]) == [
            (10, 10, "first"),
            (20, 0, "last"),
        ]

    @pytest.mark.parametrize("duplicate", [False, True])
    def test_recovery_tracks_deleted_and_duplicate_starts(
        self, monkeypatch, duplicate: bool
    ) -> None:
        from rebrew.binary.discover import _validate_and_refine

        # By address, as a disassembler answers: a mov runs from 10 into the candidate at 20,
        # a ret at 20 is followed by a prologue at 21, and every other address holds a ret.
        def instructions(info, va, size):
            at = va
            while at < va + size:
                width, mnemonic = (10, "mov") if at == 10 else (1, "ret")
                if at + width > va + size:
                    return
                yield (at, width, mnemonic, "")
                at += width

        monkeypatch.setattr("rebrew.binary.discover.iter_decoded", instructions)
        monkeypatch.setattr(
            "rebrew.binary.discover._function_start", lambda _info, va: 21 if va == 21 else None
        )
        monkeypatch.setattr("rebrew.binary.discover._is_padding", lambda *_args: False)
        candidates = [(10, 0, "first"), (20, 0, "dropped"), (40, 0, "last")]
        if duplicate:
            candidates.insert(2, (21, 0, "remaining"))
        result = _validate_and_refine(None, candidates)
        # The recovered start at 21 is inserted once: as fcn.15, or as the candidate already there.
        assert [row[2] for row in result] == [
            "first",
            "remaining" if duplicate else "fcn.15",
            "last",
        ]

    def test_candidate_without_a_boundary_is_dropped(self, monkeypatch) -> None:
        """A candidate whose predecessor decodes straight into it (no ret, no
        decodable boundary) is a call target inside that function.  The old
        `insn.va >= nxt` test could never fire — the disasm window IS the gap —
        so the phantom candidate stayed in the list."""
        from rebrew.binary.discover import _validate_and_refine

        def _iter(info, va, size):
            # The predecessor decodes across its whole window into the candidate.
            yield (va, size - 2, "mov", "")
            yield (va + size - 2, 2, "jne", "")

        monkeypatch.setattr("rebrew.binary.discover.iter_decoded", _iter)
        out = _validate_and_refine(None, [(0x401000, 0, "outer"), (0x401034, 0, "interior")])
        assert [va for va, _s, _n in out] == [0x401000]

    def test_a_window_cut_short_keeps_the_candidate(self, monkeypatch) -> None:
        """Decoding that stops before the next candidate (the section's file
        bytes end, as at the end of an ELF ``.plt``) proves nothing about it:
        dropping there cascaded through every later function of a static ELF."""
        from rebrew.binary.discover import _validate_and_refine

        def _iter(info, va, size):
            yield (va, 6, "push", "")

        monkeypatch.setattr("rebrew.binary.discover.iter_decoded", _iter)
        out = _validate_and_refine(None, [(0x401020, 0, "plt"), (0x401100, 0, "main")])
        assert [va for va, _s, _n in out] == [0x401020, 0x401100]

    def test_prefixed_jumps_and_nop_padding_end_a_function(self, monkeypatch) -> None:
        """`bnd jmp` / `notrack jmp` are tail jumps and `nop` is padding: the next
        candidate after either is a function of its own."""
        from rebrew.binary.discover import _validate_and_refine

        for last in ("bnd jmp", "notrack jmp", "nop"):
            monkeypatch.setattr(
                "rebrew.binary.discover.iter_decoded",
                lambda info, va, size, last=last: [(va, size, last, "")],
            )
            out = _validate_and_refine(None, [(0x401020, 0, "stub"), (0x401030, 0, "next")])
            assert [va for va, _s, _n in out] == [0x401020, 0x401030], last

    def test_tail_call_candidate_is_kept(self, monkeypatch) -> None:
        """A predecessor ending in an unconditional `jmp` is a tail call, not
        code running into the next candidate — do not drop it."""
        from rebrew.binary.discover import _validate_and_refine

        def _iter(info, va, size):
            yield (va, 5, "jmp", "")

        monkeypatch.setattr("rebrew.binary.discover.iter_decoded", _iter)
        out = _validate_and_refine(None, [(0x401000, 0, "outer"), (0x401034, 0, "thunk")])
        assert [va for va, _s, _n in out] == [0x401000, 0x401034]


def _cie(encoding: int) -> bytes:
    """A version-1 ``zR`` CIE whose FDEs use *encoding*."""
    body = b"\x00\x00\x00\x00" + b"\x01" + b"zR\x00" + b"\x01" + b"\x78" + b"\x10"
    body += b"\x01" + bytes([encoding])
    return len(body).to_bytes(4, "little") + body


def _fde(
    record_offset: int,
    cie_offset: int,
    section_va: int,
    start: int,
    size: int,
    ptr_size: int = 4,
) -> bytes:
    """A pc-relative sdata4 FDE at *record_offset* covering ``[start, start + size)``.

    *ptr_size* is the image word size, which fixes the width of the CIE
    pointer that opens the record (4 on ELF32, 8 on ELF64).
    """
    id_field = record_offset + 4
    begin_field = id_field + ptr_size
    body = (id_field - cie_offset).to_bytes(ptr_size, "little")
    body += (start - (section_va + begin_field)).to_bytes(4, "little", signed=True)
    body += size.to_bytes(4, "little") + b"\x00"
    return len(body).to_bytes(4, "little") + body


class TestInsideExtent:
    """A candidate in an outer unwind tail stays covered past a nested extent."""

    def test_outer_tail_past_a_nested_extent_is_inside(self) -> None:
        from rebrew.binary.discover import _extent_contains

        extents = [(0x1000, 0x300), (0x1100, 0x20)]
        assert _extent_contains(extents)(0x1200) is True

    def test_a_function_start_is_not_inside_itself(self) -> None:
        from rebrew.binary.discover import _extent_contains

        # Nested start 0x1100 sits inside the outer [0x1000, 0x1200).
        extents = [(0x1000, 0x200), (0x1100, 0x20)]
        inside = _extent_contains(extents)
        assert inside(0x1100) is True
        assert inside(0x1000) is False

    def test_adjacent_extents_do_not_swallow_the_next_start(self) -> None:
        from rebrew.binary.discover import _extent_contains

        extents = [(0x1000, 0x100), (0x1100, 0x100)]
        inside = _extent_contains(extents)
        assert inside(0x1100) is False
        assert inside(0x1150) is True


class TestUleb128:
    def test_multibyte_value(self) -> None:
        from rebrew.binary.discover import _uleb128

        assert _uleb128(b"\x80\x01", 0) == (128, 2)

    def test_unterminated_continuation_is_rejected(self) -> None:
        from rebrew.binary.discover import _uleb128

        with pytest.raises(ValueError, match="10 bytes"):
            _uleb128(b"\x80" * 11, 0)


class TestEhFrame:
    """Function extents from an ELF ``.eh_frame``."""

    SECTION_VA = 0x5000

    def _frame(self, extents: list[tuple[int, int]]) -> bytes:
        data = _cie(0x1B)
        for start, size in extents:
            data += _fde(len(data), 0, self.SECTION_VA, start, size)
        return data

    def test_each_fde_gives_its_start_and_size(self) -> None:
        from rebrew.binary.discover import _parse_eh_frame

        data = self._frame([(0x401000, 0x40), (0x401040, 0x13)]) + b"\x00\x00\x00\x00"
        assert _parse_eh_frame(data, self.SECTION_VA, pointer_size=8, big_endian=False) == [
            (0x401000, 0x40),
            (0x401040, 0x13),
        ]

    def test_a_truncated_record_keeps_what_came_before(self) -> None:
        from rebrew.binary.discover import _parse_eh_frame

        data = self._frame([(0x401000, 0x40), (0x401040, 0x13)])
        extents = _parse_eh_frame(data[:-3], self.SECTION_VA, pointer_size=8, big_endian=False)
        assert extents == [(0x401000, 0x40)]

    def test_an_fde_without_a_known_cie_is_skipped(self) -> None:
        from rebrew.binary.discover import _parse_eh_frame

        data = _cie(0x1B)
        # The FDE's CIE pointer names offset 2, inside the CIE, not its start.
        data += _fde(len(data), 2, self.SECTION_VA, 0x401000, 0x10)
        assert _parse_eh_frame(data, self.SECTION_VA, pointer_size=8, big_endian=False) == []

    def test_any_input_parses_without_raising(self) -> None:
        """Fuzzed section bytes never raise, and the extents stay well-formed.

        The loop bodies carry the invariants a crash-free parse must still
        satisfy: a reported extent has a positive size and starts inside the
        address space the record length can name, and a shorter section can
        only ever report fewer extents than the full one (the parse walks
        forward and stops at the first malformed record), so truncation can
        never invent an extent the whole section did not have.
        """
        from hypothesis import given, settings
        from hypothesis import strategies as st

        from rebrew.binary.discover import _parse_eh_frame

        @settings(max_examples=400, deadline=None)
        @given(
            st.binary(max_size=256),
            st.sampled_from([4, 8]),
            st.booleans(),
            st.integers(min_value=0, max_value=256),
        )
        def parse(data: bytes, pointer_size: int, big_endian: bool, cut: int) -> None:
            for prefix in (b"", _cie(0x1B), _cie(0x00)):
                blob = prefix + data
                result = _parse_eh_frame(
                    blob, 0x1000, pointer_size=pointer_size, big_endian=big_endian
                )
                assert all(size > 0 for _start, size in result)
                assert all(start >= 0 for start, _size in result)
                truncated = _parse_eh_frame(
                    blob[: cut % (len(blob) + 1)],
                    0x1000,
                    pointer_size=pointer_size,
                    big_endian=big_endian,
                )
                assert truncated == result[: len(truncated)]

        parse()

    def test_bytes_after_the_terminator_are_not_parsed(self) -> None:
        """A zero-length record ends the section; trailing bytes are ignored."""
        from hypothesis import given, settings
        from hypothesis import strategies as st

        from rebrew.binary.discover import _parse_eh_frame

        @settings(max_examples=200, deadline=None)
        @given(st.binary(max_size=128), st.binary(max_size=128), st.sampled_from([4, 8]))
        def parse(frame: bytes, tail: bytes, pointer_size: int) -> None:
            body = frame + b"\x00\x00\x00\x00"
            assert _parse_eh_frame(
                body, 0x1000, pointer_size=pointer_size, big_endian=False
            ) == _parse_eh_frame(body + tail, 0x1000, pointer_size=pointer_size, big_endian=False)

        parse()

    @pytest.mark.parametrize(("pointer_size", "start"), [(4, 0x401000), (8, 0x401000)])
    def test_the_discoverer_reads_the_image_word_size(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pointer_size: int, start: int
    ) -> None:
        """``.eh_frame`` pointer width comes from the image, not the arch name.

        The CIE here carries no ``zR`` augmentation, so each FDE's initial
        location is an absolute pointer whose width is the image word size —
        the one field that only ``pointer_size`` decides.  ``EM_MIPS`` spans
        both widths, so the arch name cannot supply it.
        """
        from rebrew.binary import discover

        data = self._absolute_frame(pointer_size, start, 0x40)
        image = tmp_path / "prog.elf"
        image.write_bytes(data)
        info = SimpleNamespace(
            format="elf",
            arch="mips32",  # the same name for a 32- and a 64-bit MIPS image
            endian="little",
            pointer_size=pointer_size,
            sections={
                ".eh_frame": SimpleNamespace(
                    name=".eh_frame",
                    va=self.SECTION_VA,
                    size=len(data),
                    file_offset=0,
                    raw_size=len(data),
                    is_code=False,
                ),
                ".text": SimpleNamespace(
                    name=".text",
                    va=0x401000,
                    size=0x100,
                    file_offset=0,
                    raw_size=0x100,
                    is_code=True,
                ),
            },
            data=data,
        )
        monkeypatch.setattr(discover, "load_binary", lambda _p: info)
        assert discover._discover_eh_frame(image) == [(0x401000, 0x40, "fcn.00401000")]

    def _absolute_frame(self, pointer_size: int, start: int, size: int) -> bytes:
        """CIE with an empty augmentation (absolute FDE pointers) + one FDE."""
        cie = struct.pack("<I", 9) + b"\x00\x00\x00\x00" + b"\x01\x00\x01\x78\x10"
        id_at = len(cie) + 4
        width = "<I" if pointer_size == 4 else "<Q"
        body = struct.pack("<I", id_at)  # CIE pointer, relative to the id field
        # Encoding 0x00 sizes both the initial location and the range.
        body += struct.pack(width, start) + struct.pack(width, size) + b"\x00"
        return cie + struct.pack("<I", len(body)) + body

    def test_a_vouched_start_survives_a_noreturn_predecessor(self, monkeypatch) -> None:
        """Code ending in ``call abort`` runs into the next function with no
        ``ret``; the unwind table's word keeps that next function."""
        from rebrew.binary.discover import _validate_and_refine

        def _iter(info, va, size):
            yield (va, size - 5, "mov", "")
            yield (va + size - 5, 5, "call", "")

        monkeypatch.setattr("rebrew.binary.discover.iter_decoded", _iter)
        funcs = [(0x401000, 0, "dies"), (0x401020, 0, "next")]
        assert [va for va, _s, _n in _validate_and_refine(None, funcs)] == [0x401000]
        kept = _validate_and_refine(None, funcs, vouched=frozenset({0x401020}))
        assert [va for va, _s, _n in kept] == [0x401000, 0x401020]


def test_elf_symbols_warns_on_unreadable_binary(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    import logging

    from rebrew.binary.discover import elf_function_symbols

    missing = tmp_path / "absent.elf"
    with caplog.at_level(logging.WARNING, logger="rebrew.binary.discover"):
        assert elf_function_symbols(missing) == []
    assert "elf symbols discoverer" in caplog.text and str(missing) in caplog.text


def test_elf_symbols_inside_a_section_overlapped_by_a_shorter_one(tmp_path: Path) -> None:
    """A short code section starting inside .text does not hide the .text symbols after it."""
    import shutil
    import struct
    import subprocess

    import lief

    from rebrew.binary.discover import elf_function_symbols

    cc = shutil.which("cc")
    if not cc:
        pytest.skip("needs a C compiler")
    src = tmp_path / "p.c"
    src.write_text(
        "__attribute__((noinline)) int a(int x) { return x * 3 + 1; }\n"
        "int main(int argc, char **argv) { (void)argv; return a(argc); }\n",
        encoding="utf-8",
    )
    exe = tmp_path / "p"
    subprocess.run([cc, "-O1", "-o", str(exe), str(src)], check=True, capture_output=True)
    elf = lief.ELF.parse(str(exe))
    if elf is None or (elf.header.identity_class.name, elf.header.identity_data.name) != (
        "ELF64",
        "LSB",
    ):
        pytest.skip("needs a little-endian 64-bit ELF toolchain")
    text = elf.get_section(".text")
    names = [section.name for section in elf.sections]
    if ".fini" not in names:
        pytest.skip("toolchain emits no .fini")
    in_text = {
        name
        for va, _size, name in elf_function_symbols(exe)
        if text.virtual_address <= va < text.virtual_address + text.size
    }
    assert {"a", "main"} <= in_text
    # Move .fini's header to .text+4 with 4 bytes: a code section that ends before a and main.
    raw = bytearray(exe.read_bytes())
    entry = elf.header.section_header_offset + names.index(".fini") * elf.header.section_header_size
    struct.pack_into("<Q", raw, entry + 16, text.virtual_address + 4)
    struct.pack_into("<Q", raw, entry + 32, 4)
    patched = tmp_path / "p.patched"
    patched.write_bytes(raw)
    assert {name for _va, _size, name in elf_function_symbols(patched)} >= in_text


def test_a_stripped_elf_is_discovered_from_its_unwind_records(tmp_path: Path) -> None:
    """Every function of 8+ bytes of a stripped ELF, at its exact start and size."""
    import shutil
    import subprocess

    cc = shutil.which("cc") or shutil.which("gcc")
    if cc is None or shutil.which("nm") is None or shutil.which("strip") is None:
        pytest.skip("needs cc, nm and strip")
    src = tmp_path / "prog.c"
    src.write_text(
        "#include <stdlib.h>\n"
        "__attribute__((noinline)) static void die(int c) { if (c) abort(); }\n"
        "__attribute__((noinline)) static int twice(int x) { die(x < 0); return x * 2; }\n"
        "__attribute__((noinline)) static int table(int x) {\n"
        "  switch (x) { case 1: return 7; case 2: return 11; case 3: return 13; }\n"
        "  return twice(x) + 1; }\n"
        "int main(int argc, char **argv) { (void)argv; return table(argc) + twice(argc); }\n",
        encoding="utf-8",
    )
    full = tmp_path / "prog"
    subprocess.run([cc, "-O2", "-o", str(full), str(src)], check=True, capture_output=True)
    stripped = tmp_path / "prog.stripped"
    subprocess.run(["strip", "-o", str(stripped), str(full)], check=True, capture_output=True)
    symbols = subprocess.run(
        ["nm", "-S", str(full)],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    truth = {}
    for line in symbols.stdout.splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[2] in "tT" and int(parts[1], 16) >= 8:
            truth[int(parts[0], 16)] = int(parts[1], 16)
    found = {va: size for va, size, _name in discover_functions(stripped).functions}
    assert {va: found.get(va) for va in truth} == truth


def test_elf_defined_symbols_preserve_extents_without_rizin(tmp_path: Path, monkeypatch) -> None:
    import shutil
    import subprocess

    import lief

    from rebrew.binary import discover

    cc = shutil.which("cc")
    if not cc:
        pytest.skip("needs a C compiler")
    source = tmp_path / "symbols.c"
    # printf forces a PLT stub; without it this binary has no .plt and
    # the PLT-exclusion assert below never runs.
    source.write_text(
        "#include <stdio.h>\n__attribute__((noinline)) int checksum(int a) { return a * 17 + 3; }\n"
        'int main(void) { printf("%d", checksum(2)); return 0; }\n'
    )
    binary = tmp_path / "symbols"
    subprocess.run([cc, "-O0", "-no-pie", "-o", str(binary), str(source)], check=True)
    monkeypatch.setattr(
        discover,
        "_DISCOVERER_MAP",
        {**discover._DISCOVERER_MAP, "rizin aaa": lambda _: [], "rizin aa;aap": lambda _: []},
    )
    elf = lief.ELF.parse(str(binary))
    assert elf is not None
    expected = {
        s.name: (s.value, s.size) for s in elf.symbols if s.name in {"checksum", "main", "_start"}
    }
    found = {name: (va, size) for va, size, name in discover.discover_functions(binary).functions}
    assert {name: found.get(name) for name in expected} == expected
    plt = elf.get_section(".plt")
    assert plt is not None, "printf call must produce a .plt section"
    assert not any(
        plt.virtual_address <= va < plt.virtual_address + plt.size for va, _ in found.values()
    )


def test_a_stripped_x64_pe_is_discovered_from_its_pdata(tmp_path: Path) -> None:
    """Every non-leaf function of a stripped x64 PE, at its exact start."""
    import shutil
    import subprocess

    cc = shutil.which("x86_64-w64-mingw32-gcc")
    nm = shutil.which("x86_64-w64-mingw32-nm")
    strip = shutil.which("x86_64-w64-mingw32-strip")
    if cc is None or nm is None or strip is None:
        pytest.skip("needs the x86_64-w64-mingw32 toolchain")
    src = tmp_path / "prog.c"
    src.write_text(
        "#include <stdio.h>\n"
        '__attribute__((noinline)) static int scale(int x) { printf("%d\\n", x); return x * 3; }\n'
        "__attribute__((noinline)) static int both(int x) { return scale(x) + scale(x + 1); }\n"
        "int main(int argc, char **argv) { (void)argv; return both(argc); }\n",
        encoding="utf-8",
    )
    full = tmp_path / "prog.exe"
    subprocess.run([cc, "-O2", "-o", str(full), str(src)], check=True, capture_output=True)
    stripped = tmp_path / "stripped.exe"
    subprocess.run([strip, "-o", str(stripped), str(full)], check=True, capture_output=True)
    symbols = subprocess.run(
        [nm, str(full)],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    ).stdout
    wanted = {"scale", "both", "main"}
    truth = {
        int(parts[0], 16)
        for parts in (line.split() for line in symbols.splitlines())
        if len(parts) == 3 and parts[2] in wanted
    }
    assert len(truth) == len(wanted)
    found = {va for va, _size, _name in discover_functions(stripped).functions}
    assert truth <= found


class TestCapstoneSweepRawData:
    def test_bytes_past_text_raw_data_are_not_decoded(self, tmp_path: Path) -> None:
        """A .text whose VirtualSize exceeds SizeOfRawData has no file bytes past the raw data.

        The next section's bytes or the overlay sit there; a call decoded from them
        must not become a function start.
        """
        from rebrew.binary.discover import _capstone_sweep

        data = bytearray((Path(__file__).parent / "fixtures" / "mini_pe.exe").read_bytes())
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        count = struct.unpack_from("<H", data, pe + 6)[0]
        optional = struct.unpack_from("<H", data, pe + 20)[0]
        image_base = struct.unpack_from("<I", data, pe + 24 + 28)[0]
        headers = [pe + 24 + optional + 40 * i for i in range(count)]
        hdr = next(h for h in headers if bytes(data[h : h + 8]).rstrip(b"\0") == b".text")
        _vsize, rva, raw_size, raw_ptr = struct.unpack_from("<IIII", data, hdr + 8)
        grow = 0x40
        # File bytes after the raw data keep the virtual span inside the file.
        data += bytes(max(0, raw_ptr + raw_size + grow - len(data)))
        struct.pack_into("<I", data, hdr + 8, raw_size + grow)
        site, target = rva + raw_size, rva + raw_size + grow - 8
        data[raw_ptr + raw_size - 16 : raw_ptr + raw_size] = b"\x90" * 16
        data[raw_ptr + raw_size : raw_ptr + raw_size + 5] = b"\xe8" + struct.pack(
            "<i", target - (site + 5)
        )
        binary = tmp_path / "grown.exe"
        binary.write_bytes(bytes(data))
        starts = {va for va, _size, _name in _capstone_sweep(binary)}
        assert image_base + target not in starts
        assert image_base + rva in starts


class TestRecoveredBoundaryPadding:
    @pytest.mark.parametrize("padding", [b"", b"\x90", b"\xcc\xcc", b"\x90\xcc\x90"])
    @pytest.mark.parametrize("known_start", [False, True])
    def test_missing_start_is_after_padding(
        self, monkeypatch, padding: bytes, known_start: bool
    ) -> None:
        """Recovered callbacks start at their prologue, never the preceding fill."""
        from rebrew.binary.discover import _validate_and_refine

        # The original provider knows only the first and last functions.
        raw = b"\xc3" + padding + b"\x83\xec\x04\x83\xc4\x04\xc3" + b"\x90" + b"\xc3"
        start = 1 + len(padding)
        last = len(raw) - 1

        def instructions(info, va, size):
            if va == 0:
                yield (0, 1, "ret", "")
            elif va == start:
                yield (va, 3, "sub", "")
                yield (va + 3, 3, "add", "")
                yield (va + 6, 1, "ret", "")
            elif va == last:
                yield (va, 1, "ret", "")

        monkeypatch.setattr("rebrew.binary.discover.iter_decoded", instructions)
        candidates = [(0, 0, "first"), (last, 0, "last")]
        if known_start:
            candidates.append((start, 0, f"fcn.{start:x}"))
        out = _validate_and_refine(_mk_info(raw), candidates)
        assert out == [(0, 1, "first"), (start, 7, f"fcn.{start:x}"), (last, 1, "last")]

    @pytest.mark.parametrize("raw", [b"\x90\x90\x01\xc0", b"\xcc\xcc\x00\x00"])
    def test_padding_without_a_prologue_is_not_a_start(self, raw: bytes) -> None:
        from rebrew.binary.discover import _function_start

        assert _function_start(_mk_info(raw), 0) is None


class TestDiscoveryCliInputs:
    def test_explicit_binary_runs_without_a_project(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import json

        from typer.testing import CliRunner

        # Before the stub: importing the umbrella imports every command
        # module, and one that binds require_config at import (rename) would
        # keep the stub for the rest of the process.
        from rebrew.app.main import app
        from rebrew.binary import discover

        monkeypatch.chdir(tmp_path)
        binary = tmp_path / "standalone.bin"
        binary.write_bytes(b"binary")
        output = tmp_path / "functions.json"
        seen: list[Path] = []

        def _discover(path: Path, *, min_size: int) -> discover.Discovery:
            seen.append(path)
            return discover.Discovery([(0x1000, 12, "func")], {"test": 1})

        def _unexpected(**kwargs: object) -> None:
            pytest.fail("an explicit standalone binary tried to load project configuration")

        monkeypatch.setattr("rebrew.cli.require_config", _unexpected)
        monkeypatch.setattr(discover, "discover_functions", _discover)
        result = CliRunner().invoke(
            app, ["binary", "functions", str(binary), "--output", str(output), "--json"]
        )
        assert result.exit_code == 0, result.output
        assert seen == [binary]
        assert cli_payload(result)["binary"] == str(binary)
        assert json.loads(output.read_text()) == [{"va": 0x1000, "size": 12, "name": "func"}]

    def test_limit_offset_and_truncated(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.binary import discover

        monkeypatch.chdir(tmp_path)
        binary = tmp_path / "standalone.bin"
        binary.write_bytes(b"binary")
        funcs = [(0x1000 + i * 0x10, 10, f"f{i}") for i in range(5)]

        def _discover(path: Path, *, min_size: int) -> discover.Discovery:
            return discover.Discovery(funcs, {"test": 1})

        monkeypatch.setattr(discover, "discover_functions", _discover)
        result = CliRunner().invoke(
            discover.app, ["--json", "--limit", "2", "--offset", "1", str(binary)]
        )
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["functions"] == 5
        assert data["offset"] == 1
        assert data["limit"] == 2
        assert data["truncated"] is True
        assert [item["name"] for item in data["items"]] == ["f1", "f2"]
        assert [item["name"] for item in data["sample"]] == ["f1", "f2"]

    def test_fields_project_items_and_sample(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.binary import discover

        binary = tmp_path / "standalone.bin"
        binary.write_bytes(b"binary")
        funcs = [(0x1000 + i * 0x10, 10, f"f{i}") for i in range(3)]
        monkeypatch.setattr(
            discover,
            "discover_functions",
            lambda _path, *, min_size: discover.Discovery(funcs, {"test": 1}),
        )
        result = CliRunner().invoke(
            discover.app, ["--json", "--limit", "2", "--fields", "name,va", str(binary)]
        )
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert {"binary", "functions", "sources", "output", "offset", "limit", "truncated"} <= set(
            data
        )
        assert data["items"] == [
            {"name": "f0", "va": "0x00001000"},
            {"name": "f1", "va": "0x00001010"},
        ]
        assert data["sample"] == data["items"]

    def test_unknown_fields_fail_before_binary_resolution(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.binary import discover

        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(
            "rebrew.binary.discover.resolve_binary_arg",
            lambda *_args, **_kwargs: pytest.fail(
                "field validation must precede binary resolution"
            ),
        )
        result = CliRunner().invoke(discover.app, ["--json", "--fields", "va,not_a_field"])
        assert result.exit_code == 2, result.output
        error = cli_payload(result)
        assert "--fields" in error["error"]
        assert "not_a_field" in error["error"]

    def test_unpaged_is_not_truncated(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.binary import discover

        monkeypatch.chdir(tmp_path)
        binary = tmp_path / "standalone.bin"
        binary.write_bytes(b"binary")

        def _discover(path: Path, *, min_size: int) -> discover.Discovery:
            return discover.Discovery([(0x1000, 10, "f0")], {"test": 1})

        monkeypatch.setattr(discover, "discover_functions", _discover)
        result = CliRunner().invoke(discover.app, ["--json", str(binary)])
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["truncated"] is False
        assert data["offset"] == 0
        assert data["limit"] is None
        assert [item["name"] for item in data["items"]] == ["f0"]

    @pytest.mark.parametrize("flag", ["--limit", "--offset"])
    def test_negative_pagination_is_usage_error_before_discovery(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, flag: str
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.binary import discover

        monkeypatch.chdir(tmp_path)
        binary = tmp_path / "standalone.bin"
        binary.write_bytes(b"binary")
        monkeypatch.setattr(
            "rebrew.binary.discover.resolve_binary_arg",
            lambda *_args, **_kwargs: pytest.fail("pagination validation must precede resolution"),
        )
        result = CliRunner().invoke(discover.app, ["--json", flag, "-1", str(binary)])
        assert result.exit_code == 2, result.output
        assert flag in cli_payload(result)["error"]

    @pytest.mark.parametrize("target, expected", [(None, "server"), ("client", "client")])
    def test_project_target_is_resolved_before_discovery(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str | None, expected: str
    ) -> None:

        from bin_util import make_pe
        from typer.testing import CliRunner

        from rebrew.binary import discover

        monkeypatch.chdir(tmp_path)
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "server"\n'
            '[targets.server]\nbinary = "server.bin"\n'
            '[targets.client]\nbinary = "client.bin"\n'
        )
        for name in ("server", "client"):
            (tmp_path / f"{name}.bin").write_bytes(make_pe(b"\xc3"))
        seen: list[Path] = []

        def _discover(path: Path, *, min_size: int) -> discover.Discovery:
            seen.append(path)
            return discover.Discovery([(0x1000, 12, "func")], {"test": 1})

        monkeypatch.setattr(discover, "discover_functions", _discover)
        args = ["--json"]
        if target is not None:
            args.extend(["--target", target])
        result = CliRunner().invoke(discover.app, args)
        assert result.exit_code == 0, result.output
        binary = tmp_path / f"{expected}.bin"
        assert seen == [binary]
        assert cli_payload(result)["binary"] == str(binary)

    def test_missing_project_binary_fails_before_discovery_or_output(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        from typer.testing import CliRunner

        from rebrew.binary import discover

        monkeypatch.chdir(tmp_path)
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "server"\n[targets.server]\nbinary = "missing.bin"\n'
        )
        output = tmp_path / "functions.json"

        def _unexpected(*args: object, **kwargs: object) -> None:
            pytest.fail("a missing project binary reached discovery")

        monkeypatch.setattr(discover, "discover_functions", _unexpected)
        result = CliRunner().invoke(discover.app, ["--output", str(output), "--json"])
        assert result.exit_code == 2, result.output
        # The refused run writes no functions file.
        assert not output.exists()
        assert "target binary missing" in cli_payload(result)["error"]


class TestRunProvidersStartedFutures:
    """Concurrent providers run once; results bind by name, not completion."""

    def test_started_futures_run_exactly_once(self, tmp_path: Path) -> None:
        import threading
        import time
        from concurrent.futures import ThreadPoolExecutor

        from rebrew.binary.discover import Discovery, _run_providers

        binary = tmp_path / "x.bin"
        binary.write_bytes(b"\x90" * 16)
        lock = threading.Lock()
        calls: list[str] = []
        completed_providers: list[str] = []
        gate = threading.Event()

        def _provider(name: str, rows: list[tuple[int, int, str]], delay: float):
            def _fn(_binary: Path) -> list[tuple[int, int, str]]:
                with lock:
                    calls.append(name)
                # "rizin aaa" blocks until "rizin aa;aap" has completed,
                # so completion provably leaves submission order; the old
                # 0.05s sleep recorded entry order under lock instead.
                if name == "rizin aa;aap":
                    with lock:
                        completed_providers.append(name)
                    gate.set()
                    return rows
                if name == "rizin aaa":
                    gate.wait(timeout=5)
                    with lock:
                        completed_providers.append(name)
                    return rows
                time.sleep(delay)
                with lock:
                    completed_providers.append(name)
                return rows

            return _fn

        providers = {
            "rizin aaa": _provider("rizin aaa", [(0x1000, 16, "_a")], 0.05),
            "rizin aa;aap": _provider("rizin aa;aap", [(0x2000, 16, "_b")], 0.0),
            "eh_frame": _provider("eh_frame", [(0x3000, 16, "_c")], 0.0),
        }
        names = ["rizin aaa", "rizin aa;aap", "eh_frame"]
        pool = ThreadPoolExecutor(max_workers=2)
        try:
            started = {
                name: pool.submit(providers[name], binary) for name in ("rizin aaa", "rizin aa;aap")
            }
            d = Discovery()
            out = _run_providers(names, binary, d, providers=providers, started=started)
        finally:
            pool.shutdown(wait=True)
        # The slow first provider still binds to its own name; the serial
        # provider runs inline once; nobody runs twice.
        assert out == {
            "rizin aaa": [(0x1000, 16, "_a")],
            "rizin aa;aap": [(0x2000, 16, "_b")],
            "eh_frame": [(0x3000, 16, "_c")],
        }
        assert sorted(calls) == sorted(names)
        assert len(calls) == len(names)
        # Planted fault: dropping the first provider must fail the every-job compare.
        assert sorted(calls) != sorted(names[1:])
        assert d.sources == {"rizin aaa": 1, "rizin aa;aap": 1, "eh_frame": 1}
        # Witness: the second provider completed before the first.
        assert completed_providers.index("rizin aa;aap") < completed_providers.index("rizin aaa")


def test_the_sources_of_functions_are_named_in_words() -> None:
    from rebrew.binary.discover import _source_counts

    counts = {"eh_frame": 23, "elf symbols": 28, "capstone sweep": 1700, "rizin aaa": 4, "pdata": 0}
    assert _source_counts(counts) == [
        "23 from eh_frame",
        "28 from ELF symbols",
        "1,700 from a capstone sweep",
    ]
