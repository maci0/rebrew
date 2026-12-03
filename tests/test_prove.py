"""test_prove.py — Unit tests for rebrew.matching.prove.

Tests cover prototype parsing, resolve_source, argument constraints,
Win32 SimProcedure registry, and CLI behaviour.
The prove_equivalence() function requires angr (heavy optional dep) and
cannot be unit-tested without it; those paths are covered by integration
tests that are skipped when angr is absent.
"""

from __future__ import annotations

import importlib.util
import logging
import tomllib
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cache_util import cache_text
from cli_json import cli_payload
from source_util import write_source, write_store_fixture
from typer.testing import Result

from rebrew.matching.prove import (
    _apply_arg_constraints,
    _parse_prototype,
    angr_available,
    prove_equivalence,
)

FIXTURES = Path(__file__).parent / "fixtures"

has_angr = importlib.util.find_spec("angr") is not None

# ---------------------------------------------------------------------------
# _parse_prototype
# ---------------------------------------------------------------------------


class TestParsePrototype:
    def test_cdecl_no_args(self) -> None:
        cc, n, w, is_void = _parse_prototype("int __cdecl foo(void)")
        assert cc == "cdecl"
        assert n == 0
        assert w == 32

    def test_cdecl_with_args(self) -> None:
        cc, n, w, is_void = _parse_prototype("int __cdecl foo(int a, int b, char *c)")
        assert cc == "cdecl"
        assert n == 3
        assert w == 32

    def test_stdcall(self) -> None:
        cc, n, w, is_void = _parse_prototype("BOOL __stdcall WinFunc(HWND hWnd, int nShowCmd)")
        assert cc == "stdcall"
        assert n == 2
        assert w == 32

    def test_thiscall(self) -> None:
        cc, n, w, is_void = _parse_prototype("int __thiscall CClass::Method(int x)")
        assert cc == "thiscall"
        assert n == 1
        assert w == 32

    def test_fastcall(self) -> None:
        cc, n, w, is_void = _parse_prototype("void __fastcall fast_func(int a, int b, int c)")
        assert cc == "fastcall"
        assert n == 3
        assert w == 32

    def test_no_calling_convention_defaults_to_cdecl(self) -> None:
        cc, n, w, is_void = _parse_prototype("int foo(int x)")
        assert cc == "cdecl"
        assert n == 1
        assert w == 32

    def test_empty_args(self) -> None:
        cc, n, w, is_void = _parse_prototype("void __cdecl bar()")
        assert cc == "cdecl"
        assert n == 0
        assert w == 32
        assert is_void

    def test_static_void_is_void(self) -> None:
        """A leading storage class must not hide the void return type: a void
        function leaves EAX undefined at exit, so comparing it yields a
        spurious "EAX differs" counterexample and the function can never be
        PROVEN (the raw declaration line carries `static`)."""
        for proto in (
            "static void f(void)",
            "static void __cdecl f(int a)",
            "extern void f(void)",
            "inline void f(void)",
        ):
            _cc, _n, _w, is_void = _parse_prototype(proto)
            assert is_void, proto
        # A non-void static function still reports a return value.
        _cc, _n, _w, is_void = _parse_prototype("static int f(void)")
        assert not is_void

    def test_winapi_and_vectorcall_stay_void(self) -> None:
        """A convention outside the four ``__`` names is part of the return
        type today, so ``void WINAPI foo(void)`` looks like it returns a
        value and the prover compares EAX."""
        cc, n, w, is_void = _parse_prototype("void WINAPI foo(void)")
        assert cc == "winapi"
        assert n == 0
        assert w == 32
        assert is_void

        cc, n, w, is_void = _parse_prototype("void __vectorcall foo(int a)")
        assert cc == "vectorcall"
        assert n == 1
        assert w == 32
        assert is_void

        cc, n, _w, is_void = _parse_prototype("static void CALLBACK foo(int a)")
        assert cc == "callback"
        assert n == 1
        assert is_void

        cc, n, _w, is_void = _parse_prototype("void APIENTRY foo(void)")
        assert cc == "apientry"
        assert n == 0
        assert is_void

        cc, n, _w, is_void = _parse_prototype("void __clrcall foo(void)")
        assert cc == "clrcall"
        assert is_void

        cc, n, _w, is_void = _parse_prototype("void REBREW_NAKED foo(void)")
        assert cc == "rebrew_naked"
        assert is_void

        cc, _n, _w, is_void = _parse_prototype("void _CRTIMP foo(void)")
        assert cc == "crtimp"
        assert is_void

        cc, n, _w, is_void = _parse_prototype("int WINAPI foo(int a)")
        assert cc == "winapi"
        assert n == 1
        assert not is_void

        cc, _n, _w, is_void = _parse_prototype("void * WINAPI foo(void)")
        assert cc == "winapi"
        assert is_void is False

        cc, _n, w, is_void = _parse_prototype("__int64 __vectorcall foo(void)")
        assert cc == "vectorcall"
        assert w == 64
        assert is_void is False

    def test_pointer_args_counted_correctly(self) -> None:
        cc, n, w, is_void = _parse_prototype("int __cdecl baz(int *p, char *q)")
        assert cc == "cdecl"
        assert n == 2
        assert w == 32

    def test_invalid_prototype_returns_defaults(self) -> None:
        cc, n, w, is_void = _parse_prototype("this is not a prototype")
        assert cc == "cdecl"
        assert n == 0
        assert w == 32
        assert is_void is False

    def test_empty_string_returns_defaults(self) -> None:
        cc, n, w, is_void = _parse_prototype("")
        assert cc == "cdecl"
        assert n == 0
        assert w == 32
        assert is_void is False

    def test_prototype_with_class_scope(self) -> None:
        """C++ style class::method prototype."""
        cc, n, w, is_void = _parse_prototype("int __cdecl Ns::Cls::Method(int a, int b)")
        assert cc == "cdecl"
        assert n == 2
        assert w == 32

    # --- 64-bit return type detection ---

    def test_long_long_return_is_64bit(self) -> None:
        _cc, _n, w, is_void = _parse_prototype("long long __cdecl foo(int a)")
        assert w == 64

    def test_int64_t_return_is_64bit(self) -> None:
        _cc, _n, w, is_void = _parse_prototype("int64_t __cdecl foo(void)")
        assert w == 64

    def test_uint64_t_return_is_64bit(self) -> None:
        _cc, _n, w, is_void = _parse_prototype("uint64_t __cdecl foo(void)")
        assert w == 64

    def test___int64_return_is_64bit(self) -> None:
        _cc, _n, w, is_void = _parse_prototype("__int64 __cdecl foo(int x, int y)")
        assert w == 64

    def test_long_double_return_is_64bit(self) -> None:
        """long double is conservatively marked 64-bit (returned via st0, but flagged)."""
        _cc, _n, w, is_void = _parse_prototype("long double __cdecl foo(void)")
        assert w == 64

    def test_void_return_is_32bit(self) -> None:
        _cc, _n, w, is_void = _parse_prototype("void __cdecl foo(void)")
        assert w == 32
        assert is_void is True

    def test_char_ptr_return_is_32bit(self) -> None:
        _cc, _n, w, is_void = _parse_prototype("char * __cdecl foo(int n)")
        assert w == 32
        assert is_void is False

    def test_void_pointer_return_is_not_void(self) -> None:
        """``void*`` returns a pointer (EAX is meaningful) — not a void function."""
        _cc, _n, w, is_void = _parse_prototype("void * __cdecl foo(void)")
        assert w == 32
        assert is_void is False

    def test_struct_ptr_return_is_32bit(self) -> None:
        _cc, _n, w, is_void = _parse_prototype("struct Foo * __cdecl foo(void)")
        assert w == 32

    def test_function_pointer_param_counts_as_one_arg(self) -> None:
        """Commas inside a function-pointer parameter must not inflate arg count."""
        cc, n, w, is_void = _parse_prototype("int __cdecl with_cb(int (*cb)(int, int), int x)")
        assert cc == "cdecl"
        assert n == 2
        assert w == 32
        assert is_void is False

    def test_function_pointer_param_with_inner_cc_keeps_outer_cc(self) -> None:
        cc, n, w, is_void = _parse_prototype(
            "void __stdcall with_cc_cb(int (__cdecl *cb)(int, int), char *s)"
        )
        assert cc == "stdcall"
        assert n == 2
        assert w == 32
        assert is_void is True

    def test_function_returning_function_pointer(self) -> None:
        cc, n, w, is_void = _parse_prototype("int (*__cdecl ret_fn(int a))(int, int)")
        assert cc == "cdecl"
        assert n == 1
        assert w == 32
        assert is_void is False


class TestVoidFunctionGuard:
    """void functions leave EAX undefined — prove must not compare it.

    ``check_eax=False`` with no watched VAs would make the equivalence check
    trivially true (an empty disjunction is unsatisfiable), so it must be
    refused up front; with watched VAs it proceeds and compares memory only.
    """

    def test_void_without_watch_vas_refused(self) -> None:
        proven, msg = prove_equivalence(
            b"\xc3", b"\xc3", None, "void __cdecl foo(void)", check_eax=False
        )
        assert proven is False
        assert "no --watch-va" in msg

    @pytest.mark.skipif(
        not has_angr,
        reason="angr not installed (run 'uv sync --all-extras' to enable prove tests)",
    )
    def test_void_with_watch_vas_not_refused(self) -> None:
        # Guard passes; angr executes and reports what it compared (the exact
        # equivalence verdict depends on the blobs, but the refusal message
        # must be absent and the label must mention the watched memory).
        proven, msg = prove_equivalence(
            b"\xc3",
            b"\xc3",
            None,
            "void __cdecl foo(void)",
            check_eax=False,
            watched_vas=[0x1000],
        )
        assert "no --watch-va" not in msg
        assert not (proven is False and "nothing to compare" in msg)


# ---------------------------------------------------------------------------
# CLI — status guard
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not has_angr,
    reason="angr not installed (run 'uv sync --all-extras' to enable prove tests)",
)
class TestProveCLIStatusGuard:
    """The CLI accepts NEAR_MATCHING, SIZE_MISMATCH, and blocker-documented
    STUBs. An owned verification cache can supply the effective status.

    Invocation pattern matters: options must precede the positional SOURCE
    (``--json --target GAME foo.c``), and the process must run inside the
    project dir (``monkeypatch.chdir``) — the old source-first form made
    typer reject the call as "No such command", silently passing every test.
    """

    def _make_project(self, tmp_path: Path, status: str) -> tuple[Path, Path]:
        """Create a minimal rebrew project with one .c file at the given status."""
        toml = tmp_path / "rebrew-project.toml"
        write_store_fixture(
            toml, '[targets.GAME]\nbinary = "game.exe"\nreversed_dir = "src"\nsource_ext = ".c"\n'
        )
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        src = src_dir / "foo.c"
        write_source(
            src,
            "/* ADDRESS: GAME 0x00001000 */\nint __cdecl foo(void) { return 0; }\n",
            metadata_fields={"GAME.0x00001000": {"kind": "FUNCTION"}},
        )
        # Write status to metadata — cfg.metadata_dir is reversed_dir.parent,
        # i.e. the project root for reversed_dir="src".
        metadata_toml = tmp_path / "rebrew-functions.toml"
        write_store_fixture(
            metadata_toml, f'format = 3\n["GAME.0x00001000"]\nstatus = "{status}"\nsize = 16\n'
        )
        # Real PE fixture (parseable) — downstream needs a valid binary.
        import shutil

        shutil.copy(FIXTURES / "mini_pe.exe", tmp_path / "game.exe")
        return tmp_path, src

    def _invoke(self, proj_dir: Path, src: Path, monkeypatch: pytest.MonkeyPatch):
        from typer.testing import CliRunner

        from rebrew.matching.prove import app

        monkeypatch.chdir(proj_dir)
        return CliRunner().invoke(
            app,
            ["--json", "--target", "GAME", str(src)],
            catch_exceptions=False,
        )

    def test_rejects_exact_status(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        proj_dir, src = self._make_project(tmp_path, "EXACT")
        result = self._invoke(proj_dir, src, monkeypatch)
        assert result.exit_code != 0
        assert "expected NEAR_MATCHING or SIZE_MISMATCH" in result.output

    def test_rejects_stub_status(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        proj_dir, src = self._make_project(tmp_path, "STUB")
        result = self._invoke(proj_dir, src, monkeypatch)
        assert result.exit_code != 0
        assert "expected NEAR_MATCHING or SIZE_MISMATCH" in result.output

    def test_blocker_documented_stub_passes_gate(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A STUB with a blocker is a developed function parked at a wall
        (bytes differ structurally, semantics implemented) — the prove
        contract. It must pass the gate; a bare placeholder STUB stays
        rejected. Regression: blocker-documented STUBs (classifier <60% on a
        real body) could never reach prove to earn PROVEN."""
        proj_dir, src = self._make_project(tmp_path, "STUB")
        toml = proj_dir / "rebrew-functions.toml"
        write_store_fixture(
            toml,
            'format = 3\n["GAME.0x00001000"]\nstatus = "STUB"\nsize = 16\nblocker = "scheduler phase shift, instruction-identical to reference"\n',
        )
        result = self._invoke(proj_dir, src, monkeypatch)
        assert result.exit_code != 0
        # The gate passed; any failure is downstream (angr/compile), never the
        # status rejection.
        assert "expected NEAR_MATCHING" not in result.output

    def test_stub_with_cached_near_matching_passes_gate(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Effective-status overlay: a STUB whose verify-cache entry says
        NEAR_MATCHING (measured truth — the metadata STATUS lags) must pass
        prove's gate.  Regression: flag-swept functions stayed STUB in
        metadata while the cache said NEAR_MATCHING, so prove refused them."""

        from rebrew.config import load_config
        from rebrew.verify.hash import compiler_config_hash, headers_hash

        proj_dir, src = self._make_project(tmp_path, "STUB")
        # Write an identity-matching verify cache claiming NEAR_MATCHING for the
        # VA: the overlay is consulted only for a cache the project owns, so a
        # foreign one would be ignored and the gate would reject on metadata.
        cfg = load_config(proj_dir, target="GAME")
        va = 0x1000
        cache_dir = proj_dir / ".rebrew"
        cache_dir.mkdir(exist_ok=True)
        (cache_dir / "verify_cache.toml").write_text(
            cache_text(
                {
                    "version": 2,
                    "compiler_hash": compiler_config_hash(cfg),
                    "headers_hash": headers_hash(cfg),
                    "target": "GAME",
                    "entries": {
                        f"0x{va:08x}": {
                            "source_hash": "",
                            "mtime_ns": 0,
                            "status": "NEAR_MATCHING",
                            "va": f"0x{va:08x}",
                            "size": 100,
                            "filepath": src.name,
                            "name": "f",
                            "message": "",
                            "passed": False,
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        result = self._invoke(proj_dir, src, monkeypatch)
        assert result.exit_code != 0
        # The gate passed (cache said NEAR_MATCHING); any failure is
        # downstream (angr/compile), never the status rejection.
        assert "expected NEAR_MATCHING" not in result.output

    def test_corrupt_verify_cache_warns_and_falls_back_to_metadata(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """A corrupt verify cache is reported, not mistaken for a cold start:
        the gate falls back to the metadata STATUS (STUB -> rejected) and the
        ignored cache is named in a warning."""
        proj_dir, src = self._make_project(tmp_path, "STUB")
        cache_dir = proj_dir / ".rebrew"
        cache_dir.mkdir(exist_ok=True)
        (cache_dir / "verify_cache.toml").write_text("{not json", encoding="utf-8")
        with caplog.at_level(logging.WARNING):
            result = self._invoke(proj_dir, src, monkeypatch)
        assert result.exit_code != 0
        assert "expected NEAR_MATCHING" in result.output
        assert "Ignoring corrupt verify cache" in caplog.text

    def test_accepts_size_mismatch_status(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """SIZE_MISMATCH passes the gate (bytes differ structurally — the
        prove contract) and reaches the pipeline instead of being rejected
        like EXACT/STUB."""
        proj_dir, src = self._make_project(tmp_path, "SIZE_MISMATCH")
        result = self._invoke(proj_dir, src, monkeypatch)
        assert result.exit_code != 0
        # The gate passed; any failure is downstream (angr/compile), never the
        # status rejection.
        assert "expected NEAR_MATCHING" not in result.output

    def test_counterexample_written_to_note(self, tmp_path: Path) -> None:
        """A Z3 counterexample persists as a metadata NOTE for the reverser."""
        from types import SimpleNamespace

        from rebrew.matching.prove import _record_prove_counterexample
        from rebrew.metadata.functions import load_metadata

        cfg = SimpleNamespace(metadata_dir=tmp_path)
        ann = SimpleNamespace(module="GAME", va=0x1000)
        _record_prove_counterexample(
            cfg, ann, "Z3 found a satisfying assignment where EAX differs; EAX=0 vs 4"
        )
        entry = load_metadata(tmp_path).get(("GAME", 0x1000), {})
        assert "prove:" in (entry.get("note") or "")
        assert "EAX=0 vs 4" in entry.get("note", "")

    def test_counterexample_not_written_for_timeout(self, tmp_path: Path) -> None:
        """Timeout/path-explosion messages carry no counterexample — no note."""
        from types import SimpleNamespace

        from rebrew.matching.prove import _record_prove_counterexample
        from rebrew.metadata.functions import load_metadata

        cfg = SimpleNamespace(metadata_dir=tmp_path)
        ann = SimpleNamespace(module="GAME", va=0x1000)
        _record_prove_counterexample(
            cfg, ann, "No terminal states reached for original binary (timeout)"
        )
        assert load_metadata(tmp_path).get(("GAME", 0x1000), {}).get("note") is None

    def test_counterexample_does_not_clobber_existing_note(self, tmp_path: Path) -> None:
        """A reverser's own note is never overwritten by the prove note."""
        from types import SimpleNamespace

        from rebrew.matching.prove import _record_prove_counterexample
        from rebrew.metadata.functions import load_metadata, update_field

        update_field(tmp_path, 0x1000, "note", "mine: hand analysis", module="GAME")
        cfg = SimpleNamespace(metadata_dir=tmp_path)
        ann = SimpleNamespace(module="GAME", va=0x1000)
        _record_prove_counterexample(
            cfg, ann, "Z3 found a satisfying assignment where EAX differs; EAX=1 vs 9"
        )
        entry = load_metadata(tmp_path).get(("GAME", 0x1000), {})
        assert entry.get("note") == "mine: hand analysis"

    def test_counterexample_note_cleared_on_success(self, tmp_path: Path) -> None:
        """The success path's inverse removes the prove-owned NOTE, matching
        the write-side pin: record, then clear, leaves no note behind."""
        from types import SimpleNamespace

        from rebrew.matching.prove import _clear_prove_counterexample, _record_prove_counterexample
        from rebrew.metadata.functions import load_metadata

        cfg = SimpleNamespace(metadata_dir=tmp_path)
        ann = SimpleNamespace(module="GAME", va=0x1000)
        _record_prove_counterexample(
            cfg, ann, "Z3 found a satisfying assignment where EAX differs; EAX=0 vs 4"
        )
        assert load_metadata(tmp_path).get(("GAME", 0x1000), {}).get("note")
        _clear_prove_counterexample(cfg, ann)
        assert load_metadata(tmp_path).get(("GAME", 0x1000), {}).get("note") is None

    def test_counterexample_clear_spares_foreign_note_and_missing_entry(
        self, tmp_path: Path
    ) -> None:
        """Clearing without a note is a no-op, and a reverser's own note (no
        ``prove: `` prefix) survives — the inverse may only retract what the
        module wrote."""
        from types import SimpleNamespace

        from rebrew.matching.prove import _clear_prove_counterexample
        from rebrew.metadata.functions import load_metadata, update_field

        cfg = SimpleNamespace(metadata_dir=tmp_path)
        ann = SimpleNamespace(module="GAME", va=0x1000)
        _clear_prove_counterexample(cfg, ann)  # no entry yet: must not raise
        update_field(tmp_path, 0x1000, "note", "mine: hand analysis", module="GAME")
        _clear_prove_counterexample(cfg, ann)
        entry = load_metadata(tmp_path).get(("GAME", 0x1000), {})
        assert entry.get("note") == "mine: hand analysis"


@pytest.mark.skipif(
    not has_angr,
    reason="angr not installed (run 'uv sync --all-extras' to enable prove tests)",
)
class TestWin32SimProcedures:
    """Verify the Win32 SimProcedure registry is populated correctly."""

    def test_registry_populated(self) -> None:
        from rebrew.matching.prove_simprocs import get_win32_simprocs

        procs = get_win32_simprocs()
        assert isinstance(procs, dict)
        assert len(procs) > 50  # should have ~80+ entries

    def test_common_apis_present(self) -> None:
        from rebrew.matching.prove_simprocs import get_win32_simprocs

        procs = get_win32_simprocs()
        for name in (
            "memcpy",
            "strlen",
            "CreateFileA",
            "SendMessageA",
            "HeapAlloc",
            "HeapFree",
            "GetLastError",
            "CloseHandle",
            "EnterCriticalSection",
            "lstrlenA",
        ):
            assert name in procs, f"Missing SimProcedure for {name}"

    def test_all_are_simproc_subclasses(self) -> None:
        import angr

        from rebrew.matching.prove_simprocs import get_win32_simprocs

        procs = get_win32_simprocs()
        for name, cls in procs.items():
            assert issubclass(cls, angr.SimProcedure), (
                f"{name} -> {cls} is not a SimProcedure subclass"
            )

    def test_concurrent_initialization(self) -> None:
        """Concurrent callers must receive the fully initialized registry without torn reads."""
        import threading

        from thread_util import join_all

        import rebrew.matching.prove_simprocs as sp

        old = sp._WIN32_SIMPROCS
        try:
            sp._WIN32_SIMPROCS = None
            results: list[dict[str, type]] = []
            barrier = threading.Barrier(8)

            def _worker() -> None:
                barrier.wait()
                results.append(sp.get_win32_simprocs())

            threads = [threading.Thread(target=_worker, daemon=True) for _ in range(8)]
            for t in threads:
                t.start()
            join_all(threads)

            assert len(results) == 8
            for r in results:
                assert "memcpy" in r
                assert len(r) > 50
        finally:
            sp._WIN32_SIMPROCS = old

    def test_shared_symbolic_return_across_projects(self) -> None:
        """Two projects calling the same Win32 API SimProc with a shared table
        must observe the same BVS for the same call index (and distinct BVSs
        for separate calls), while preserving API return constraints."""
        import io

        import angr
        from angr import claripy

        from rebrew.matching.prove_simprocs import get_win32_simprocs

        procs = get_win32_simprocs()
        handle_cls = procs["CreateFileA"]
        assert handle_cls.__name__ == "ReturnSymbolicHandle"
        # Two consecutive calls to [0x2000], xor their results into eax:
        #   call dword ptr [0x2000]; mov ebx, eax; call dword ptr [0x2000]; xor eax, ebx; ret
        blob = bytes.fromhex("FF 15 00 20 00 00 89 C3 FF 15 00 20 00 00 31 D8 C3")
        shared: dict[tuple[int | None, int], Any] = {}
        results = []
        for _ in range(2):
            proj = angr.Project(
                io.BytesIO(blob),
                main_opts={"backend": "blob", "arch": "x86", "base_addr": 0, "entry_point": 0},
                auto_load_libs=False,
            )
            proj.hook(0xDEAD0000, handle_cls(shared_returns=shared), length=1)
            proj.hook(0xBAADF00D, angr.SIM_PROCEDURES["stubs"]["PathTerminator"](), length=0)
            st = proj.factory.call_state(
                0,
                cc=angr.calling_conventions.SimCCCdecl(proj.arch),
                prototype=angr.sim_type.SimTypeFunction([], angr.sim_type.SimTypeInt(signed=False)),
                ret_addr=0xBAADF00D,
                stack_base=0x7FFF0000,
            )
            st.memory.store(0x2000, claripy.BVV(0xDEAD0000, 32), endness="Iend_LE")
            sm = proj.factory.simgr(st)
            sm.run()
            results.append(sm.deadended[0])

        # Same call sequence across both projects yields identical symbolic EAX
        solver = claripy.Solver()
        for c in results[0].solver.constraints:
            solver.add(c)
        for c in results[1].solver.constraints:
            solver.add(c)
        assert not solver.satisfiable(
            extra_constraints=[results[0].regs.eax != results[1].regs.eax]
        )
        # Two calls in one function got distinct BVSs, so eax ^ ebx can be non-zero
        assert solver.satisfiable(extra_constraints=[results[0].regs.eax != 0])
        assert len(shared) == 2

    def test_alloc_zeroed_clears_256_bytes(self) -> None:
        """SimAllocZeroed zeroes the full 256-byte allocation in one store."""
        import io

        import angr
        from angr import claripy

        from rebrew.matching.prove_simprocs import get_win32_simprocs

        alloc_cls = get_win32_simprocs()["LocalAlloc"]
        blob = bytes.fromhex("FF 15 00 20 00 00 C3")
        proj = angr.Project(
            io.BytesIO(blob),
            main_opts={"backend": "blob", "arch": "x86", "base_addr": 0, "entry_point": 0},
            auto_load_libs=False,
        )
        proj.hook(0xDEAD0000, alloc_cls(), length=1)
        proj.hook(0xBAADF00D, angr.SIM_PROCEDURES["stubs"]["PathTerminator"](), length=0)
        st = proj.factory.call_state(
            0,
            cc=angr.calling_conventions.SimCCCdecl(proj.arch),
            prototype=angr.sim_type.SimTypeFunction([], angr.sim_type.SimTypeInt(signed=False)),
            ret_addr=0xBAADF00D,
            stack_base=0x7FFF0000,
        )
        st.memory.store(0x2000, claripy.BVV(0xDEAD0000, 32), endness="Iend_LE")
        sm = proj.factory.simgr(st)
        sm.run()
        end = sm.deadended[0]
        ptr = end.solver.eval(end.regs.eax)
        assert end.solver.eval(end.memory.load(ptr, 256)) == 0


# ---------------------------------------------------------------------------
# Argument constraints
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def angr_project() -> Any:
    """One shared blob Project for the constraint tests.

    Project construction dominates per-test cost (~15 tests, timeout=30
    each); every test below takes a fresh blank state from this project,
    so constraints never leak between tests.
    """
    import io

    import angr

    return angr.Project(
        io.BytesIO(b"\xc3"),
        main_opts={"backend": "blob", "arch": "x86", "base_addr": 0, "entry_point": 0},
        auto_load_libs=False,
    )


def _fresh_state_args(project: Any, n_args: int = 4) -> tuple[Any, list[Any]]:
    """Fresh blank state + symbolic args from the shared project."""
    from angr import claripy

    return project.factory.blank_state(addr=0), [claripy.BVS(f"arg_{i}", 32) for i in range(n_args)]


@pytest.mark.skipif(
    not has_angr,
    reason="angr not installed (run 'uv sync --all-extras' to enable prove tests)",
)
class TestApplyArgConstraints:
    """Test _apply_arg_constraints with real angr state objects."""

    @pytest.mark.parametrize(
        ("constraint", "check"),
        [
            (
                {"arg0": {"type": "pointer", "struct_size": 16}},
                lambda s, a: s.solver.eval(a[0]) == 0xA000_0000,
            ),
            (
                {"arg1": {"type": "range", "min": 10, "max": 100}},
                lambda s, a: 10 <= s.solver.eval(a[1]) <= 100,
            ),
            ({"arg2": {"type": "null"}}, lambda s, a: s.solver.eval(a[2]) == 0),
            ({"arg3": {"type": "nonzero"}}, lambda s, a: s.solver.eval(a[3]) != 0),
            (
                {"arg0": {"type": "bitmask", "mask": "0x0000FFFF"}},
                lambda s, a: s.solver.eval(a[0]) <= 0xFFFF,
            ),
        ],
        ids=["pointer", "range", "null", "nonzero", "bitmask"],
    )
    def test_scalar_constraints(self, angr_project: Any, constraint: dict, check: Any) -> None:
        state, args = _fresh_state_args(angr_project)
        _apply_arg_constraints(state, args, constraint)
        assert check(state, args)

    def test_out_of_range_arg_ignored(self, angr_project: Any) -> None:
        """Constraint for arg10 when only 4 args exist should be silently ignored."""
        state, args = _fresh_state_args(angr_project, 4)
        _apply_arg_constraints(
            state,
            args,
            {
                "arg10": {"type": "null"},
            },
        )
        assert state.solver.satisfiable()

    def test_empty_constraints_noop(self, angr_project: Any) -> None:
        state, args = _fresh_state_args(angr_project)
        _apply_arg_constraints(state, args, {})
        assert state.solver.satisfiable()

    def test_unknown_type_ignored(self, angr_project: Any) -> None:
        state, args = _fresh_state_args(angr_project)
        _apply_arg_constraints(
            state,
            args,
            {
                "arg0": {"type": "bogus_type"},
            },
        )
        assert state.solver.satisfiable()

    def test_pointer_with_handle_field(self, angr_project: Any) -> None:
        """Deep struct: handle field should be non-zero, non-INVALID."""
        state, args = _fresh_state_args(angr_project)
        _apply_arg_constraints(
            state,
            args,
            {
                "arg0": {
                    "type": "pointer",
                    "struct_size": 16,
                    "fields": {
                        "0x04": {"type": "handle"},
                    },
                },
            },
        )
        val = state.solver.eval(args[0])
        assert val == 0xA000_0000
        # Read the handle field at offset 0x04
        handle_val = state.solver.eval(state.memory.load(0xA000_0004, 4, endness="Iend_LE"))
        assert handle_val != 0
        assert handle_val != 0xFFFFFFFF

    def test_pointer_with_concrete_field(self, angr_project: Any) -> None:
        """Deep struct: concrete field should have exact value."""
        state, args = _fresh_state_args(angr_project)
        _apply_arg_constraints(
            state,
            args,
            {
                "arg0": {
                    "type": "pointer",
                    "struct_size": 16,
                    "fields": {
                        "0x08": {"type": "concrete", "value": 42},
                    },
                },
            },
        )
        val = state.solver.eval(state.memory.load(0xA000_0008, 4, endness="Iend_LE"))
        assert val == 42

    def test_pointer_with_zero_field(self, angr_project: Any) -> None:
        """Deep struct: zero field should be 0."""
        state, args = _fresh_state_args(angr_project)
        _apply_arg_constraints(
            state,
            args,
            {
                "arg0": {
                    "type": "pointer",
                    "struct_size": 16,
                    "fields": {
                        "0x00": {"type": "zero"},
                    },
                },
            },
        )
        val = state.solver.eval(state.memory.load(0xA000_0000, 4, endness="Iend_LE"))
        assert val == 0

    def test_pointer_with_range_field(self, angr_project: Any) -> None:
        """Deep struct: range field should be within bounds."""
        state, args = _fresh_state_args(angr_project)
        _apply_arg_constraints(
            state,
            args,
            {
                "arg0": {
                    "type": "pointer",
                    "struct_size": 16,
                    "fields": {
                        "0x04": {"type": "range", "min": 10, "max": 50},
                    },
                },
            },
        )
        val = state.solver.eval(state.memory.load(0xA000_0004, 4, endness="Iend_LE"))
        assert 10 <= val <= 50

    def test_pointer_with_nested_pointer_field(self, angr_project: Any) -> None:
        """Deep struct: nested pointer should point to a valid allocated region."""
        state, args = _fresh_state_args(angr_project)
        _apply_arg_constraints(
            state,
            args,
            {
                "arg0": {
                    "type": "pointer",
                    "struct_size": 16,
                    "fields": {
                        "0x08": {"type": "pointer", "size": 16},
                    },
                },
            },
        )
        # The nested pointer should be a concrete address in the 0xB000_xxxx range
        nested_ptr = state.solver.eval(state.memory.load(0xA000_0008, 4, endness="Iend_LE"))
        assert nested_ptr != 0
        # The nested region should be readable (symbolic, not erroring)
        state.memory.load(nested_ptr, 4, endness="Iend_LE")

    def test_pointer_without_fields_unchanged(self, angr_project: Any) -> None:
        """Pointer constraint without fields should behave as before."""
        state, args = _fresh_state_args(angr_project)
        _apply_arg_constraints(
            state,
            args,
            {
                "arg0": {"type": "pointer", "struct_size": 16},
            },
        )
        val = state.solver.eval(args[0])
        assert val == 0xA000_0000


# ---------------------------------------------------------------------------
# Metadata round-trip for prove_constraints
# ---------------------------------------------------------------------------


class TestProveConstraintsMetadata:
    """Test that prove_constraints round-trips through metadata."""

    def test_merge_prove_constraints(self, tmp_path: Path) -> None:
        from rebrew.metadata.bindings import SourceBinding
        from rebrew.metadata.functions import merge_into_binding, update_field

        meta_dir = tmp_path
        # Write a prove_constraints dict to metadata
        constraints = {"arg0": {"type": "pointer", "struct_size": 24}}
        update_field(meta_dir, 0x1000, "prove_constraints", constraints, module="GAME")

        ann = SourceBinding(va=0x1000, module="GAME")
        merge_into_binding(ann, meta_dir)
        assert ann.prove_constraints == {"arg0": {"type": "pointer", "struct_size": 24}}

    def test_merge_without_constraints_leaves_default(self, tmp_path: Path) -> None:
        from rebrew.metadata.bindings import SourceBinding
        from rebrew.metadata.functions import _set_field, merge_into_binding

        meta_dir = tmp_path
        _set_field(meta_dir, 0x1000, "status", "NEAR_MATCHING", module="GAME")

        ann = SourceBinding(va=0x1000, module="GAME")
        merge_into_binding(ann, meta_dir)
        assert ann.prove_constraints == {}


# ---------------------------------------------------------------------------
# prove_equivalence integration with real angr
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not has_angr,
    reason="angr not installed (run 'uv sync --all-extras' to enable prove tests)",
)
class TestProveEquivalence:
    """Integration-style tests for prove_equivalence, skipped if angr absent."""

    def test_identical_blobs_proven(self) -> None:
        """Two copies of the same bytes must always be proven equivalent."""
        from rebrew.matching.prove import prove_equivalence

        # Simple x86: push ebp; mov ebp,esp; xor eax,eax; pop ebp; ret
        blob = bytes.fromhex("5589e531c05dc3")
        proven, msg = prove_equivalence(blob, blob, None, "int __cdecl foo(void)", timeout=30)
        assert proven, msg

    def test_identical_blobs_with_empty_constraints(self) -> None:
        """Empty arg_constraints should not affect proving."""
        from rebrew.matching.prove import prove_equivalence

        blob = bytes.fromhex("5589e531c05dc3")
        proven, msg = prove_equivalence(
            blob,
            blob,
            None,
            "int __cdecl foo(void)",
            timeout=30,
            arg_constraints={},
        )
        assert proven, msg

    def test_slice_identical_blobs(self) -> None:
        """Slicing identical blobs to a sub-range should still prove equivalent."""
        from rebrew.matching.prove import prove_equivalence

        # push ebp; mov ebp,esp; xor eax,eax; ret; nop; nop
        blob = bytes.fromhex("5589e531c0c39090")
        # Prove just the "xor eax,eax; ret" slice (bytes 3-6)
        proven, msg = prove_equivalence(
            blob,
            blob,
            None,
            "int __cdecl foo(void)",
            timeout=30,
            start_offset=3,
            end_offset=6,
        )
        assert proven, msg

    def test_slice_out_of_range_returns_error(self) -> None:
        """Slicing beyond blob length should return an error, not crash."""
        from rebrew.matching.prove import prove_equivalence

        blob = bytes.fromhex("5589e531c05dc3")
        proven, msg = prove_equivalence(
            blob,
            blob,
            None,
            "int __cdecl foo(void)",
            timeout=30,
            start_offset=0,
            end_offset=100,
        )
        assert not proven
        assert "out of range" in msg

    def test_identical_blobs_check_edx_proven(self) -> None:
        """Identical blobs with check_edx=True must still be proven equivalent."""
        from rebrew.matching.prove import prove_equivalence

        # push ebp; mov ebp,esp; xor eax,eax; pop ebp; ret
        blob = bytes.fromhex("5589e531c05dc3")
        proven, msg = prove_equivalence(
            blob,
            blob,
            None,
            "int __cdecl foo(void)",
            timeout=30,
            check_edx=True,
        )
        assert proven, msg
        assert "EAX+EDX" in msg

    def test_message_includes_eax_only_label_by_default(self) -> None:
        """Success message must mention EAX (not EAX+EDX) when check_edx is False."""
        from rebrew.matching.prove import prove_equivalence

        blob = bytes.fromhex("5589e531c05dc3")
        proven, msg = prove_equivalence(
            blob,
            blob,
            None,
            "int __cdecl foo(void)",
            timeout=30,
            check_edx=False,
        )
        assert proven, msg
        assert "EAX+EDX" not in msg
        assert "EAX" in msg

    def test_64bit_prototype_auto_enables_edx(self) -> None:
        """A 'long long' return prototype must trigger EDX checking automatically."""
        from rebrew.matching.prove import prove_equivalence

        # push ebp; mov ebp,esp; xor eax,eax; xor edx,edx; pop ebp; ret
        blob = bytes.fromhex("5589e531c031d25dc3")
        proven, msg = prove_equivalence(
            blob,
            blob,
            None,
            "long long __cdecl foo(void)",
            timeout=30,
            check_edx=False,  # NOT explicitly set — should auto-enable
        )
        assert proven, msg
        assert "EAX+EDX" in msg


# ---------------------------------------------------------------------------
# prove_equivalence — check_edx distinguishes EDX mismatch (mocked)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not has_angr,
    reason="angr (and claripy) not installed (run 'uv sync --all-extras' to enable prove tests)",
)
class TestProveEquivalenceCheckEdxMocked:
    """EDX checking verdicts, with ``_run_simulation`` patched to return
    crafted states — the real ``prove_equivalence`` → ``_compare_state_pairs``
    logic (including the EAX+EDX disjunction) is what is under test."""

    def _make_mock_state(self, eax_val: int, edx_val: int) -> Any:
        """Build a minimal mock angr state with concrete EAX/EDX values."""
        import types

        from angr import claripy

        state = types.SimpleNamespace()
        state.regs = types.SimpleNamespace()
        state.regs.eax = claripy.BVV(eax_val, 32)
        state.regs.edx = claripy.BVV(edx_val, 32)
        state.solver = types.SimpleNamespace()
        state.solver.constraints = []
        return state

    @pytest.mark.parametrize(
        ("check_edx", "expect_proven", "expect_edx_in_msg"),
        [(True, False, True), (False, True, False)],
    )
    def test_eax_matches_edx_differs_check_edx_behavior(
        self,
        monkeypatch: pytest.MonkeyPatch,
        check_edx: bool,
        expect_proven: bool,
        expect_edx_in_msg: bool,
    ) -> None:
        """EAX matches but EDX differs: rejected when check_edx=True, accepted otherwise."""
        import rebrew.matching.prove as prove_mod

        state_orig = self._make_mock_state(eax_val=42, edx_val=0)
        state_comp = self._make_mock_state(eax_val=42, edx_val=99)  # EDX differs

        # prove_equivalence always simulates orig first, then comp; patch the
        # (now module-level) _run_simulation to hand back crafted states and
        # let the REAL _compare_state_pairs produce the verdict.
        calls = {"n": 0}

        def fake_run_simulation(
            proj: object, state: object, **kw: object
        ) -> tuple[list[object], bool]:
            calls["n"] += 1
            states = [state_orig] if calls["n"] == 1 else [state_comp]
            return states, False

        monkeypatch.setattr("rebrew.matching.prove._run_simulation", fake_run_simulation)

        proven, msg = prove_mod.prove_equivalence(
            b"\xc3",
            b"\xc3",
            None,
            "int __cdecl foo(void)",
            check_edx=check_edx,
        )
        assert proven is expect_proven, f"Expected proven={expect_proven} but got: {msg}"
        assert ("EAX+EDX" in msg) is expect_edx_in_msg


class TestPrepareProveInputsDir32:
    """The early-match gate must use the same DIR32 validation as test/verify."""

    def test_early_match_receives_name_to_va(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from types import SimpleNamespace

        import rebrew.matching.prove as pm

        ann = SimpleNamespace(
            va=0x1000,
            size=16,
            cflags="/O2",
            symbol="_f",
            name="f",
            module="SERVER",
            status="NEAR_MATCHING",
            prototype="",
            prove_constraints=None,
        )
        cfg = SimpleNamespace(
            target_binary=tmp_path / "x.dll",
            metadata_dir=tmp_path,
            reversed_dir=tmp_path,
            module="SERVER",
            source_ext=".c",
        )
        (tmp_path / "x.dll").write_bytes(b"\x00" * 64)
        src = tmp_path / "f.c"
        write_source(
            src,
            "/* ADDRESS: SERVER 0x1000 */\nint f(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
            metadata_dir=tmp_path,
        )

        captured: dict[str, object] = {}

        def fake_smart_reloc_compare(
            obj: bytes,
            tgt: bytes,
            relocs: object,
            name_to_va: object = None,
            section_va: object = None,
            iat_region: object = None,
        ) -> tuple[bool, int, int, list[int], list[int]]:
            captured["name_to_va"] = name_to_va
            captured["section_va"] = section_va
            captured["iat_region"] = iat_region
            return (False, 0, 0, [], [])  # not matched → proceed to prove

        monkeypatch.setattr(pm, "smart_reloc_compare", fake_smart_reloc_compare)
        monkeypatch.setattr(pm, "build_name_to_va", lambda cfg, **kw: {"g_counter": 0x2000})
        monkeypatch.setattr(pm, "build_iat_region", lambda cfg: {0x24178})
        monkeypatch.setattr(pm, "extract_raw_bytes", lambda b, va, size: b"\x00" * 16)
        monkeypatch.setattr(
            pm, "compile_to_obj", lambda cfg, src, cflags, wd, **kw: ("obj.obj", "")
        )
        monkeypatch.setattr(pm, "parse_obj_symbol_bytes", lambda obj, sym: (b"\x00" * 16, {}))
        monkeypatch.setattr(pm, "_resolve_watched_dir32", lambda obj, sym, cfg, ws, nv=None: {})
        monkeypatch.setattr(pm, "resolve_symbol", lambda ann, src: "_f")

        inputs = pm._prepare_prove_inputs(cfg, src, ann, None)
        assert captured["name_to_va"] == {"g_counter": 0x2000}
        assert captured["section_va"] == 0x1000
        assert captured["iat_region"] == {0x24178}
        assert inputs.symbol == "_f"
        assert inputs.size == 16

    def test_early_match_still_promotes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A genuinely matching function still raises _AlreadyMatched."""
        from types import SimpleNamespace

        import pytest

        import rebrew.matching.prove as pm

        ann = SimpleNamespace(
            va=0x1000,
            size=16,
            cflags="/O2",
            symbol="_f",
            name="f",
            module="SERVER",
            status="NEAR_MATCHING",
            prototype="",
            prove_constraints=None,
        )
        cfg = SimpleNamespace(
            target_binary=tmp_path / "x.dll",
            metadata_dir=tmp_path,
            reversed_dir=tmp_path,
            module="SERVER",
            source_ext=".c",
        )
        (tmp_path / "x.dll").write_bytes(b"\x00" * 64)
        src = tmp_path / "f.c"
        write_source(
            src,
            "/* ADDRESS: SERVER 0x1000 */\nint f(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
            metadata_dir=tmp_path,
        )

        monkeypatch.setattr(
            pm,
            "smart_reloc_compare",
            lambda obj, tgt, relocs, name_to_va=None, section_va=None, iat_region=None: (
                True,
                16,
                16,
                [0x1000],
                [],
            ),
        )
        monkeypatch.setattr(pm, "build_name_to_va", lambda cfg, **kw: {})
        monkeypatch.setattr(pm, "extract_raw_bytes", lambda b, va, size: b"\x00" * 16)
        monkeypatch.setattr(
            pm, "compile_to_obj", lambda cfg, src, cflags, wd, **kw: ("obj.obj", "")
        )
        monkeypatch.setattr(pm, "parse_obj_symbol_bytes", lambda obj, sym: (b"\x00" * 16, {}))
        monkeypatch.setattr(pm, "_resolve_watched_dir32", lambda obj, sym, cfg, ws, nv=None: {})
        monkeypatch.setattr(pm, "resolve_symbol", lambda ann, src: "_f")

        with pytest.raises(pm._AlreadyMatched) as excinfo:
            pm._prepare_prove_inputs(cfg, src, ann, None)
        assert excinfo.value.new_status == "RELOC"  # _vr truthy

    @pytest.mark.parametrize(("native", "promoted"), [(0x480000FD, True), (0x480000FC, False)])
    def test_powerpc_early_match_masks_only_the_branch_field(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native: int, promoted: bool
    ) -> None:
        """A target ``b`` where the object has ``bl``: REL24 masks the field, LK compares."""
        from bin_util import make_ppc_obj

        import rebrew.matching.prove as pm

        ann = SimpleNamespace(
            va=0x80003100,
            size=8,
            cflags="",
            symbol="f",
            name="f",
            module="GAME",
            status="NEAR_MATCHING",
            prototype="",
            prove_constraints=None,
        )
        cfg = SimpleNamespace(
            arch="ppc32",
            target_binary=tmp_path / "x.dol",
            metadata_dir=tmp_path,
            reversed_dir=tmp_path,
            module="GAME",
            source_ext=".c",
        )
        (tmp_path / "x.dol").write_bytes(bytes(64))
        src = tmp_path / "f.c"
        write_source(
            src,
            "/* ADDRESS: GAME 0x80003100 */\nvoid f(void) { callee(); }\n",
            encoding="utf-8",
            metadata_fields={"GAME.0x80003100": {"kind": "FUNCTION"}},
            metadata_dir=tmp_path,
        )
        obj = make_ppc_obj(tmp_path / "f.o", [0x48000001, 0x4E800020], [(0, 10, "callee")])
        native_bytes = (native << 32 | 0x4E800020).to_bytes(8, "big")
        monkeypatch.setattr(pm, "build_name_to_va", lambda cfg, **kw: {"callee": 0x80003200})
        monkeypatch.setattr(pm, "build_iat_region", lambda cfg: frozenset())
        monkeypatch.setattr(pm, "extract_raw_bytes", lambda b, va, size: native_bytes)
        monkeypatch.setattr(pm, "compile_to_obj", lambda cfg, src, cflags, wd, **kw: (str(obj), ""))
        monkeypatch.setattr(pm, "resolve_symbol", lambda ann, src: "f")

        if promoted:
            with pytest.raises(pm._AlreadyMatched) as excinfo:
                pm._prepare_prove_inputs(cfg, src, ann, None)
            assert excinfo.value.new_status == "RELOC"
        else:
            assert pm._prepare_prove_inputs(cfg, src, ann, None).symbol == "f"


def _watch_va_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *watch_vas: str
) -> tuple[Result, dict[str, object], dict[str, bool]]:
    """Run ``prove --watch-va`` against a one-function project, stubbing prepare.

    The stub stops the run before any solving and records what it was handed:
    the parsed watch VAs in *watched*, and whether it was reached at all in
    *reached*.  A rejected VA never reaches it.
    """
    from typer.testing import CliRunner

    import rebrew.matching.prove as pm

    src = tmp_path / "src"
    src.mkdir(exist_ok=True)
    f = src / "foo.c"
    write_source(
        f,
        "/* ADDRESS: GAME 0x1000 */\nint __cdecl foo(void) { return 0; }\n",
        encoding="utf-8",
        metadata_fields={"GAME.0x1000": {"kind": "FUNCTION"}},
        metadata_dir=src,
    )
    write_store_fixture(
        src / "rebrew-functions.toml",
        'format = 3\n["GAME.0x00001000"]\nstatus = "NEAR_MATCHING"\nsize = 16\n',
        encoding="utf-8",
    )
    cfg = SimpleNamespace(
        root=tmp_path,
        reversed_dir=src,
        metadata_dir=src,
        module="GAME",
        source_ext=".c",
        target_binary=tmp_path / "game.exe",
    )
    (tmp_path / "game.exe").write_bytes(b"\x00" * 64)
    monkeypatch.setattr(pm, "_require_angr", lambda: None)
    monkeypatch.setattr(pm, "require_config", lambda target=None, json_mode=False: cfg)
    watched: dict[str, object] = {}
    reached = {"prepare": False}

    def fake_prepare(cfg, source_path, ann, watch_va, **kw):
        watched["watch_va"] = watch_va
        reached["prepare"] = True
        raise pm._ProveError("stop-early")

    monkeypatch.setattr(pm, "_prepare_prove_inputs", fake_prepare)
    args = [arg for va in watch_vas for arg in ("--watch-va", va)]
    return CliRunner().invoke(pm.app, [*args, str(f)]), watched, reached


class TestSliceProofLeavesStatus:
    def test_equivalent_slice_is_reported_not_recorded(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """PROVEN is the whole function's equivalence; a slice proof does not earn it."""
        import json

        from typer.testing import CliRunner

        import rebrew.matching.prove as pm
        from rebrew.metadata.functions import get_entry

        src = tmp_path / "src"
        src.mkdir()
        f = src / "foo.c"
        write_source(
            f,
            "/* ADDRESS: GAME 0x1000 */\nint __cdecl foo(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"GAME.0x1000": {"kind": "FUNCTION"}},
            metadata_dir=src,
        )
        write_store_fixture(
            src / "rebrew-functions.toml",
            'format = 3\n["GAME.0x00001000"]\nstatus = "NEAR_MATCHING"\nsize = 16\n',
            encoding="utf-8",
        )
        cfg = SimpleNamespace(
            root=tmp_path,
            reversed_dir=src,
            metadata_dir=src,
            module="GAME",
            source_ext=".c",
            target_binary=tmp_path / "game.exe",
        )
        (tmp_path / "game.exe").write_bytes(b"\x00" * 64)
        monkeypatch.setattr(pm, "_require_angr", lambda: None)
        monkeypatch.setattr(pm, "require_config", lambda target=None, json_mode=False: cfg)
        inputs = pm._ProveInputs(
            symbol="_foo",
            va=0x1000,
            size=16,
            target_bytes=b"\x90" * 16,
            obj_bytes=b"\x90" * 16,
            reloc_offsets=None,
            dir32_watched=None,
            prototype="int __cdecl foo(void)",
            arg_constraints=None,
            effective_check_edx=False,
            edx_auto_detected=False,
            skip_regs=False,
            watched_vas=[],
        )
        monkeypatch.setattr(pm, "_prepare_prove_inputs", lambda *a, **kw: inputs)
        monkeypatch.setattr(pm, "prove_equivalence", lambda *a, **kw: (True, "equivalent"))

        result = CliRunner().invoke(pm.app, ["--start-offset", "3", "--json", str(f)])
        assert result.exit_code == 0, result.output
        reply = json.loads(result.stdout)
        assert (reply["proven"], reply["action"], reply["new_status"]) == (
            True,
            "none",
            "NEAR_MATCHING",
        )
        assert reply["slice"] == {"start": 3, "end": 0}
        assert get_entry(src, 0x1000, "GAME")["status"] == "NEAR_MATCHING"


class TestWatchVaHexParsing:
    def test_hex_watch_va_accepted(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """--watch-va accepts hex VAs like every other tool (was int-only)."""
        result, watched, _ = _watch_va_run(tmp_path, monkeypatch, "0x10027078")
        assert result.exit_code != 0  # stopped early by the fake
        assert watched.get("watch_va") == [0x10027078]


class TestWatchVaValidation:
    def test_out_of_range_hex_rejected(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A watch VA beyond 32 bits is a clean argument error, not a silent no-op."""
        from rebrew.cli import EXIT_ERROR

        result, _watched, reached = _watch_va_run(tmp_path, monkeypatch, "0x1FFFFFFFF")
        assert result.exit_code == EXIT_ERROR
        assert "Invalid watch VA" in result.output
        assert not reached["prepare"]

    def test_decimal_overflow_rejected(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """2^32 as a decimal is rejected the same way."""
        from rebrew.cli import EXIT_ERROR

        result, _watched, reached = _watch_va_run(tmp_path, monkeypatch, "4294967296")
        assert result.exit_code == EXIT_ERROR
        assert "Invalid watch VA" in result.output
        assert not reached["prepare"]

    def test_boundary_values_accepted(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """0 and 0xFFFFFFFF are the inclusive valid range."""
        result, watched, _ = _watch_va_run(tmp_path, monkeypatch, "0", "0xFFFFFFFF")
        assert result.exit_code != 0  # stopped early by the fake
        assert watched.get("watch_va") == [0, 0xFFFFFFFF]


class TestProveInputsWatchedVasMetadata:
    def _prepare(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, meta_vas: object) -> object:
        from types import SimpleNamespace

        import rebrew.matching.prove as pm

        ann = SimpleNamespace(
            va=0x1000,
            size=16,
            cflags="/O2",
            symbol="_f",
            name="f",
            module="SERVER",
            status="NEAR_MATCHING",
            prototype="",
            prove_constraints={"watched_vas": meta_vas},
        )
        cfg = SimpleNamespace(
            target_binary=tmp_path / "x.dll",
            metadata_dir=tmp_path,
            reversed_dir=tmp_path,
            module="SERVER",
            source_ext=".c",
        )
        (tmp_path / "x.dll").write_bytes(b"\x00" * 64)
        src = tmp_path / "f.c"
        write_source(
            src,
            "/* ADDRESS: SERVER 0x1000 */\nint f(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
            metadata_dir=tmp_path,
        )

        monkeypatch.setattr(
            pm,
            "smart_reloc_compare",
            lambda obj, tgt, relocs, name_to_va=None, section_va=None, iat_region=None: (
                False,
                0,
                0,
                [],
                [],
            ),
        )
        monkeypatch.setattr(pm, "build_name_to_va", lambda cfg, **kw: {})
        monkeypatch.setattr(pm, "extract_raw_bytes", lambda b, va, size: b"\x00" * 16)
        monkeypatch.setattr(
            pm, "compile_to_obj", lambda cfg, src, cflags, wd, **kw: ("obj.obj", "")
        )
        monkeypatch.setattr(pm, "parse_obj_symbol_bytes", lambda obj, sym: (b"\x00" * 16, {}))
        monkeypatch.setattr(pm, "_resolve_watched_dir32", lambda obj, sym, cfg, ws, nv=None: {})
        monkeypatch.setattr(pm, "resolve_symbol", lambda ann, src: "_f")
        return pm._prepare_prove_inputs(cfg, src, ann, None)

    def test_valid_metadata_int_and_str_accepted(self, tmp_path: Path, monkeypatch: object) -> None:
        inputs = self._prepare(tmp_path, monkeypatch, [0x2000, "0x3000", 0x4000])  # type: ignore[arg-type]
        assert inputs.watched_vas == [0x2000, 0x3000, 0x4000]

    def test_leading_zero_decimal_metadata_accepted(
        self, tmp_path: Path, monkeypatch: object
    ) -> None:
        """A leading-zero decimal string is decimal (010 is ten), not an error."""
        inputs = self._prepare(tmp_path, monkeypatch, ["010"])  # type: ignore[arg-type]
        assert inputs.watched_vas == [10]

    def test_garbage_metadata_raises(self, tmp_path: Path, monkeypatch: object) -> None:
        import pytest

        import rebrew.matching.prove as pm

        with pytest.raises(pm._ProveError, match="watched_vas"):
            self._prepare(tmp_path, monkeypatch, ["garbage"])  # type: ignore[arg-type]

    def test_out_of_range_metadata_raises(self, tmp_path: Path, monkeypatch: object) -> None:
        import pytest

        import rebrew.matching.prove as pm

        with pytest.raises(pm._ProveError, match="outside 0..0xFFFFFFFF"):
            self._prepare(tmp_path, monkeypatch, [0x100000000])  # type: ignore[arg-type]


class TestWatchVaBareHex:
    def test_bare_watch_va_is_hex(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Bare watch addresses follow the hexadecimal VA contract."""
        result, watched, _ = _watch_va_run(tmp_path, monkeypatch, "10027078")
        assert result.exit_code != 0
        assert watched.get("watch_va") == [0x10027078]


class TestMaxDeltaFilter:
    """``rebrew prove --all --max-delta`` filters candidates by byte delta."""

    def _anno(self, va: int, delta: int | None) -> Any:
        from rebrew.metadata.bindings import SourceBinding

        return SourceBinding(
            va=va,
            name=f"f{va}",
            symbol=f"_f{va}",
            module="T",
            status="NEAR_MATCHING",
            size=10,
            kind="FUNCTION",
            filepath="f.c",
            blocker_delta=delta,
        )

    def test_filters_by_blocker_delta(self, tmp_path: Path, monkeypatch, capsys) -> None:
        from rebrew.matching.prove import _run_all_batch

        src = tmp_path / "src"
        src.mkdir()
        write_source(
            src / "f.c",
            "/* ADDRESS: T 0x1000 */\nint f(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"T.0x1000": {"kind": "FUNCTION"}},
            metadata_dir=tmp_path,
        )
        cfg = SimpleNamespace(
            reversed_dir=src,
            metadata_dir=tmp_path,
            root=tmp_path,
            default_jobs=1,
            target_name="T",
            source_ext=".c",
            module="T",
        )
        annos = [self._anno(0x1000, 2), self._anno(0x2000, 40), self._anno(0x3000, None)]
        monkeypatch.setattr("rebrew.matching.prove.read_source_bindings", lambda *a, **k: annos)
        # Capture which candidates reach the proving loop, and that
        # --stub-thunks is forwarded to each _prove_single call.
        seen: list[int] = []

        def _fake_prove_one(*a, **k):  # type: ignore[no-untyped-def]
            seen.append(k.get("stub_thunks", False))
            return False

        monkeypatch.setattr("rebrew.matching.prove._prove_single", _fake_prove_one)
        monkeypatch.setattr("rebrew.matching.prove.build_name_to_va", lambda cfg, **kw: {})
        _run_all_batch(
            cfg,
            timeout=10,
            loop_bound=5,
            dry_run=True,
            json_output=True,
            max_delta=10,
            stub_thunks=True,
        )
        # Only the delta-2 candidate (and the unknown-delta one) pass the gate.
        assert len(seen) == 2
        assert seen == [True, True]


@pytest.mark.skipif(
    not has_angr,
    reason="angr not installed (run 'uv sync --all-extras' to enable prove tests)",
)
class TestProveEquivalenceBytes:
    """End-to-end semantic equivalence on synthetic x86-32 blobs.

    Exercises the full angr symbolic-execution path (blob backend, symbolic
    args, Z3 state-pair comparison) without a compiler or target binary —
    the bytes ARE the fixture.  Pins the core verdicts: equivalent
    implementations prove True, differing ones prove False.
    """

    def test_equivalent_different_encodings(self) -> None:
        """mov eax,5;ret vs push 5;pop eax;ret — same semantics, different bytes."""
        a = bytes.fromhex("B8 05 00 00 00 C3")
        b = bytes.fromhex("6A 05 58 C3")
        proven, msg = prove_equivalence(a, b, {}, "int f(void)", timeout=30)
        assert proven, msg

    def test_not_equivalent_constant(self) -> None:
        """mov eax,5;ret vs mov eax,6;ret — Z3 must find the EAX difference."""
        a = bytes.fromhex("B8 05 00 00 00 C3")
        b = bytes.fromhex("B8 06 00 00 00 C3")
        proven, msg = prove_equivalence(a, b, {}, "int f(void)", timeout=30)
        assert not proven
        assert "EAX" in msg or "differs" in msg

    def test_equivalent_register_trick(self) -> None:
        """xor eax,eax;inc eax;ret vs mov eax,1;ret."""
        a = bytes.fromhex("31 C0 40 C3")
        b = bytes.fromhex("B8 01 00 00 00 C3")
        proven, msg = prove_equivalence(a, b, {}, "int f(void)", timeout=30)
        assert proven, msg

    def test_equivalent_identity_argument(self) -> None:
        """mov eax,[esp+4];ret — returns its argument unchanged (identity)."""
        a = bytes.fromhex("8B 44 24 04 C3")
        proven, msg = prove_equivalence(a, a, {}, "int f(int)", timeout=30)
        assert proven, msg

    def test_thiscall_and_fastcall_calling_conventions(self) -> None:
        """SimCCMicrosoftThiscall (ECX + stack) and SimCCMicrosoftFastcall (ECX, EDX + stack)."""
        # thiscall: mov eax, ecx; add eax, [esp+4]; ret 4
        thiscall_a = bytes.fromhex("89 C8 03 44 24 04 C2 04 00")
        # equivalent: mov eax, [esp+4]; add eax, ecx; ret 4
        thiscall_b = bytes.fromhex("8B 44 24 04 01 C8 C2 04 00")
        proven, msg = prove_equivalence(
            thiscall_a, thiscall_b, {}, "int __thiscall C::m(int x, int y)", timeout=30
        )
        assert proven, msg

        # fastcall: lea eax, [ecx+edx]; add eax, [esp+4]; ret 4
        fast_a = bytes.fromhex("8D 04 11 03 44 24 04 C2 04 00")
        # equivalent: mov eax, ecx; add eax, edx; add eax, [esp+4]; ret 4
        fast_b = bytes.fromhex("89 C8 01 D0 03 44 24 04 C2 04 00")
        proven, msg = prove_equivalence(
            fast_a, fast_b, {}, "int __fastcall f(int a, int b, int c)", timeout=30
        )
        assert proven, msg


@pytest.mark.skipif(
    not has_angr,
    reason="angr not installed (run 'uv sync --all-extras' to enable prove tests)",
)
class TestProveCeilingFilter:
    """`rebrew prove --all --ceiling` targets exactly the GA_CEILING set —
    the register-only effective-match functions `rebrew match` documented as
    the prove lane."""

    def _make_project(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, list]:
        import shutil

        toml = tmp_path / "rebrew-project.toml"
        write_store_fixture(
            toml, '[targets.GAME]\nbinary = "game.exe"\nreversed_dir = "src"\nsource_ext = ".c"\n'
        )
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        ceiling = src_dir / "ceiling.c"
        write_source(
            ceiling,
            "/* ADDRESS: GAME 0x00001000 */\nint __cdecl ceiling_fn(void) { return 0; }\n",
            metadata_fields={"GAME.0x00001000": {"kind": "FUNCTION"}},
        )
        plain = src_dir / "plain.c"
        write_source(
            plain,
            "/* ADDRESS: GAME 0x00002000 */\nint __cdecl plain_fn(void) { return 0; }\n",
            metadata_fields={"GAME.0x00002000": {"kind": "FUNCTION"}},
        )
        metadata_toml = tmp_path / "rebrew-functions.toml"
        write_store_fixture(
            metadata_toml,
            'format = 3\n["GAME.0x00001000"]\nstatus = "NEAR_MATCHING"\nsize = 16\nblocker = "GA_CEILING: register-only byte delta (effective match)"\n["GAME.0x00002000"]\nstatus = "NEAR_MATCHING"\nsize = 16\n',
        )
        shutil.copy(FIXTURES / "mini_pe.exe", tmp_path / "game.exe")
        calls: list[str] = []
        monkeypatch.setattr(
            "rebrew.matching.prove._prove_single", lambda *a, **k: (False, "mocked")
        )
        return tmp_path, calls

    def test_ceiling_selects_only_documented(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.matching.prove import app

        proj_dir, calls = self._make_project(tmp_path, monkeypatch)
        monkeypatch.chdir(proj_dir)
        result = CliRunner().invoke(
            app, ["--all", "--ceiling", "--json", "--target", "GAME"], catch_exceptions=False
        )
        assert result.exit_code == 0
        assert "ceiling_fn" in result.output
        assert "plain_fn" not in result.output

    def test_all_still_covers_both(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from typer.testing import CliRunner

        from rebrew.matching.prove import app

        proj_dir, _ = self._make_project(tmp_path, monkeypatch)
        monkeypatch.chdir(proj_dir)
        result = CliRunner().invoke(
            app, ["--all", "--json", "--target", "GAME"], catch_exceptions=False
        )
        assert result.exit_code == 0
        assert "ceiling_fn" in result.output
        assert "plain_fn" in result.output


@pytest.mark.skipif(
    not has_angr,
    reason="angr not installed (run 'uv sync --all-extras' to enable prove tests)",
)
class TestProveBatchEmptySchema:
    def test_empty_batch_json_has_full_schema(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The empty-candidate branch emitted {total, proven, failed, results}
        while the normal branch adds schema_version/already_matched, so a script
        reading those KeyError'd exactly on an empty result."""
        import shutil

        from typer.testing import CliRunner

        from rebrew.matching.prove import app

        (tmp_path / "rebrew-project.toml").write_text(
            '[targets.GAME]\nbinary = "game.exe"\nreversed_dir = "src"\nsource_ext = ".c"\n'
        )
        (tmp_path / "src").mkdir()
        write_source(
            tmp_path / "src" / "f.c",
            "/* ADDRESS: GAME 0x00001000 */\nint __cdecl f(void) { return 0; }\n",
            metadata_fields={"GAME.0x00001000": {"kind": "FUNCTION"}},
        )
        shutil.copy(FIXTURES / "mini_pe.exe", tmp_path / "game.exe")
        write_store_fixture(tmp_path / "rebrew-functions.toml", "format = 3\n")
        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(
            app, ["--all", "--json", "--target", "GAME"], catch_exceptions=False
        )
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["schema_version"] == 1
        assert data["already_matched"] == 0
        assert data["total"] == 0


@pytest.mark.skipif(
    not has_angr,
    reason="angr not installed (run 'uv sync --all-extras' to enable prove tests)",
)
class TestSharedArgConstraintSymbols:
    """The batch prover constrains the original AND compiled states; they must
    read the same input or Z3 invents a field-value counterexample."""

    def _states(self, project: Any) -> tuple[Any, Any]:
        state_a, args_a = _fresh_state_args(project, 4)
        state_b, args_b = _fresh_state_args(project, 4)
        return (state_a, args_a), (state_b, args_b)

    def test_shared_table_gives_one_variable(self, angr_project: Any) -> None:
        spec = {"arg0": {"type": "pointer", "struct_size": 16}}
        (state_a, args_a), (state_b, args_b) = self._states(angr_project)
        table: dict = {}
        _apply_arg_constraints(state_a, args_a, spec, syms=table)
        _apply_arg_constraints(state_b, args_b, spec, syms=table)
        for off in (0, 4, 8, 12):
            load_a = state_a.memory.load(0xA000_0000 + off, 4, endness="Iend_LE")
            load_b = state_b.memory.load(0xA000_0000 + off, 4, endness="Iend_LE")
            assert str(load_a) == str(load_b), f"offset {off:#x} differs"

    def test_separate_tables_give_distinct_variables(self, angr_project: Any) -> None:
        """Premise: claripy mints a fresh variable per BVS call even for an
        identical name, which is why the two states must share one table."""
        spec = {"arg0": {"type": "pointer", "struct_size": 4}}
        (state_a, args_a), (state_b, args_b) = self._states(angr_project)
        _apply_arg_constraints(state_a, args_a, spec, syms={})
        _apply_arg_constraints(state_b, args_b, spec, syms={})
        load_a = str(state_a.memory.load(0xA000_0000, 4, endness="Iend_LE"))
        load_b = str(state_b.memory.load(0xA000_0000, 4, endness="Iend_LE"))
        assert load_a != load_b


class TestAngrAvailable:
    def test_probe_is_find_spec_not_import(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The capability probe must never import angr.

        The prover-lane check runs on every `rebrew todo`; a real import
        costs ~0.5 s and drags angr's whole package graph into a CLI that
        only asks "is the extra installed?".  find_spec answers without
        touching sys.modules or the angr logger.
        """
        import logging
        import sys

        monkeypatch.delitem(sys.modules, "angr", raising=False)
        logger = logging.getLogger("angr")
        level_before = logger.getEffectiveLevel()
        result = angr_available()
        assert isinstance(result, bool)
        assert "angr" not in sys.modules, "probe must not import angr"
        assert logger.getEffectiveLevel() == level_before, "probe must not touch the logger"

    def test_probe_false_when_module_poisoned(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """sys.modules['angr'] = None (partial uninstall) reads as absent."""
        import sys

        monkeypatch.setitem(sys.modules, "angr", None)
        assert angr_available() is False

    def test_require_angr_still_raises_the_friendly_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The real import probe keeps its actionable message for broken installs."""
        import sys

        from rebrew.matching.prove import _require_angr

        monkeypatch.setitem(sys.modules, "angr", None)
        with pytest.raises(ImportError, match="rebrew prove"):
            _require_angr()


class TestPromoteAlreadyMatched:
    """An ALREADY_MATCHED prove is a byte match, so it must land in both
    status holders.  `status.effective_status` lets the verify-cache verdict
    outrank the metadata STATUS, so a metadata-only promotion left
    `rebrew status` reporting the stale pre-prove result until a full verify."""

    def _make_cfg(self, tmp_path: Path) -> Any:
        from rebrew.config import ProjectConfig

        reversed_dir = tmp_path / "src"
        reversed_dir.mkdir(parents=True, exist_ok=True)
        target_binary = tmp_path / "target.exe"
        target_binary.write_bytes(b"MZ")
        return ProjectConfig(
            root=tmp_path,
            target_name="GAME",
            target_binary=target_binary,
            reversed_dir=reversed_dir,
            compiler_command="wine CL.EXE",
            base_cflags="/nologo /c /MT",
            compiler_includes=tmp_path / "include",
            compiler_libs=tmp_path / "lib",
        )

    def test_updates_metadata_and_verify_cache(self, tmp_path: Path) -> None:

        from rebrew.matching.prove import _promote_already_matched
        from rebrew.verify.hash import (
            DEFAULT_TOOLCHAIN,
            comparison_inputs,
            compiler_config_hash,
            headers_hash,
        )

        cfg = self._make_cfg(tmp_path)
        va = 0x1000
        write_store_fixture(
            tmp_path / "rebrew-functions.toml",
            f'format = 3\n["GAME.0x{va:08x}"]\nstatus = "NEAR_MATCHING"\nsize = 8\n',
            encoding="utf-8",
        )
        cache_path = tmp_path / ".rebrew" / "verify_cache.toml"
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text(
            cache_text(
                {
                    "version": 2,
                    "compiler_hash": compiler_config_hash(cfg),
                    "headers_hash": headers_hash(cfg),
                    "target": "GAME",
                    "entries": {
                        f"0x{va:08x}": {
                            "source_hash": "abc",
                            "mtime_ns": 1,
                            "status": "NEAR_MATCHING",
                            "va": f"0x{va:08x}",
                            "filepath": "func_a.c",
                            "name": "func_a",
                            "match_percent": 96.0,
                            "delta": 2,
                            "passed": False,
                            "message": "",
                        }
                    },
                }
            ),
            encoding="utf-8",
        )

        source = cfg.reversed_dir / "func_a.c"
        source.write_text("int f(void) { return 1; }\n", encoding="utf-8")
        measured_inputs = comparison_inputs(
            cfg,
            source,
            b"",
            toolchain=DEFAULT_TOOLCHAIN,
            cflags="/O2 /Gd",
            module="GAME",
            va=va,
            context_hash="",
        )
        assert measured_inputs is not None
        ann = SimpleNamespace(va=va, module="GAME", size=8)
        _promote_already_matched(cfg, ann, "EXACT", measured_inputs)

        from rebrew.metadata.functions import load_metadata

        assert load_metadata(tmp_path)[("GAME", va)]["status"] == "EXACT"
        entry = tomllib.loads(cache_path.read_text(encoding="utf-8"))["entries"][f"0x{va:08x}"]
        assert entry["status"] == "EXACT"
        assert entry["passed"] is True
        assert entry["match_percent"] == 100.0
        assert entry["delta"] == 0

    def test_refused_promotion_leaves_verify_cache_alone(self, tmp_path: Path) -> None:
        """A parked SKIP must leave both holders alone, not just the metadata.

        ``update_source_status`` returns False instead of raising when the
        promotion policy refuses, and the verify cache outranks the metadata
        STATUS.  Patching it anyway would pin a verdict the store never took.
        """
        from types import SimpleNamespace

        from rebrew.matching.prove import _promote_already_matched

        cfg = self._make_cfg(tmp_path)
        va = 0x1000
        write_store_fixture(
            tmp_path / "rebrew-functions.toml",
            f'format = 3\n["GAME.0x{va:08x}"]\nstatus = "SKIP"\nsize = 8\n',
            encoding="utf-8",
        )
        cache_path = tmp_path / ".rebrew" / "verify_cache.toml"
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        original = {"version": 2, "entries": {}}
        cache_path.write_text(cache_text(original), encoding="utf-8")

        _promote_already_matched(cfg, SimpleNamespace(va=va, module="GAME", size=8), "EXACT", None)

        from rebrew.metadata.functions import load_metadata

        assert load_metadata(tmp_path)[("GAME", va)]["status"] == "SKIP"
        assert tomllib.loads(cache_path.read_text(encoding="utf-8")) == original


class TestDecoratedNameSelection:
    """A C name proves that function, not the earlier decorated one."""

    def test_decorated_symbol_selects_the_c_name(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Asking for ``foo`` refuses ``foo``'s STUB, not ``_foo``'s EXACT.

        ``lstrip("_")`` turned the symbol ``__foo`` into ``foo``. Asking
        ``_foo`` still selects that function. A file named ``hook.c`` still
        selects ``__vectorcall hook`` rather than the earlier ``other``.
        """
        import shutil

        from typer.testing import CliRunner

        from rebrew.matching.prove import app

        (tmp_path / "rebrew-project.toml").write_text(
            '[targets.GAME]\nbinary = "game.exe"\nreversed_dir = "src"\n'
            'source_ext = ".c"\nmodule = "GAME"\n',
            encoding="utf-8",
        )
        shutil.copy(FIXTURES / "mini_pe.exe", tmp_path / "game.exe")
        src = tmp_path / "src"
        src.mkdir()
        write_source(
            src / "_foo.c",
            "/* ADDRESS: GAME 0x00003000 */\nint _foo(void) { return 0; }\n\n/* ADDRESS: GAME 0x00004000 */\nint foo(void) { return 1; }\n",
            encoding="utf-8",
            metadata_fields={
                "GAME.0x00003000": {"kind": "FUNCTION"},
                "GAME.0x00004000": {"kind": "FUNCTION"},
            },
        )
        write_source(
            src / "hook.c",
            "/* ADDRESS: GAME 0x00001000 */\nint other(void) { return 1; }\n\n/* ADDRESS: GAME 0x00002000 */\nint __vectorcall hook(int a, int b, int c) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={
                "GAME.0x00001000": {"kind": "FUNCTION"},
                "GAME.0x00002000": {"kind": "FUNCTION"},
            },
        )
        write_store_fixture(
            tmp_path / "rebrew-functions.toml",
            'format = 3\n["GAME.0x00003000"]\nstatus = "EXACT"\n["GAME.0x00004000"]\nstatus = "STUB"\n["GAME.0x00001000"]\nstatus = "EXACT"\n["GAME.0x00002000"]\nstatus = "STUB"\n',
            encoding="utf-8",
        )
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr("rebrew.matching.prove._require_angr", lambda: None)
        runner = CliRunner()
        asked_foo = runner.invoke(
            app, ["--json", "--target", "GAME", "foo"], catch_exceptions=False
        )
        assert "Status is 'STUB'" in asked_foo.output, asked_foo.output
        asked_under = runner.invoke(
            app, ["--json", "--target", "GAME", "_foo"], catch_exceptions=False
        )
        assert "Status is 'EXACT'" in asked_under.output, asked_under.output
        asked_hook = runner.invoke(
            app, ["--json", "--target", "GAME", "hook"], catch_exceptions=False
        )
        assert "Status is 'STUB'" in asked_hook.output, asked_hook.output


class TestProveSelectionFlags:
    """Slice offsets are single-function. Ceiling and max-delta are batch-only."""

    def test_illegal_combinations_exit_2_before_angr(self) -> None:
        from typer.testing import CliRunner

        from rebrew.matching.prove import app

        runner = CliRunner()
        cases = [
            (["--all", "--start-offset", "4"], "--start-offset and --end-offset"),
            (["--all", "--end-offset", "8"], "--start-offset and --end-offset"),
            (["--ceiling"], "--ceiling and --max-delta require --all"),
            (["--max-delta", "4"], "--ceiling and --max-delta require --all"),
            (["--all", "--ceiling", "--max-delta", "4"], "mutually exclusive"),
        ]
        for args, message in cases:
            result = runner.invoke(app, [*args, "--json"])
            assert result.exit_code == 2, result.output
            assert message in cli_payload(result)["error"]
            assert result.stdout.strip() == ""

    def test_help_states_the_combinations_without_an_em_dash(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.matching.prove import app

        monkeypatch.setenv("COLUMNS", "200")
        result = CliRunner().invoke(app, ["--help"])
        assert result.exit_code == 0, result.output
        rendered = result.output
        assert "Requires --all" in rendered
        assert "Excludes --all" in rendered
        assert "Excludes --max-delta" in rendered
        assert "\u2014" not in rendered
