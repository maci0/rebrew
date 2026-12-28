"""Tests for GA, flag sweeps, and batch matching."""

import json
import re
import struct
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cli_json import cli_payload
from source_util import write_source, write_store_fixture

from rebrew.matching.batch import (
    find_all_matching,
    find_all_stubs,
    update_cflags_annotation,
)

# -------------------------------------------------------------------------
# Stub discovery
# -------------------------------------------------------------------------


class TestParseStubInfo:
    def _make_stub_file(
        self,
        tmp_path,
        va=0x10001000,
        status="STUB",
        size=64,
        symbol="_my_func",
    ) -> Path:
        # Derive clean function name from symbol for the C definition
        name = symbol.lstrip("_")
        path = tmp_path / f"func_{va:08x}.c"
        write_source(
            path,
            f"/* ADDRESS: SERVER 0x{va:08x} */\nvoid __cdecl {name}(void) {{}}\n",
            metadata_dir=tmp_path,
            metadata_fields={
                f"SERVER.0x{va:08x}": {
                    "kind": "FUNCTION",
                    "size": size,
                    "status": status,
                    "cflags": "/O2 /Gd",
                    "symbol": symbol,
                }
            },
        )
        return path

    def test_parses_stub(self, tmp_path: Path) -> None:
        f = self._make_stub_file(tmp_path)
        result = find_all_stubs(f.parent)
        assert len(result) == 1
        assert result[0].va == "0x10001000"
        assert result[0].symbol == "_my_func"

    def test_skips_non_stub(self, tmp_path: Path) -> None:
        f = self._make_stub_file(tmp_path, status="EXACT")
        result = find_all_stubs(f.parent)
        assert result == []

    def test_skips_skip_status(self, tmp_path: Path) -> None:
        f = self._make_stub_file(tmp_path, status="SKIP")
        result = find_all_stubs(f.parent)
        assert result == []

    def test_skips_ignored_symbols(self, tmp_path: Path) -> None:
        f = self._make_stub_file(tmp_path, symbol="_asm_func")
        result = find_all_stubs(f.parent, ignored={"_asm_func"})
        assert result == []

    def test_skips_tiny_functions(self, tmp_path: Path) -> None:
        f = self._make_stub_file(tmp_path, size=2)
        result = find_all_stubs(f.parent)
        assert result == []

    def test_min_size_reaches_small_functions(self, tmp_path: Path) -> None:
        """An explicit --min-size below the default floor must reach a genuine
        5-9 byte function (the floor used to be hardcoded at 10)."""
        f = self._make_stub_file(tmp_path, size=6)
        assert find_all_stubs(f.parent) == []  # default floor still applies
        result = find_all_stubs(f.parent, min_size=6)
        assert len(result) == 1
        assert result[0].size == 6

    def test_toolchain_metadata_populates_stub(self, tmp_path: Path) -> None:
        """The per-function TOOLCHAIN must reach StubInfo, or batch GA/sweep
        recompile a library function with the project default compiler."""
        f = self._make_stub_file(tmp_path, size=64)
        meta = tmp_path / "rebrew-functions.toml"
        write_store_fixture(
            meta, meta.read_text(encoding="utf-8") + 'toolchain = "msvc-5.0"\n', encoding="utf-8"
        )
        result = find_all_stubs(f.parent)
        assert len(result) == 1
        assert result[0].toolchain == "msvc-5.0"

    def test_no_annotations(self, tmp_path: Path) -> None:
        f = tmp_path / "bad.c"
        f.write_text("int main() { return 0; }\n", encoding="utf-8")
        result = find_all_stubs(f.parent)
        assert result == []


# -------------------------------------------------------------------------
# find_all_stubs
# -------------------------------------------------------------------------


class TestFindAllStubs:
    def _make_stub(self, d, va, symbol, size=64) -> None:
        name = symbol.lstrip("_")
        write_source(
            d / f"func_{va:08x}.c",
            f"/* ADDRESS: SERVER 0x{va:08x} */\nvoid __cdecl {name}(void) {{}}\n",
            metadata_dir=d,
            metadata_fields={
                f"SERVER.0x{va:08x}": {
                    "kind": "FUNCTION",
                    "size": size,
                    "cflags": "/O2 /Gd",
                    "symbol": symbol,
                }
            },
        )

    def test_finds_stubs(self, tmp_path: Path) -> None:
        self._make_stub(tmp_path, 0x10001000, "_func_a", size=64)
        self._make_stub(tmp_path, 0x10002000, "_func_b", size=128)
        stubs = find_all_stubs(tmp_path)
        # Identity, not just count: two wrong stubs (swapped VA/symbol/size)
        # would pass a bare ``len == 2``.
        assert [(s.va, s.symbol, s.size) for s in stubs] == [
            ("0x10001000", "_func_a", 64),
            ("0x10002000", "_func_b", 128),
        ]

    def test_sorted_by_size(self, tmp_path: Path) -> None:
        self._make_stub(tmp_path, 0x10002000, "_big", size=200)
        self._make_stub(tmp_path, 0x10001000, "_small", size=32)
        stubs = find_all_stubs(tmp_path)
        assert [(s.va, s.symbol, s.size) for s in stubs] == [
            ("0x10001000", "_small", 32),
            ("0x10002000", "_big", 200),
        ]

    def test_empty_dir(self, tmp_path: Path) -> None:
        stubs = find_all_stubs(tmp_path)
        assert stubs == []

    def test_min_size_reaches_small_functions(self, tmp_path: Path) -> None:
        """The collector forwards --min-size to the parser: a 6-byte STUB is
        skipped by the default floor but kept when the caller asks for it."""
        self._make_stub(tmp_path, 0x10001000, "_tiny", size=6)
        assert find_all_stubs(tmp_path) == []
        stubs = find_all_stubs(tmp_path, min_size=6)
        assert [s.size for s in stubs] == [6]

    def test_ignores_exact(self, tmp_path: Path) -> None:
        f = tmp_path / "exact.c"
        write_source(
            f,
            "/* ADDRESS: SERVER 0x10001000 */\n\n\nvoid __cdecl _exact(void) {}\n",
            encoding="utf-8",
            metadata_fields={
                "SERVER.0x10001000": {"kind": "FUNCTION", "size": 64, "cflags": "/O2 /Gd"}
            },
        )
        # STATUS lives in metadata, not inline
        write_store_fixture(
            tmp_path / "rebrew-functions.toml",
            'format = 3\n["SERVER.0x10001000"]\nstatus = "EXACT"\n',
            encoding="utf-8",
        )
        stubs = find_all_stubs(tmp_path)
        assert stubs == []

    def test_duplicate_va_warning(self, tmp_path: Path) -> None:
        """Contradictory address anchors fail before batch matching."""
        self._make_stub(tmp_path, 0x10001000, "_dup_a")
        f2 = tmp_path / "dup_file.c"
        write_source(
            f2,
            "/* ADDRESS: SERVER 0x10001000 */\n\n\n\n\nvoid __cdecl _dup_b(void) {}\n",
            encoding="utf-8",
            metadata_fields={
                "SERVER.0x10001000": {
                    "kind": "FUNCTION",
                    "size": 64,
                    "cflags": "/O2 /Gd",
                    "symbol": "_dup_b",
                }
            },
        )
        with pytest.raises(ValueError, match="address anchor conflicts"):
            find_all_stubs(tmp_path)

    def test_filters_ignored(self, tmp_path: Path) -> None:
        self._make_stub(tmp_path, 0x10001000, "_asm_builtin")
        stubs = find_all_stubs(tmp_path, ignored={"_asm_builtin"})
        assert stubs == []


# -------------------------------------------------------------------------
# Batch flag-sweep discovery
# -------------------------------------------------------------------------


class TestParseMatchingAll:
    def _make_c(
        self,
        d: Path,
        name: str,
        va: int,
        status: str,
        blocker: str = "",
        skip: bool = False,
        cflags: str = "/O2 /Gd",
    ) -> Path:
        fields: dict[str, Any] = {
            "kind": "FUNCTION",
            "size": 100,
            "status": status,
            "cflags": cflags,
            "symbol": "_" + name,
        }
        if blocker:
            fields["blocker"] = blocker
            prefix = blocker.split("B", 1)[0]
            if prefix.isdecimal():
                fields["blocker_delta"] = int(prefix)
        if skip:
            fields["skip"] = "reason"
        path = d / f"{name}.c"
        write_source(
            path,
            f"/* ADDRESS: SERVER 0x{va:08x} */\nint __cdecl {name}(void) {{ return 0; }}\n",
            metadata_dir=d,
            metadata_fields={f"SERVER.0x{va:08x}": fields},
        )
        return path

    def test_accepts_matching_without_blocker(self, tmp_path: Path) -> None:
        from rebrew.limits import NO_DELTA

        self._make_c(tmp_path, "FuncA", 0x10001000, "NEAR_MATCHING")
        result = find_all_matching(tmp_path)
        assert len(result) == 1
        assert result[0].va == "0x10001000"
        assert result[0].delta == NO_DELTA
        # The sentinel must not collide with a real measured delta.
        assert NO_DELTA < 0

    def test_accepts_matching_with_blocker(self, tmp_path: Path) -> None:
        self._make_c(tmp_path, "FuncB", 0x10002000, "NEAR_MATCHING", "3B diff")
        result = find_all_matching(tmp_path)
        assert len(result) == 1
        assert result[0].delta == 3

    def test_rejects_stub(self, tmp_path: Path) -> None:
        self._make_c(tmp_path, "FuncC", 0x10003000, "STUB")
        result = find_all_matching(tmp_path)
        assert result == []

    def test_rejects_exact(self, tmp_path: Path) -> None:
        self._make_c(tmp_path, "FuncD", 0x10004000, "EXACT")
        result = find_all_matching(tmp_path)
        assert result == []

    def test_rejects_skip(self, tmp_path: Path) -> None:
        self._make_c(tmp_path, "FuncE", 0x10005000, "NEAR_MATCHING", skip=True)
        result = find_all_matching(tmp_path)
        assert result == []

    def test_rejects_ignored(self, tmp_path: Path) -> None:
        self._make_c(tmp_path, "FuncF", 0x10006000, "NEAR_MATCHING")
        result = find_all_matching(tmp_path, ignored={"_FuncF"})
        assert result == []

    def test_preserves_cflags(self, tmp_path: Path) -> None:
        self._make_c(tmp_path, "FuncG", 0x10007000, "NEAR_MATCHING", cflags="/O1 /Gz")
        result = find_all_matching(tmp_path)
        assert len(result) == 1
        assert result[0].cflags == "/O1 /Gz"


# -------------------------------------------------------------------------
# find_all_matching
# -------------------------------------------------------------------------


class TestFindAllMatching:
    def _make_c(
        self,
        d: Path,
        name: str,
        va: int,
        status: str,
        blocker: str = "",
        size: int = 100,
    ) -> None:
        fields: dict[str, Any] = {
            "kind": "FUNCTION",
            "size": size,
            "status": status,
            "cflags": "/O2 /Gd",
            "symbol": "_" + name,
        }
        if blocker:
            fields["blocker"] = blocker
            prefix = blocker.split("B", 1)[0]
            if prefix.isdecimal():
                fields["blocker_delta"] = int(prefix)
        path = d / f"{name}.c"
        write_source(
            path,
            f"/* ADDRESS: SERVER 0x{va:08x} */\nint __cdecl {name}(void) {{ return 0; }}\n",
            metadata_dir=d,
            metadata_fields={f"SERVER.0x{va:08x}": fields},
        )

    def test_finds_all_matching(self, tmp_path: Path) -> None:
        self._make_c(tmp_path, "Match1", 0x10001000, "NEAR_MATCHING", "2B diff")
        self._make_c(tmp_path, "Match2", 0x10002000, "NEAR_MATCHING")
        self._make_c(tmp_path, "Stub1", 0x10003000, "STUB")
        self._make_c(tmp_path, "Exact1", 0x10004000, "EXACT")

        results = find_all_matching(tmp_path)
        names = [r.filepath.stem for r in results]
        assert "Match1" in names
        assert "Match2" in names
        assert "Stub1" not in names
        assert "Exact1" not in names

    def test_sorted_by_delta_then_size(self, tmp_path: Path) -> None:
        self._make_c(tmp_path, "NoDelta", 0x10003000, "NEAR_MATCHING", size=50)
        self._make_c(tmp_path, "BigDelta", 0x10001000, "NEAR_MATCHING", "8B diff", size=100)
        self._make_c(tmp_path, "SmallDelta", 0x10002000, "NEAR_MATCHING", "1B diff", size=200)

        results = find_all_matching(tmp_path)
        names = [r.filepath.stem for r in results]
        assert names[0] == "SmallDelta"
        assert names[1] == "BigDelta"
        assert names[2] == "NoDelta"

    def test_empty_dir(self, tmp_path: Path) -> None:
        results = find_all_matching(tmp_path)
        assert results == []

    def test_nonexistent_dir(self, tmp_path: Path) -> None:
        results = find_all_matching(tmp_path / "nonexistent")
        assert results == []

    def test_duplicate_va_keeps_first(self, tmp_path: Path) -> None:
        self._make_c(tmp_path, "Dup1", 0x10001000, "NEAR_MATCHING")
        f2 = tmp_path / "dup2.c"
        write_source(
            f2,
            "/* ADDRESS: SERVER 0x10001000 */\n\n\n\n\nint __cdecl Dup2(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={
                "SERVER.0x10001000": {
                    "kind": "FUNCTION",
                    "size": 100,
                    "cflags": "/O2 /Gd",
                    "symbol": "_Dup2",
                }
            },
        )
        with pytest.raises(ValueError, match="address anchor conflicts"):
            find_all_matching(tmp_path, warn_duplicates=False)


# -------------------------------------------------------------------------
# update_cflags_annotation
# -------------------------------------------------------------------------


class TestUpdateCflagsAnnotation:
    """update_cflags_annotation now writes CFLAGS to the metadata (not inline)."""

    def _make_source(self, tmp_path: Path) -> Path:
        f = tmp_path / "func.c"
        write_source(
            f,
            "/* ADDRESS: SERVER 0x10001000 */\n\nint __cdecl func(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x10001000": {"kind": "FUNCTION"}},
        )
        return f

    def test_updates_cflags_to_metadata(self, tmp_path: Path) -> None:
        """update_cflags_annotation writes CFLAGS to the metadata, not inline."""
        f = self._make_source(tmp_path)
        changed = update_cflags_annotation(f, "/O1 /Gz")
        assert changed is True
        metadata_toml = tmp_path / "rebrew-functions.toml"
        assert metadata_toml.exists()
        content = metadata_toml.read_text(encoding="utf-8")
        assert "/O1 /Gz" in content
        # Source file itself should be unchanged (no inline CFLAGS written)
        source = f.read_text(encoding="utf-8")
        assert "CFLAGS" not in source

    def test_no_change_when_same(self, tmp_path: Path) -> None:
        """update_cflags_annotation returns False when metadata already has same value."""
        f = self._make_source(tmp_path)
        update_cflags_annotation(f, "/O2 /Gd")
        changed = update_cflags_annotation(f, "/O2 /Gd")
        assert changed is False

    def test_no_change_when_no_marker(self, tmp_path: Path) -> None:
        """Returns False when no FUNCTION/STUB marker can be found in the file."""
        f = tmp_path / "no_cflags.c"
        f.write_text(
            "int main() { return 0; }\n",
            encoding="utf-8",
        )
        changed = update_cflags_annotation(f, "/O1 /Gz")
        assert changed is False

    def test_preserves_source_file(self, tmp_path: Path) -> None:
        """The source .c file must not be modified when updating via metadata."""
        f = self._make_source(tmp_path)
        original = f.read_text(encoding="utf-8")
        update_cflags_annotation(f, "/O1 /Gz")
        assert f.read_text(encoding="utf-8") == original

    def test_explicit_module_va_targets_second_function(self, tmp_path: Path) -> None:
        """Multi-function files: module+va must address the matched stub, not
        the file's first marker (STATUS already uses stub.va; CFLAGS must too)."""
        f = tmp_path / "multi.c"
        write_source(
            f,
            "/* ADDRESS: A 0x1000 */\nint __cdecl a(void) { return 0; }\n/* ADDRESS: B 0x2000 */\nint __cdecl b(void) { return 1; }\n",
            encoding="utf-8",
            metadata_fields={"A.0x1000": {"kind": "FUNCTION"}, "B.0x2000": {"kind": "FUNCTION"}},
        )
        changed = update_cflags_annotation(f, "/O1 /Gz", module="B", va=0x2000)
        assert changed is True
        meta = (tmp_path / "rebrew-functions.toml").read_text(encoding="utf-8")
        assert '"B.0x00002000"' in meta
        assert "/O1 /Gz" in meta
        from rebrew.metadata.functions import get_entry

        assert get_entry(tmp_path, 0x1000, "A").get("cflags") is None


class TestStubMetadataDir:
    """Stub discovery must read SIZE/STATUS from cfg.metadata_dir, which is
    the reversed_dir PARENT in the standard layout (rebrew-functions.toml at
    src/, not next to each .c file)."""

    def _make(self, tmp_path: Path) -> tuple[Path, Path, Any]:
        reversed_dir = tmp_path / "src" / "game"
        reversed_dir.mkdir(parents=True)
        f = reversed_dir / "func.c"
        write_source(
            f,
            "/* ADDRESS: SERVER 0x10001000 */\nvoid __cdecl func(void) {}\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x10001000": {"kind": "STUB"}},
            metadata_dir=tmp_path / "src",
        )
        meta = tmp_path / "src" / "rebrew-functions.toml"
        write_store_fixture(
            meta,
            'format = 3\n["SERVER.0x10001000"]\nsize = 64\nstatus = "STUB"\n',
            encoding="utf-8",
        )
        cfg = SimpleNamespace(
            reversed_dir=reversed_dir,
            metadata_dir=tmp_path / "src",
            source_ext=".c",
            module="SERVER",
            ignored_symbols=[],
        )
        return reversed_dir, f, cfg

    def test_find_all_stubs_uses_cfg_metadata_dir(self, tmp_path: Path) -> None:
        reversed_dir, _, cfg = self._make(tmp_path)
        stubs = find_all_stubs(reversed_dir, cfg=cfg)
        assert len(stubs) == 1
        assert stubs[0].size == 64
        assert stubs[0].va == "0x10001000"


class TestGADeadline:
    """BinaryMatchingGA.run(deadline=...) cooperatively stops between
    generations — the thread-safe replacement for SIGALRM."""

    def test_unseeded_run_leaves_the_process_rng_alone(self, tmp_path: Path) -> None:
        """An unseeded run draws its own seed, not from the shared generator.

        The module-level Random belongs to the whole process: a parallel batch
        (or any other module drawing from it) would otherwise decide which
        stub got which drawn seed.
        """
        import random

        from rebrew.matching.ga import BinaryMatchingGA

        before = random.getstate()
        ga = BinaryMatchingGA(
            seed_source="int f(void) { return 0; }",
            target_bytes=b"\xc3",
            cl_cmd="cl",
            inc_dir="",
            cflags="/O2",
            symbol="_f",
            out_dir=tmp_path,
            num_generations=1,
            pop_size=2,
            num_jobs=1,
        )
        assert random.getstate() == before
        assert isinstance(ga.rng_seed, int)

    def test_past_deadline_returns_immediately(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.matching.ga import BinaryMatchingGA

        ga = BinaryMatchingGA(
            seed_source="int f(void) { return 0; }",
            target_bytes=b"\xc3",
            cl_cmd="cl",
            inc_dir="",
            cflags="/O2",
            symbol="_f",
            out_dir=tmp_path,
            num_generations=100,
            pop_size=4,
            num_jobs=1,
        )
        compiles = {"n": 0}

        def counting_compile(src: str) -> Any:
            compiles["n"] += 1
            raise AssertionError("compiled past a deadline that had already passed")

        monkeypatch.setattr(ga, "compile_source", counting_compile)
        # The injected clock is the only time source the loop reads.
        src, score = ga.run(deadline=99.0, clock=lambda: 100.0)
        assert compiles["n"] == 0
        assert src is None
        assert score == float("inf")

    def test_future_deadline_runs_at_least_one_gen(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.matcher import BuildResult
        from rebrew.matching.ga import BinaryMatchingGA

        ga = BinaryMatchingGA(
            seed_source="int f(void) { return 0; }",
            target_bytes=b"\xc3",
            cl_cmd="cl",
            inc_dir="",
            cflags="/O2",
            symbol="_f",
            out_dir=tmp_path,
            num_generations=1,
            pop_size=4,
            num_jobs=1,
        )
        monkeypatch.setattr(ga, "compile_source", lambda src: BuildResult(ok=False))
        ticks = iter([100.0, 100.25, 100.75])
        ga.run(deadline=200.0, clock=lambda: next(ticks))
        # best_score starts as inf, so require the generation's elapsed time
        # on the injected clock (proves a generation ran).
        assert ga.elapsed_sec == 0.5

    def test_deadline_reads_the_injected_clock(self, tmp_path: Path) -> None:
        """The generation budget comes from *clock*, not from wall time.

        Two readings per generation (start and end), so a clock advancing by
        1 per reading stops the run at the same generation on any machine,
        at any load, and the same seed replays to the same numbers.
        """

        def _run() -> tuple[int, float]:
            from rebrew.matching.ga import BinaryMatchingGA

            readings = iter(float(i) for i in range(1, 1000))
            ga = BinaryMatchingGA(
                seed_source="int f(void) { return 0; }",
                target_bytes=b"\xc3",
                cl_cmd="cl",
                inc_dir="",
                cflags="/O2",
                symbol="_f",
                out_dir=tmp_path,
                num_generations=50,
                pop_size=2,
                num_jobs=1,
            )
            ga.run(deadline=9, clock=lambda: next(readings))
            return ga.generation, ga.elapsed_sec

        first = _run()
        # The budget bit before the generation limit, and every charged
        # generation ended one reading after it started.
        assert 0 < first[0] < 50
        assert first[1] == float(first[0])
        assert first == _run()

    @pytest.mark.parametrize("score", [0.0, 10.0, float("inf")])
    def test_elapsed_sec_includes_terminating_generation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, score: float
    ) -> None:
        from rebrew.matcher import BuildResult
        from rebrew.matching import ga as match_ga

        ga = match_ga.BinaryMatchingGA(
            seed_source="int f(void) { return 0; }",
            target_bytes=b"\xc3",
            cl_cmd="cl",
            inc_dir="",
            cflags="/O2",
            symbol="_f",
            out_dir=tmp_path,
            num_generations=10,
            pop_size=1,
            num_jobs=1,
            stagnation_limit=1,
            verbose=0,
        )
        if score != 0.0:
            ga.best_score = score
        monkeypatch.setattr(ga, "compile_source", lambda src: BuildResult(ok=False))
        monkeypatch.setattr(ga, "_compute_fitness", lambda *args: score)
        ticks = iter([100.0, 112.5])
        monkeypatch.setattr(match_ga, "time", SimpleNamespace(monotonic=lambda: next(ticks)))

        ga.run()

        assert ga.elapsed_sec == 12.5

    def test_elapsed_sec_ignores_wall_clock_steps(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import time

        from rebrew.matching.ga import BinaryMatchingGA

        ga = BinaryMatchingGA(
            seed_source="int f(void) { return 0; }",
            target_bytes=b"\xc3",
            cl_cmd="cl",
            inc_dir="",
            cflags="/O2",
            symbol="_f",
            out_dir=tmp_path,
            num_generations=1,
            pop_size=4,
            num_jobs=1,
        )
        # NTP steps the wall clock back an hour mid-generation: elapsed_sec
        # must come from the injected clock, not time.time, or it reads a
        # negative hour.
        real_time = time.time()
        calls = {"n": 0}

        def fake_time() -> float:
            calls["n"] += 1
            return real_time if calls["n"] == 1 else real_time - 3600.0

        monkeypatch.setattr(time, "time", fake_time)
        ticks = iter([100.0, 100.5])
        ga.run(deadline=None, clock=lambda: next(ticks))
        assert ga.elapsed_sec == 0.5

    @pytest.mark.parametrize("end", [90.0, float("inf"), float("nan")])
    def test_elapsed_sec_never_negative_or_nonfinite(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, end: float
    ) -> None:
        from rebrew.matcher import BuildResult
        from rebrew.matching.ga import BinaryMatchingGA

        ga = BinaryMatchingGA(
            seed_source="int f(void) { return 0; }",
            target_bytes=b"\xc3",
            cl_cmd="cl",
            inc_dir="",
            cflags="/O2",
            symbol="_f",
            out_dir=tmp_path,
            num_generations=1,
            pop_size=1,
            num_jobs=1,
            stagnation_limit=1,
            verbose=0,
        )
        monkeypatch.setattr(ga, "compile_source", lambda src: BuildResult(ok=False))
        monkeypatch.setattr(ga, "_compute_fitness", lambda *args: 10.0)
        ticks = iter([100.0, end])
        ga.run(clock=lambda: next(ticks))
        assert ga.elapsed_sec == 0.0


_SIBLING_G = (
    "int g(int a, int b)\n{\n    int t;\n    t = a + b;\n"
    "    if (a > b) {\n        t = t * 2;\n    }\n    return t - 1;\n}\n"
)


def _mocked_ga(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **kw: Any) -> Any:
    """GA with compile and scoring mocked: shorter source scores better."""
    from rebrew.matcher import BuildResult
    from rebrew.matching import ga as match_ga

    kw.setdefault("seed_source", "int f(void) { return 0; }")
    ga = match_ga.BinaryMatchingGA(
        target_bytes=b"\xc3",
        cl_cmd="cl",
        inc_dir="",
        cflags="/O2",
        symbol="_f",
        out_dir=tmp_path,
        num_jobs=1,
        verbose=0,
        rng_seed=1,
        **kw,
    )
    monkeypatch.setattr(ga, "compile_source", lambda src: BuildResult(ok=False))
    monkeypatch.setattr(ga, "_compute_fitness", lambda res, h, src: float(len(src)))
    return ga


def test_a_candidate_that_is_too_long_has_one_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from rebrew.matcher import BuildResult
    from rebrew.matching.ga import BinaryMatchingGA

    source = "int f(void) { return 0; }"
    ga = BinaryMatchingGA(
        seed_source=source,
        target_bytes=b"\xc3",
        cl_cmd="cl",
        inc_dir="",
        cflags="/O2",
        symbol="_f",
        out_dir=tmp_path,
        verbose=1,
    )
    ga._compute_fitness(BuildResult(ok=True, obj_bytes=b"\xc3\x90\x90"), "abcdef0123", source)
    line = capsys.readouterr().err
    assert re.fullmatch(
        r"\[abcdef01\] score [\d,]+\.\d\d, 3 B, 2 B longer than the target\n", line
    ), line


class TestGAMutationScope:
    """Mutations stay inside the target function as its length changes."""

    def test_sibling_untouched_after_target_shrinks(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        long_f = (
            "int f(int a, int b)\n{\n    int x;\n    int y;\n    x = a + b;\n"
            "    y = a - b;\n    if (x > y) {\n        x = x * 2;\n    }\n"
            "    if (y > 3) {\n        y = y + 7;\n    }\n    return x + y;\n}\n"
        )
        short_f = "int f(int a, int b)\n{\n    return a + b;\n}\n"
        ga = _mocked_ga(
            tmp_path,
            monkeypatch,
            seed_source=long_f + _SIBLING_G,
            extra_seeds=[short_f + _SIBLING_G],
            pop_size=16,
            num_generations=6,
            mutation_prob=1.0,
        )
        ga.run()
        # mutate_code re-joins lines, so edge whitespace may differ.
        assert all(src.rstrip().endswith(_SIBLING_G.rstrip()) for src in ga.population)
        assert any(not src.lstrip().startswith((long_f, short_f)) for src in ga.population)

    def test_non_ascii_preamble_keeps_scope_in_bytes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The range is in bytes: a character-counted preamble offset moves
        it one byte right per multi-byte character, into the sibling."""
        preamble = "/* " + "ä" * 60 + " */\n"
        f = "int f(int a)\n{\n    return a;\n}\n"
        ga = _mocked_ga(
            tmp_path,
            monkeypatch,
            seed_source=preamble + f + _SIBLING_G,
            pop_size=16,
            num_generations=4,
            mutation_prob=1.0,
        )
        ga.run()
        # Cardinality first: ``all(...)`` over an empty population passes
        # vacuously, so the sibling check needs the population pinned.
        assert len(ga.population) == 16
        assert all(src.rstrip().endswith(_SIBLING_G.rstrip()) for src in ga.population)
        assert any("ä" in src for src in ga.population)


class TestGAElite:
    """Duplicate sources never occupy more than one elite slot."""

    def test_elite_slots_hold_distinct_sources(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ga = _mocked_ga(tmp_path, monkeypatch, pop_size=8, num_generations=1, elitism=3)
        best = "int f(void) { return 0; }"
        others = [f"int f(void) {{ return {i}{i}; }}" for i in range(1, 6)]
        ga.population = [best, best, best, *others]
        ga.run()
        assert ga.population[:3] == [best, others[0], others[1]]
        assert len(set(ga.population)) == len(ga.population)


class TestRunAllParallel:
    """Batch --all processes stubs in parallel with deterministic order."""

    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        return SimpleNamespace(
            reversed_dir=tmp_path,
            metadata_dir=tmp_path,
            module="SERVER",
            source_ext=".c",
            ignored_symbols=[],
            target_name="SERVER",
            root=tmp_path,
            target_binary=tmp_path / "x.dll",
        )

    def test_parallel_batch_processes_all_in_order(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
    ) -> None:
        from rebrew.matching.batch import StubInfo
        from rebrew.matching.cli import run_all

        stubs = [
            StubInfo(
                filepath=tmp_path / f"s{i}.c",
                va=f"0x1000{i}000",
                size=64,
                symbol=f"_s{i}",
                cflags="/O2",
                status="STUB",
                module="SERVER",
            )
            for i in range(3)
        ]
        monkeypatch.setattr("rebrew.matching.run.find_all_stubs", lambda *a, **k: stubs)
        seen: list[tuple[str, int]] = []

        def _fake_run(stub, cfg, generations, pop, jobs, timeout, *args, **kwargs):
            seen.append((stub.symbol, jobs))
            return False, "best_score=5.00", 5.0, 3, None

        monkeypatch.setattr("rebrew.matching.run._run_one_stub_ga", _fake_run)
        cfg = self._cfg(tmp_path)
        run_all(
            cfg,
            jobs=2,
            generations=1,
            pop_size=1,
            timeout_min=1,
            dry_run=False,
            min_size=0,
            max_size=None,
            filter_str="",
            near_miss=False,
            improve=False,
            threshold=10,
            flag_sweep=False,
            fix_cflags=False,
            max_stubs=0,
            seed_from_solved=False,
            json_output=True,
            tier="targeted",
        )
        # All three stubs processed; intra-GA jobs serialized to keep total
        # concurrency at ~jobs in the parallel path.
        assert sorted(s for s, _j in seen) == ["_s0", "_s1", "_s2"]
        assert all(j == 1 for _, j in seen)
        # The JSON results array keeps submission order, which the parallel
        # path only holds if results are collected through ``executor.map``.
        payload = json.loads(capsys.readouterr().out)
        assert [r["symbol"] for r in payload["results"]] == ["_s0", "_s1", "_s2"]

    def test_banded_batch_matches_serial_and_runs_each_stub_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
    ) -> None:
        """Banded ``run_all`` must equal the serial batch, stub for stub.

        ``run_all`` fans stubs over ``interruptible_pool`` (order preserved
        by ``executor.map``) when ``jobs > 1``.  The order test above runs
        ``jobs=2`` over three stubs but never compares against ``jobs=1``,
        never proves worker threads ran, and uses an even split-ish count:
        a banded path that silently fell back to the serial loop, dropped
        the odd tail stub, or ran one twice would stay green there.  Five
        stubs (odd tail past ``jobs``) on two workers. In the banded run
        stub _t0 blocks on an event _t1 sets after recording itself, so
        _t1 provably completes first (the previous sleep stagger
        recorded submission, not completion, and asserted neither). The
        full JSON payload, the per-stub run list, and the return counts
        must match the serial run exactly, and the banded run must
        really use worker threads.
        """
        import threading

        from rebrew.matching.batch import StubInfo
        from rebrew.matching.cli import run_all

        stubs = [
            StubInfo(
                filepath=tmp_path / f"s{i}.c",
                va=f"0x2000{i}000",
                size=64,
                symbol=f"_t{i}",
                cflags="/O2",
                status="STUB",
                module="SERVER",
            )
            for i in range(5)
        ]
        monkeypatch.setattr("rebrew.matching.run.find_all_stubs", lambda *a, **k: stubs)
        seen: list[str] = []
        worker_threads: set[int] = set()
        lock = threading.Lock()
        main_thread = threading.get_ident()
        releaser_done = threading.Event()
        banded_mode = False

        def _fake_run(stub, cfg, generations, pop, jobs, timeout, *args, **kwargs):
            idx = int(stub.symbol.removeprefix("_t"))
            if banded_mode and idx == 1:
                with lock:
                    seen.append(stub.symbol)
                    worker_threads.add(threading.get_ident())
                releaser_done.set()
            elif banded_mode and idx == 0:
                # Timeout: a serial fallback runs _t0 first and would wait
                # forever for _t1; proceed and fail below instead.
                releaser_done.wait(timeout=5)
                with lock:
                    seen.append(stub.symbol)
                    worker_threads.add(threading.get_ident())
            else:
                with lock:
                    seen.append(stub.symbol)
                    worker_threads.add(threading.get_ident())
            matched = idx % 2 == 0
            return matched, f"best_score={float(idx)}", float(idx), 2, None

        monkeypatch.setattr("rebrew.matching.run._run_one_stub_ga", _fake_run)

        def _run(jobs: int) -> tuple[dict[str, Any], list[str]]:
            nonlocal banded_mode
            banded_mode = jobs > 1
            releaser_done.clear()
            seen.clear()
            worker_threads.clear()
            counts = run_all(
                self._cfg(tmp_path),
                jobs=jobs,
                generations=1,
                pop_size=1,
                timeout_min=1,
                dry_run=False,
                min_size=0,
                max_size=9999,
                filter_str="",
                near_miss=False,
                improve=False,
                threshold=10,
                flag_sweep=False,
                fix_cflags=False,
                max_stubs=0,
                seed_from_solved=False,
                json_output=True,
                tier="targeted",
            )
            payload = json.loads(capsys.readouterr().out)
            payload["counts"] = list(counts)
            return payload, list(seen)

        banded_payload, banded_seen = _run(jobs=2)
        assert worker_threads - {main_thread}, "banded batch used no worker threads"
        # Witness: _t1 completed before _t0 recorded completion.
        assert banded_seen.index("_t1") < banded_seen.index("_t0"), banded_seen
        serial_payload, serial_seen = _run(jobs=1)

        expected = [f"_t{i}" for i in range(5)]
        assert sorted(banded_seen) == expected
        assert len(banded_seen) == len(expected)
        assert sorted(serial_seen) == expected
        assert banded_payload == serial_payload
        assert [r["symbol"] for r in banded_payload["results"]] == expected
        # Planted fault: dropping the first stub must fail the every-job compare.
        assert sorted(banded_seen) != sorted(expected[1:])

    def test_write_pair_dedups_across_reruns(self, tmp_path: Path) -> None:
        """Re-appending the same source/bytes/cflags/symbol must be a no-op."""
        from rebrew.matching.ga import BinaryMatchingGA

        pairs = tmp_path / "pairs.jsonl"
        ga = BinaryMatchingGA(
            seed_source="int f(void){return 0;}",
            target_bytes=b"\x90\x90",
            cl_cmd="cl",
            inc_dir=str(tmp_path),
            cflags="/O2",
            symbol="_f",
            out_dir=tmp_path,
            pop_size=2,
            num_generations=1,
            num_jobs=1,
            collect_pairs_path=pairs,
            verbose=0,
        )
        src = "int f(void){return 1;}"
        obj = b"\x55\x8b"
        ga._write_pair(src, obj, 1.0)
        ga._write_pair(src, obj, 2.0)  # same content, different score
        assert pairs.read_text(encoding="utf-8").count("\n") == 1
        # Fresh instance (CLI re-run) must also skip the on-disk duplicate.
        ga2 = BinaryMatchingGA(
            seed_source="int f(void){return 0;}",
            target_bytes=b"\x90\x90",
            cl_cmd="cl",
            inc_dir=str(tmp_path),
            cflags="/O2",
            symbol="_f",
            out_dir=tmp_path,
            pop_size=2,
            num_generations=1,
            num_jobs=1,
            collect_pairs_path=pairs,
            verbose=0,
        )
        ga2._write_pair(src, obj, 3.0)
        assert pairs.read_text(encoding="utf-8").count("\n") == 1
        ga2._write_pair(src, b"\x55\x8c", 3.0)  # different bytes → append
        assert pairs.read_text(encoding="utf-8").count("\n") == 2

    def test_write_pair_stores_surrogateescape_source(self, tmp_path: Path) -> None:
        """Legacy-encoded source (surrogateescape) lands as U+FFFD, deduped."""
        from rebrew.matching.ga import BinaryMatchingGA

        pairs = tmp_path / "pairs.jsonl"
        symbol = "_Caf\udce9"
        ga = BinaryMatchingGA(
            seed_source="int f(void){return 0;}",
            target_bytes=b"\x90\x90",
            cl_cmd="cl",
            inc_dir=str(tmp_path),
            cflags="/O2",
            symbol=symbol,
            out_dir=tmp_path,
            pop_size=2,
            num_generations=1,
            num_jobs=1,
            collect_pairs_path=pairs,
            verbose=0,
        )
        src = "int f(void){return 0x\udce9;}"
        ga._write_pair(src, b"\x55\x8b", 1.0)
        rows = [json.loads(line) for line in pairs.read_text(encoding="utf-8").splitlines()]
        assert len(rows) == 1
        assert rows[0]["source"] == "int f(void){return 0x�;}"
        assert rows[0]["symbol"] == "_Caf�"
        ga._write_pair(src, b"\x55\x8b", 2.0)
        assert pairs.read_text(encoding="utf-8").count("\n") == 1

    def test_write_pair_fsyncs_before_return(self, tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
        """Collect-pairs append must fsync the fd before _write_pair returns.

        The corpus is the only record of the collected pairs; without the
        fsync a power cut loses records the run already counted as written.
        """
        import os

        from rebrew.matching.ga import BinaryMatchingGA

        pairs = tmp_path / "pairs.jsonl"
        ga = BinaryMatchingGA(
            seed_source="int f(void){return 0;}",
            target_bytes=b"\x90\x90",
            cl_cmd="cl",
            inc_dir=str(tmp_path),
            cflags="/O2",
            symbol="_f",
            out_dir=tmp_path,
            pop_size=2,
            num_generations=1,
            num_jobs=1,
            collect_pairs_path=pairs,
            verbose=0,
        )
        real_fsync = os.fsync
        calls: list[int] = []

        def _spy(fd: int) -> None:
            calls.append(fd)
            real_fsync(fd)

        monkeypatch.setattr(os, "fsync", _spy)
        ga._write_pair("int f(void){return 1;}", b"\x55\x8b", 1.0)
        assert calls, "collect-pairs append returned without fsync"
        assert pairs.read_text(encoding="utf-8").count("\n") == 1

    def test_write_pair_nonfinite_score_writes_null_keep_pair(self, tmp_path: Path) -> None:
        # A NaN/inf fitness persists as None: the pair row stays parseable
        # with no score, not a fabricated finite number.
        from rebrew.matching.ga import BinaryMatchingGA

        pairs = tmp_path / "pairs.jsonl"
        ga = BinaryMatchingGA(
            seed_source="int f(void){return 0;}",
            target_bytes=b"\x90\x90",
            cl_cmd="cl",
            inc_dir=str(tmp_path),
            cflags="/O2",
            symbol="_f",
            out_dir=tmp_path,
            pop_size=2,
            num_generations=1,
            num_jobs=1,
            collect_pairs_path=pairs,
            verbose=0,
        )
        ga._write_pair("int f(void){return 1;}", b"\x55\x8b", float("nan"))
        ga._write_pair("int f(void){return 2;}", b"\x55\x8c", float("inf"))
        ga._write_pair("int f(void){return 3;}", b"\x55\x8d", 1.25)
        # 0.09997 is exact (< 0.1); round() persisted 0.1, flipping it
        # to inexact in the corpus. Floored persists 0.0999.
        ga._write_pair("int f(void){return 4;}", b"\x55\x8e", 0.09997)
        rows = [json.loads(line) for line in pairs.read_text(encoding="utf-8").splitlines()]
        assert [row["score"] for row in rows] == [None, None, 1.25, 0.0999]

    def test_write_pair_concurrent_dedup(self, tmp_path: Path) -> None:
        """Concurrent _write_pair calls must safely dedup without race or corruption."""
        import concurrent.futures

        from rebrew.matching.ga import BinaryMatchingGA

        pairs = tmp_path / "concurrent_pairs.jsonl"
        ga = BinaryMatchingGA(
            seed_source="int f(void){return 0;}",
            target_bytes=b"\x90\x90",
            cl_cmd="cl",
            inc_dir=str(tmp_path),
            cflags="/O2",
            symbol="_f",
            out_dir=tmp_path,
            pop_size=2,
            num_generations=1,
            num_jobs=1,
            collect_pairs_path=pairs,
            verbose=0,
        )
        src = "int f(void){return 1;}"
        obj = b"\x55\x8b"

        def _worker(score: float) -> None:
            ga._write_pair(src, obj, score)

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            list(ex.map(_worker, [float(i) for i in range(16)]))

        assert pairs.read_text(encoding="utf-8").count("\n") == 1

    def test_write_pair_warns_once_under_concurrent_failure(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Concurrent failing appends warn once, not once per worker.

        The warn-once flag is a check-then-set shared by the scoring
        workers; unguarded, two workers both pass the read before either
        sets it and the operator gets one warning per thread.
        """
        import concurrent.futures
        import logging

        from rebrew.matching.ga import BinaryMatchingGA

        pairs = tmp_path / "pairs.jsonl"
        pairs.mkdir()  # appends fail with IsADirectoryError on every worker
        ga = BinaryMatchingGA(
            seed_source="int f(void){return 0;}",
            target_bytes=b"\x90\x90",
            cl_cmd="cl",
            inc_dir=str(tmp_path),
            cflags="/O2",
            symbol="_f",
            out_dir=tmp_path,
            pop_size=2,
            num_generations=1,
            num_jobs=1,
            collect_pairs_path=pairs,
            verbose=0,
        )

        def _worker(score: float) -> None:
            ga._write_pair("int f(void){return 1;}", b"\x55\x8b", score)

        with (
            caplog.at_level(logging.WARNING, logger="rebrew.matching.ga"),
            concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex,
        ):
            list(ex.map(_worker, [float(i) for i in range(16)]))

        warnings = [r for r in caplog.records if "pairs for this run are lost" in r.getMessage()]
        assert len(warnings) == 1

    def test_write_pair_dedups_across_overlapping_instances(self, tmp_path: Path) -> None:
        """Two live stubs sharing one corpus must not each append the same
        pair: the second instance's key set was loaded before the first
        appended, so a warm-instance check alone re-appends the duplicate
        in every overlapping ``match batch`` run."""
        from rebrew.matching.ga import BinaryMatchingGA

        pairs = tmp_path / "pairs.jsonl"

        def _engine() -> BinaryMatchingGA:
            return BinaryMatchingGA(
                seed_source="int f(void){return 0;}",
                target_bytes=b"\x90\x90",
                cl_cmd="cl",
                inc_dir=str(tmp_path),
                cflags="/O2",
                symbol="_f",
                out_dir=tmp_path,
                pop_size=2,
                num_generations=1,
                num_jobs=1,
                collect_pairs_path=pairs,
                verbose=0,
            )

        first, second = _engine(), _engine()
        first._write_pair("int f(void){return 1;}", b"\x55\x8b", 1.0)
        second._write_pair("int f(void){return 1;}", b"\x55\x8b", 2.0)
        # Warm both instances, then have the first append a new pair: the
        # second's loaded set is now stale for exactly this pair.
        first._write_pair("int f(void){return 2;}", b"\x55\x8c", 1.0)
        second._write_pair("int f(void){return 2;}", b"\x55\x8c", 3.0)
        lines = pairs.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 2
        assert [json.loads(line)["score"] for line in lines] == [1.0, 1.0]

    def test_scoring_follows_population_order_not_completion_order(self, tmp_path: Path) -> None:
        """Parallel compiles finishing out of order must still be scored in
        population order, so --collect-pairs lines replay under one seed."""
        import threading

        from rebrew.matcher import BuildResult
        from rebrew.matching.ga import BinaryMatchingGA

        ga = BinaryMatchingGA(
            seed_source="int f(void){return 0;}",
            target_bytes=b"\x90\x90",
            cl_cmd="cl",
            inc_dir=str(tmp_path),
            cflags="/O2",
            symbol="_f",
            out_dir=tmp_path,
            pop_size=4,
            num_generations=1,
            num_jobs=4,
            rng_seed=1,
            verbose=0,
        )
        ga.population = [f"int f(void){{return {i};}}" for i in range(4)]
        # Completion order is forced, not timed: member i blocks until its
        # successor finishes, so members return in reverse on any machine.
        finished = [threading.Event() for _ in ga.population]
        scored: list[str] = []

        _index_of = {src: i for i, src in enumerate(ga.population)}

        def _compile(src: str) -> BuildResult:
            i = _index_of[src]
            if i + 1 < len(ga.population):
                assert finished[i + 1].wait(timeout=10), (
                    f"{src!r} ran without {ga.population[i + 1]!r} finishing first: "
                    "the population was not compiled in parallel"
                )
            finished[i].set()
            return BuildResult(ok=False, error_msg="stub")

        def _fitness(res: BuildResult, src_hash: str, src: str) -> float:
            scored.append(src)
            return 1.0

        ga.compile_source = _compile  # type: ignore[method-assign]
        ga._compute_fitness = _fitness  # type: ignore[method-assign]
        expected = list(ga.population)
        ga.run()
        assert scored == expected

    def test_threaded_run_matches_serial_trajectory(self, tmp_path: Path) -> None:
        """A threaded GA run must follow the serial run generation for generation.

        ``run()`` scores the population on ``interruptible_pool`` workers and
        collects in submission order so one seed replays identically;
        ``test_scoring_follows_population_order_not_completion_order`` pins
        one generation's scoring order, but a completion-order leak in a
        later generation would divert breeding, the checkpoint, and the
        replay record while leaving that single-generation test green.
        This compares the whole trajectory: the ``--collect-pairs`` append
        order (scored order per generation, hashed so a reordering anywhere
        in the run fails), the final population, best, RNG state, and the
        on-disk checkpoint. The hashes are golden values for seed 7: a
        fault shared by both runs (scoring the wrong value, breeding from
        hashes) still diverges from them, which a serial-vs-threaded
        comparison alone cannot catch.
        """
        import hashlib
        import threading

        from rebrew.matcher import BuildResult
        from rebrew.matcher.core import EXACT_SCORE_THRESHOLD
        from rebrew.matching.ga import BinaryMatchingGA

        floor = EXACT_SCORE_THRESHOLD + 100.0

        def _run(num_jobs: int) -> tuple[Any, Any]:
            out_dir = tmp_path / f"ga-{num_jobs}"
            out_dir.mkdir()
            ga = BinaryMatchingGA(
                seed_source="int f(void){return 0;}",
                target_bytes=b"\x55\x8b\xec\x5d\xc3",
                cl_cmd="cl",
                inc_dir=str(tmp_path),
                cflags="/O2",
                symbol="_f",
                out_dir=out_dir,
                pop_size=5,
                num_generations=3,
                num_jobs=num_jobs,
                elitism=2,
                stagnation_limit=40,
                rng_seed=7,
                verbose=0,
                collect_pairs_path=out_dir / "pairs.jsonl",
            )
            worker_threads: set[int] = set()
            completed: list[str] = []
            lock = threading.Lock()
            # Threaded run only: block the first population member until
            # the second has completed, so completion provably leaves
            # submission order (a sleep stagger only usually does).
            gate = threading.Event()
            gated_pair: tuple[str, str] = (
                (ga.population[0], ga.population[1]) if len(ga.population) > 1 else ("", "")
            )

            def _compile(src: str) -> BuildResult:
                with lock:
                    worker_threads.add(threading.get_ident())
                if num_jobs > 1 and src == gated_pair[1]:
                    with lock:
                        completed.append(src)
                    gate.set()
                    return BuildResult(
                        ok=True,
                        obj_bytes=b"\x55\x8b\xec\x5d\xc3" + src.encode(),
                        reloc_offsets=None,
                    )
                if num_jobs > 1 and src == gated_pair[0]:
                    # Timeout: serial fallback compiles first member first
                    # and would wait forever; proceed, witness fails below.
                    gate.wait(timeout=5)
                    with lock:
                        completed.append(src)
                    return BuildResult(
                        ok=True,
                        obj_bytes=b"\x55\x8b\xec\x5d\xc3" + src.encode(),
                        reloc_offsets=None,
                    )
                # Delay inversely by index so threaded completion leaves
                # submission order; the sleep only perturbs scheduling, the
                # assertion is on equality.
                time.sleep(max(0, 4 - ga.population.index(src)) * 0.003)
                with lock:
                    completed.append(src)
                return BuildResult(
                    ok=True, obj_bytes=b"\x55\x8b\xec\x5d\xc3" + src.encode(), reloc_offsets=None
                )

            def _fitness(res: BuildResult, src_hash: str, src: str) -> float:
                ga._write_pair(src, res.obj_bytes or b"", 1.0)
                assert res.obj_bytes is not None
                return floor + float(res.obj_bytes[-1] % 13)

            ga.compile_source = _compile  # type: ignore[method-assign]
            ga._compute_fitness = _fitness  # type: ignore[method-assign]
            result = ga.run()
            pairs = (out_dir / "pairs.jsonl").read_text(encoding="utf-8")
            checkpoint = json.loads(
                (out_dir / "checkpoints" / "_f.json").read_text(encoding="utf-8")
            )
            pair_sources = [
                json.loads(line)["source"] for line in pairs.splitlines() if line.strip()
            ]
            pairs_digest = hashlib.sha256(
                b"\x00".join(s.encode() for s in pair_sources)
            ).hexdigest()
            pop_digest = hashlib.sha256(json.dumps(ga.population).encode()).hexdigest()
            state = (
                result,
                list(ga.population),
                ga.best_source,
                ga.best_score,
                ga.rng.getstate(),
                checkpoint.get("population"),
                checkpoint.get("best_source"),
                checkpoint.get("generation"),
                pairs_digest,
                pop_digest,
            )
            return state, (worker_threads, pairs, list(completed), gated_pair)

        serial_state, serial_extra = _run(1)
        threaded_state, threaded_extra = _run(3)
        # Worker threads ran, so the equality compares two paths.
        assert len(threaded_extra[0]) > 1, threaded_extra[0]
        # Witness: second member completed before the first (threaded run).
        _tc, (_g0, _g1) = threaded_extra[2], threaded_extra[3]
        assert _tc.index(_g1) < _tc.index(_g0), _tc[:6]
        assert threaded_state == serial_state
        assert threaded_extra[1] == serial_extra[1]
        # Golden trajectory for seed 7 (serial): catches faults both runs
        # share (e.g. breeding from the wrong scored value).
        assert serial_state[8] == (
            "3c9b7c1793ef8a392a5fc8a812340246b3828ed8e8699491eaa1733dd1f1ffb9"
        )
        assert serial_state[9] == (
            "580ef0a1df7e88d49d2a29d12759831f0c7dc2531fd41ae89bfebd487879aca2"
        )

    @pytest.mark.parametrize("jobs", [0, -3])
    def test_non_positive_num_jobs_clamps_to_serial(self, tmp_path: Path, jobs: int) -> None:
        """``num_jobs <= 0`` reads as one worker, not a pool crash.

        ThreadPoolExecutor(max_workers=0) raises ValueError, so a ``--jobs 0``
        reaching the GA must produce the same result as ``num_jobs=1`` (the
        flag_sweep clamp), never an abort before any compilation runs.
        """
        from rebrew.matcher import BuildResult
        from rebrew.matching.ga import BinaryMatchingGA

        def _run(n_jobs: int) -> tuple[str | None, float, list[str]]:
            ga = BinaryMatchingGA(
                seed_source="int f(void){return 0;}",
                target_bytes=b"\x90\x90",
                cl_cmd="cl",
                inc_dir=str(tmp_path),
                cflags="/O2",
                symbol="_f",
                out_dir=tmp_path / f"out{jobs}-{n_jobs}",
                pop_size=3,
                num_generations=1,
                num_jobs=n_jobs,
                rng_seed=1,
                verbose=0,
            )
            seen: list[str] = []

            def _compile(src: str) -> BuildResult:
                seen.append(src)
                return BuildResult(ok=False, error_msg="stub")

            ga.compile_source = _compile  # type: ignore[method-assign]
            ga._compute_fitness = lambda res, src_hash, src: 1.0  # type: ignore[method-assign]
            return (*ga.run(), seen)

        clamped = _run(jobs)
        serial = _run(1)
        assert clamped == serial
        # Every population member compiled exactly once (3 here).
        assert len(clamped[2]) == 3 and len(set(clamped[2])) == 3

    def test_collect_pairs_is_forwarded_to_each_stub_ga(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """--collect-pairs is documented for batch mode: every stub's GA must
        receive the JSONL path (it was ignored under --all)."""
        from rebrew.matching.batch import StubInfo
        from rebrew.matching.cli import run_all

        stub = StubInfo(
            filepath=tmp_path / "s.c",
            va="0x10001000",
            size=64,
            symbol="_s",
            cflags="/O2",
            status="STUB",
            module="SERVER",
        )
        monkeypatch.setattr("rebrew.matching.run.find_all_stubs", lambda *a, **k: [stub])
        seen: list[Path | None] = []

        def _fake_run(*args: Any, **kwargs: Any) -> tuple[bool, str, float, int, int | None]:
            seen.append(kwargs.get("collect_pairs_path"))
            return False, "best_score=5.00", 5.0, 3, None

        monkeypatch.setattr("rebrew.matching.run._run_one_stub_ga", _fake_run)
        pairs_path = tmp_path / "pairs.jsonl"
        run_all(
            self._cfg(tmp_path),
            jobs=1,
            generations=1,
            pop_size=1,
            timeout_min=1,
            dry_run=False,
            min_size=0,
            max_size=None,
            filter_str="",
            near_miss=False,
            improve=False,
            threshold=10,
            flag_sweep=False,
            fix_cflags=False,
            max_stubs=0,
            seed_from_solved=False,
            json_output=True,
            tier="targeted",
            collect_pairs=str(pairs_path),
        )
        assert seen == [pairs_path]

    def test_serial_batch_keeps_intra_jobs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.matching.batch import StubInfo
        from rebrew.matching.cli import run_all

        stubs = [
            StubInfo(
                filepath=tmp_path / "s.c",
                va="0x10001000",
                size=64,
                symbol="_s",
                cflags="/O2",
                status="STUB",
                module="SERVER",
            )
        ]
        monkeypatch.setattr("rebrew.matching.run.find_all_stubs", lambda *a, **k: stubs)
        seen: list[int] = []

        def _fake_run(stub, cfg, generations, pop, jobs, timeout, *args, **kwargs):
            seen.append(jobs)
            return False, "best_score=5.00", 5.0, 3, None

        monkeypatch.setattr("rebrew.matching.run._run_one_stub_ga", _fake_run)
        run_all(
            self._cfg(tmp_path),
            jobs=1,
            generations=1,
            pop_size=1,
            timeout_min=1,
            dry_run=False,
            min_size=0,
            max_size=None,
            filter_str="",
            near_miss=False,
            improve=False,
            threshold=10,
            flag_sweep=False,
            fix_cflags=False,
            max_stubs=0,
            seed_from_solved=False,
            json_output=True,
            tier="targeted",
        )
        assert seen == [1]  # serial path passes jobs through


class TestFlagSweepIncludeDirs:
    """flag_sweep must pass the source directory through so relative
    includes (e.g. `#include "../../Units/Error/error.h"`) resolve."""

    def test_deadline_reads_the_injected_clock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The sweep's submit budget comes from *clock*, not from wall time.

        A clock already past the deadline prevents even the initial batch
        from starting.
        """
        from rebrew.matcher.compiler import flag_sweep, generate_flag_combinations

        combos = generate_flag_combinations(tier="quick")
        # ``> 2`` also passes a truncated quick tier that dropped most pairs.
        assert len(combos) == 192
        built: list[str] = []

        def _fake_build(src: str, cl: str, inc: str, flags: str, *a: Any, **k: Any) -> Any:
            built.append(flags)
            return SimpleNamespace(ok=True, obj_bytes=b"\x55\x8b\xec\x5d\xc3", reloc_offsets=None)

        monkeypatch.setattr("rebrew.matcher.compiler.build_candidate_obj_only", _fake_build)
        flag_sweep(
            "int f(void){return 0;}",
            b"\x55\x8b\xec\x5d\xc3",
            "cl",
            "",
            "/O2",
            "_f",
            n_jobs=1,
            tier="quick",
            deadline=10.0,
            clock=lambda: 11.0,
        )
        assert not built

    def test_extra_include_dirs_forwarded(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.matcher.compiler import flag_sweep

        seen: dict = {}

        def _fake_build(*a: Any, **k: Any) -> Any:
            seen["extra_include_dirs"] = k.get("extra_include_dirs")
            return SimpleNamespace(ok=True, obj_bytes=b"\x55\x8b\xec\x5d\xc3", reloc_offsets=None)

        monkeypatch.setattr("rebrew.matcher.compiler.build_candidate_obj_only", _fake_build)
        flag_sweep(
            "int f(void){return 0;}",
            b"\x55\x8b\xec\x5d\xc3",
            "cl",
            "",
            "/O2",
            "_f",
            n_jobs=1,
            tier="quick",
            extra_include_dirs=["/src/fn_dir"],
        )
        assert seen.get("extra_include_dirs") == ["/src/fn_dir"]

    def test_tied_scores_order_by_flags_not_completion(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Combos that tie on score come back ordered by flag string, so the
        winning flags do not depend on which worker thread finished first."""
        import threading

        from rebrew.matcher.compiler import flag_sweep, generate_flag_combinations

        combos = generate_flag_combinations(tier="quick")
        # ``>= 2`` / ``> 3`` also pass a truncated quick tier that dropped most
        # calling-convention × opt-level pairs while still looking "plural".
        assert len(combos) == 192
        # Force completion in reverse flag order: each combo waits until every
        # later-sorted combo has finished.
        done: list[str] = []
        done_set: set[str] = set()
        done_cond = threading.Condition()

        def _fake_build(src: str, cl: str, inc: str, flags: str, *a: Any, **k: Any) -> Any:
            combo = flags.removeprefix("/O2 ")
            later = [c for c in combos if c > combo]
            with done_cond:
                done_cond.wait_for(lambda: all(c in done_set for c in later), timeout=5)
                done.append(combo)
                done_set.add(combo)
                done_cond.notify_all()
            return SimpleNamespace(ok=True, obj_bytes=b"\x55\x8b\xec\x5d\xc3", reloc_offsets=None)

        monkeypatch.setattr("rebrew.matcher.compiler.build_candidate_obj_only", _fake_build)
        results = flag_sweep(
            "int f(void){return 0;}",
            b"\x55\x8b\xec\x5d\xc3",
            "cl",
            "",
            "/O2",
            "_f",
            n_jobs=len(combos),
            tier="quick",
        )
        assert done == sorted(combos, reverse=True)
        assert [flags for _score, flags in results] == sorted(combos)

    def test_threaded_sweep_matches_serial_and_runs_every_combo_once(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Banded sweep equals the one-worker sweep, combo for combo.

        ``flag_sweep`` fans combos over ``interruptible_pool`` keeping at
        most ``n_jobs`` in flight; a combo dropped, duplicated, or scored
        under a sibling's flags would silently lose a candidate.  With
        more combos than workers the threaded sorted results must equal
        the serial ones exactly, every combo must run exactly once per
        run, and the threaded run must really use worker threads (else
        it compares the serial path with itself).
        """
        import threading

        from rebrew.matcher.compiler import flag_sweep, generate_flag_combinations

        combos = generate_flag_combinations(tier="quick")
        # ``> 3`` also passes a truncated quick tier that dropped most pairs.
        assert len(combos) == 192
        seen: list[str] = []
        seen_lock = threading.Lock()
        worker_threads: set[int] = set()
        main_thread = threading.get_ident()

        def _fake_build(src: str, cl: str, inc: str, flags: str, *a: Any, **k: Any) -> Any:
            combo = flags.removeprefix("/O2 ")
            with seen_lock:
                seen.append(combo)
                worker_threads.add(threading.get_ident())
            # Vary the bytes by combo so scores differ per flags string.
            return SimpleNamespace(
                ok=True, obj_bytes=b"\x55\x8b\xec\x5d\xc3" + combo.encode(), reloc_offsets=None
            )

        monkeypatch.setattr("rebrew.matcher.compiler.build_candidate_obj_only", _fake_build)
        threaded = flag_sweep(
            "int f(void){return 0;}",
            b"\x55\x8b\xec\x5d\xc3",
            "cl",
            "",
            "/O2",
            "_f",
            n_jobs=3,
            tier="quick",
        )
        assert sorted(seen) == sorted(combos)
        assert len(seen) == len(combos)
        assert worker_threads - {main_thread}
        # Planted fault: dropping the first combo must fail the every-job compare.
        assert sorted(seen) != sorted(combos[1:])
        seen.clear()
        serial = flag_sweep(
            "int f(void){return 0;}",
            b"\x55\x8b\xec\x5d\xc3",
            "cl",
            "",
            "/O2",
            "_f",
            n_jobs=1,
            tier="quick",
        )
        assert sorted(seen) == sorted(combos)
        assert threaded == serial

    def test_n_jobs_zero_clamps_to_one(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The CLI -j flag skips config's _positive_int check, so `match
        flags -j 0` reached ThreadPoolExecutor(max_workers=0)
        and aborted the sweep with ValueError. n_jobs<1 must run serially."""
        from rebrew.matcher.compiler import flag_sweep

        built: list[str] = []

        def _fake_build(src: str, cl_cmd: str, inc: str, flags: str, sym: str, **k: Any):
            built.append(flags)
            return SimpleNamespace(ok=True, obj_bytes=b"\x55\x8b\xec\x5d\xc3", reloc_offsets=None)

        monkeypatch.setattr("rebrew.matcher.compiler.build_candidate_obj_only", _fake_build)
        results = flag_sweep(
            "int f(void){return 0;}",
            b"\x55\x8b\xec\x5d\xc3",
            "cl",
            "",
            "/O2",
            "_f",
            n_jobs=0,
            tier="quick",
        )
        # Every combo still got evaluated, on one worker.
        assert built
        assert len(results) == len(built)

    def test_sweep_scoring_params_from_config(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """flag_sweep must score in the config's arch mode: a 16-bit target
        precomputes and scores in CS_MODE_16 with 2-byte reloc slots (the old
        code left both at the 32-bit defaults, mis-scoring 16-bit sweeps)."""
        import capstone

        from rebrew.matcher.compiler import _sweep_scoring_params, flag_sweep

        x86 = int(capstone.CS_ARCH_X86)
        assert _sweep_scoring_params(None) == (x86, int(capstone.CS_MODE_32), 4)
        assert _sweep_scoring_params(SimpleNamespace(arch="x86_16")) == (
            x86,
            int(capstone.CS_MODE_16),
            4,
        )
        assert _sweep_scoring_params(SimpleNamespace(arch="x86_16", pointer_size=2)) == (
            x86,
            int(capstone.CS_MODE_16),
            2,
        )

        seen: dict = {}

        def _fake_build(*a: Any, **k: Any) -> Any:
            return SimpleNamespace(ok=True, obj_bytes=b"\x55\x8b\xec\x5d\xc3", reloc_offsets=None)

        def _fake_score(
            target: bytes,
            cand: bytes,
            relocs: Any,
            cs_mode: int = 0,
            pointer_size: int = 4,
            **k: Any,
        ) -> Any:
            seen["cs_mode"] = cs_mode
            seen["pointer_size"] = pointer_size
            return SimpleNamespace(total=1.0)

        def _fake_precompute(target: bytes, cs_mode: int = 0, **k: Any) -> Any:
            seen["precompute_mode"] = cs_mode
            return b"norm", ["ret"]

        monkeypatch.setattr("rebrew.matcher.compiler.build_candidate_obj_only", _fake_build)
        monkeypatch.setattr("rebrew.matcher.scoring.score_candidate", _fake_score)
        monkeypatch.setattr("rebrew.matcher.scoring.precompute_target", _fake_precompute)
        # With a config the sweep checks bindings against the catalog; none is needed here.
        monkeypatch.setattr("rebrew.compare.coff_reloc.build_name_to_va", lambda _cfg: {})
        monkeypatch.setattr("rebrew.compare.coff_reloc.build_iat_region", lambda _cfg: frozenset())
        flag_sweep(
            "int f(void){return 0;}",
            b"\x55\x8b\xec\x5d\xc3",
            "cl",
            "",
            "/O2",
            "_f",
            n_jobs=1,
            tier="quick",
            cfg=SimpleNamespace(arch="x86_16", pointer_size=2),
        )
        assert seen.get("precompute_mode") == int(capstone.CS_MODE_16)
        assert seen.get("cs_mode") == int(capstone.CS_MODE_16)
        assert seen.get("pointer_size") == 2

    def test_single_sweep_passes_seed_dir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The single-function CLI path resolves the seed file's directory."""
        from rebrew.matching.sweep import run_single_flag_sweep

        seen: dict = {}

        def _fake_flag_sweep(*a: Any, **k: Any) -> list[tuple[float, str]]:
            seen["extra_include_dirs"] = k.get("extra_include_dirs")
            return [(0.0, "/O2")]

        monkeypatch.setattr("rebrew.matching.sweep.flag_sweep", _fake_flag_sweep)
        monkeypatch.setattr(
            "rebrew.matcher.compiler.build_candidate_obj_only",
            lambda *a, **k: SimpleNamespace(ok=True, obj_bytes=b"\xc3", reloc_offsets=None),
        )
        p = SimpleNamespace(
            seed_src="int f(void){return 0;}",
            target_bytes=b"\xc3",
            va_int=0x401000,
            cl="cl",
            inc="",
            cflags="/O2",
            symbol="_f",
            seed_c=tmp_path / "src" / "fn.c",
            msvc_env={},
            cc=None,
            cfg=SimpleNamespace(compile_timeout=60),
        )
        run_single_flag_sweep(p, "quick", 1, False)
        assert seen.get("extra_include_dirs") == [str((tmp_path / "src").resolve())]

    def test_single_sweep_budget_reads_the_injected_clock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """`--timeout-min` is spent from *clock*, and the sweep reads the same one.

        The deadline is stamped here and compared inside ``flag_sweep``, so a
        budget taken from the wall clock while the sweep reads another time
        source compares unrelated readings and cuts the sweep short (or never
        ends it).  One clock for both makes a replay sweep the same number of
        combinations on any machine.
        """
        from rebrew.matching.sweep import run_single_flag_sweep

        seen: dict = {}

        def _fake_flag_sweep(*a: Any, **k: Any) -> list[tuple[float, str]]:
            seen["deadline"] = k.get("deadline")
            seen["clock"] = k.get("clock")
            return [(0.0, "/O2")]

        monkeypatch.setattr("rebrew.matching.sweep.flag_sweep", _fake_flag_sweep)
        monkeypatch.setattr(
            "rebrew.matcher.compiler.build_candidate_obj_only",
            lambda *a, **k: SimpleNamespace(ok=True, obj_bytes=b"\xc3", reloc_offsets=None),
        )
        p = SimpleNamespace(
            seed_src="int f(void){return 0;}",
            target_bytes=b"\xc3",
            va_int=0x401000,
            cl="cl",
            inc="",
            cflags="/O2",
            symbol="_f",
            seed_c=tmp_path / "src" / "fn.c",
            msvc_env={},
            cc=None,
            cfg=SimpleNamespace(compile_timeout=60),
        )

        def clock() -> float:
            return 1000.0

        run_single_flag_sweep(p, "quick", 1, False, timeout_min=2, clock=clock)

        assert seen["deadline"] == 1120.0
        assert seen["clock"] is clock

    def test_single_sweep_replay_raises_similarity_compile_bound(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The similarity compile after the sweep honors the replay bound.

        ``run_single_flag_sweep`` raises the per-compile timeout for its
        sweep combos when a *clock* is injected, but the follow-up
        ``_build_candidate`` similarity compile used to drop the clock: on
        the docker path it then ran under ``cfg.compile_timeout``, so a slow
        replay machine timed it out and reported no structural similarity
        where the original run reported one.  Production (no clock) keeps
        the configured bound.
        """
        from rebrew.config.constants import MAX_COMPILE_TIMEOUT
        from rebrew.matching.sweep import run_single_flag_sweep

        seen: dict = {}

        def _fake_build(*a: Any, **k: Any) -> Any:
            seen.update(k)
            return SimpleNamespace(ok=True, obj_bytes=b"\xc3", reloc_offsets=None)

        monkeypatch.setattr("rebrew.matching.sweep.flag_sweep", lambda *a, **k: [(0.0, "/O2")])
        monkeypatch.setattr("rebrew.matcher.compiler.build_candidate_obj_only", _fake_build)
        p = SimpleNamespace(
            seed_src="int f(void){return 0;}",
            target_bytes=b"\xc3",
            va_int=0x401000,
            cl="cl",
            inc="",
            cflags="/O2",
            symbol="_f",
            seed_c=tmp_path / "src" / "fn.c",
            msvc_env={},
            cc=None,
            cfg=SimpleNamespace(compile_timeout=60),
        )

        run_single_flag_sweep(p, "quick", 1, False, clock=lambda: 1000.0)

        assert seen["timeout"] == MAX_COMPILE_TIMEOUT
        assert seen["timeout_override"] == MAX_COMPILE_TIMEOUT
        assert "clock" not in seen

    def test_single_sweep_without_a_budget_passes_no_deadline(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """timeout_min=0 stays unbounded, and the default clock stays the wall clock."""
        from rebrew.matching.sweep import run_single_flag_sweep

        seen: dict = {}

        def _fake_flag_sweep(*a: Any, **k: Any) -> list[tuple[float, str]]:
            seen.update(k)
            return [(0.0, "/O2")]

        monkeypatch.setattr("rebrew.matching.sweep.flag_sweep", _fake_flag_sweep)
        monkeypatch.setattr(
            "rebrew.matcher.compiler.build_candidate_obj_only",
            lambda *a, **k: SimpleNamespace(ok=True, obj_bytes=b"\xc3", reloc_offsets=None),
        )
        p = SimpleNamespace(
            seed_src="int f(void){return 0;}",
            target_bytes=b"\xc3",
            va_int=0x401000,
            cl="cl",
            inc="",
            cflags="/O2",
            symbol="_f",
            seed_c=tmp_path / "src" / "fn.c",
            msvc_env={},
            cc=None,
            cfg=SimpleNamespace(compile_timeout=60),
        )
        run_single_flag_sweep(p, "quick", 1, False)

        # ``seen.get(...) is None`` passes on an empty dict; require the
        # flag_sweep call first.
        assert "deadline" in seen and "clock" in seen, seen
        assert seen["deadline"] is None
        assert seen["clock"] is None


class TestSweepThenGa:
    """match batch --algorithm flags-then-ga: flag-sweep each stub, then GA with the best flags."""

    @pytest.mark.parametrize(
        ("sweep_outcome", "expected_override"),
        [
            pytest.param((100.0, "/O2 /G3", []), "/O2 /G3", id="uses-sweep-flags"),
            pytest.param(RuntimeError("boom"), None, id="sweep-failure-falls-back"),
        ],
    )
    @pytest.mark.parametrize("sweep_seconds", [15.0, 90.0])
    def test_ga_cflags_come_from_sweep(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        sweep_outcome: tuple[float, str, list[str]] | Exception,
        expected_override: str | None,
        sweep_seconds: float,
    ) -> None:
        """GA receives the sweep's best flags; a failed sweep falls back to stub.cflags."""
        from rebrew.matching.batch import StubInfo
        from rebrew.matching.cli import run_all

        stubs = [
            StubInfo(
                filepath=tmp_path / "s.c",
                va="0x10001000",
                size=64,
                symbol="_s",
                cflags="/O2 /Gd",
                status="STUB",
                module="SERVER",
            )
        ]
        monkeypatch.setattr("rebrew.matching.run.find_all_stubs", lambda *a, **k: stubs)

        clock_ref = {"now": 100.0}
        seen: dict[str, Any] = {}

        def fake_clock() -> float:
            return clock_ref["now"]

        def _fake_sweep(
            stub: Any,
            cfg: Any,
            tier: str = "targeted",
            jobs: int = 4,
            deadline: float | None = None,
            *,
            clock: Any = None,
            **_kw: Any,
        ) -> Any:
            seen["sweep_deadline"] = deadline
            # A replayed batch must reach the sweep on the injected clock,
            # not the wall clock.
            seen["sweep_clock"] = clock
            clock_ref["now"] += sweep_seconds
            if isinstance(sweep_outcome, Exception):
                raise sweep_outcome
            return sweep_outcome

        monkeypatch.setattr("rebrew.matching.run.run_flag_sweep", _fake_sweep)

        def _fake_run(stub, cfg, generations, pop, jobs, timeout, *args, **kwargs):
            cflags_override = kwargs.get("cflags_override")
            seen["override"] = cflags_override
            return False, "best_score=5.00", 5.0, 3, None

        monkeypatch.setattr("rebrew.matching.run._run_one_stub_ga", _fake_run)
        cfg = SimpleNamespace(
            reversed_dir=tmp_path,
            metadata_dir=tmp_path,
            module="SERVER",
            source_ext=".c",
            ignored_symbols=[],
            target_name="SERVER",
            root=tmp_path,
            target_binary=tmp_path / "x.dll",
        )
        run_all(
            cfg,
            jobs=1,
            generations=1,
            pop_size=1,
            timeout_min=1,
            dry_run=False,
            min_size=0,
            max_size=None,
            filter_str="",
            near_miss=False,
            improve=False,
            threshold=10,
            flag_sweep=False,
            fix_cflags=False,
            max_stubs=0,
            seed_from_solved=False,
            json_output=True,
            tier="targeted",
            flag_sweep_then_ga=True,
            clock=fake_clock,
        )
        # Require both keys: the sweep-failure param expects override=None,
        # which ``seen.get`` also yields when neither sweep nor GA ran.
        assert "override" in seen and "sweep_clock" in seen, seen
        assert seen["override"] == expected_override
        assert seen["sweep_clock"] is fake_clock

    @pytest.mark.parametrize("timeout_min", [0, -5])
    def test_non_positive_timeout_min_leaves_the_sweep_unbounded(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, timeout_min: int
    ) -> None:
        """A non-positive budget must not become a deadline already in the past.

        ``run_single_flag_sweep`` and the GA path treat non-positive budgets as
        unbounded.  Truthiness instead turned ``--timeout-min -1`` into a
        deadline one minute behind, and the sweep then reported a near-empty
        run as "no flag combination matched".
        """
        from rebrew.matching.batch import StubInfo
        from rebrew.matching.cli import run_all

        stubs = [
            StubInfo(
                filepath=tmp_path / "s.c",
                va="0x10001000",
                size=64,
                symbol="_s",
                cflags="/O2 /Gd",
                status="STUB",
                module="SERVER",
            )
        ]
        monkeypatch.setattr("rebrew.matching.run.find_all_stubs", lambda *a, **k: stubs)

        seen: dict[str, Any] = {}

        def _fake_sweep(
            stub, cfg, tier="targeted", jobs=4, deadline=None, *, clock=None, **_kw: Any
        ):
            seen["deadline"] = deadline
            return (float("inf"), "", [])

        monkeypatch.setattr("rebrew.matching.run.run_flag_sweep", _fake_sweep)
        monkeypatch.setattr(
            "rebrew.matching.run._run_one_stub_ga",
            lambda *a, **k: (False, "no match", 5.0, 3, None),
        )
        cfg = SimpleNamespace(
            reversed_dir=tmp_path,
            metadata_dir=tmp_path,
            module="SERVER",
            source_ext=".c",
            ignored_symbols=[],
            target_name="SERVER",
            root=tmp_path,
            target_binary=tmp_path / "x.dll",
        )
        run_all(
            cfg,
            jobs=1,
            generations=1,
            pop_size=1,
            timeout_min=timeout_min,
            dry_run=False,
            min_size=0,
            max_size=None,
            filter_str="",
            near_miss=False,
            improve=False,
            threshold=10,
            flag_sweep=False,
            fix_cflags=False,
            max_stubs=0,
            seed_from_solved=False,
            json_output=True,
            tier="targeted",
            flag_sweep_then_ga=True,
        )
        assert "deadline" in seen, (timeout_min, seen)
        assert seen["deadline"] is None, timeout_min


class TestSkipRecent:
    """--skip-recent: stubs with a recent ga_runs record are skipped."""

    def test_skips_recently_run(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from datetime import UTC, datetime, timedelta

        from rebrew.matching.batch import StubInfo
        from rebrew.matching.run import _filter_recently_run

        # The window ends at SOURCE_DATE_EPOCH when set (the harness pins it
        # to committer time); these stamps are wall-relative, so clear it.
        monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)

        cfg = SimpleNamespace(root=tmp_path, target_name="SERVER", reversed_dir=tmp_path)
        stubs = [
            StubInfo(
                filepath=tmp_path / f"s{i}.c",
                va=f"0x1000{i}000",
                size=64,
                symbol=f"_s{i}",
                cflags="/O2",
                status="STUB",
                module="SERVER",
            )
            for i in range(3)
        ]
        runs = tmp_path / ".rebrew"
        runs.mkdir(parents=True)
        now = datetime.now(UTC).isoformat()
        old = (datetime.now(UTC) - timedelta(hours=5)).isoformat()
        (runs / "ga_runs.jsonl").write_text(
            f'{{"ts": "{now}", "target": "SERVER", "va": "0x10000000", "symbol": "_s0", "matched": false}}\n'
            f'{{"ts": "{old}", "target": "SERVER", "va": "0x10001000", "symbol": "_s1", "matched": false}}\n',
            encoding="utf-8",
        )
        kept = _filter_recently_run(stubs, cfg, hours=2, json_output=True)
        vas = [s.va for s in kept]
        assert "0x10000000" not in vas  # recent -> skipped
        assert "0x10001000" in vas  # old -> kept

    def test_naive_timestamp_treated_as_utc(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from datetime import UTC, datetime, timedelta

        from rebrew.matching.batch import StubInfo

        monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
        from rebrew.matching.run import _filter_recently_run

        cfg = SimpleNamespace(root=tmp_path, target_name="SERVER", reversed_dir=tmp_path)
        stubs = [
            StubInfo(
                filepath=tmp_path / "s.c",
                va="0x10001000",
                size=64,
                symbol="_s",
                cflags="/O2",
                status="STUB",
                module="SERVER",
            )
        ]
        runs = tmp_path / ".rebrew"
        runs.mkdir(parents=True)
        # Zone-less timestamps (hand-edited or older lines) read as UTC: a
        # recent one skips the stub, a far-past one keeps it, and the
        # naive-vs-aware compare never raises TypeError.
        recent_naive = datetime.now(UTC).replace(tzinfo=None).isoformat(timespec="seconds")
        (runs / "ga_runs.jsonl").write_text(
            f'{{"ts": "{recent_naive}", "target": "SERVER", '
            f'"va": "0x10001000", "symbol": "_s", "matched": false}}\n',
            encoding="utf-8",
        )
        assert _filter_recently_run(stubs, cfg, hours=2, json_output=True) == []

        old_naive = (
            (datetime.now(UTC) - timedelta(hours=5))
            .replace(tzinfo=None)
            .isoformat(timespec="seconds")
        )
        (runs / "ga_runs.jsonl").write_text(
            f'{{"ts": "{old_naive}", "target": "SERVER", '
            f'"va": "0x10001000", "symbol": "_s", "matched": false}}\n',
            encoding="utf-8",
        )
        assert _filter_recently_run(stubs, cfg, hours=2, json_output=True) == stubs

    def test_z_suffix_timestamp_compared_as_utc(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from datetime import UTC, datetime, timedelta

        from rebrew.matching.batch import StubInfo

        monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
        from rebrew.matching.run import _filter_recently_run

        cfg = SimpleNamespace(root=tmp_path, target_name="SERVER", reversed_dir=tmp_path)
        stubs = [
            StubInfo(
                filepath=tmp_path / "s.c",
                va="0x10001000",
                size=64,
                symbol="_s",
                cflags="/O2",
                status="STUB",
                module="SERVER",
            )
        ]
        runs = tmp_path / ".rebrew"
        runs.mkdir(parents=True)
        # RFC 3339 ``Z`` (used by some writers) must compare like ``+00:00``.
        recent_z = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        (runs / "ga_runs.jsonl").write_text(
            f'{{"ts": "{recent_z}", "target": "SERVER", '
            f'"va": "0x10001000", "symbol": "_s", "matched": false}}\n',
            encoding="utf-8",
        )
        assert _filter_recently_run(stubs, cfg, hours=2, json_output=True) == []

        old_z = (datetime.now(UTC) - timedelta(hours=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        (runs / "ga_runs.jsonl").write_text(
            f'{{"ts": "{old_z}", "target": "SERVER", '
            f'"va": "0x10001000", "symbol": "_s", "matched": false}}\n',
            encoding="utf-8",
        )
        assert _filter_recently_run(stubs, cfg, hours=2, json_output=True) == stubs

    def test_writer_normalises_naive_and_offset_stamps(self, tmp_path: Path) -> None:
        """record_ga_run stores an explicit UTC offset for every stamp."""
        import json

        from rebrew.matcher.solutions import record_ga_run

        root = tmp_path
        calls = [
            ("2026-01-02T03:04:05", "2026-01-02T03:04:05"),
            ("2026-01-02T03:04:05Z", "2026-01-02T03:04:05"),
            ("2026-01-02T05:04:05+02:00", "2026-01-02T03:04:05"),
        ]
        for i, (given, _exp) in enumerate(calls):
            record_ga_run(
                root,
                target="SERVER",
                va=f"0x{i:x}",
                symbol=f"_s{i}",
                matched=True,
                ts=given,
                solved_at=given,
            )
        lines = (root / ".rebrew" / "ga_runs.jsonl").read_text(encoding="utf-8").splitlines()
        for line, (_given, expected) in zip(lines, calls, strict=True):
            rec = json.loads(line)
            assert rec["ts"] == expected + "+00:00"
            assert rec["solved_at"] == expected + "+00:00"

    def test_window_end_is_injectable(self, tmp_path: Path) -> None:
        """The skip window reads *now*, so the same log gives the same answer.

        A record inside the window when the run happened is skipped; hours
        later, replaying against a fixed *now* still reproduces that answer
        instead of letting the wall clock age the record out of the window.
        """
        from datetime import UTC, datetime, timedelta

        from rebrew.matching.batch import StubInfo
        from rebrew.matching.run import _filter_recently_run

        cfg = SimpleNamespace(root=tmp_path, target_name="SERVER")
        stubs = [
            StubInfo(
                filepath=tmp_path / "s.c",
                va="0x10001000",
                size=64,
                symbol="_s",
                cflags="/O2",
                status="STUB",
                module="SERVER",
            )
        ]
        runs = tmp_path / ".rebrew"
        runs.mkdir(parents=True)
        run_time = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
        (runs / "ga_runs.jsonl").write_text(
            f'{{"ts": "{run_time.isoformat()}", "target": "SERVER", '
            f'"va": "0x10001000", "symbol": "_s", "matched": false}}\n',
            encoding="utf-8",
        )
        assert _filter_recently_run(stubs, cfg, hours=2, json_output=True, now=run_time) == []
        much_later = run_time + timedelta(days=365)
        assert _filter_recently_run(stubs, cfg, hours=2, json_output=True, now=much_later) == stubs

    def test_zone_less_window_end_reads_as_utc(self, tmp_path: Path) -> None:
        """A naive *now* is UTC, like a naive record ``ts``; mixing the two
        raises ``TypeError`` on the aware/naive comparison instead of
        filtering."""
        from datetime import datetime

        from rebrew.matching.batch import StubInfo
        from rebrew.matching.run import _filter_recently_run

        cfg = SimpleNamespace(root=tmp_path, target_name="SERVER")
        stubs = [
            StubInfo(
                filepath=tmp_path / "s.c",
                va="0x10001000",
                size=64,
                symbol="_s",
                cflags="/O2",
                status="STUB",
                module="SERVER",
            )
        ]
        runs = tmp_path / ".rebrew"
        runs.mkdir(parents=True)
        (runs / "ga_runs.jsonl").write_text(
            '{"ts": "2026-01-01T12:00:00+00:00", "target": "SERVER", '
            '"va": "0x10001000", "symbol": "_s", "matched": false}\n',
            encoding="utf-8",
        )
        # A zone-less value is the input under test, not an oversight.
        naive_now = datetime(2026, 1, 1, 12, 30, 0)  # ruff: ignore[call-datetime-without-tzinfo] -- naive datetime is the input under test
        assert _filter_recently_run(stubs, cfg, hours=2, json_output=True, now=naive_now) == []
        stale_now = datetime(2026, 1, 2, 12, 30, 0)  # ruff: ignore[call-datetime-without-tzinfo] -- naive datetime is the input under test
        assert _filter_recently_run(stubs, cfg, hours=2, json_output=True, now=stale_now) == stubs

    def test_window_spans_absolute_hours_across_dst(self, tmp_path: Path) -> None:
        """A non-UTC aware *now* must not turn the window into wall-clock
        arithmetic: ``end - timedelta(hours=24)`` on a ZoneInfo value keeps
        the wall time, so the spring-forward day (23h long) shrank the
        window by an hour and the fall-back day (25h) extended it."""
        from datetime import datetime
        from zoneinfo import ZoneInfo

        from rebrew.matching.batch import StubInfo
        from rebrew.matching.run import _filter_recently_run

        cfg = SimpleNamespace(root=tmp_path, target_name="SERVER")
        stubs = [
            StubInfo(
                filepath=tmp_path / "s.c",
                va="0x10001000",
                size=64,
                symbol="_s",
                cflags="/O2",
                status="STUB",
                module="SERVER",
            )
        ]
        runs = tmp_path / ".rebrew"
        runs.mkdir(parents=True)
        new_york = ZoneInfo("America/New_York")
        # Spring-forward 2026-03-08: window end 12:00 EDT is 16:00Z; a record
        # 23.5 absolute hours earlier is inside a 24h window (the wall-clock
        # cutoff, 12:00 EST = 17:00Z, would wrongly keep the stub).
        (runs / "ga_runs.jsonl").write_text(
            '{"ts": "2026-03-07T16:30:00+00:00", "target": "SERVER", '
            '"va": "0x10001000", "symbol": "_s", "matched": false}\n',
            encoding="utf-8",
        )
        spring_end = datetime(2026, 3, 8, 12, 0, tzinfo=new_york)
        assert _filter_recently_run(stubs, cfg, hours=24, json_output=True, now=spring_end) == []
        # Fall-back 2026-11-01: window end 12:00 EST is 17:00Z; a record
        # 24.5 absolute hours earlier is outside (the wall-clock cutoff,
        # 12:00 EDT = 16:00Z, would wrongly skip the stub).
        (runs / "ga_runs.jsonl").write_text(
            '{"ts": "2026-10-31T16:30:00+00:00", "target": "SERVER", '
            '"va": "0x10001000", "symbol": "_s", "matched": false}\n',
            encoding="utf-8",
        )
        fall_end = datetime(2026, 11, 1, 12, 0, tzinfo=new_york)
        assert _filter_recently_run(stubs, cfg, hours=24, json_output=True, now=fall_end) == stubs

    def test_now_instant_normalizes_aware_zones_to_utc(self) -> None:
        """A fall-back fold must survive as its UTC instant, not its wall time.

        2026-11-01 01:30 in America/New_York occurs twice (05:30Z EDT,
        06:30Z EST); keeping the ``ZoneInfo`` value unchanged leaves the
        offset to each consumer, unlike the sibling ``_utc_now`` helpers.
        """
        from datetime import UTC, datetime
        from zoneinfo import ZoneInfo

        from rebrew.matching.run import _now_instant

        new_york = ZoneInfo("America/New_York")
        second = datetime(2026, 11, 1, 1, 30, tzinfo=new_york, fold=1)
        instant = _now_instant(lambda: second)
        assert instant == datetime(2026, 11, 1, 6, 30, tzinfo=UTC)
        assert instant is not None and instant.tzinfo is UTC
        naive = datetime(2026, 11, 1, 1, 30)  # ruff: ignore[call-datetime-without-tzinfo] -- naive datetime is the input under test
        assert _now_instant(lambda: naive) == datetime(2026, 11, 1, 1, 30, tzinfo=UTC)
        assert _now_instant() is None

    def test_no_records_keeps_all(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.matching.batch import StubInfo
        from rebrew.matching.run import _filter_recently_run

        cfg = SimpleNamespace(root=tmp_path, target_name="SERVER")
        stubs = [
            StubInfo(
                filepath=tmp_path / "s.c",
                va="0x10001000",
                size=64,
                symbol="_s",
                cflags="/O2",
                status="STUB",
                module="SERVER",
            )
        ]
        assert _filter_recently_run(stubs, cfg, hours=2, json_output=True) == stubs

    def test_future_stamp_does_not_suppress_forever(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.matching.batch import StubInfo
        from rebrew.matching.run import _filter_recently_run

        cfg = SimpleNamespace(root=tmp_path, target_name="SERVER")
        stubs = [
            StubInfo(
                filepath=tmp_path / "s.c",
                va="0x10001000",
                size=64,
                symbol="_s",
                cflags="/O2",
                status="STUB",
                module="SERVER",
            )
        ]
        runs = tmp_path / ".rebrew"
        runs.mkdir(parents=True)
        (runs / "ga_runs.jsonl").write_text(
            '{"ts": "2999-01-01T00:00:00+00:00", "target": "SERVER", '
            '"va": "0x10001000", "symbol": "_s", "matched": false}\n',
            encoding="utf-8",
        )
        assert _filter_recently_run(stubs, cfg, hours=2, json_output=True) == stubs

    def test_huge_window_skips_every_recorded_run(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A window past timedelta's range must not raise OverflowError."""
        from datetime import UTC, datetime

        from rebrew.matching.batch import StubInfo
        from rebrew.matching.run import _filter_recently_run

        monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
        cfg = SimpleNamespace(root=tmp_path, target_name="SERVER")
        stubs = [
            StubInfo(
                filepath=tmp_path / "s.c",
                va="0x10001000",
                size=64,
                symbol="_s",
                cflags="/O2",
                status="STUB",
                module="SERVER",
            )
        ]
        runs = tmp_path / ".rebrew"
        runs.mkdir(parents=True)
        (runs / "ga_runs.jsonl").write_text(
            '{"ts": "2001-01-01T00:00:00+00:00", "target": "SERVER", '
            '"va": "0x10001000", "symbol": "_s", "matched": false}\n',
            encoding="utf-8",
        )
        now = datetime(2026, 1, 1, tzinfo=UTC)
        assert _filter_recently_run(stubs, cfg, hours=10**18, json_output=True, now=now) == []


class TestOutDirRejection:
    """--out-dir is single-function only; batch mode must reject it, not
    silently drop it."""

    def test_all_rejects_out_dir(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from types import SimpleNamespace

        from typer.testing import CliRunner

        from rebrew.matching.cli import app

        monkeypatch.setattr(
            "rebrew.matching.cli.require_config",
            lambda target=None, json_mode=False: SimpleNamespace(
                root=tmp_path,
                default_jobs=2,
                reversed_dir=tmp_path / "src",
                metadata_dir=tmp_path,
                module="SERVER",
                target_binary=tmp_path / "x.dll",
            ),
        )
        result = CliRunner().invoke(app, ["batch", "--output", "custom/out"])
        assert result.exit_code != 0
        assert "No such option: --output" in result.output

    def test_all_with_default_out_dir_passes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from types import SimpleNamespace

        from typer.testing import CliRunner

        from rebrew.matching.cli import app

        monkeypatch.setattr(
            "rebrew.matching.cli.require_config",
            lambda target=None, json_mode=False: SimpleNamespace(
                root=tmp_path,
                default_jobs=2,
                reversed_dir=tmp_path / "src",
                metadata_dir=tmp_path,
                module="SERVER",
                target_binary=tmp_path / "x.dll",
            ),
        )
        seen: list[dict[str, Any]] = []

        def _fake_run_all(**kw: Any) -> tuple[int, int]:
            seen.append(kw)
            return (0, 0)

        monkeypatch.setattr("rebrew.matching.cli.run_all", _fake_run_all)
        result = CliRunner().invoke(app, ["batch"])
        assert result.exit_code == 0, result.output
        # A silent success that never starts the batch still exits 0.
        assert len(seen) == 1
        assert seen[0]["cfg"].root == tmp_path
        assert seen[0]["jobs"] == 2
        assert seen[0]["json_output"] is False


class TestSeedLlmRejection:
    """--seed-llm is single-function only; batch mode must reject it, not
    silently drop a flag the operator asked a paid endpoint for."""

    @pytest.mark.parametrize("mode", [[], ["--all-targets"]])
    def test_batch_rejects_seed_llm(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: list[str]
    ) -> None:
        from types import SimpleNamespace

        from typer.testing import CliRunner

        from rebrew.matching.cli import app

        monkeypatch.setattr(
            "rebrew.matching.cli.require_config",
            lambda target=None, json_mode=False: SimpleNamespace(
                root=tmp_path,
                default_jobs=2,
                reversed_dir=tmp_path / "src",
                metadata_dir=tmp_path,
                module="SERVER",
                target_binary=tmp_path / "x.dll",
            ),
        )
        result = CliRunner().invoke(app, ["batch", *mode, "--seed-llm"])
        assert result.exit_code != 0
        assert "No such option: --seed-llm" in result.output


class TestGaHistory:
    """match history summarizes .rebrew/ga_runs.jsonl."""

    def _setup(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from types import SimpleNamespace

        cfg = SimpleNamespace(root=tmp_path, target_name="SERVER")
        monkeypatch.setattr(
            "rebrew.matching.cli.require_config", lambda target=None, json_mode=False: cfg
        )

    def test_history_summary_json(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import json

        from typer.testing import CliRunner

        from rebrew.matching.cli import app

        self._setup(tmp_path, monkeypatch)
        runs_dir = tmp_path / ".rebrew"
        runs_dir.mkdir()
        lines = [
            {
                "ts": "2026-08-07T10:00:00+00:00",
                "target": "SERVER",
                "va": "0x1",
                "symbol": "_a",
                "matched": True,
                "score": 0.0,
            },
            {
                "ts": "2026-08-07T10:01:00+00:00",
                "target": "SERVER",
                "va": "0x2",
                "symbol": "_b",
                "matched": False,
                "score": 5000.0,
            },
            {
                "ts": "2026-08-07T10:02:00+00:00",
                "target": "SERVER",
                "va": "0x3",
                "symbol": "_c",
                "matched": False,
            },
            {
                "this is not json",
            },
        ]
        (runs_dir / "ga_runs.jsonl").write_text(
            "".join(json.dumps(item) + "\n" for item in lines if isinstance(item, dict))
            + "{broken\n",
            encoding="utf-8",
        )
        result = CliRunner().invoke(app, ["history", "--json"])
        assert result.exit_code == 0
        data = cli_payload(result)
        from rebrew.utils import floor_pct

        assert data["total"] == 3  # broken line skipped
        assert data["matched"] == 1
        # floor_pct, not round: 2/3 is 66.6, round(100*2/3, 1) is 66.7.
        assert data["matched_pct"] == floor_pct(1, 3)
        assert data["avg_score"] == 2500.0
        assert data["best_score"] == 0.0
        assert len(data["recent"]) == 3
        assert data["recent"][0]["symbol"] == "_c"  # newest first

    def test_history_matched_pct_floors_two_of_three(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """2 matched of 3 must read 66.6%, never round up to 66.7."""
        import json

        from typer.testing import CliRunner

        from rebrew.matching.cli import app
        from rebrew.utils import floor_pct

        self._setup(tmp_path, monkeypatch)
        runs_dir = tmp_path / ".rebrew"
        runs_dir.mkdir()
        lines = [
            {
                "ts": f"2026-08-07T10:0{i}:00+00:00",
                "target": "SERVER",
                "va": f"0x{i}",
                "symbol": f"_{i}",
                "matched": i < 2,
                "score": 0.0 if i < 2 else 100.0,
            }
            for i in range(3)
        ]
        (runs_dir / "ga_runs.jsonl").write_text(
            "".join(json.dumps(item) + "\n" for item in lines),
            encoding="utf-8",
        )
        result = CliRunner().invoke(app, ["history", "--json"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert (data["matched"], data["total"]) == (2, 3)
        assert data["matched_pct"] == floor_pct(2, 3) == 66.6
        assert data["matched_pct"] != round(100.0 * 2 / 3, 1)

    def test_history_summary_huge_finite_scores_stay_finite(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Two 1e308 scores overflow a sum-then-divide average to inf,
        # breaking json_print (allow_nan=False); the running mean must stay
        # finite and exact.
        import json

        from typer.testing import CliRunner

        from rebrew.matching.cli import app

        self._setup(tmp_path, monkeypatch)
        runs_dir = tmp_path / ".rebrew"
        runs_dir.mkdir()
        lines = [
            {
                "ts": "2026-08-07T10:00:00+00:00",
                "target": "SERVER",
                "va": "0x1",
                "symbol": "_a",
                "matched": False,
                "score": 1e308,
            },
            {
                "ts": "2026-08-07T10:01:00+00:00",
                "target": "SERVER",
                "va": "0x2",
                "symbol": "_b",
                "matched": False,
                "score": 1e308,
            },
        ]
        (runs_dir / "ga_runs.jsonl").write_text(
            "".join(json.dumps(item) + "\n" for item in lines), encoding="utf-8"
        )
        result = CliRunner().invoke(app, ["history", "--json"])
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["avg_score"] == 1e308
        assert data["best_score"] == 1e308

    def test_history_summary_opposite_extreme_scores_stay_finite(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Opposite-sign extremes overflow an incremental mean's delta
        # (1e308 then -1e308 -> -inf), breaking json_print (allow_nan=False);
        # the scaled fsum must stay finite and exact.
        import json

        from typer.testing import CliRunner

        from rebrew.matching.cli import app

        self._setup(tmp_path, monkeypatch)
        runs_dir = tmp_path / ".rebrew"
        runs_dir.mkdir()
        lines = [
            {
                "ts": "2026-08-07T10:00:00+00:00",
                "target": "SERVER",
                "va": "0x1",
                "symbol": "_a",
                "matched": False,
                "score": 1e308,
            },
            {
                "ts": "2026-08-07T10:01:00+00:00",
                "target": "SERVER",
                "va": "0x2",
                "symbol": "_b",
                "matched": False,
                "score": -1e308,
            },
        ]
        (runs_dir / "ga_runs.jsonl").write_text(
            "".join(json.dumps(item) + "\n" for item in lines), encoding="utf-8"
        )
        result = CliRunner().invoke(app, ["history", "--json"])
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["avg_score"] == 0.0
        assert data["best_score"] == -1e308

    def test_history_best_score_floors_below_exact_threshold(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A just-below-threshold score must not round up to the threshold.

        ``round(0.0999999, 2) == 0.1`` reads as not-exact (``>= 0.1``)
        even though the stored run was below ``EXACT_SCORE_THRESHOLD``;
        flooring keeps the reported best below the gate it met.
        """
        import json

        from typer.testing import CliRunner

        from rebrew.matching.cli import app

        self._setup(tmp_path, monkeypatch)
        runs_dir = tmp_path / ".rebrew"
        runs_dir.mkdir()
        (runs_dir / "ga_runs.jsonl").write_text(
            json.dumps(
                {
                    "ts": "2026-08-07T10:00:00+00:00",
                    "target": "SERVER",
                    "va": "0x1",
                    "symbol": "_a",
                    "matched": True,
                    "score": 0.0999999,
                }
            )
            + "\n",
            encoding="utf-8",
        )
        result = CliRunner().invoke(app, ["history", "--json"])
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["best_score"] == 0.09
        assert data["best_score"] < 0.1

    def test_history_console_shows_local_time(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Console history renders stored UTC instants in the reader's zone."""
        import json

        from typer.testing import CliRunner

        from rebrew.matching.cli import app

        self._setup(tmp_path, monkeypatch)
        runs_dir = tmp_path / ".rebrew"
        runs_dir.mkdir()
        (runs_dir / "ga_runs.jsonl").write_text(
            json.dumps(
                {
                    "ts": "2026-08-07T10:00:00+00:00",
                    "target": "SERVER",
                    "va": "0x1",
                    "symbol": "_a",
                    "matched": True,
                    "score": 0.0,
                }
            )
            + "\n",
            encoding="utf-8",
        )
        result = CliRunner().invoke(app, ["history"])
        assert result.exit_code == 0
        assert "+00:00" not in result.output
        assert "_a" in result.output

    def test_display_instant_passes_through_unparseable(self) -> None:
        from rebrew.matching.run import _display_instant

        assert _display_instant("not a timestamp") == "not a timestamp"
        assert _display_instant("") == ""

    def test_display_instant_reads_zone_less_as_utc(self) -> None:
        from datetime import UTC, datetime

        from rebrew.matching.run import _display_instant

        naive = _display_instant("2026-08-07T10:00:00")
        aware = _display_instant("2026-08-07T10:00:00+00:00")
        assert naive == aware
        expected = (
            datetime(2026, 8, 7, 10, 0, 0, tzinfo=UTC)
            .astimezone()
            .strftime("%Y-%m-%d %H:%M:%S %z")
            .strip()
        )
        assert aware == expected

    def test_display_instant_names_the_offset_not_a_shared_abbreviation(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Two zones one abbreviation apart must not print the same line.

        Both render ``IST`` in August, at offsets hours apart, so an
        abbreviation-only line is read hours wrong by a reader in the other
        zone.  The numeric offset also makes the line parseable back to the
        instant it came from.
        """
        import time
        from datetime import UTC, datetime
        from zoneinfo import ZoneInfo

        from rebrew.matching.run import _display_instant

        moment = datetime(2026, 8, 7, 10, tzinfo=UTC)

        def _rendered_in(zone: str) -> str:
            monkeypatch.setenv("TZ", zone)
            time.tzset()
            return _display_instant("2026-08-07T10:00:00+00:00")

        dublin = _rendered_in("Europe/Dublin")
        kolkata = _rendered_in("Asia/Kolkata")
        assert dublin != kolkata
        for rendered, zone in ((dublin, "Europe/Dublin"), (kolkata, "Asia/Kolkata")):
            assert datetime.strptime(rendered, "%Y-%m-%d %H:%M:%S %z") == moment.astimezone(
                ZoneInfo(zone)
            )

    def test_history_empty(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:

        from typer.testing import CliRunner

        from rebrew.matching.cli import app

        self._setup(tmp_path, monkeypatch)
        result = CliRunner().invoke(app, ["history", "--json"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["total"] == 0
        assert data["matched"] == 0
        assert data["avg_score"] is None


class TestFlagSweepRelocWidths:
    def test_single_sweep_passes_reloc_widths_from_typed_relocs(
        self, tmp_path: Path, monkeypatch, capsys
    ) -> None:
        from rebrew.matching.sweep import run_single_flag_sweep

        seen: dict = {}

        def _sim(*_a: object, **kw: object) -> object:
            seen["widths"] = kw.get("reloc_widths")
            return SimpleNamespace(
                total_insns=1,
                exact=1,
                reloc_only=0,
                register_only=0,
                structural=0,
                mnemonic_match_ratio=1.0,
                structural_ratio=1.0,
                flag_sensitive=False,
            )

        monkeypatch.setattr("rebrew.matching.sweep.flag_sweep", lambda *a, **k: [(0.0, "/O2")])
        monkeypatch.setattr(
            "rebrew.matcher.compiler.build_candidate_obj_only",
            lambda *a, **k: SimpleNamespace(
                ok=True,
                obj_bytes=b"\xc3",
                reloc_offsets={3: "x"},
                typed_relocs=[SimpleNamespace(offset=3, width=2)],
            ),
        )
        monkeypatch.setattr("rebrew.matching.sweep.structural_similarity", _sim)
        p = SimpleNamespace(
            seed_src="int f(void){return 0;}",
            target_bytes=b"\xc3",
            va_int=0x401000,
            cl="cl",
            inc="",
            cflags="/O2",
            symbol="_f",
            seed_c=tmp_path / "src" / "fn.c",
            msvc_env={},
            cc=None,
            cfg=SimpleNamespace(compile_timeout=60),
        )
        run_single_flag_sweep(p, "quick", 1, True)
        assert seen["widths"] == {3: 2}


class TestFlagSweepJsonShape:
    """flag-sweep JSON entries carry the same fields as GA entries (incl.
    exact) for shape-consistent consumers."""

    def test_sweep_items_include_exact(self, tmp_path: Path, monkeypatch, capsys) -> None:
        import json

        from rebrew.matching.sweep import run_single_flag_sweep

        monkeypatch.setattr(
            "rebrew.matching.sweep.flag_sweep",
            lambda *a, **k: [(0.05, "/O2"), (5000.0, "/O1")],
        )
        monkeypatch.setattr(
            "rebrew.matcher.compiler.build_candidate_obj_only",
            lambda *a, **k: SimpleNamespace(ok=True, obj_bytes=b"\xc3", reloc_offsets=None),
        )
        p = SimpleNamespace(
            seed_src="int f(void){return 0;}",
            target_bytes=b"\xc3",
            va_int=0x401000,
            cl="cl",
            inc="",
            cflags="/O2",
            symbol="_f",
            seed_c=tmp_path / "src" / "fn.c",
            msvc_env={},
            cc=None,
            cfg=SimpleNamespace(compile_timeout=60),
        )
        run_single_flag_sweep(p, "quick", 1, True)  # json_output=True
        out = capsys.readouterr().out
        data = json.loads(out)
        assert data["mode"] == "flag_sweep"
        assert data["exact"] is True  # best 0.05 < 0.1 → exact
        assert data["results"][0]["exact"] is True
        assert data["results"][1]["exact"] is False
        assert "exact" in data["results"][0]

    def test_failed_compile_score_is_null_not_inf(
        self, tmp_path: Path, monkeypatch, capsys
    ) -> None:
        """Failed compiles carry the inf sentinel; per-item scores must emit
        null like ``best_score``, not crash ``json_print`` (allow_nan=False)."""
        import json

        from rebrew.matching.sweep import run_single_flag_sweep

        monkeypatch.setattr(
            "rebrew.matching.sweep.flag_sweep",
            lambda *a, **k: [(float("inf"), "/O2")],
        )
        monkeypatch.setattr(
            "rebrew.matcher.compiler.build_candidate_obj_only",
            lambda *a, **k: SimpleNamespace(ok=False, obj_bytes=b"", reloc_offsets=None),
        )
        p = SimpleNamespace(
            seed_src="int f(void){return 0;}",
            target_bytes=b"\xc3",
            va_int=0x401000,
            cl="cl",
            inc="",
            cflags="/O2",
            symbol="_f",
            seed_c=tmp_path / "src" / "fn.c",
            msvc_env={},
            cc=None,
            cfg=SimpleNamespace(compile_timeout=60),
        )
        import typer

        with pytest.raises(typer.Exit):
            run_single_flag_sweep(p, "quick", 1, True)
        data = json.loads(capsys.readouterr().out)
        assert data["best_score"] is None
        assert data["results"][0]["score"] is None
        assert data["results"][0]["exact"] is False


class TestSweepsCheckBindings:
    """The toolchain and flag sweeps claim a match only where the comparison ``rebrew test``
    runs agrees: right callee, whole candidate (D-engines10-1206).  The compile seam
    returns a fixed object, so no compiler runs."""

    _VA, _EXT, _OTHER = 0x401000, 0x402000, 0x403000
    _CALL_EXT_OBJ = b"\xe8\x00\x00\x00\x00\xc3"  # call _ext (COFF REL32, addend 0); ret

    def _target(self, callee: int) -> bytes:
        return b"\xe8" + struct.pack("<i", callee - (self._VA + 5)) + b"\xc3"

    def _seam(self, monkeypatch: pytest.MonkeyPatch, obj: bytes) -> SimpleNamespace:
        from rebrew.compare.coff_reloc import CoffRelocRecord
        from rebrew.matcher.core import BuildResult

        result = BuildResult(
            ok=True,
            obj_bytes=obj,
            reloc_offsets={1: "_ext"},
            typed_relocs=[CoffRelocRecord(1, 0x14, "_ext")],
        )
        monkeypatch.setattr(
            "rebrew.compare.coff_reloc.build_name_to_va",
            lambda _cfg: {"_ext": self._EXT, "_other": self._OTHER},
        )
        monkeypatch.setattr("rebrew.compare.coff_reloc.build_iat_region", lambda _cfg: frozenset())
        monkeypatch.setattr("rebrew.matching.sweep.build_iat_region", lambda _cfg: frozenset())
        monkeypatch.setattr("rebrew.compiler.compile.remote_installed_compilers", lambda _cfg: None)
        monkeypatch.setattr(
            "rebrew.matcher.compiler.build_candidate_obj_only", lambda *a, **k: result
        )
        return SimpleNamespace(
            compiler_profile="msvc-6.0", compile_timeout=60, arch="x86_32", pointer_size=4
        )

    @pytest.mark.parametrize(
        ("case", "matched", "total"),
        [("right callee", True, 6), ("wrong callee", False, 6), ("longer", False, 12)],
    )
    def test_toolchain_sweep(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        case: str,
        matched: bool,
        total: int,
    ) -> None:
        import json

        from rebrew.matching.sweep import run_single_toolchain_sweep

        obj = self._CALL_EXT_OBJ + (b"\x33\xc0\x40\x5d\xc3\xc3" if case == "longer" else b"")
        cfg = self._seam(monkeypatch, obj)
        callee = self._OTHER if case == "wrong callee" else self._EXT
        p = SimpleNamespace(
            cfg=cfg,
            seed_src="",
            seed_c=Path("probe.c"),
            cflags="",
            symbol="_f",
            msvc_env=None,
            cc=None,
            target_bytes=self._target(callee),
            va_int=self._VA,
        )
        run_single_toolchain_sweep(p, True, only="msvc-6.0")
        rows = json.loads(capsys.readouterr().out)["results"]
        assert rows, "no msvc-6.0 profile was swept"
        assert {(row["matched"], row["bytes"].split("/")[1]) for row in rows} == {
            (matched, str(total))
        }
        if matched:
            assert {row["bytes"] for row in rows} == {f"{total}/{total}"}

    @pytest.mark.parametrize(("callee", "exact"), [("_ext", True), ("_other", False)])
    def test_flag_sweep(self, monkeypatch: pytest.MonkeyPatch, callee: str, exact: bool) -> None:
        from rebrew.matcher.compiler import flag_sweep
        from rebrew.matcher.core import EXACT_SCORE_THRESHOLD

        cfg = self._seam(monkeypatch, self._CALL_EXT_OBJ)
        target = self._target(self._EXT if callee == "_ext" else self._OTHER)
        results = flag_sweep(
            "", target, "cl", "", "", "_f", 1, tier="quick", cfg=cfg, section_va=self._VA
        )
        assert results
        assert {score < EXACT_SCORE_THRESHOLD for score, _flags in results} == {exact}


class TestScoringArchitecture:
    """The GA and both sweeps score in the target's architecture, not x86."""

    _TARGET = bytes.fromhex("93e1fffc4e800020")  # stw r31,-4(r1); blr (PPC, big-endian)
    _CAND = bytes.fromhex("b3e1fffc4e800020")  # sth r31,-4(r1); blr

    def _cfg(self, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
        import capstone

        from rebrew.matcher.core import BuildResult

        result = BuildResult(ok=True, obj_bytes=self._CAND, reloc_offsets={})
        monkeypatch.setattr("rebrew.compare.coff_reloc.build_name_to_va", lambda _cfg: {})
        monkeypatch.setattr("rebrew.compare.coff_reloc.build_iat_region", lambda _cfg: frozenset())
        monkeypatch.setattr("rebrew.matching.sweep.build_iat_region", lambda _cfg: frozenset())
        monkeypatch.setattr("rebrew.compiler.compile.remote_installed_compilers", lambda _cfg: None)
        monkeypatch.setattr(
            "rebrew.matcher.compiler.build_candidate_obj_only", lambda *a, **k: result
        )
        return SimpleNamespace(
            compiler_profile="msvc-6.0",
            compile_timeout=60,
            arch="ppc32",
            pointer_size=4,
            capstone_arch=capstone.CS_ARCH_PPC,
            capstone_mode=capstone.CS_MODE_32 | capstone.CS_MODE_BIG_ENDIAN,
        )

    def _expected(self) -> float:
        import capstone

        from rebrew.matcher.scoring import score_candidate

        mode = capstone.CS_MODE_32 | capstone.CS_MODE_BIG_ENDIAN
        score = score_candidate(
            self._TARGET, self._CAND, {}, cs_arch=capstone.CS_ARCH_PPC, cs_mode=mode
        )
        assert score.mnemonic_score == 50.0  # x86 decoding gives 100.0
        return score.total

    def test_ga_fitness(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.matcher.core import BuildResult
        from rebrew.matching.ga import BinaryMatchingGA

        ga = BinaryMatchingGA(
            seed_source="int f(void) { return 0; }",
            target_bytes=self._TARGET,
            cl_cmd="cl",
            inc_dir="",
            cflags="/O2",
            symbol="_f",
            out_dir=tmp_path,
            num_generations=1,
            pop_size=2,
            num_jobs=1,
            cfg=self._cfg(monkeypatch),
        )
        fitness = ga._compute_fitness(
            BuildResult(ok=True, obj_bytes=self._CAND, reloc_offsets={}), "h", ""
        )
        assert fitness == self._expected()

    def test_compute_fitness_saturates_corrupt_cached_fitness(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """NaN/huge cached fitness saturates to float max, not sort-first/crash."""
        import sys

        from rebrew.matcher.core import BuildResult
        from rebrew.matching.ga import BinaryMatchingGA

        ga = BinaryMatchingGA(
            seed_source="int f(void) { return 0; }",
            target_bytes=self._TARGET,
            cl_cmd="cl",
            inc_dir="",
            cflags="/O2",
            symbol="_f",
            out_dir=tmp_path,
            num_generations=1,
            pop_size=2,
            num_jobs=1,
            cfg=self._cfg(monkeypatch),
        )
        for bad in (float("nan"), 10**400):
            res = BuildResult(ok=True, obj_bytes=self._CAND, reloc_offsets={}, fitness=bad)  # type: ignore[arg-type]
            assert ga._compute_fitness(res, f"h-{type(bad).__name__}", "") == sys.float_info.max

    def test_compute_fitness_rechecks_fitness_after_peer_strip(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A peer scorer's stripped shared result still returns its fitness.

        Duplicate sources share one memo ``BuildResult``: the first scorer
        sets ``fitness`` then strips ``obj_bytes``. A second scorer that
        read ``fitness is None`` just before must re-check instead of
        reporting the good candidate as a 1e7 compile error.
        """
        from rebrew.matcher.core import BuildResult
        from rebrew.matching.ga import BinaryMatchingGA

        ga = BinaryMatchingGA(
            seed_source="int f(void) { return 0; }",
            target_bytes=self._TARGET,
            cl_cmd="cl",
            inc_dir="",
            cflags="/O2",
            symbol="_f",
            out_dir=tmp_path,
            num_generations=1,
            pop_size=2,
            num_jobs=1,
            cfg=self._cfg(monkeypatch),
        )
        stripped = BuildResult(ok=True, obj_bytes=None, reloc_offsets={}, fitness=3.5)
        assert ga._compute_fitness(stripped, "h-peer-strip", "") == 3.5
        assert (
            ga._compute_fitness(BuildResult(ok=False, error_msg="boom"), "h-peer-fail", "")
            == 10000000.0
        )

    def test_flag_sweep(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.matcher.compiler import flag_sweep

        cfg = self._cfg(monkeypatch)
        results = flag_sweep("", self._TARGET, "cl", "", "", "_f", 1, tier="quick", cfg=cfg)
        assert {score for score, _flags in results} == {self._expected()}

    def test_toolchain_sweep(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from rebrew.matching.sweep import run_single_toolchain_sweep

        p = SimpleNamespace(
            cfg=self._cfg(monkeypatch),
            seed_src="",
            seed_c=Path("probe.c"),
            cflags="",
            symbol="_f",
            msvc_env=None,
            cc=None,
            target_bytes=self._TARGET,
            va_int=0x1000,
        )
        run_single_toolchain_sweep(p, True, only="msvc-6.0")
        rows = json.loads(capsys.readouterr().out)["results"]
        assert rows
        assert {row["score"] for row in rows} == {self._expected()}


def _fail_result() -> Any:
    """A failed BuildResult for GA cache tests (failures carry no fitness)."""
    from rebrew.matcher.core import BuildResult

    return BuildResult(ok=False, error_msg="fake")


class TestGABuildCacheKey:
    """The GA build cache must not reuse a .obj compiled under different flags
    (the cache DB persists across runs in output/ga_runs/<rel>/)."""

    def test_key_derivation_partitions_by_flags(self) -> None:
        from rebrew.matching.ga import _ga_cache_key

        src = "int f(void) { return 0; }"
        base_key = _ga_cache_key(src, "/O2", "cl", "inc")
        assert len(base_key) > 0
        # Same inputs → same key; any change → different key.
        assert base_key == _ga_cache_key(src, "/O2", "cl", "inc")
        assert base_key != _ga_cache_key(src, "/O2 /Oy-", "cl", "inc")
        assert base_key != _ga_cache_key(src, "/O2", "cl.exe", "inc")
        assert base_key != _ga_cache_key(src, "/O2", "cl", "other_inc")
        # Different source text → different key too.
        assert base_key != _ga_cache_key("int g(void) { return 1; }", "/O2", "cl", "inc")
        # Extra include dirs change which headers resolve → different key.
        assert _ga_cache_key(src, "/O2", "cl", "inc", ["a", "b"]) != _ga_cache_key(
            src, "/O2", "cl", "inc", ["a"]
        )
        # Order of extra dirs must not matter (sorted before hashing).
        assert _ga_cache_key(src, "/O2", "cl", "inc", ["b", "a"]) == _ga_cache_key(
            src, "/O2", "cl", "inc", ["a", "b"]
        )
        # Different symbols share one cache DB: the same source compiled for
        # another stub's symbol must not hit this stub's entry.
        sym_f_key = _ga_cache_key(src, "/O2", "cl", "inc", symbol="_f")
        assert sym_f_key != _ga_cache_key(src, "/O2", "cl", "inc", symbol="_g")
        assert sym_f_key == _ga_cache_key(src, "/O2", "cl", "inc", symbol="_f")
        assert sym_f_key != base_key
        # Another toolchain profile must not reuse the object: image-backed
        # profiles share an empty cl_cmd and default inc_dir, leaving the
        # profile as the only discriminator.
        assert _ga_cache_key(src, "/O2", "", "inc", profile="msvc-6.0") != _ga_cache_key(
            src, "/O2", "", "inc", profile="borland-5.5"
        )

    def test_key_partitions_by_reached_header_content(self, tmp_path: Path) -> None:
        """An in-place header edit under the same include dir → new key.

        The in-memory memo keys on the GA cache key; the include-dir path
        alone is unchanged by an edit, so without the reached-header digest
        a mid-run edit serves the pre-edit BuildResult/fitness.
        """
        from rebrew.matching.ga import _ga_cache_key

        inc = tmp_path / "inc"
        inc.mkdir()
        header = inc / "secret.h"
        header.write_text("#define N 1\n")
        src = '#include "secret.h"\nint f(void) { return N; }'
        before = _ga_cache_key(src, "/O2", "cl", str(inc), symbol="_f")
        header.write_text("#define N 2\n")
        after = _ga_cache_key(src, "/O2", "cl", str(inc), symbol="_f")
        assert before != after
        assert after == _ga_cache_key(src, "/O2", "cl", str(inc), symbol="_f")

    def test_key_tolerates_surrogate_include_path(self) -> None:
        """Linux non-UTF-8 path bytes arrive as surrogateescape code points.

        Concrete input: ``inc_dir`` containing U+DC80 (lone surrogate from a
        0x80 filename byte).  Bare ``str.encode()`` raises UnicodeEncodeError;
        the cache key must still hash.
        """
        from rebrew.matching.ga import _ga_cache_key

        weird = "inc/\udc80"
        key = _ga_cache_key("int f(void){return 0;}", "/O2", "cl", weird, [weird])
        assert isinstance(key, str) and len(key) == 16
        # Length alone passes a lossy encode: "?" for the surrogate collides
        # inc/<DC80>, inc/<DC81>, and inc/ into one key (wrong object).
        assert key == _ga_cache_key("int f(void){return 0;}", "/O2", "cl", weird, [weird])
        other = "inc/\udc81"
        assert key != _ga_cache_key("int f(void){return 0;}", "/O2", "cl", other, [other])
        assert key != _ga_cache_key("int f(void){return 0;}", "/O2", "cl", "inc/", ["inc/"])

    def test_key_partitions_by_link_inputs(self) -> None:
        from rebrew.matching.ga import _ga_cache_key

        src = "int f(void) { return 0; }"
        base = _ga_cache_key(src, "/O2", "cl", "inc", link_mode=("libA", "/L libA", "link", ()))
        assert base == _ga_cache_key(
            src, "/O2", "cl", "inc", link_mode=("libA", "/L libA", "link", ())
        )
        assert base != _ga_cache_key(
            src, "/O2", "cl", "inc", link_mode=("libB", "/L libA", "link", ())
        )
        assert base != _ga_cache_key(
            src, "/O2", "cl", "inc", link_mode=("libA", "/L libB", "link", ())
        )
        assert base != _ga_cache_key(
            src, "/O2", "cl", "inc", link_mode=("libA", "/L libA", "link.exe", ())
        )
        assert base != _ga_cache_key(
            src, "/O2", "cl", "inc", link_mode=("libA", "/L libA", "link", (("K", "1"),))
        )
        assert base != _ga_cache_key(src, "/O2", "cl", "inc")

    def test_same_instance_recompile_only_on_flag_change(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        from rebrew.matcher.core import BuildResult
        from rebrew.matching.ga import BinaryMatchingGA

        seen: list[str] = []

        def _fake_build(
            src,
            cl_cmd,
            inc_dir,
            cflags,
            symbol,
            env=None,
            cache=None,
            timeout=60,
            extra_include_dirs=None,
            posix_style=False,
            profile="",
            cfg=None,
            **_kw,
        ):
            seen.append(cflags)
            return BuildResult(ok=False, error_msg="fake")

        monkeypatch.setattr("rebrew.matcher.compiler.build_candidate_obj_only", _fake_build)

        def _ga(cflags: str) -> BinaryMatchingGA:
            return BinaryMatchingGA(
                seed_source="int f(void) { return 0; }",
                target_bytes=b"\xc3",
                cl_cmd="cl",
                inc_dir="",
                cflags=cflags,
                symbol="_f",
                out_dir=tmp_path,
                num_generations=1,
                pop_size=2,
                num_jobs=1,
            )

        src = "int f(void) { return 0; }"
        g = _ga("/O2")
        g.compile_source(src)  # miss → compile
        g.compile_source(src)  # hit (same instance, same flags)
        assert seen == ["/O2"]
        g.close()

    def test_same_source_different_symbol_recompiles(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """Stubs share one cache DB: the same source under another symbol
        must miss (different extracted bytes), not reuse the first stub's
        .obj."""
        from rebrew.matching.ga import BinaryMatchingGA, _ga_cache_key

        calls: list[str] = []

        def _fake_build(
            src: str, cl_cmd: str, inc_dir: str, cflags: str, symbol: str, *a: Any, **k: Any
        ) -> Any:
            calls.append(symbol)
            return _fail_result()

        monkeypatch.setattr("rebrew.matcher.compiler.build_candidate_obj_only", _fake_build)

        def _ga(symbol: str) -> BinaryMatchingGA:
            return BinaryMatchingGA(
                seed_source="int f(void) { return 0; }",
                target_bytes=b"\xc3",
                cl_cmd="cl",
                inc_dir="",
                cflags="/O2",
                symbol=symbol,
                out_dir=tmp_path,
                num_generations=1,
                pop_size=2,
                num_jobs=1,
            )

        _ga("_f").compile_source("int f(void) { return 0; }")
        _ga("_g").compile_source("int f(void) { return 0; }")
        assert calls == ["_f", "_g"]
        assert _ga_cache_key("int f(void) { return 0; }", "/O2", "cl", "", symbol="_f") != (
            _ga_cache_key("int f(void) { return 0; }", "/O2", "cl", "", symbol="_g")
        )

    def test_success_writes_disk_cache_once(self, tmp_path: Path, monkeypatch: Any) -> None:
        """One disk-cache write per scored candidate: compile_source defers
        the store to _compute_fitness (failures still store on compile, they
        never reach the scoring put)."""
        from rebrew.matcher.core import BuildResult
        from rebrew.matching.ga import BinaryMatchingGA, _ga_cache_key

        ga = BinaryMatchingGA(
            seed_source="int f(void) { return 0; }",
            target_bytes=b"\xc3",
            cl_cmd="cl",
            inc_dir="",
            cflags="/O2",
            symbol="_f",
            out_dir=tmp_path,
            num_generations=1,
            pop_size=2,
            num_jobs=1,
        )
        monkeypatch.setattr(
            "rebrew.matcher.compiler.build_candidate_obj_only",
            lambda *a, **k: BuildResult(ok=True, obj_bytes=b"\xc3"),
        )
        src = "int f(void) { return 0; }"
        key = _ga_cache_key(src, "/O2", "cl", "", [], [], "_f")
        ga.compile_source(src)  # miss: no store yet (no fitness attached)
        assert key not in ga.cache  # not stored before scoring
        ga._compute_fitness(BuildResult(ok=True, obj_bytes=b"\xc3"), key, src)
        assert key in ga.cache
        ga.close()

    def test_success_is_stored_under_the_key_compile_reads(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """``_run_inner`` passes the bare source digest to ``_compute_fitness``
        (for memoization); the scoring store must still land under the compile
        key so a later process hits it instead of recompiling every winner."""
        from rebrew.compiler.cache import source_digest
        from rebrew.matcher.core import BuildResult
        from rebrew.matching.ga import BinaryMatchingGA

        calls: list[str] = []

        def _fake_build(src: str, *a: Any, **k: Any) -> Any:
            calls.append(src)
            return BuildResult(ok=True, obj_bytes=b"\xc3")

        monkeypatch.setattr("rebrew.matcher.compiler.build_candidate_obj_only", _fake_build)
        src = "int f(void) { return 0; }"

        def _ga() -> BinaryMatchingGA:
            return BinaryMatchingGA(
                seed_source=src,
                target_bytes=b"\xc3",
                cl_cmd="cl",
                inc_dir="",
                cflags="/O2",
                symbol="_f",
                out_dir=tmp_path,
                num_generations=1,
                pop_size=2,
                num_jobs=1,
            )

        ga = _ga()
        res = ga.compile_source(src)
        # Exactly how _run_inner calls it: the digest, not the compile key.
        ga._compute_fitness(res, source_digest(src), src)

        ga.compile_source(src)  # must hit the same-run memo
        ga.close()
        assert calls == [src]

    def test_failure_still_cached_on_compile(self, tmp_path: Path, monkeypatch: Any) -> None:
        """Failed compiles never reach _compute_fitness's put — they must be
        stored by compile_source so the failure is not recompiled."""
        from rebrew.matching.ga import BinaryMatchingGA

        calls: list[str] = []

        def _fake_build(src: str, *a: Any, **k: Any) -> Any:
            calls.append(src)
            return _fail_result()

        monkeypatch.setattr("rebrew.matcher.compiler.build_candidate_obj_only", _fake_build)

        ga = BinaryMatchingGA(
            seed_source="int f(void) { return 0; }",
            target_bytes=b"\xc3",
            cl_cmd="cl",
            inc_dir="",
            cflags="/O2",
            symbol="_f",
            out_dir=tmp_path,
            num_generations=1,
            pop_size=2,
            num_jobs=1,
        )
        src = "int f(void) { return 0; }"
        ga.compile_source(src)  # miss → compile → failure stored
        ga.compile_source(src)  # hit: no recompile
        assert calls == [src]
        ga.close()

    def test_run_uses_single_executor(self, tmp_path: Path, monkeypatch: Any) -> None:
        """The whole run shares one pool (no per-generation churn): more than
        one generation must create exactly one executor.  The pool is
        ``utils.interruptible_pool`` so Ctrl+C is not blocked behind the whole
        population's queued compiles, so the class is patched where that
        helper builds it."""
        import rebrew.utils as _utils_mod
        from rebrew.matching.ga import BinaryMatchingGA

        created: list[Any] = []
        submitted: list[Any] = []
        _real_pool = _utils_mod.ContextThreadPoolExecutor

        class _CountingPool(_real_pool):  # type: ignore[misc]
            def __init__(self, *a: Any, **k: Any) -> None:
                created.append(self)
                super().__init__(*a, **k)

            def submit(self, fn: Any, *a: Any, **k: Any) -> Any:
                submitted.append(fn)
                return super().submit(fn, *a, **k)

        monkeypatch.setattr(_utils_mod, "ContextThreadPoolExecutor", _CountingPool)

        def _fake_build(src: str, *a: Any, **k: Any) -> Any:
            return _fail_result()

        monkeypatch.setattr("rebrew.matcher.compiler.build_candidate_obj_only", _fake_build)
        ga = BinaryMatchingGA(
            seed_source="int f(void) { return 0; }",
            target_bytes=b"\xc3",
            cl_cmd="cl",
            inc_dir="",
            cflags="/O2",
            symbol="_f",
            out_dir=tmp_path,
            num_generations=3,
            pop_size=2,
            num_jobs=1,
        )
        ga.run()
        ga.close()
        # One pool, and the run submitted through it (an unused pool also
        # counts 1). pop_size=2 x 3 generations submit; memo may skip repeats.
        assert len(created) == 1
        assert len(submitted) >= 2, submitted


class TestPerFunctionToolchain:
    """A per-function/per-library TOOLCHAIN must drive the batch compiles, not
    the project default (docs/TOOLCHAIN.md: every tool that compiles a function
    uses the overridden compiler)."""

    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        return SimpleNamespace(
            root=tmp_path,
            reversed_dir=tmp_path,
            metadata_dir=tmp_path,
            module="SERVER",
            target_name="T",
            target_binary=str(tmp_path / "target.bin"),
            base_cflags="",
            compile_timeout=60,
        )

    @staticmethod
    def _stub(tmp_path: Path) -> Any:
        from rebrew.matching.batch import StubInfo

        write_source(
            tmp_path / "s.c",
            "/* ADDRESS: SERVER 0x10001000 */\nint s(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x10001000": {"kind": "FUNCTION"}},
        )
        return StubInfo(
            filepath=tmp_path / "s.c",
            va="0x10001000",
            size=16,
            symbol="_s",
            cflags="/O2",
            status="STUB",
            module="SERVER",
            toolchain="msvc-5.0",
        )

    def test_batch_ga_uses_the_stub_toolchain(self, tmp_path: Path, monkeypatch: Any) -> None:
        import rebrew.matching.run as M

        captured: dict[str, Any] = {}

        class FakeGA:
            generation = 1
            rng_seed = 0

            def __init__(self, *a: Any, **k: Any) -> None:
                captured.update(k)

            def run(self, deadline: Any = None, clock: Any = None) -> tuple[None, float]:
                return None, 5.0

            def close(self) -> None:
                pass

        monkeypatch.setattr(M, "BinaryMatchingGA", FakeGA)
        monkeypatch.setattr(M, "extract_raw_bytes", lambda *a, **k: b"\xc3" * 16)
        monkeypatch.setattr(M, "resolve_compiler_env", lambda cfg: ("cl", "", {}, None))

        M._run_one_stub_ga(self._stub(tmp_path), self._cfg(tmp_path), 1, 4, 1, 5)
        assert captured["profile"] == "msvc-5.0"

    def test_flag_sweep_uses_the_stub_toolchain(self, tmp_path: Path, monkeypatch: Any) -> None:
        import rebrew.matching.sweep as M

        captured: dict[str, Any] = {}

        def _fake_sweep(*a: Any, **k: Any) -> list[tuple[float, str]]:
            captured.update(k)
            return [(0.0, "/O2")]

        monkeypatch.setattr(M, "flag_sweep", _fake_sweep)
        monkeypatch.setattr(M, "extract_raw_bytes", lambda *a, **k: b"\xc3" * 16)
        monkeypatch.setattr(M, "resolve_compiler_env", lambda cfg: ("cl", "", {}, None))

        M.run_flag_sweep(self._stub(tmp_path), self._cfg(tmp_path))
        assert captured["profile"] == "msvc-5.0"


def _fake_ga(champion: str) -> type:
    """A ``BinaryMatchingGA`` stand-in whose ``run`` returns *champion*."""

    class FakeGA:
        elapsed_sec = 1.0
        stagnant_gens = 0
        pairs_count = 0
        generation = 3
        rng_seed = 0

        def __init__(self, *a: Any, **k: Any) -> None:
            pass

        def run(self, deadline: Any = None, clock: Any = None) -> tuple[str, float]:
            return champion, 0.0

        def close(self) -> None:
            pass

    return FakeGA


class TestRunOneStubGaPersistsFlags:
    """_run_one_stub_ga must persist the RAW swept flags (not the
    base-prefixed compile string) and only claim a match when the splice
    actually landed."""

    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        return SimpleNamespace(
            root=tmp_path,
            reversed_dir=tmp_path,
            metadata_dir=tmp_path,
            module="SERVER",
            target_name="T",
            target_binary=str(tmp_path / "target.bin"),
            base_cflags="/nologo /c /MT",
            compile_timeout=60,
        )

    def _stub(self, tmp_path: Path, best: str) -> Any:
        """The stub under test, with *best* already in its GA output dir.

        ``_run_one_stub_ga`` computes out_dir as root/output/ga_runs/<stem>
        (``Path.with_suffix("")`` strips ``.c``).
        """
        from rebrew.matching.batch import StubInfo

        write_source(
            tmp_path / "s.c",
            "/* ADDRESS: SERVER 0x10001000 */\nint s(void) { return 0; }\n",
            metadata_fields={"SERVER.0x10001000": {"kind": "FUNCTION"}},
        )
        out = tmp_path / "output" / "ga_runs" / "s"
        out.mkdir(parents=True)
        write_source(out / "best.c", best)
        return StubInfo(
            filepath=tmp_path / "s.c",
            va="0x10001000",
            size=16,
            symbol="_s",
            cflags="/O2",
            status="STUB",
            module="SERVER",
        )

    def test_sweep_then_ga_persists_raw_override(self, tmp_path: Path, monkeypatch: Any) -> None:
        import rebrew.matching.run as M

        champion = "int s(void) { return 42; }\n"
        stub = self._stub(tmp_path, champion)
        monkeypatch.setattr(M, "BinaryMatchingGA", _fake_ga(champion))
        monkeypatch.setattr(M, "extract_raw_bytes", lambda *a, **k: b"\xc3" * 16)
        monkeypatch.setattr(M, "resolve_compiler_env", lambda cfg: ("cl", "", {}, None))
        # Confirmation must succeed for the splice to run (an unconfirmed
        # champion is never promoted; see test_unconfirmed_champion_is_not_spliced).
        import rebrew.compare.coff_reloc as core

        monkeypatch.setattr(core, "build_name_to_va", lambda cfg: {"_s": 0x10001000})
        monkeypatch.setattr("rebrew.compiler.overrides.resolve_cflags", lambda *a, **k: "/O2 /G3")
        monkeypatch.setattr(
            "rebrew.compiler.compile.compile_and_compare",
            lambda *a, **k: SimpleNamespace(matched=True, status="EXACT", message=""),
        )
        monkeypatch.setattr(M, "update_stub_to_matched", lambda *a, **k: True)
        monkeypatch.setattr(M, "_save_solution", lambda *a, **k: None)
        persisted: dict[str, str] = {}
        monkeypatch.setattr(
            M,
            "update_cflags_annotation",
            lambda fp, cf, metadata_dir=None, **_kw: persisted.update(cf=cf),
        )

        matched, _summary, _score, _gens, _seed = M._run_one_stub_ga(
            stub, self._cfg(tmp_path), 1, 4, 1, 5, cflags_override="/O2 /G3"
        )
        assert matched
        # Raw swept flags, WITHOUT the base prefix, land in metadata.
        assert persisted.get("cf") == "/O2 /G3"

    def test_validation_ignores_sibling_best_c(self, tmp_path: Path, monkeypatch: Any) -> None:
        """A sibling stub's champion in the shared best.c must not be validated."""
        import rebrew.matching.run as M

        champion = "int s(void) { return 42; }\n"
        # best.c also holds a concurrent GA's champion for another stub of the
        # same file.
        stub = self._stub(tmp_path, "int s(void) { return 0; } int t(void) { return 7; }\n")

        import rebrew.compare.coff_reloc as core

        validated: list[str] = []

        def _cmp(cfg: Any, path: Path, *a: Any, **k: Any) -> SimpleNamespace:
            validated.append(Path(path).read_text(encoding="utf-8"))
            return SimpleNamespace(matched=True, status="EXACT", message="")

        monkeypatch.setattr(M, "BinaryMatchingGA", _fake_ga(champion))
        monkeypatch.setattr(M, "extract_raw_bytes", lambda *a, **k: b"\xc3" * 16)
        monkeypatch.setattr(M, "resolve_compiler_env", lambda cfg: ("cl", "", {}, None))
        monkeypatch.setattr(core, "build_name_to_va", lambda cfg: {"_s": 0x10001000})
        monkeypatch.setattr("rebrew.compiler.overrides.resolve_cflags", lambda *a, **k: "/O2")
        monkeypatch.setattr("rebrew.compiler.compile.compile_and_compare", _cmp)
        monkeypatch.setattr(M, "update_stub_to_matched", lambda *a, **k: True)
        monkeypatch.setattr(M, "_save_solution", lambda *a, **k: None)
        monkeypatch.setattr(M, "update_cflags_annotation", lambda *a, **k: None)

        matched, *_ = M._run_one_stub_ga(stub, self._cfg(tmp_path), 1, 4, 1, 5)
        assert matched
        assert validated == [champion]

    def test_zero_timeout_leaves_the_ga_unbounded(self, tmp_path: Path, monkeypatch: Any) -> None:
        """``--timeout-min 0`` means unbounded (the flag sweep's convention).

        The GA used to turn it into a 60 s budget from the slack term, so the
        run stopped between generations a minute in.
        """
        import rebrew.matching.run as M

        stub = self._stub(tmp_path, "int s(void) { return 1; }\n")
        seen: list[float | None] = []
        fake_ga = _fake_ga("int s(void) { return 1; }")
        inner_run = fake_ga.run

        def _run(self: Any, deadline: Any = None, clock: Any = None) -> tuple[str, float]:
            seen.append(deadline)
            return inner_run(self, deadline)

        fake_ga.run = _run  # type: ignore[method-assign]
        monkeypatch.setattr(M, "BinaryMatchingGA", fake_ga)
        monkeypatch.setattr(M, "extract_raw_bytes", lambda *a, **k: b"\xc3" * 16)
        monkeypatch.setattr(M, "resolve_compiler_env", lambda cfg: ("cl", "", {}, None))
        monkeypatch.setattr(M, "_save_solution", lambda *a, **k: None)

        M._run_one_stub_ga(stub, self._cfg(tmp_path), 1, 4, 1, 0)
        assert seen == [None]

        M._run_one_stub_ga(stub, self._cfg(tmp_path), 1, 4, 1, 5)
        assert seen[1] is not None
        # time.monotonic() plus exactly 5 min, matching the flag-sweep path;
        # an extra slack minute doubled --timeout-min 1 on the GA path.
        assert seen[1] > time.monotonic() + 240

    def test_splice_failure_does_not_claim_match(self, tmp_path: Path, monkeypatch: Any) -> None:
        import rebrew.matching.run as M

        champion = "int s(void) { return 42; }\n"
        stub = self._stub(tmp_path, champion)
        monkeypatch.setattr(M, "BinaryMatchingGA", _fake_ga(champion))
        monkeypatch.setattr(M, "extract_raw_bytes", lambda *a, **k: b"\xc3" * 16)
        monkeypatch.setattr(M, "resolve_compiler_env", lambda cfg: ("cl", "", {}, None))
        # Confirmation succeeds so the splice runs, then fails (typedef
        # return, no match); the batch must NOT report a match or save.
        import rebrew.compare.coff_reloc as core

        monkeypatch.setattr(core, "build_name_to_va", lambda cfg: {"_s": 0x10001000})
        monkeypatch.setattr("rebrew.compiler.overrides.resolve_cflags", lambda *a, **k: "/O2")
        monkeypatch.setattr(
            "rebrew.compiler.compile.compile_and_compare",
            lambda *a, **k: SimpleNamespace(matched=True, status="EXACT", message=""),
        )
        monkeypatch.setattr(M, "update_stub_to_matched", lambda *a, **k: False)
        saved: list[tuple] = []
        monkeypatch.setattr(M, "_save_solution", lambda *a, **k: saved.append(a))

        matched, _summary, _score, _gens, _seed = M._run_one_stub_ga(
            stub, self._cfg(tmp_path), 1, 4, 1, 5
        )
        assert not matched
        assert saved == []

    def test_unconfirmed_champion_is_not_spliced(self, tmp_path: Path, monkeypatch: Any) -> None:
        """A reloc-masked-only champion (``compile_and_compare`` rejects it) must
        not be spliced or promoted.  The GA score masks reloc slots, so a
        wrong-callee candidate scores 0.0; splicing it would claim RELOC that
        the next test/verify demotes."""
        import rebrew.compare.coff_reloc as core
        import rebrew.matching.run as M

        champion = "int s(void) { return 42; }\n"
        stub = self._stub(tmp_path, champion)
        monkeypatch.setattr(M, "BinaryMatchingGA", _fake_ga(champion))
        monkeypatch.setattr(M, "extract_raw_bytes", lambda *a, **k: b"\xc3" * 16)
        monkeypatch.setattr(M, "resolve_compiler_env", lambda cfg: ("cl", "", {}, None))
        monkeypatch.setattr(core, "build_name_to_va", lambda cfg: {"_s": 0x10001000})
        monkeypatch.setattr("rebrew.compiler.overrides.resolve_cflags", lambda *a, **k: "/O2")
        monkeypatch.setattr(
            "rebrew.compiler.compile.compile_and_compare",
            lambda *a, **k: SimpleNamespace(
                matched=False, status="NEAR_MATCHING", message="wrong callee"
            ),
        )
        spliced: list[tuple] = []
        monkeypatch.setattr(M, "update_stub_to_matched", lambda *a, **k: spliced.append(a) or True)
        saved: list[tuple] = []
        monkeypatch.setattr(M, "_save_solution", lambda *a, **k: saved.append(a))

        matched, summary, _score, _gens, _seed = M._run_one_stub_ga(
            stub, self._cfg(tmp_path), 1, 4, 1, 5
        )
        assert not matched
        assert spliced == []
        assert saved == []
        assert "not confirmed" in summary


class TestCrossProjectSeeding:
    """rebrew match batch --seed-solutions-file <other-project>/.rebrew/ga_runs.jsonl.

    Cross-project seeding transfers winning cflags (and source files when
    they resolve) from another project's solutions into this project's batch
    GA, so same-size/same-compiler functions start from proven flags.
    """

    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        return SimpleNamespace(
            reversed_dir=tmp_path,
            metadata_dir=tmp_path,
            module="SERVER",
            source_ext=".c",
            ignored_symbols=[],
            target_name="SERVER",
            root=tmp_path,
            target_binary=tmp_path / "x.dll",
        )

    def _stub(self, tmp_path: Path, sym: str, size: int = 64) -> Any:
        from rebrew.matching.batch import StubInfo

        return StubInfo(
            filepath=tmp_path / f"{sym}.c",
            va="0x10001000",
            size=size,
            symbol=sym,
            cflags="/O2",
            status="STUB",
            module="SERVER",
        )

    def _run(
        self,
        cfg: Any,
        stubs: list[Any],
        monkeypatch: pytest.MonkeyPatch,
        extra_path: Path,
        *,
        local_solutions: list[Any] | None = None,
    ) -> dict[str, Any]:
        from rebrew.matcher.solutions import SolutionEntry
        from rebrew.matching.cli import run_all

        # Default: no local solutions (cross-project solved entry's source
        # does NOT exist under this root).
        if local_solutions is None:
            local_solutions = []
        extra = [
            SolutionEntry(
                symbol="_other_solved",
                cflags="/O1 /Gd",
                size=64,
                source_file="src/other.c",
                target="OTHER",
            ),
        ]
        monkeypatch.setattr("rebrew.matching.run.find_all_stubs", lambda *a, **k: stubs)
        monkeypatch.setattr("rebrew.matcher.load_solutions", lambda root: local_solutions)
        monkeypatch.setattr("rebrew.matcher.load_solutions_file", lambda p: extra)
        seen: dict[str, Any] = {}

        def _fake_run(stub, cfg, generations, pop, jobs, timeout, *args, **kwargs):
            cflags_override = kwargs.get("cflags_override")
            seen["cflags_override"] = cflags_override
            # extra_seed_paths is the first argument after timeout.
            seen["seeds"] = args[0] if args else kwargs.get("extra_seed_paths")
            return False, "best_score=5.00", 5.0, 3, None

        monkeypatch.setattr("rebrew.matching.run._run_one_stub_ga", _fake_run)
        run_all(
            cfg,
            jobs=1,
            generations=1,
            pop_size=1,
            timeout_min=1,
            dry_run=False,
            min_size=0,
            max_size=None,
            filter_str="",
            near_miss=False,
            improve=False,
            threshold=10,
            flag_sweep=False,
            fix_cflags=False,
            max_stubs=0,
            seed_from_solved=True,
            json_output=True,
            tier="targeted",
            seed_solutions_path=extra_path,
        )
        return seen

    def test_cross_project_cflags_seed_used(self, tmp_path: Path, monkeypatch) -> None:
        """A solution whose source lives in another project still seeds cflags."""

        cfg = self._cfg(tmp_path)
        seen = self._run(cfg, [self._stub(tmp_path, "_s0")], monkeypatch, tmp_path / "extra.json")
        assert seen["cflags_override"] == "/O1 /Gd"
        assert seen["seeds"] is None  # no local source file to seed

    def test_local_source_seed_and_cross_cflags_combine(self, tmp_path: Path, monkeypatch) -> None:
        """A resolvable local source seeds the population; the same-size
        cross-project solution still contributes its cflags."""
        from rebrew.matcher.solutions import SolutionEntry

        cfg = self._cfg(tmp_path)
        (cfg.root / "src").mkdir(exist_ok=True)
        (cfg.root / "src" / "solved.c").write_text("int f(void) { return 0; }\n")
        local = [
            SolutionEntry(
                symbol="_local_solved",
                cflags="",  # no cflags of its own — the cross-project one applies
                size=64,
                source_file="src/solved.c",
                target="SERVER",
            )
        ]
        seen = self._run(
            cfg,
            [self._stub(tmp_path, "_s0")],
            monkeypatch,
            tmp_path / "extra.json",
            local_solutions=local,
        )
        assert seen["seeds"] == [str(cfg.root / "src" / "solved.c")]
        assert seen["cflags_override"] == "/O1 /Gd"

    def test_extra_solutions_deduped_on_merge(self, tmp_path: Path, monkeypatch) -> None:
        """(target, symbol) duplicates across local+extra merge to one entry."""
        from rebrew.matcher.solutions import SolutionEntry
        from rebrew.matching.cli import run_all

        cfg = self._cfg(tmp_path)
        stubs = [self._stub(tmp_path, "_s0")]
        monkeypatch.setattr("rebrew.matching.run.find_all_stubs", lambda *a, **k: stubs)
        monkeypatch.setattr(
            "rebrew.matcher.load_solutions",
            lambda root: [
                SolutionEntry(
                    symbol="_a", cflags="/O2", size=64, source_file="x.c", target="SERVER"
                )
            ],
        )
        monkeypatch.setattr(
            "rebrew.matcher.load_solutions_file",
            lambda p: [
                SolutionEntry(
                    symbol="_a", cflags="/O1", size=64, source_file="y.c", target="SERVER"
                ),
                SolutionEntry(
                    symbol="_b", cflags="/O1", size=64, source_file="z.c", target="SERVER"
                ),
            ],
        )
        captured: dict[str, Any] = {}

        def _fake_find_similar(project_root, *, entries=None, **kw):
            captured["entries"] = entries
            return []

        monkeypatch.setattr("rebrew.matcher.find_similar", _fake_find_similar)
        monkeypatch.setattr(
            "rebrew.matching.run._run_one_stub_ga",
            lambda *a, **k: (False, "best_score=5.00"),
        )
        run_all(
            cfg,
            jobs=1,
            generations=1,
            pop_size=1,
            timeout_min=1,
            dry_run=False,
            min_size=0,
            max_size=None,
            filter_str="",
            near_miss=False,
            improve=False,
            threshold=10,
            flag_sweep=False,
            fix_cflags=False,
            max_stubs=0,
            seed_from_solved=True,
            json_output=True,
            tier="targeted",
            seed_solutions_path=tmp_path / "extra.json",
        )
        entries = captured["entries"]
        assert len(entries) == 2  # _a (local wins) + _b
        symbols = [e.symbol for e in entries]
        assert symbols.count("_a") == 1
        assert entries[0].cflags == "/O2"  # local entry kept, not the extra copy


class TestToolchainRoutedBuildCandidate:
    """build_candidate_obj_only must route toolchain-backed profiles
    (watcom, msvc-1.52) through the shared compile_to_obj runner — the raw
    subprocess path invokes `wine toolchain/msvc/1.52-win16/BIN/CL.EXE` and silently
    drops the 16-bit flag sweep."""

    def test_msvc152_profile_delegates_to_compile_to_obj(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.matcher.compiler import build_candidate_obj_only

        seen: dict = {}

        def _fake_compile_to_obj(cfg, src_path, cflags, workdir, **kwargs):
            seen["profile"] = getattr(cfg, "compiler_profile", "")
            seen["cflags"] = cflags
            obj = Path(workdir) / "cand.obj"
            obj.write_bytes(b"\x80\x08\x00fake")
            return str(obj), ""

        monkeypatch.setattr("rebrew.compiler.compile.compile_to_obj", _fake_compile_to_obj)
        # Mock the parse so only routing is asserted; a missing vendored
        # objconv (CI) would raise FileNotFoundError, not "not found".
        monkeypatch.setattr(
            "rebrew.matcher.compiler.parse_obj_symbol_and_relocs", lambda *a, **k: (None, None, [])
        )
        # OMF-ish magic so parse_obj_symbol_bytes tries omf16 and fails
        # gracefully on the fake payload; only routing is asserted here.
        res = build_candidate_obj_only(
            "int f(void){return 0;}",
            "toolchain/msvc/1.52-win16/BIN/CL.EXE",
            "/inc",
            "/O1",
            "_f",
            profile="msvc-1.52",
            cfg=SimpleNamespace(
                root=Path.cwd(),
                compiler_profile="msvc-1.52",
                compiler_command="toolchain/msvc/1.52-win16/BIN/CL.EXE",
                compiler_includes="/inc",
                base_cflags="",
                compile_timeout=30,
            ),
        )
        assert seen.get("profile") == "msvc-1.52"
        assert seen.get("cflags") == ["/O1"]
        assert res.ok is False  # fake obj isn't parseable — routing is what matters

    def test_surrogateescaped_source_stages_losslessly(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """cp1252 byte 0xE9 must reach the staged .c unchanged.

        Concrete input: ``\"Caf\\xe9\"`` decoded with surrogateescape (U+DCE9).
        A strict UTF-8 write raised UnicodeEncodeError; a UTF-8 rewrite of a
        read_source_text decode would emit C3 A9 and break byte matching.
        """
        from rebrew.matcher.compiler import build_candidate_obj_only

        original = b'char *s = "Caf\xe9";\nint f(void){return 0;}\n'
        source = original.decode("utf-8", "surrogateescape")
        seen: dict = {}

        def _fake_compile_to_obj(cfg, src_path, cflags, workdir, **kwargs):
            seen["src_bytes"] = Path(src_path).read_bytes()
            return None, "skip"

        monkeypatch.setattr("rebrew.compiler.compile.compile_to_obj", _fake_compile_to_obj)
        res = build_candidate_obj_only(
            source,
            "cl",
            "/inc",
            "/O2",
            "f",
            profile="msvc-6.0",
            cfg=SimpleNamespace(
                root=Path.cwd(),
                compiler_profile="msvc-6.0",
                compiler_command="cl",
                compiler_includes="/inc",
                base_cflags="",
                compile_timeout=30,
            ),
        )
        assert seen.get("src_bytes") == original
        assert res.ok is False
        assert "skip" in (res.error_msg or "")

    def test_watcom_profile_delegates(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.matcher.compiler import build_candidate_obj_only

        seen: dict = {}

        def _fake_compile_to_obj(cfg, src_path, cflags, workdir, **kwargs):
            seen["profile"] = getattr(cfg, "compiler_profile", "")
            return None, "boom"

        monkeypatch.setattr("rebrew.compiler.compile.compile_to_obj", _fake_compile_to_obj)
        res = build_candidate_obj_only(
            "int f(void){return 0;}",
            "wcc386",
            "",
            "-os",
            "f_",
            profile="watcom-2.0-win32",
        )
        assert seen.get("profile") == "watcom-2.0-win32"
        assert "boom" in (res.error_msg or "")

    def test_timeout_override_reaches_compile_to_obj(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Replay bound must not be dropped on the docker+cfg path.

        With a real cfg, ``build_candidate_obj_only(timeout=...)`` used to
        be ignored and ``cfg.compile_timeout`` (real seconds) decided the
        compile: the same seed replayed on a slow machine could time a
        candidate out and flip GA fitness. ``timeout_override`` forwards
        the bound; without it the runner keeps the cfg default.
        """
        from rebrew.matcher.compiler import build_candidate_obj_only

        seen: dict = {}

        def _fake_compile_to_obj(cfg, src_path, cflags, workdir, **kwargs):
            seen["timeout"] = kwargs.get("timeout")
            return None, "boom"

        monkeypatch.setattr("rebrew.compiler.compile.compile_to_obj", _fake_compile_to_obj)
        cfg = SimpleNamespace(
            root=Path.cwd(),
            compiler_profile="msvc-6.0",
            compiler_command="cl",
            compiler_includes="/inc",
            base_cflags="",
            compile_timeout=5,
        )
        res = build_candidate_obj_only(
            "int f(void){return 0;}",
            "cl",
            "/inc",
            "/O2",
            "_f",
            profile="msvc-6.0",
            cfg=cfg,
            timeout_override=86_400,
        )
        assert seen["timeout"] == 86_400
        assert res.ok is False
        res2 = build_candidate_obj_only(
            "int f(void){return 0;}",
            "cl",
            "/inc",
            "/O2",
            "_f",
            profile="msvc-6.0",
            cfg=cfg,
        )
        assert seen["timeout"] is None  # production: cfg bound applies
        assert res2.ok is False

    def test_msvc_6_0_profile_delegates_to_runner(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """msvc-6.0 is docker-backed — GA compiles route through compile_to_obj
        (the shared docker runner), never a host wine subprocess."""
        from rebrew.matcher.compiler import build_candidate_obj_only

        called: list[str] = []

        def _fake_compile_to_obj(*a: Any, **k: Any) -> Any:
            called.append("compile_to_obj")
            return None, ""

        monkeypatch.setattr("rebrew.compiler.compile.compile_to_obj", _fake_compile_to_obj)
        res = build_candidate_obj_only(
            "int f(void){return 0;}",
            "cl.exe",
            "",
            "/O2",
            "_f",
            profile="msvc-6.0",
        )
        assert called == ["compile_to_obj"]  # docker runner delegation
        assert res.ok is False  # fake compile failed — routing is what matters


# -------------------------------------------------------------------------
# collect-pairs corpus memo (match_ga._PAIR_KEYS_MEMO)
# -------------------------------------------------------------------------


class TestPairKeysMemo:
    """The parsed-corpus memo is bounded across paths, and still served."""

    def _engine(self, path: Path) -> Any:
        from rebrew.matching.ga import BinaryMatchingGA

        engine = BinaryMatchingGA.__new__(BinaryMatchingGA)
        engine.collect_pairs_path = path
        return engine

    def _corpus(self, path: Path, key: str) -> None:
        path.write_text(
            json.dumps(
                {
                    "source": "int f(void){return 0;}",
                    "compiled_bytes": "90",
                    "target_bytes": "90",
                    "score": 1.0,
                    "cflags": "/O2",
                    "symbol": key,
                }
            )
            + "\n",
            encoding="utf-8",
        )

    def test_memo_serves_parsed_keys(self, tmp_path: Path, monkeypatch: Any) -> None:
        from rebrew.matching import ga as match_ga

        path = tmp_path / "pairs.jsonl"
        self._corpus(path, "f")
        match_ga._PAIR_KEYS_MEMO.clear()
        first = self._engine(path)._load_pair_keys()
        # Exactly the seeded fingerprint (see `_pair_fingerprint`); a wrong
        # key is still truthy.
        assert first == {match_ga._pair_fingerprint("int f(void){return 0;}", b"\x90", "/O2", "f")}
        assert len(match_ga._PAIR_KEYS_MEMO) == 1

        def _boom(_p: Path) -> set[str]:
            raise AssertionError("memo hit re-scanned the corpus")

        monkeypatch.setattr(match_ga, "_scan_pair_keys", _boom)
        assert self._engine(path)._load_pair_keys() == first

    def test_memo_is_bounded_across_paths(self, tmp_path: Path) -> None:
        from rebrew.matching import ga as match_ga

        match_ga._PAIR_KEYS_MEMO.clear()
        paths = []
        for i in range(match_ga._PAIR_KEYS_MEMO_MAX + 3):
            path = tmp_path / f"pairs{i}.jsonl"
            paths.append(path)
            self._corpus(path, f"f{i}")
            self._engine(path)._load_pair_keys()
        # Bounded *and* FIFO: the three oldest evict, the newest
        # `_PAIR_KEYS_MEMO_MAX` survive (bound-only passes evict-newest or clear-all).
        assert len(match_ga._PAIR_KEYS_MEMO) == match_ga._PAIR_KEYS_MEMO_MAX
        assert set(match_ga._PAIR_KEYS_MEMO) == {
            str(p) for p in paths[-match_ga._PAIR_KEYS_MEMO_MAX :]
        }
        # Surviving entries still serve their parsed keys (not empty sets).
        newest = paths[-1]
        assert match_ga._PAIR_KEYS_MEMO[str(newest)][4] == frozenset(
            match_ga._scan_pair_keys(newest)
        )

    def test_refresh_does_not_publish_a_stale_key_set(self, tmp_path: Path) -> None:
        """A run must not pin its own key set to a fingerprint a sibling grew.

        Two stubs share one corpus under ``match batch --all-targets -j N``.  When
        the second stub's append lands between the first's ``stat()`` and its
        memo publish, the fingerprint describes a file holding both stubs'
        keys while the published set holds one, so the next stub skips the
        re-parse, believes the second key is absent, and re-appends it.
        """
        from rebrew.matching import ga as match_ga

        path = tmp_path / "pairs.jsonl"
        self._corpus(path, "mine")
        match_ga._PAIR_KEYS_MEMO.clear()
        mine_key = next(iter(match_ga._scan_pair_keys(path)))

        # A sibling stub appends its own record before this run republishes.
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(self._record("sibling"))
        sibling_key = next(iter(match_ga._scan_pair_keys(path) - {mine_key}))

        # The engine holds only the keys its own run wrote, as after a run.
        mine = self._engine(path)
        mine._pair_keys = {mine_key}
        mine._pair_keys_dirty = False
        mine._refresh_pair_keys_memo()

        # The next stub must still see the sibling's key in the corpus.
        assert sibling_key in self._engine(path)._load_pair_keys()

    def test_append_after_torn_tail_keeps_the_retried_record(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """A crash mid-append leaves a newline-less fragment; the retry's
        record must land on its own line, not fused onto the fragment where
        no reader can see it and every re-run loses it again."""
        from rebrew.matching.ga import BinaryMatchingGA

        path = tmp_path / "pairs.jsonl"
        path.write_text(
            self._record("a") + '{"source":"int f(void){return 0;}","comp', encoding="utf-8"
        )
        engine = BinaryMatchingGA.__new__(BinaryMatchingGA)
        engine.collect_pairs_path = path
        engine.cflags = "/O2"
        engine.symbol = "b"
        engine.target_bytes = b"\x90"
        engine._pair_keys = None
        engine.pairs_count = 0
        engine._pair_keys_dirty = False
        engine._target_hex = None
        engine._write_pair("int f(void){return 0;}", b"\x90", 1.0)
        # The retried pair is on disk, and a second execution adds nothing.
        symbols = set()
        for line in path.read_text(encoding="utf-8").splitlines()[1:]:
            try:
                symbols.add(json.loads(line)["symbol"])
            except ValueError:
                continue
        assert "b" in symbols
        before = path.read_bytes()
        engine._write_pair("int f(void){return 0;}", b"\x90", 1.0)
        assert path.read_bytes() == before

    def _record(self, key: str) -> str:
        return (
            json.dumps(
                {
                    "source": "int f(void){return 0;}",
                    "compiled_bytes": "90",
                    "target_bytes": "90",
                    "score": 1.0,
                    "cflags": "/O2",
                    "symbol": key,
                }
            )
            + "\n"
        )


class TestSingleCompileSeam:
    """One compile edge, one binding: ``rebrew.matcher.compiler``.

    Compiling is the only nondeterministic edge a replayed seed crosses, so a
    simulator substitutes it in one place.  A module that binds the function
    into its own namespace captures the object at import time, and the
    substitution never reaches it: the simulated run shells out to a real
    docker compiler on that path while the rest of it is faked.
    """

    def test_ga_and_flag_sweep_share_one_seam(self, tmp_path: Path, monkeypatch: Any) -> None:
        from rebrew.matcher import BuildResult
        from rebrew.matcher.compiler import flag_sweep
        from rebrew.matching.ga import BinaryMatchingGA

        built: list[str] = []

        def _fake_build(src: str, cl: str, inc: str, cflags: str, *a: Any, **k: Any) -> Any:
            built.append(src)
            return BuildResult(ok=True, obj_bytes=b"\x90", reloc_offsets={})

        monkeypatch.setattr("rebrew.matcher.compiler.build_candidate_obj_only", _fake_build)
        ga = BinaryMatchingGA(
            seed_source="int f(void) { return 0; }",
            target_bytes=b"\xc3",
            cl_cmd="cl",
            inc_dir="",
            cflags="/O2",
            symbol="_f",
            out_dir=tmp_path,
            num_generations=1,
            pop_size=2,
            num_jobs=1,
        )
        ga.compile_source("int f(void) { return 0; }", use_memo=False)
        ga.close()
        assert built == ["int f(void) { return 0; }"], "GA must use the substituted seam"
        flag_sweep(
            "int f(void) { return 0; }",
            b"\xc3",
            "cl",
            "",
            "/O2",
            "_f",
            n_jobs=1,
            tier="quick",
        )
        assert len(built) > 1 and built[0] == "int f(void) { return 0; }", built

    def test_no_module_rebinds_the_compile_seam(self) -> None:
        """Only ``matcher.compiler`` defines the edge; no other module imports
        the names by value (``from ... import build_candidate``), which would
        freeze a second, unsubstitutable binding."""
        import ast

        from parse_util import package_py_files, package_py_text
        from stmt_walk import iter_statements

        root = Path(__file__).resolve().parent.parent / "src" / "rebrew"
        owner = "rebrew.matcher.compiler"
        offenders: list[str] = []
        for path in package_py_files(root):
            rel = path.relative_to(root).with_suffix("")
            module = "rebrew." + ".".join(rel.parts)
            if module == owner or module.startswith("rebrew.matcher."):
                continue
            text = package_py_text(path)
            if "build_candidate" not in text:
                continue
            tree = ast.parse(text)
            for node in iter_statements(tree):
                if isinstance(node, ast.ImportFrom) and any(
                    alias.name in {"build_candidate", "build_candidate_obj_only"}
                    for alias in node.names
                ):
                    offenders.append(f"{module}:{node.lineno}")
        assert offenders == [], f"second compile bindings: {offenders}"


class TestCacheKeyMemoConcurrency:
    """Racing ``_cache_key`` stores must not double-evict or orphan the memo."""

    def _bare_engine(self) -> Any:
        import threading

        from rebrew.matching.ga import BinaryMatchingGA

        engine = BinaryMatchingGA.__new__(BinaryMatchingGA)
        engine.compare_obj = True
        engine.cflags = "/O2"
        engine.symbol = "_f"
        engine.profile = ""
        engine.cl_cmd = "cl"
        engine.inc_dir = ""
        engine.extra_include_dirs = []
        engine.cfg = SimpleNamespace(defines=[])
        engine.lib_dir = None
        engine.ldflags = None
        engine.link_cmd = None
        engine_env: Any = None
        engine.__dict__["env"] = engine_env
        engine._memo_lock = threading.Lock()
        engine._memo_max = 4
        return engine

    def test_concurrent_cache_key_stays_bounded_and_consistent(self) -> None:
        import concurrent.futures
        import threading

        ga = self._bare_engine()
        barrier = threading.Barrier(8)

        def _worker(n: int) -> None:
            barrier.wait(timeout=10)
            for i in range(500):
                ga._cache_key(f"src{n}-{i % 40}")

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(_worker, range(8)))

        memo = ga.__dict__["_cache_key_memo"]
        assert len(memo) <= ga._memo_max
        for (src, *_rest), value in list(memo.items()):
            assert ga._cache_key(src) == value
