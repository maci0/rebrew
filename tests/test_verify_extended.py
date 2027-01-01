"""Extended tests for rebrew.verify.cli: verify_entry branches, diff_reports, CLI main."""

import contextlib
import json
import logging
import threading
import tomllib
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import tomlkit
from cache_util import cache_text
from cli_json import cli_payload
from source_util import write_source
from typer.testing import CliRunner

from rebrew.cli import EXIT_MISMATCH
from rebrew.metadata.bindings import SourceBinding


def _ann(
    va: int,
    *,
    size: int = 64,
    filepath: str = "f.c",
    status: str = "STUB",
    blocker: str | None = None,
) -> SourceBinding:
    return SourceBinding(
        va=va,
        name="my_func",
        symbol="_my_func",
        module="SERVER",
        status=status,
        size=size,
        cflags="/O2",
        kind="FUNCTION",
        filepath=filepath,
        blocker=blocker,
    )


def _cfg(tmp_path: Path, **overrides: object) -> SimpleNamespace:
    src = tmp_path / "src" / "SERVER"
    src.mkdir(parents=True, exist_ok=True)
    defaults: dict = {
        "root": tmp_path,
        "target_name": "SERVER",
        "target_binary": tmp_path / "fake.dll",
        "reversed_dir": src,
        "metadata_dir": tmp_path,
        "module": "SERVER",
        "source_ext": ".c",
        "db_dir": tmp_path / "db",
        "default_jobs": 2,
        "compiler_command": "cl",
        "base_cflags": "/O2",
        "compiler_includes": [],
        "compiler_libs": [],
        # The catalog registry reads these off the config when it prepares
        # entries; without them every run that reaches the compile stage dies
        # on an AttributeError, which is indistinguishable from the gate
        # firing when a test only asserts on the absence of a skip notice.
        "dll_exports": {},
        "iat_thunks": {},
    }
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


def _ok_result() -> object:
    from rebrew.compiler.compile import CompareResult

    return CompareResult(
        matched=True,
        status="EXACT",
        match_percent=100.0,
        delta=0,
        obj_bytes=b"\x90" * 8,
        reloc_offsets=[],
    )


def _near_matching_result(
    *_args: Any,
    match_percent: float = 50.0,
    delta: int = 4,
    obj_bytes: bytes | None = None,
    reloc_offsets: list[int] | None = None,
    message: str = "NEAR_MATCHING: 50.0%",
    **_kwargs: Any,
) -> object:
    """Stand-in for ``compile_and_compare`` that returns a NEAR_MATCHING result."""
    from rebrew.compiler.compile import CompareResult

    return CompareResult(
        matched=False,
        status="NEAR_MATCHING",
        match_percent=match_percent,
        delta=delta,
        obj_bytes=obj_bytes,
        reloc_offsets=reloc_offsets,
        message=message,
    )


class TestVerifyEntryBranches:
    def test_missing_file(self, tmp_path: Path) -> None:
        from rebrew.verify.cli import verify_entry

        cfg = _cfg(tmp_path)
        result = verify_entry(_ann(0x1000, filepath="nope.c"), cfg)  # type: ignore[arg-type]
        assert result.status == "MISSING_FILE"

    def test_invalid_va(self, tmp_path: Path) -> None:
        from rebrew.verify.cli import verify_entry

        cfg = _cfg(tmp_path)
        (cfg.reversed_dir / "f.c").write_text("int x;\n", encoding="utf-8")
        result = verify_entry(_ann(0x10), cfg)  # type: ignore[arg-type]  # below MIN_VALID_VA
        assert result.status == "INVALID_VA"
        assert "INVALID_VA" in (result.message or "")

    def test_missing_size(self, tmp_path: Path) -> None:
        from rebrew.verify.cli import verify_entry

        cfg = _cfg(tmp_path)
        (cfg.reversed_dir / "f.c").write_text("int x;\n", encoding="utf-8")
        result = verify_entry(_ann(0x1000, size=0), cfg)  # type: ignore[arg-type]
        assert result.status == "MISSING_SIZE"

    @staticmethod
    def _run_entry(
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        source: str = "int x;\n",
        *,
        raw_bytes: bytes | None = None,
        compare: Any = None,
        structure: list[dict[str, Any]] | None = None,
        size: int = 16,
    ) -> Any:
        import json as _json

        import rebrew.compiler.compile
        import rebrew.formats.binary_loader
        import rebrew.verify.cli as verify_mod

        cfg = _cfg(tmp_path)
        (cfg.reversed_dir / "f.c").write_text(source, encoding="utf-8")
        if structure is not None:
            (cfg.reversed_dir / "function_structure.json").write_text(
                _json.dumps(structure), encoding="utf-8"
            )
        monkeypatch.setattr(
            rebrew.formats.binary_loader, "extract_raw_bytes", lambda *a, **k: raw_bytes
        )
        if compare is not None:
            monkeypatch.setattr(rebrew.compiler.compile, "compile_and_compare", compare)
        return verify_mod.verify_entry(_ann(0x1000, size=size), cfg)  # type: ignore[arg-type]

    def test_extract_failure(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        result = self._run_entry(tmp_path, monkeypatch)
        assert result.status == "EXTRACT_ERROR"
        assert "Cannot extract" in (result.message or "")

    def test_extract_failure_stale_annotation_hint(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Extraction failing at a VA that is not a function in the current
        function list is a stale annotation (binary updated since the marker
        was written) — the error must say so, not blame binary tooling."""
        result = self._run_entry(
            tmp_path, monkeypatch, structure=[{"va": 0x2000, "size": 16, "name": "other"}]
        )
        assert result.status == "EXTRACT_ERROR"
        assert "stale annotation" in (result.message or "")
        assert "0x1000" in (result.message or "")

    def test_extract_failure_no_hint_when_va_is_function(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A VA that IS in the current function list gets the plain tooling
        error — no stale-annotation hint."""
        result = self._run_entry(
            tmp_path, monkeypatch, structure=[{"va": 0x1000, "size": 64, "name": "my_func"}]
        )
        assert result.status == "EXTRACT_ERROR"
        assert "stale annotation" not in (result.message or "")

    def test_fenced_naked_note_on_mismatch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A fenced naked source compiled without REBREW_ALLOW_NAKED compiles
        its #else fallback — the mismatch must name the fence instead of
        leaving a bare byte diff (the '18 at 0%' reccmp confusion)."""
        source = (
            "#ifdef REBREW_ALLOW_NAKED\n"
            "__declspec(naked) void my_func(void) { __asm { ret } }\n"
            "#else\n"
            "void my_func(void) { /* fallback */ }\n"
            "#endif\n"
        )
        result = self._run_entry(
            tmp_path,
            monkeypatch,
            source,
            raw_bytes=b"\x90" * 8,
            compare=_near_matching_result,
            size=8,
        )
        assert result.status == "NEAR_MATCHING"
        assert "fenced naked" in (result.message or "")
        assert "REBREW_ALLOW_NAKED" in (result.message or "")

    def test_no_fence_no_note(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A plain (unfenced) source gets no naked-fence note on mismatch."""
        result = self._run_entry(
            tmp_path, monkeypatch, raw_bytes=b"\x90" * 8, compare=_near_matching_result, size=8
        )
        assert "fenced naked" not in (result.message or "")

    def test_fenced_naked_note_tracks_in_process_edit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Path-only memo would keep the first probe forever; mtime+size must bust it."""
        import rebrew.compiler.compile
        import rebrew.formats.binary_loader
        import rebrew.verify.cli as verify_mod

        cfg = _cfg(tmp_path)
        cfile = cfg.reversed_dir / "f.c"
        cfile.write_text("void my_func(void) {}\n", encoding="utf-8")
        monkeypatch.setattr(
            rebrew.formats.binary_loader, "extract_raw_bytes", lambda *a, **k: b"\x90" * 8
        )
        monkeypatch.setattr(rebrew.compiler.compile, "compile_and_compare", _near_matching_result)
        first = verify_mod.verify_entry(_ann(0x1000, size=8), cfg)  # type: ignore[arg-type]
        assert "fenced naked" not in (first.message or "")

        cfile.write_text(
            "#ifdef REBREW_ALLOW_NAKED\n"
            "__declspec(naked) void my_func(void) { __asm { ret } }\n"
            "#else\n"
            "void my_func(void) { /* fallback */ }\n"
            "#endif\n",
            encoding="utf-8",
        )
        second = verify_mod.verify_entry(_ann(0x1000, size=8), cfg)  # type: ignore[arg-type]
        assert "fenced naked" in (second.message or "")

    def _verify_with_diff(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        summary: dict[str, int],
    ) -> Any:
        import rebrew.compiler.compile
        import rebrew.formats.binary_loader
        import rebrew.matcher
        import rebrew.verify.cli as verify_mod

        cfg = _cfg(tmp_path)
        (cfg.reversed_dir / "f.c").write_text("int x;\n", encoding="utf-8")
        monkeypatch.setattr(
            rebrew.formats.binary_loader, "extract_raw_bytes", lambda *a, **k: b"\x90" * 8
        )
        monkeypatch.setattr(
            rebrew.compiler.compile,
            "compile_and_compare",
            partial(_near_matching_result, obj_bytes=b"\x90" * 8, reloc_offsets=[]),
        )
        monkeypatch.setattr(
            rebrew.matcher,
            "diff_functions",
            lambda *a, **k: {"summary": summary, "instructions": []},
        )
        return verify_mod.verify_entry(_ann(0x1000, size=8), cfg)  # type: ignore[arg-type]

    def test_effective_match_note(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Report effective matches when register allocation explains the delta."""
        result = self._verify_with_diff(
            tmp_path,
            monkeypatch,
            {"exact": 2, "reloc": 0, "reg": 2, "structural": 0, "total": 4},
        )
        assert result.diff_lines == 0
        assert result.reg_delta == 2
        assert result.effective_match is True
        assert "effective match" in (result.message or "")
        assert "register allocation" in (result.message or "")

    def test_no_effective_note_when_structural(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Structural deltas must NOT get the effective-match note."""
        result = self._verify_with_diff(
            tmp_path,
            monkeypatch,
            {"exact": 1, "reloc": 0, "reg": 0, "structural": 3, "total": 4},
        )
        assert result.diff_lines == 3
        assert "effective match" not in (result.message or "")

    def test_success_delegates(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.compiler.compile
        import rebrew.formats.binary_loader
        import rebrew.verify.cli as verify_mod

        cfg = _cfg(tmp_path)
        (cfg.reversed_dir / "f.c").write_text("int my_func(void) { return 0; }\n", encoding="utf-8")
        monkeypatch.setattr(
            rebrew.formats.binary_loader, "extract_raw_bytes", lambda *a, **k: b"\x90" * 8
        )
        seen: dict = {}

        def _compare(cfg, cfile, symbol, target_bytes, cflags, **kw):
            seen.update(symbol=symbol, cflags=cflags, cache=kw.get("cache"))
            return _ok_result()

        monkeypatch.setattr(rebrew.compiler.compile, "compile_and_compare", _compare)
        result = verify_mod.verify_entry(_ann(0x1000, size=8), cfg)  # type: ignore[arg-type]
        assert result.status == "EXACT"
        assert seen["symbol"] == "_my_func"
        assert seen["cflags"] == "/O2"

    def test_unmatched_populates_diff_lines(self, tmp_path: Path, monkeypatch) -> None:
        """verify_entry must populate diff_lines for UNMATCHED functions so
        the verify_results.diff_lines column consumed by the coverage export carries real
        data (it was documented but never produced)."""
        import rebrew.compiler.compile
        import rebrew.formats.binary_loader
        import rebrew.verify.cli as verify_mod

        cfg = _cfg(tmp_path)
        (cfg.reversed_dir / "f.c").write_text("int my_func(void) { return 0; }\n", encoding="utf-8")
        monkeypatch.setattr(
            rebrew.formats.binary_loader, "extract_raw_bytes", lambda *a, **k: b"\x90" * 8
        )

        monkeypatch.setattr(
            rebrew.compiler.compile,
            "compile_and_compare",
            partial(
                _near_matching_result,
                match_percent=60.0,
                delta=2,
                obj_bytes=b"\x90\x91" + b"\x90" * 6,
                reloc_offsets=[],
                message="NEAR_MATCHING: 2 byte diffs",
            ),
        )

        def _fake_diff(target, cand, relocs, as_dict=True, **kw):
            return {"summary": {"structural": 2, "reg": 0}}

        monkeypatch.setattr(rebrew.matcher, "diff_functions", _fake_diff)
        result = verify_mod.verify_entry(_ann(0x1000, size=8), cfg)  # type: ignore[arg-type]
        assert result.diff_lines == 2
        assert result.reg_delta == 0

    def test_matched_skips_diff_lines_compute(self, tmp_path: Path, monkeypatch) -> None:
        """Matched functions must not pay for a disassembly diff — diff_lines
        stays None (0 diffs trivially)."""
        import rebrew.compiler.compile
        import rebrew.formats.binary_loader
        import rebrew.verify.cli as verify_mod

        cfg = _cfg(tmp_path)
        (cfg.reversed_dir / "f.c").write_text("int my_func(void) { return 0; }\n", encoding="utf-8")
        monkeypatch.setattr(
            rebrew.formats.binary_loader, "extract_raw_bytes", lambda *a, **k: b"\x90" * 8
        )
        calls = {"n": 0}

        def _compare(cfg, cfile, symbol, target_bytes, cflags, **kw):
            return _ok_result()

        monkeypatch.setattr(rebrew.compiler.compile, "compile_and_compare", _compare)
        monkeypatch.setattr(
            rebrew.matcher,
            "diff_functions",
            lambda *a, **k: (
                calls.__setitem__("n", calls["n"] + 1) or {"summary": {"structural": 1}}
            ),
        )
        result = verify_mod.verify_entry(_ann(0x1000, size=8), cfg)  # type: ignore[arg-type]
        assert result.diff_lines is None
        assert calls["n"] == 0  # diff_functions never invoked

    def test_matched_populates_similarity(self, tmp_path: Path, monkeypatch) -> None:
        """Byte-identical functions also carry a similarity score of 100."""
        import importlib.util

        if importlib.util.find_spec("resembl") is None:
            pytest.skip("optional `resembl` dependency not installed")
        import rebrew.compiler.compile
        import rebrew.formats.binary_loader
        import rebrew.verify.cli as verify_mod

        cfg = _cfg(tmp_path)
        (cfg.reversed_dir / "f.c").write_text("int my_func(void) { return 0; }\n", encoding="utf-8")
        monkeypatch.setattr(
            rebrew.formats.binary_loader, "extract_raw_bytes", lambda *a, **k: b"\x90" * 8
        )

        def _compare(cfg, cfile, symbol, target_bytes, cflags, **kw):
            return _ok_result()  # matched EXACT, obj = 8 NOP bytes

        monkeypatch.setattr(rebrew.compiler.compile, "compile_and_compare", _compare)
        result = verify_mod.verify_entry(_ann(0x1000, size=8), cfg)  # type: ignore[arg-type]
        assert result.similarity == 100.0  # target == obj == 8 NOPs

    def test_unmatched_populates_similarity(self, tmp_path: Path, monkeypatch) -> None:
        """Similarity is computed for UNMATCHED functions too, and it is a
        real 0–100 structural score (not just 0 on failure)."""
        import importlib.util

        if importlib.util.find_spec("resembl") is None:
            pytest.skip("optional `resembl` dependency not installed")
        import rebrew.compiler.compile
        import rebrew.formats.binary_loader
        import rebrew.verify.cli as verify_mod

        cfg = _cfg(tmp_path)
        (cfg.reversed_dir / "f.c").write_text("int my_func(void) { return 0; }\n", encoding="utf-8")
        monkeypatch.setattr(
            rebrew.formats.binary_loader, "extract_raw_bytes", lambda *a, **k: b"\x90" * 8
        )

        monkeypatch.setattr(
            rebrew.compiler.compile,
            "compile_and_compare",
            partial(
                _near_matching_result,
                match_percent=60.0,
                delta=2,
                obj_bytes=b"\x90\x91" + b"\x90" * 6,
                reloc_offsets=[],
                message="NEAR_MATCHING: 2 byte diffs",
            ),
        )
        result = verify_mod.verify_entry(_ann(0x1000, size=8), cfg)  # type: ignore[arg-type]
        # target is all-NOPs; candidate is mostly-NOPs. They differ in bytes but
        # share identical structure in normalized assembly, so the score is high.
        assert isinstance(result.similarity, float)
        assert 0.0 <= result.similarity <= 100.0


class TestDiffReports:
    def test_new_removed_unchanged(self) -> None:
        from rebrew.verify.cli import diff_reports

        previous = {
            "results": [
                {"va": "0x1000", "name": "a", "status": "EXACT"},
                {"va": "0x2000", "name": "b", "status": "STUB"},
            ]
        }
        current = {
            "results": [
                {"va": "0x1000", "name": "a", "status": "EXACT"},
                {"va": "0x3000", "name": "c", "status": "EXACT"},
            ]
        }
        d = diff_reports(previous, current)
        assert d["unchanged_count"] == 1
        assert [i["va"] for i in d["new"]] == ["0x00003000"]
        assert [i["va"] for i in d["removed"]] == ["0x00002000"]
        assert d["regressions"] == []
        assert d["improvements"] == []

    def test_scoped_diff_omits_out_of_scope_removed(self) -> None:
        from rebrew.verify.cli import diff_reports

        previous = {
            "results": [
                {"va": "0x1000", "name": "a", "status": "STUB"},
                {"va": "0x2000", "name": "b", "status": "STUB"},
            ]
        }
        # A run scoped to a.c: b.c was never verified, and the baseline is
        # whole-project, so b.c must not be reported as removed.
        current = {"results": [{"va": "0x1000", "name": "a", "status": "STUB"}]}

        d = diff_reports(previous, current, scope={"0x00001000"})
        assert d["removed"] == []
        assert d["unchanged_count"] == 1

    def test_improvement_and_regression(self) -> None:
        from rebrew.verify.cli import diff_reports

        previous = {
            "results": [
                {"va": "0x1000", "name": "a", "status": "STUB"},
                {"va": "0x2000", "name": "b", "status": "EXACT"},
            ]
        }
        current = {
            "results": [
                {"va": "0x1000", "name": "a", "status": "EXACT", "delta": 0},
                {"va": "0x2000", "name": "b", "status": "COMPILE_ERROR", "delta": 5},
            ]
        }
        d = diff_reports(previous, current)
        assert d["improvements"][0]["va"] == "0x00001000"
        assert d["regressions"][0]["va"] == "0x00002000"
        assert d["regressions"][0]["delta"] == 5

    def test_parking_a_neutral_status_is_not_a_regression(self) -> None:
        """SKIP is a parking classification, not a verdict: _STATUS_RANK ranks
        it with the whole neutral band, so parking or unparking one of those
        verdicts must not read as a regression or an improvement."""
        from rebrew.verify.cli import diff_reports

        for verdict in ("STUB", "NEAR_MATCHING", "SIZE_MISMATCH", "PROVEN"):
            for before, after in (
                ({"status": verdict}, {"status": "SKIP"}),
                ({"status": "SKIP"}, {"status": verdict}),
            ):
                d = diff_reports(
                    {"results": [{"va": "0x1000", "name": "a", **before}]},
                    {"results": [{"va": "0x1000", "name": "a", **after}]},
                )
                assert d["regressions"] == [], f"{before} -> {after} regressed"
                assert d["improvements"] == [], f"{before} -> {after} improved"
                assert d["unchanged_count"] == 1

    def test_parking_a_matched_status_is_still_a_regression(self) -> None:
        """SKIP is neutral against the unmatched band only; an EXACT function
        parked as SKIP gives up a real match and must still fail the gate."""
        from rebrew.verify.cli import diff_reports

        d = diff_reports(
            {"results": [{"va": "0x1000", "name": "a", "status": "EXACT"}]},
            {"results": [{"va": "0x1000", "name": "a", "status": "SKIP"}]},
        )
        assert len(d["regressions"]) == 1
        reg = d["regressions"][0]
        assert (reg["va"], reg["name"], reg["previous_status"], reg["current_status"]) == (
            "0x00001000",
            "a",
            "EXACT",
            "SKIP",
        )

    def test_unknown_status_ranks_as_fail(self) -> None:
        from rebrew.verify.cli import diff_reports

        previous = {"results": [{"va": "0x1000", "name": "a", "status": "WEIRD"}]}
        current = {"results": [{"va": "0x1000", "name": "a", "status": "EXACT"}]}
        d = diff_reports(previous, current)
        # WEIRD ranks as FAIL (5) → EXACT (0) is an improvement.
        assert len(d["improvements"]) == 1
        imp = d["improvements"][0]
        assert (imp["va"], imp["name"], imp["previous_status"], imp["current_status"]) == (
            "0x00001000",
            "a",
            "WEIRD",
            "EXACT",
        )
        assert d["regressions"] == []


class TestVerifyCli:
    @pytest.mark.parametrize("scoped", [False, True])
    def test_compare_reports_removals_only_for_full_runs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scoped: bool
    ) -> None:
        from rebrew.verify.cache import baseline_path, save_baseline
        from rebrew.verify.cli import app

        cfg = _cfg(tmp_path)
        kept = {"va": "0x00001000", "name": "kept", "status": "EXACT", "passed": True}
        deleted = {"va": "0x00001010", "name": "deleted", "status": "EXACT", "passed": True}
        previous = {"results": [kept, deleted]}
        save_baseline(cfg, previous)
        path = baseline_path(cfg)
        original = path.read_bytes()
        self._patch_flow(monkeypatch, cfg, results=[kept], previous=previous)
        args = ["--compare", "--json"]
        if scoped:
            args.append("--skip-libraries")
        result = CliRunner().invoke(app, args)
        # Full run: removing a previously-EXACT row trips the gate (exit 1,
        # baseline preserved). Scoped run: no removal reported, clean exit.
        assert result.exit_code == (0 if scoped else 1), result.output or repr(result.exception)
        removed = cli_payload(result)["diff"]["removed"]
        assert [row["name"] for row in removed] == ([] if scoped else ["deleted"])
        # Scoped: baseline untouched. Full: gate trips, baseline preserved too
        # (only a passing full run advances it) — so bytes match in both arms.
        assert path.read_bytes() == original

    def test_raw_link_preserves_unmeasured_data_status(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.data import load_data_metadata, set_data_fields_batch
        from rebrew.verify import cli as verify

        cfg, _sec, built = self._data_pe(tmp_path, payload=bytes(4))
        set_data_fields_batch(
            tmp_path,
            [
                {
                    "module": "SERVER",
                    "va": 0x401000,
                    "fields": {
                        "name": "g_code",
                        "size": 1,
                        "section": ".text",
                        "status": "EXACT",
                    },
                },
                {
                    "module": "SERVER",
                    "va": 0x402000,
                    "fields": {
                        "name": "g_data",
                        "size": 4,
                        "section": ".data",
                    },
                },
            ],
        )
        old = load_data_metadata(tmp_path)["SERVER", 0x401000]
        monkeypatch.setattr(verify, "require_config", lambda **kwargs: cfg)
        result = CliRunner().invoke(
            verify.app,
            [
                "--data",
                "--raw-link",
                "--built",
                str(built),
                "--json",
            ],
        )
        assert result.exit_code == 0, result.output or repr(result.exception)
        reports = {row["name"]: row for row in cli_payload(result)["data"]["results"]}
        assert reports["g_code"]["status"] == "UNCHECKED"
        rows = load_data_metadata(tmp_path)
        assert rows["SERVER", 0x401000] == old
        # The raw link here is the reference image itself, so the image places g_data.
        assert rows["SERVER", 0x402000]["status"] == "EXACT"

    def test_short_reference_cannot_earn_a_match(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from bin_util import make_pe

        from rebrew.compiler import compile as compiler
        from rebrew.metadata.functions import get_entry
        from rebrew.verify import cli as verify

        cfg = _cfg(tmp_path, compiler_profile="msvc-6.0", compile_timeout=3)
        va = 0x4011FC
        cfg.target_binary.write_bytes(make_pe(b"\xcc" * 508 + b"\x31\xc0\x40\xc3"))
        write_source(
            cfg.reversed_dir / "f.c",
            f"/* ADDRESS: SERVER 0x{va:x} */\nint my_func(void) {{ return 1; }}\n",
            metadata_fields={f"SERVER.0x{va:x}": {"size": 8, "status": "STUB"}},
            metadata_dir=cfg.metadata_dir,
        )
        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        monkeypatch.setattr(verify, "require_config", lambda **kwargs: cfg)
        monkeypatch.setattr(compiler, "cached_image_digest", lambda *args, **kwargs: "")
        monkeypatch.setattr(
            compiler,
            "run_toolchain",
            lambda *args, **kwargs: pytest.fail("a partial reference must prevent compilation"),
        )
        result = CliRunner().invoke(verify.app, ["--json", "--no-cache"])
        row = cli_payload(result)["results"][0]
        assert row["status"] == "EXTRACT_ERROR"
        assert "requested 8 bytes, read 4" in row["message"]
        assert get_entry(cfg.metadata_dir, va, "SERVER")["status"] != "EXACT"

    @pytest.mark.parametrize("receipt", ["admitted", "different", "missing"])
    def test_verify_cache_depends_on_the_running_container_image(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, receipt: str
    ) -> None:
        from bin_util import make_coff_obj, make_pe

        from rebrew.compiler import compile as compiler
        from rebrew.compiler import toolchain
        from rebrew.verify import cli as verify
        from rebrew.verify.cache import cache_path_for, load_verify_cache

        code = b"\x31\xc0\x40\xc3"
        cfg = _cfg(tmp_path, compiler_profile="msvc-6.0", compile_timeout=3)
        cfg.target_binary.write_bytes(make_pe(code))
        write_source(
            cfg.reversed_dir / "f.c",
            "/* ADDRESS: SERVER 0x401000 */\nint my_func(void) { return 1; }\n",
            metadata_fields={"SERVER.0x401000": {"size": len(code), "status": "STUB"}},
            metadata_dir=cfg.metadata_dir,
        )
        image_a, image_b = "sha256:" + "a" * 64, "sha256:" + "b" * 64
        current = image_a
        calls: list[str] = []
        comparators: list[None] = []
        compare = compiler.compile_and_compare

        def compare_counted(*args, **kwargs):
            comparators.append(None)
            return compare(*args, **kwargs)

        def build(_spec, args, *, workdir, image_id, **kwargs):
            calls.append(image_id)
            output = next(arg[3:] for arg in args if arg.startswith("/Fo"))
            body = code if image_id == image_a else b"\x31\xc0\x48\xc3"
            (workdir / output).write_bytes(make_coff_obj(body, func_symbol="_my_func"))
            actual = {"admitted": image_id, "different": "sha256:" + "c" * 64, "missing": ""}[
                receipt
            ]
            return SimpleNamespace(returncode=0, stdout="", stderr="", image_id=actual)

        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        monkeypatch.setattr(verify, "require_config", lambda **kwargs: cfg)
        monkeypatch.setattr(compiler, "cached_image_digest", lambda *args, **kwargs: current)
        monkeypatch.setattr(toolchain, "cached_image_digest", lambda *args, **kwargs: current)
        monkeypatch.setattr(compiler, "run_toolchain", build)
        monkeypatch.setattr(compiler, "compile_and_compare", compare_counted)
        runner = CliRunner()
        assert runner.invoke(verify.app, ["--json"]).exit_code == 0
        assert calls == [image_a]
        saved = load_verify_cache(cache_path_for(cfg), cfg)
        assert saved is not None
        row = saved.entries["0x00401000"]
        assert (
            getattr(row, "image_id", "")
            == {
                "admitted": image_a,
                "different": "sha256:" + "c" * 64,
                "missing": "",
            }[receipt]
        )

        again = runner.invoke(verify.app, ["--json"])
        assert again.exit_code == 0
        assert len(comparators) == (1 if receipt == "admitted" else 2)

        current = image_b
        changed = runner.invoke(verify.app, ["--json"])
        assert changed.exit_code == 1, changed.output or repr(changed.exception)
        assert calls[-1] == image_b
        assert len(comparators) == (2 if receipt == "admitted" else 3)

    @pytest.mark.parametrize("edit_at", ["compile", "publish", "reference-read"])
    def test_stale_result_is_reported_without_publishing_status(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, edit_at: str
    ) -> None:
        from bin_util import make_coff_obj, make_pe

        from rebrew.compiler import compile as compiler
        from rebrew.compiler.toolchain import RunResult
        from rebrew.formats import binary_loader
        from rebrew.metadata import functions
        from rebrew.verify import cli as verify

        va = 0x401000
        code = b"\x31\xc0\x40\xc3"
        cfg = _cfg(tmp_path, compiler_profile="msvc-6.0", compile_timeout=3)
        cfg.target_binary.write_bytes(make_pe(code))
        source = cfg.reversed_dir / "f.c"
        write_source(
            source,
            "/* ADDRESS: SERVER 0x401000 */\nint my_func(void) { return 1; }\n",
            metadata_fields={"SERVER.0x401000": {"size": len(code), "status": "STUB"}},
            metadata_dir=cfg.metadata_dir,
        )

        def save_edit() -> None:
            replacement = source.with_suffix(".new")
            replacement.write_text(source.read_text().replace("return 1;", "return 2;"))
            replacement.replace(source)

        def build(spec, args, *, workdir, **kwargs):
            assert "return 1;" in (workdir / source.name).read_text()
            basename = next(arg[3:] for arg in args if arg.startswith("/Fo"))
            (workdir / basename).write_bytes(make_coff_obj(code, func_symbol="_my_func"))
            if edit_at == "compile":
                save_edit()
            return RunResult(0, "", "", "docker")

        update = functions.update_statuses_batch

        def publish(*args, **kwargs):
            if edit_at == "publish":
                save_edit()
            return update(*args, **kwargs)

        extract = binary_loader.extract_raw_bytes

        def replace_after_read(path, address, size):
            reference = extract(path, address, size)
            replacement = path.with_suffix(".new")
            replacement.write_bytes(make_pe(b"\x31\xc0\x48\xc3"))
            replacement.replace(path)
            return reference

        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        monkeypatch.setattr(verify, "require_config", lambda **kwargs: cfg)
        monkeypatch.setattr(compiler, "cached_image_digest", lambda *args, **kwargs: "")
        monkeypatch.setattr(compiler, "run_toolchain", build)
        monkeypatch.setattr(functions, "update_statuses_batch", publish)
        if edit_at == "reference-read":
            monkeypatch.setattr(binary_loader, "extract_raw_bytes", replace_after_read)
        result = CliRunner().invoke(verify.app, ["--json", "--no-cache"])
        assert cli_payload(result)["results"][0]["status"] == "EXACT"
        if edit_at == "reference-read":
            assert not (cfg.root / ".rebrew" / "verify_baseline.toml").exists()
        else:
            assert "return 2;" in source.read_text()
        assert functions.get_entry(cfg.metadata_dir, va, "SERVER")["status"] == "STUB"

    @staticmethod
    def _data_pe(
        tmp_path: Path,
        *,
        section_name: str = ".data",
        payload: bytes = b"abcdefgh",
        flip_offsets: tuple[int, ...] = (),
        built_bytes: bytes | None = None,
        **cfg_overrides: object,
    ) -> tuple[SimpleNamespace, Any, Path]:
        from bin_util import append_pe_section, make_pe

        from rebrew.formats.binary_loader import load_binary

        cfg = _cfg(tmp_path, **cfg_overrides)
        image = append_pe_section(make_pe(b"\xc3"), section_name, payload)
        cfg.target_binary.write_bytes(image)
        section = load_binary(cfg.target_binary).sections[section_name]
        built_path = tmp_path / "built.dll"
        if built_bytes is not None:
            built_path.write_bytes(built_bytes)
        elif flip_offsets:
            built = bytearray(image)
            for offset in flip_offsets:
                built[section.file_offset + offset] ^= 1
            built_path.write_bytes(built)
        else:
            built_path.write_bytes(image)
        return cfg, section, built_path

    def test_data_only_never_starts_function_verification_or_checks_runner(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.compiler.toolchain as toolchain
        import rebrew.verify.cache as verify_cache
        import rebrew.verify.cli as verify_mod
        from rebrew.metadata.data import set_data_fields_batch

        cfg, _sec, built = self._data_pe(tmp_path, payload=bytes(4), execution_backend="unshare")
        set_data_fields_batch(tmp_path, [])
        (tmp_path / "rebrew-data.toml").write_text("format = 2\n")
        self._patch_flow(monkeypatch, cfg, passed=0)

        def unexpected(*args: Any, **kwargs: Any) -> Any:
            pytest.fail("data-only verification must not enter the compiler pipeline")

        monkeypatch.setattr(verify_mod, "run_batch", unexpected)
        monkeypatch.setattr(toolchain, "check_experimental_unshare", unexpected)
        monkeypatch.setattr(verify_mod, "save_verify_cache", unexpected)
        monkeypatch.setattr(verify_cache, "save_baseline", unexpected)
        result = CliRunner().invoke(verify_mod.app, ["--data", "--built", str(built), "--json"])
        assert result.exit_code == 0, result.output
        report = cli_payload(result)
        assert report["functions_checked"] is False
        assert report["summary"]["total"] == 0
        assert report["data"]["uncached_archives"] == []

    def test_data_names_configured_archives_that_are_not_cached(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Library statics are placed from cached archives only; a missing one must be named."""
        import rebrew.verify.cli as verify_mod

        cfg, _sec, built = self._data_pe(
            tmp_path,
            payload=bytes(4),
            external_libs={"LIBCMT": "LIBCMT.lib", "MSVCRT": ""},
            compiler_profile="p",
        )
        (tmp_path / "rebrew-data.toml").write_text("format = 2\n")
        self._patch_flow(monkeypatch, cfg, passed=0)
        result = CliRunner().invoke(verify_mod.app, ["--data", "--built", str(built), "--json"])
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["data"]["uncached_archives"] == ["LIBCMT.lib"]

    @pytest.mark.parametrize("selection", [["--functions"], ["src/SERVER/f.c"]])
    def test_data_can_explicitly_include_function_checks(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, selection: list[str]
    ) -> None:
        from bin_util import make_pe

        import rebrew.verify.cli as verify_mod

        cfg = _cfg(tmp_path)
        cfg.target_binary.write_bytes(make_pe(b"\xc3"))
        built = tmp_path / "built.dll"
        built.write_bytes(cfg.target_binary.read_bytes())
        (tmp_path / "rebrew-data.toml").write_text("format = 2\n")
        self._patch_flow(monkeypatch, cfg, passed=1)
        if selection[0] != "--functions":
            selection = [str(cfg.reversed_dir / "f.c")]
        result = CliRunner().invoke(
            verify_mod.app, ["--data", "--built", str(built), "--json", *selection]
        )
        assert result.exit_code == 0, result.output
        report = cli_payload(result)
        assert report["functions_checked"] is True
        assert report["summary"]["total"] == 1

    def test_displaced_import_is_not_printed_as_a_missing_api(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from bin_util import make_pe

        from rebrew.metadata.data import set_data_fields_batch
        from rebrew.verify.cli import app

        cfg, section, built_path = self._data_pe(
            tmp_path, section_name=".rdata", payload=bytes(4), built_bytes=make_pe(b"\xc3")
        )
        reference_va = section.va
        name = "__imp__LeaveCriticalSection@4"
        built_path.with_suffix(".map").write_text(
            f" 0002:00000060 {name} 004b7060 KERNEL32:KERNEL32.dll\n"
        )
        set_data_fields_batch(
            tmp_path,
            [
                {
                    "module": "SERVER",
                    "va": reference_va,
                    "fields": {
                        "name": name,
                        "size": 4,
                        "section": ".rdata",
                        "storage_kind": "import",
                    },
                }
            ],
        )
        self._patch_flow(monkeypatch, cfg, passed=0)
        result = CliRunner().invoke(app, ["--data", "--dry-run", "--built", str(built_path)])
        assert result.exit_code == EXIT_MISMATCH, result.output
        assert f"DISPLACED {name}" in result.output
        assert f"MISSING {name}" not in result.output
        assert "no bytes at reference VA" in " ".join(result.output.split())

    def test_data_terminal_caption_floors_compared_share(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.data import set_data_fields_batch
        from rebrew.verify.cli import app

        cfg, section, built_path = self._data_pe(tmp_path, flip_offsets=(0,))
        set_data_fields_batch(
            tmp_path,
            [
                {
                    "module": "SERVER",
                    "va": section.va + offset,
                    "fields": {"name": name, "size": 1, "section": ".data"},
                }
                for name, offset in (
                    ("drifted", 0),
                    ("matched", 1),
                    ("unchecked", section.size + 1),
                )
            ],
        )
        self._patch_flow(monkeypatch, cfg, passed=0)
        result = CliRunner().invoke(app, ["--data", "--raw-link", "--built", str(built_path)])
        assert result.exit_code == EXIT_MISMATCH, result.output
        assert "Data: 1 matched, 1 mismatched, 0 missing (2 of 3 symbols compared)" in result.output
        assert "66.6% of symbols compared" in result.output

    @pytest.mark.parametrize("acknowledgement", ["flag", "configured", "none"])
    def test_section_copy_warning_requires_an_unacknowledged_image(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, acknowledgement: str
    ) -> None:
        from rebrew.metadata.data import set_data_fields_batch
        from rebrew.verify.cli import app

        cfg, section, built_path = self._data_pe(tmp_path)
        if acknowledgement == "configured":
            cfg.raw_link = built_path
        set_data_fields_batch(
            tmp_path,
            [
                {
                    "module": "SERVER",
                    "va": section.va,
                    "fields": {"name": "value", "size": 8, "section": ".data"},
                }
            ],
        )
        self._patch_flow(monkeypatch, cfg, passed=0)
        args = ["--data", "--json", "--built", str(built_path)]
        if acknowledgement == "flag":
            args.append("--raw-link")
        result = CliRunner().invoke(app, args)
        assert result.exit_code == 0, result.output
        report = cli_payload(result)
        assert report["data"]["matched"] == 1
        assert ("section_copied_warning" in report["data"]) is (acknowledgement == "none")

    @pytest.mark.parametrize("mode", ["--no-promote", "--dry-run"])
    @pytest.mark.parametrize("acknowledgement", ["flag", "configured"])
    def test_data_measurement_does_not_write_verdicts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str, acknowledgement: str
    ) -> None:
        from rebrew.metadata.data import get_data_entry, set_data_fields_batch
        from rebrew.verify.cli import app

        cfg, section, built_path = self._data_pe(tmp_path, flip_offsets=(0,))
        set_data_fields_batch(
            tmp_path,
            [
                {
                    "module": "SERVER",
                    "va": section.va,
                    "fields": {
                        "name": "value",
                        "size": 4,
                        "section": ".data",
                        "status": "VERIFIED",
                    },
                }
            ],
        )
        before = get_data_entry(tmp_path, section.va, "SERVER")
        args = ["--data", "--json", "--built", str(built_path), mode]
        if acknowledgement == "flag":
            args.append("--raw-link")
        else:
            cfg.raw_link = built_path
        self._patch_flow(monkeypatch, cfg, passed=0)

        result = CliRunner().invoke(app, args)

        assert result.exit_code == EXIT_MISMATCH, result.output
        assert cli_payload(result)["data"]["results"][0]["status"] == "DRIFT"
        assert get_data_entry(tmp_path, section.va, "SERVER") == before

    @pytest.mark.parametrize(
        "acknowledgement",
        [
            "flag",
            "configured-default",
            "configured-explicit",
            "configured-relative",
            "other",
            "none",
        ],
    )
    def test_data_writeback_acknowledges_raw_link_and_qualified_identity(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, acknowledgement: str
    ) -> None:
        from rebrew.metadata.data import get_data_entry, set_data_fields_batch
        from rebrew.verify.cli import app

        cfg, sec, built_path = self._data_pe(
            tmp_path, flip_offsets=(3, 4), target_modules={"SERVER", "OTHER"}
        )
        args = ["--data", "--json"]
        if acknowledgement.startswith("configured-"):
            cfg.raw_link = built_path
        elif acknowledgement == "other":
            cfg.raw_link = tmp_path / "other.dll"
            cfg.raw_link.write_bytes(built_path.read_bytes())
        if acknowledgement != "configured-default":
            if acknowledgement == "configured-relative":
                monkeypatch.chdir(tmp_path)
                args += ["--built", "./built.dll"]
            else:
                args += ["--built", str(built_path)]
        if acknowledgement == "flag":
            args.append("--raw-link")
        set_data_fields_batch(
            tmp_path,
            [
                {
                    "module": "SERVER",
                    "va": sec.va,
                    "fields": {"name": "shared", "size": 2, "section": ".data"},
                },
                {
                    "module": "LIB",
                    "va": sec.va,
                    "fields": {"name": "long", "size": 4, "section": ".data"},
                },
                {
                    "module": "SERVER",
                    "va": sec.va + 4,
                    "fields": {"name": "shared", "size": 2, "section": ".data"},
                },
                {
                    "module": "OTHER",
                    "va": sec.va,
                    "fields": {
                        "name": "foreign",
                        "size": 4,
                        "section": ".data",
                        "status": "VERIFIED",
                    },
                },
            ],
        )
        self._patch_flow(monkeypatch, cfg, passed=0)
        result = CliRunner().invoke(app, args)
        assert result.exit_code == EXIT_MISMATCH, result.output
        acknowledged = acknowledgement not in {"other", "none"}
        report = cli_payload(result)
        assert report["data"].get("raw_link_status_suppressed", False) is not acknowledged
        assert get_data_entry(tmp_path, sec.va, "SERVER").get("status") == (
            "VERIFIED" if acknowledged else None
        )
        assert get_data_entry(tmp_path, sec.va, "LIB").get("status") == (
            "DRIFT" if acknowledged else None
        )
        assert get_data_entry(tmp_path, sec.va + 4, "SERVER").get("status") == (
            "DRIFT" if acknowledged else None
        )
        assert get_data_entry(tmp_path, sec.va, "OTHER")["status"] == "VERIFIED"

    def _patch_flow(
        self,
        monkeypatch: pytest.MonkeyPatch,
        cfg: SimpleNamespace,
        *,
        results: list | None = None,
        passed: int = 1,
        failed: int = 0,
        previous: dict | None = None,
    ) -> None:

        monkeypatch.setattr("rebrew.verify.cli.require_config", lambda **kw: cfg)
        monkeypatch.setattr(
            "rebrew.verify.cli.prepare_entries",
            lambda cfg, full, json_output, context=None: (
                [_ann(0x1000)],
                passed,
                failed,
                [],
                results if results is not None else [],
                0,
                [],
                [],
                [],
                {},
                0,
            ),
        )
        monkeypatch.setattr(
            "rebrew.verify.cli.run_verification", lambda *a, **k: (0, 0, [], [], [])
        )

        def _prev(cfg):
            return (previous, None) if previous is not None else (None, None)

        monkeypatch.setattr("rebrew.verify.cache.load_baseline", _prev)
        monkeypatch.setattr("rebrew.verify.cli.save_verify_cache", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.verify.cli._apply_or_preview_status", lambda *a, **k: None)

    def test_json_report(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.verify.cli import app

        cfg = _cfg(tmp_path)
        self._patch_flow(
            monkeypatch,
            cfg,
            results=[
                {
                    "va": "0x00001000",
                    "status": "EXACT",
                    "passed": True,
                    "name": "my_func",
                    "delta": 0,
                    "match_percent": 100.0,
                }
            ],
        )
        result = CliRunner().invoke(app, ["--json"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["summary"]["total"] == 1
        assert data["summary"]["exact"] == 1

    def test_ne_target_skips_compile_loop(self, tmp_path: Path, monkeypatch) -> None:
        """A 16-bit NE target with no 16-bit compiler profile (default
        msvc-6.0) short-circuits with a clear notice instead of compiling every
        stub into COMPILE_ERROR rows.  The skip verifies zero functions, so
        it exits non-zero (EXIT_ERROR) — CI must never green on skipped
        work."""
        from rebrew.verify.cli import app

        ne = tmp_path / "game.ne"
        data = bytearray(0x140)
        data[0:2] = b"MZ"
        data[0x3C:0x40] = (0x100).to_bytes(4, "little")
        data[0x100:0x102] = b"NE"
        ne.write_bytes(bytes(data))
        cfg = _cfg(tmp_path, target_binary=ne)
        monkeypatch.setattr("rebrew.verify.cli.require_config", lambda **kw: cfg)
        result = CliRunner().invoke(app, ["--json"])
        assert result.exit_code == 2
        data = cli_payload(result)
        assert data.get("skipped") is True
        assert "NE" in data["reason"]

    @pytest.mark.parametrize(
        "profile",
        [
            "msvc-1.52",
            "msvc-1.5",
            "msvc-1.0",
            "borland-3.1",
            "borland-2.0",
            "watcom-2.0-win16",
            "delphi-1.0",
        ],
    )
    def test_ne_target_with_bits16_profile_runs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, profile: str
    ) -> None:
        """A bits=16 object profile, or Delphi 1.0, must NOT short-circuit a 16-bit NE target.

        The gate used to name only msvc-1.52, so msvc-1.0/1.5, Borland, and
        Watcom never reached compile_and_compare. The compile stage is
        stubbed, so this asserts the gate let the entry through rather than
        that the run got far enough to crash: a failure between the gate and
        the compile would otherwise keep the test green.
        """
        from rebrew.verify.cli import app

        ne = tmp_path / "game.ne"
        data = bytearray(0x140)
        data[0:2] = b"MZ"
        data[0x3C:0x40] = (0x100).to_bytes(4, "little")
        data[0x100:0x102] = b"NE"
        ne.write_bytes(bytes(data))
        cfg = _cfg(tmp_path, target_binary=ne, compiler_profile=profile)
        write_source(
            cfg.reversed_dir / "f.c",
            "/* ADDRESS: SERVER 0x1000 */\n\n\nint my_func(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION", "size": 8}},
        )
        monkeypatch.setattr("rebrew.verify.cli.require_config", lambda **kw: cfg)
        reached: list[int] = []
        monkeypatch.setattr(
            "rebrew.verify.cli.verify_entry",
            lambda entry, config, *a, **kw: reached.append(entry.va) or _ok_result(),
        )
        result = CliRunner().invoke(app, ["--json"])
        # The gate must both reach compile and finish cleanly: a crash after
        # ``verify_entry`` still leaves ``reached`` non-empty and the skip
        # strings absent.
        assert result.exit_code == 0, result.output
        assert "future work" not in result.output
        assert "skipped" not in result.output
        assert reached == [0x1000], result.output

    def test_failed_exits_mismatch(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.verify.cli import app

        cfg = _cfg(tmp_path)
        self._patch_flow(
            monkeypatch,
            cfg,
            results=[{"va": "0x00001000", "status": "COMPILE_ERROR", "passed": False}],
            passed=0,
            failed=1,
        )
        result = CliRunner().invoke(app, ["--json"])
        assert result.exit_code == EXIT_MISMATCH
        data = cli_payload(result)
        assert data["summary"]["failed"] == 1
        assert data["summary"]["compile_error"] == 1
        assert data["results"] == [{"va": "0x00001000", "status": "COMPILE_ERROR", "passed": False}]

    def test_skip_libraries_excludes_library_entries(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Exclude library functions from the work list, cache totals, and exit gate."""
        from rebrew.verify.cli import app

        cfg = _cfg(tmp_path)
        lib_ann = _ann(0x1000)
        lib_ann.kind = "LIBRARY"
        fn_ann = _ann(0x2000)
        monkeypatch.setattr("rebrew.verify.cli.require_config", lambda **kw: cfg)
        monkeypatch.setattr(
            "rebrew.verify.cli.prepare_entries",
            lambda cfg, full, json_output, context=None: (
                [lib_ann, fn_ann],
                1,  # passed — the cached LIBRARY hit
                0,
                [],
                [{"va": "0x00001000", "status": "EXACT", "passed": True}],
                1,
                [],
                [],
                [],
                {},
                0,
            ),
        )
        monkeypatch.setattr(
            "rebrew.verify.cli.run_verification", lambda *a, **k: (0, 0, [], [], [])
        )
        monkeypatch.setattr(
            "rebrew.verify.cache.load_baseline",
            lambda out_file, diff_mode, json_output: (None, None),
        )
        monkeypatch.setattr("rebrew.verify.cli.save_verify_cache", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.verify.cli._apply_or_preview_status", lambda *a, **k: None)

        result = CliRunner().invoke(app, ["--json", "--skip-libraries"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["summary"]["library_excluded"] == 1
        assert data["summary"]["total"] == 1  # only the FUNCTION entry remains
        assert data["summary"]["passed"] == 0  # cached LIBRARY hit dropped
        # The LIBRARY row must not appear in the report results at all.
        assert all(r["va"] != "0x00001000" for r in data["results"])

    def test_skip_libraries_preserves_library_cache_entries(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """--skip-libraries drops library rows from the run, but `verify_cache.toml` is
        rewritten from `results` alone — without carrying the excluded keys over
        one --skip-libraries run erased the measured truth for every library function."""
        from rebrew.verify.cli import app

        cfg = _cfg(tmp_path)
        lib_ann = _ann(0x1000)
        lib_ann.kind = "LIBRARY"
        fn_ann = _ann(0x2000)
        monkeypatch.setattr("rebrew.verify.cli.require_config", lambda **kw: cfg)
        monkeypatch.setattr(
            "rebrew.verify.cli.prepare_entries",
            lambda cfg, full, json_output, context=None: (
                [lib_ann, fn_ann],
                0,
                0,
                [],
                [],
                0,
                [],
                [],
                [],
                {},
                0,
            ),
        )
        monkeypatch.setattr(
            "rebrew.verify.cli.run_verification", lambda *a, **k: (0, 0, [], [], [])
        )
        monkeypatch.setattr(
            "rebrew.verify.cache.load_baseline",
            lambda out_file, diff_mode, json_output: (None, None),
        )
        captured: dict[str, object] = {}

        def _fake_save(
            cache_path: object,
            cfg_: object,
            results: object,
            entries: object,
            preserve_keys: object = None,
        ) -> None:
            captured["preserve_keys"] = preserve_keys

        monkeypatch.setattr("rebrew.verify.cli.save_verify_cache", _fake_save)
        monkeypatch.setattr("rebrew.verify.cli._apply_or_preview_status", lambda *a, **k: None)

        result = CliRunner().invoke(app, ["--json", "--skip-libraries"])
        assert result.exit_code == 0, result.output
        assert captured["preserve_keys"] == {"0x00001000"}

    def test_skip_libraries_failed_library_does_not_trip_gate(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A failing LIBRARY function must not fail the run under --skip-libraries
        (without the flag it would exit EXIT_MISMATCH)."""
        from rebrew.verify.cli import app

        cfg = _cfg(tmp_path)
        lib_ann = _ann(0x1000)
        lib_ann.kind = "LIBRARY"
        monkeypatch.setattr("rebrew.verify.cli.require_config", lambda **kw: cfg)
        monkeypatch.setattr(
            "rebrew.verify.cli.prepare_entries",
            lambda cfg, full, json_output, context=None: (
                [lib_ann],
                0,
                1,
                [(lib_ann, "byte mismatch")],
                [{"va": "0x00001000", "status": "NEAR_MATCHING", "passed": False}],
                1,
                [],
                [],
                [],
                {},
                0,
            ),
        )
        monkeypatch.setattr(
            "rebrew.verify.cli.run_verification", lambda *a, **k: (0, 0, [], [], [])
        )
        monkeypatch.setattr(
            "rebrew.verify.cache.load_baseline",
            lambda out_file, diff_mode, json_output: (None, None),
        )
        monkeypatch.setattr("rebrew.verify.cli.save_verify_cache", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.verify.cli._apply_or_preview_status", lambda *a, **k: None)

        result = CliRunner().invoke(app, ["--json", "--skip-libraries"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["summary"]["library_excluded"] == 1
        assert data["summary"]["failed"] == 0

        # Without --skip-libraries the same failure trips the gate.
        result = CliRunner().invoke(app, ["--json"])
        assert result.exit_code == EXIT_MISMATCH

    def test_summary_text(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.verify.cli import app

        cfg = _cfg(tmp_path)
        self._patch_flow(
            monkeypatch,
            cfg,
            results=[
                {
                    "va": "0x00001000",
                    "name": "my_func",
                    "size": 8,
                    "status": "EXACT",
                    "match_percent": 100.0,
                    "delta": 0,
                    "passed": True,
                }
            ],
        )
        result = CliRunner().invoke(app, ["--summary"])
        assert result.exit_code == 0
        assert "Verification summary" in result.output
        assert "EXACT" in result.output
        assert "1 of 1 function matched" in result.output

    def test_compare_regression_exits_mismatch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.verify.cli import app

        cfg = _cfg(tmp_path)
        self._patch_flow(
            monkeypatch,
            cfg,
            results=[{"va": "0x00001000", "status": "EXACT", "passed": True}],
            passed=1,
            failed=0,
            previous={"results": [{"va": "0x1000", "name": "a", "status": "EXACT", "delta": 0}]},
        )
        # previous == current → unchanged, no regression → exit 0.
        result = CliRunner().invoke(app, ["--compare", "--json"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["report"]["summary"]["passed"] == 1

    def test_compare_has_regression(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.verify.cli import app

        cfg = _cfg(tmp_path)
        self._patch_flow(
            monkeypatch,
            cfg,
            results=[{"va": "0x00001000", "status": "STUB", "passed": False}],
            passed=0,
            failed=1,
            previous={"results": [{"va": "0x00001000", "name": "a", "status": "EXACT"}]},
        )
        result = CliRunner().invoke(app, ["--compare", "--json"])
        assert result.exit_code == EXIT_MISMATCH
        data = cli_payload(result)
        assert data["diff"]["regressions"] == [
            {
                "va": "0x00001000",
                "name": "a",
                "previous_status": "EXACT",
                "current_status": "STUB",
                "delta": 0,
            }
        ]
        assert data["report"]["summary"]["failed"] == 1

    def test_report_written_to_output(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.verify.cli import app

        cfg = _cfg(tmp_path)
        self._patch_flow(monkeypatch, cfg, results=[])
        out = tmp_path / "out.json"
        result = CliRunner().invoke(app, ["--output", str(out)])
        assert result.exit_code == 0
        assert out.exists()
        assert json.loads(out.read_text(encoding="utf-8"))["summary"]["total"] == 1

    def test_compare_pre_existing_failures_exit_zero_without_regression(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """--compare is a CI regression gate: pre-existing failures must not
        fail the run — only new regressions do."""
        from rebrew.verify.cli import app

        cfg = _cfg(tmp_path)
        self._patch_flow(
            monkeypatch,
            cfg,
            results=[
                {"va": "0x00001000", "status": "EXACT", "passed": True},
                {"va": "0x00002000", "status": "STUB", "passed": False},
            ],
            passed=1,
            failed=1,
            previous={
                "results": [
                    {"va": "0x1000", "name": "a", "status": "EXACT", "delta": 0},
                    {"va": "0x2000", "name": "b", "status": "STUB", "delta": 8},
                ]
            },
        )
        result = CliRunner().invoke(app, ["--compare", "--json"])
        # One pre-existing failure, zero regressions → the gate passes.
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["report"]["summary"]["failed"] == 1
        assert data["diff"]["regressions"] == []

    def test_compare_without_baseline_keeps_failure_exit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.cli import EXIT_MISMATCH
        from rebrew.verify.cli import app

        cfg = _cfg(tmp_path)
        self._patch_flow(
            monkeypatch,
            cfg,
            results=[{"va": "0x00001000", "status": "STUB", "passed": False}],
            passed=0,
            failed=1,
            previous=None,  # no baseline → diff_warning, old semantics
        )
        result = CliRunner().invoke(app, ["--compare", "--json"])
        assert result.exit_code == EXIT_MISMATCH
        data = cli_payload(result)
        assert data["diff"] is None
        assert data["report"]["summary"]["failed"] == 1

    def test_new_compile_error_exits_mismatch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.cli import EXIT_MISMATCH
        from rebrew.verify.cli import app

        cfg = _cfg(tmp_path)
        self._patch_flow(
            monkeypatch,
            cfg,
            results=[
                {"va": "0x00001000", "status": "EXACT", "passed": True},
                {"va": "0x00003000", "status": "COMPILE_ERROR", "passed": False},
            ],
            passed=1,
            failed=1,
            previous={
                "results": [{"va": "0x00001000", "name": "a", "status": "EXACT", "delta": 0}]
            },
        )
        result = CliRunner().invoke(app, ["--compare", "--json"])
        assert result.exit_code == EXIT_MISMATCH
        data = cli_payload(result)
        assert data["diff"]["regressions"] == []
        assert data["diff"]["new"] == [{"va": "0x00003000", "name": "", "status": "COMPILE_ERROR"}]
        assert data["report"]["summary"]["compile_error"] == 1

    def test_new_exact_entry_still_passes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.verify.cli import app

        cfg = _cfg(tmp_path)
        self._patch_flow(
            monkeypatch,
            cfg,
            results=[
                {"va": "0x00001000", "status": "EXACT", "passed": True},
                {"va": "0x00003000", "status": "EXACT", "passed": True},
            ],
            passed=2,
            failed=0,
            previous={
                "results": [{"va": "0x00001000", "name": "a", "status": "EXACT", "delta": 0}]
            },
        )
        result = CliRunner().invoke(app, ["--compare", "--json"])
        assert result.exit_code == 0, result.output
        diff = cli_payload(result)["diff"]
        assert diff["regressions"] == []
        assert [entry["va"] for entry in diff["new"]] == ["0x00003000"]


class TestApplyStatusUpdates:
    def test_updates_metadata(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import get_entry
        from rebrew.verify.cli import apply_status_updates

        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "f.c",
            "/* ADDRESS: SERVER 0x1000 */\nint my_func(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
        )
        entry = _ann(0x1000)
        apply_status_updates([(entry, "EXACT", 0)], cfg)
        assert get_entry(cfg.metadata_dir, 0x1000, "SERVER").get("status") == "EXACT"

    def test_extract_error_keeps_exact_in_one_warning(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A tooling failure is reported once and does not replace EXACT."""
        from rebrew.metadata.functions import get_entry
        from rebrew.verify.cli import apply_status_updates

        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "f.c",
            "/* ADDRESS: SERVER 0x1000 */\nint my_func(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION", "status": "EXACT"}},
        )
        entry = _ann(0x1000, status="EXACT")
        with caplog.at_level("WARNING"):
            apply_status_updates([(entry, "EXTRACT_ERROR", 0), (entry, "EXTRACT_ERROR", 0)], cfg)
        assert get_entry(cfg.metadata_dir, 0x1000, "SERVER").get("status") == "EXACT"
        assert "refusing to overwrite earned STATUS" not in caplog.text
        assert caplog.text.count("kept earned STATUS") == 1
        assert "0x00001000 my_func" in caplog.text

    def test_promotion_keeps_the_blocker_of_a_kept_asm_body(self, tmp_path: Path) -> None:
        """A byte match clears the BLOCKER, except where the source still holds
        inline asm: there the blocker documents the asm, and lint W020 requires
        it on a matched function. Clearing it made every verify re-raise W020."""
        from rebrew.metadata.functions import get_entry, update_field
        from rebrew.verify.cli import apply_status_updates

        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "a.c",
            "/* ADDRESS: SERVER 0x1000 */\nvoid a(void) { __asm { nop } }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
        )
        write_source(
            cfg.reversed_dir / "b.c",
            "/* ADDRESS: SERVER 0x2000 */\nint b(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x2000": {"kind": "FUNCTION"}},
        )
        for va in (0x1000, 0x2000):
            update_field(cfg.metadata_dir, va, "blocker", "why", "SERVER")
        a, b = _ann(0x1000), _ann(0x2000)
        a.filepath, b.filepath = "a.c", "b.c"
        apply_status_updates([(a, "RELOC", 0), (b, "RELOC", 0)], cfg)
        assert get_entry(cfg.metadata_dir, 0x1000, "SERVER").get("blocker") == "why"
        assert not get_entry(cfg.metadata_dir, 0x2000, "SERVER").get("blocker")

    def test_proven_demoted_to_byte_result(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import get_entry, update_source_status
        from rebrew.verify.cli import apply_status_updates

        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "f.c",
            "/* ADDRESS: SERVER 0x1000 */\nint my_func(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
        )
        update_source_status(cfg.metadata_dir, "PROVEN", "SERVER", 0x1000)
        entry = _ann(0x1000, status="PROVEN")
        apply_status_updates([(entry, "STUB", 0)], cfg)
        assert get_entry(cfg.metadata_dir, 0x1000, "SERVER").get("status") == "STUB"

    def test_write_failure_does_not_abort_batch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A metadata write failure must not abort the whole batch.

        STATUS sync is best-effort — a read-only or unwritable metadata file
        must not crash the verify run and lose the report.  The batched
        write is attempted once; a failure is logged and the run continues.
        """
        from rebrew.verify.cli import apply_status_updates

        cfg = _cfg(tmp_path)
        (cfg.reversed_dir / "f.c").write_text("int my_func(void) { return 0; }\n", encoding="utf-8")
        attempted: list[list[dict[str, object]]] = []

        def _boom(metadata_dir: object, updates: list[dict[str, object]]) -> int:
            attempted.append(updates)
            raise OSError("disk full")

        monkeypatch.setattr("rebrew.metadata.functions.update_statuses_batch", _boom)
        with caplog.at_level(logging.WARNING):
            apply_status_updates([(_ann(0x1000), "EXACT", 0), (_ann(0x2000), "RELOC", 0)], cfg)
        # Both entries were collected into one batched write that failed; no
        # exception escaped to abort the run.
        assert len(attempted) == 1
        assert {u["va"] for u in attempted[0]} == {0x1000, 0x2000}
        assert any("Could not update STATUS" in r.message for r in caplog.records)

    def test_unreadable_source_keeps_blocker(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A read error must not clear BLOCKER: the source may still hold asm."""
        from rebrew.metadata.functions import get_entry, update_field
        from rebrew.verify.cli import apply_status_updates

        cfg = _cfg(tmp_path)
        src = cfg.reversed_dir / "a.c"
        write_source(
            src,
            "/* ADDRESS: SERVER 0x1000 */\nvoid a(void) { __asm { nop } }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
        )
        update_field(cfg.metadata_dir, 0x1000, "blocker", "kept asm", "SERVER")
        real_read = Path.read_bytes

        def _unreadable(self: Path, *args: object, **kwargs: object) -> bytes:
            if self.name == "a.c":
                raise OSError("permission denied")
            return real_read(self, *args, **kwargs)

        # ``read_source_text`` (the memoized reader every source scan uses)
        # reads bytes, so the simulated failure has to land on that call.
        monkeypatch.setattr(Path, "read_bytes", _unreadable)
        entry = _ann(0x1000)
        entry.filepath = "a.c"
        with caplog.at_level(logging.WARNING):
            apply_status_updates([(entry, "RELOC", 0)], cfg)
        saved = get_entry(cfg.metadata_dir, 0x1000, "SERVER")
        assert saved.get("status") == "RELOC"
        assert saved.get("blocker") == "kept asm"
        assert any("leaving the blocker" in r.message for r in caplog.records)


class TestUnchangedBaseline:
    def _report(self, total: int, stamp: str) -> dict[str, Any]:
        return {"target": "SERVER", "timestamp": stamp, "summary": {"total": total}, "results": []}

    def test_same_report_skips_the_rewrite(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.verify.cache as verify_cache

        cfg = _cfg(tmp_path)
        verify_cache.save_baseline(cfg, self._report(5, "t1"))

        def _refuse(_document: dict[str, Any]) -> str:
            raise AssertionError("rewrote an unchanged baseline")

        monkeypatch.setattr(verify_cache, "_dump", _refuse)
        verify_cache.save_baseline(cfg, self._report(5, "t2"))
        prev, _ = verify_cache.load_baseline(cfg)
        assert prev is not None and prev["timestamp"] == "t1"

    def test_changed_report_or_edited_file_is_written(self, tmp_path: Path) -> None:
        import rebrew.verify.cache as verify_cache

        cfg = _cfg(tmp_path)
        verify_cache.save_baseline(cfg, self._report(5, "t1"))
        verify_cache.save_baseline(cfg, self._report(6, "t2"))
        prev, _ = verify_cache.load_baseline(cfg)
        assert prev is not None and prev["summary"] == {"total": 6}

        path = verify_cache.baseline_path(cfg)
        path.write_text(path.read_text(encoding="utf-8").replace("6", "7"), encoding="utf-8")
        verify_cache.save_baseline(cfg, self._report(6, "t3"))
        prev, _ = verify_cache.load_baseline(cfg)
        assert prev is not None and prev["summary"] == {"total": 6}
        assert prev["timestamp"] == "t3"


class TestLoadBaseline:
    """The --compare baseline lives in .rebrew/ with identity guards."""

    def test_missing_baseline_warning(self, tmp_path: Path) -> None:
        from rebrew.verify.cache import load_baseline

        prev, warning = load_baseline(_cfg(tmp_path))
        assert prev is None
        assert "No previous verify baseline" in (warning or "")

    def test_valid_baseline_loaded(self, tmp_path: Path) -> None:

        from rebrew.verify.cache import load_baseline, save_baseline

        cfg = _cfg(tmp_path)
        save_baseline(cfg, {"target": "SERVER", "summary": {"total": 5}, "results": []})
        prev, warning = load_baseline(cfg)
        assert prev is not None and prev["summary"] == {"total": 5}
        assert warning is None

    def test_baseline_saved_against_a_fresh_reference_still_loads_once_it_ages(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The reference's bytes did not change, so the gate must still compare:
        ageing past the racy-stat window is not a different binary."""
        import rebrew.verify.cache as verify_cache

        cfg = _cfg(tmp_path)
        cfg.target_binary.write_bytes(b"MZ" + bytes(62))
        monkeypatch.setattr(verify_cache, "is_racy_stat", lambda mtime_ns: True)
        verify_cache.save_baseline(cfg, {"target": "SERVER", "summary": {}, "results": []})
        monkeypatch.setattr(verify_cache, "is_racy_stat", lambda mtime_ns: False)
        prev, warning = verify_cache.load_baseline(cfg)
        assert warning is None
        # Non-None alone is not a usable gate: a truncated or swapped
        # baseline would still compare after ageing past the racy window.
        assert prev is not None
        assert prev["target"] == "SERVER"
        assert prev["summary"] == {}
        assert prev["results"] == []
        assert prev["binary_id"] == verify_cache.binary_id(cfg)

    def test_a_same_stat_rewrite_is_a_different_binary(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import os

        import rebrew.verify.cache as verify_cache

        cfg = _cfg(tmp_path)
        cfg.target_binary.write_bytes(b"MZ" + bytes(62))
        stat = cfg.target_binary.stat()
        monkeypatch.setattr(verify_cache, "is_racy_stat", lambda mtime_ns: True)
        verify_cache.save_baseline(cfg, {"target": "SERVER", "summary": {}, "results": []})
        with cfg.target_binary.open("r+b") as handle:
            handle.write(b"ZM")
        os.utime(cfg.target_binary, ns=(stat.st_atime_ns, stat.st_mtime_ns))
        _, warning = verify_cache.load_baseline(cfg)
        assert "different binary" in (warning or "")

    def test_wrong_target_rejected(self, tmp_path: Path) -> None:
        from rebrew.verify.cache import baseline_path, load_baseline, toml_document

        cfg = _cfg(tmp_path)
        path = baseline_path(cfg)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            tomlkit.dumps(toml_document({"target": "OTHER", "results": []})), encoding="utf-8"
        )
        prev, warning = load_baseline(cfg)
        assert prev is None
        assert "OTHER" in (warning or "")

    def test_malformed_baseline_warning(self, tmp_path: Path) -> None:
        """A baseline that is not a TOML table is a warning, never a gate.

        A TOML document always parses to a table, so the only way a baseline
        reader fails on content is a parse error; the caller must see it and
        keep going rather than treat it as "no regression".
        """
        from rebrew.verify.cache import baseline_path, load_baseline

        cfg = _cfg(tmp_path)
        path = baseline_path(cfg)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("[1, 2, 3]\n", encoding="utf-8")
        prev, warning = load_baseline(cfg)
        assert prev is None
        assert "Could not read verify baseline" in (warning or "")

    @pytest.mark.parametrize("results", ["5", '"x"', "{ a = 1 }"])
    def test_results_that_are_not_an_array_warn(self, tmp_path: Path, results: str) -> None:
        """``diff_reports`` iterates ``results``; a hand-edited non-array would
        raise TypeError after the whole verify run instead of this warning."""
        from rebrew.verify.cache import (
            baseline_path,
            binary_id,
            compiler_config_hash,
            load_baseline,
        )

        cfg = _cfg(tmp_path)
        path = baseline_path(cfg)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            f'target = "SERVER"\ncompiler_hash = "{compiler_config_hash(cfg)}"\n'
            f'binary_id = "{binary_id(cfg)}"\nresults = {results}\n',
            encoding="utf-8",
        )
        prev, warning = load_baseline(cfg)
        assert prev is None
        assert "results must be an array" in (warning or "")


class TestSaveVerifyCacheBranches:
    def test_entries_without_filepath_skipped(self, tmp_path: Path) -> None:
        from rebrew.verify.cache import save_verify_cache

        cfg = _cfg(tmp_path)
        results = [
            {
                "va": "0x00001000",
                "status": "EXACT",
                "passed": True,
                "filepath": "",
                "delta": 0,
            }
        ]
        # Entry with empty filepath → no file info → result not cached.
        empty_fp = SourceBinding(va=0x1000, name="x", filepath="")
        save_verify_cache(tmp_path / ".rebrew" / "verify_cache.toml", cfg, results, [empty_fp])
        cache_path = tmp_path / ".rebrew" / "verify_cache.toml"
        assert cache_path.exists()
        data = tomllib.loads(cache_path.read_text(encoding="utf-8"))
        assert data["entries"] == {}

    def test_result_without_file_info_skipped(self, tmp_path: Path) -> None:
        from rebrew.verify.cache import save_verify_cache

        cfg = _cfg(tmp_path)
        (cfg.reversed_dir / "f.c").write_text("int x;\n", encoding="utf-8")
        results = [
            {
                "va": "0x00001000",
                "status": "EXACT",
                "passed": True,
                "filepath": "other.c",  # no entry provides info for it
                "delta": 0,
            }
        ]
        save_verify_cache(tmp_path / ".rebrew" / "verify_cache.toml", cfg, results, [_ann(0x1000)])
        data = tomllib.loads(
            (tmp_path / ".rebrew" / "verify_cache.toml").read_text(encoding="utf-8")
        )
        assert data["entries"] == {}

    def test_roundtrip_cache_entry(self, tmp_path: Path) -> None:
        from rebrew.verify.cache import save_verify_cache

        cfg = _cfg(tmp_path)
        f = cfg.reversed_dir / "f.c"
        f.write_text("int my_func(void) { return 0; }\n", encoding="utf-8")
        results = [
            {
                "va": "0x00001000",
                "status": "EXACT",
                "passed": True,
                "filepath": "f.c",
                "delta": 0,
                "match_percent": 100.0,
            }
        ]
        save_verify_cache(tmp_path / ".rebrew" / "verify_cache.toml", cfg, results, [_ann(0x1000)])
        data = tomllib.loads(
            (tmp_path / ".rebrew" / "verify_cache.toml").read_text(encoding="utf-8")
        )
        entry = data["entries"]["0x00001000"]
        assert entry["status"] == "EXACT"
        assert entry["source_hash"] != ""


class TestPrintResults:
    def _call(
        self,
        monkeypatch: pytest.MonkeyPatch,
        *,
        diff=None,
        warning=None,
        diff_mode=False,
        summary=False,
        results=None,
        fail_details=None,
    ) -> str:
        from io import StringIO

        from rich.console import Console

        import rebrew.verify.cli as verify_mod
        from rebrew.verify.cli import _print_results

        buf = StringIO()
        monkeypatch.setattr(
            verify_mod,
            "console",
            Console(file=buf, force_terminal=True, width=120, no_color=True, highlight=False),
        )
        _print_results(
            results if results is not None else [],
            fail_details or [],
            diff,
            warning,
            diff_mode,
            summary,
            1,
            1,
            0,
        )
        return buf.getvalue()

    def test_plain(self, monkeypatch: pytest.MonkeyPatch) -> None:
        out = self._call(monkeypatch)
        assert out == "\n1 of 1 function matched\n"

    def test_diff_sections(self, monkeypatch: pytest.MonkeyPatch) -> None:
        diff = {
            "regressions": [
                {"name": "a", "previous_status": "EXACT", "current_status": "STUB", "delta": 4}
            ],
            "improvements": [{"name": "b", "previous_status": "STUB", "current_status": "EXACT"}],
            "new": [{"name": "c", "status": "EXACT"}],
            "removed": [{"name": "d", "status": "STUB"}],
        }
        out = self._call(monkeypatch, diff=diff, warning="no prev", diff_mode=True)
        assert "1 regression, 1 improvement, 1 new, 1 removed" in out
        regressed = next(line for line in out.splitlines() if line.startswith("regressed"))
        assert regressed.split() == ["regressed", "a", "EXACT", "STUB", "4", "B"], out
        assert "warning: no prev" in out

    def test_summary_table(self, monkeypatch: pytest.MonkeyPatch) -> None:
        results = [
            {
                "va": "0x00001000",
                "name": "f",
                "size": 8,
                "status": "STUB",
                "match_percent": 90.0,
                "delta": 4,
            },
            {
                "va": "0x00002000",
                "name": "g",
                "size": 8,
                "status": "EXACT",
                "match_percent": 100.0,
                "delta": 0,
            },
            {
                "va": "0x00003000",
                "name": "h",
                "size": 8,
                "status": "PROVEN",
                "match_percent": 100.0,
                "delta": 0,
            },
        ]
        out = self._call(monkeypatch, summary=True, results=results)
        assert "Verification summary" in out
        assert "EXACT" in out
        assert "STUB" in out
        assert "PROVEN" in out
        assert "PROVEN" in out.rsplit("Functions", 1)[1]

    def test_fail_details_render(self, monkeypatch: pytest.MonkeyPatch) -> None:
        results = [
            {
                "va": "0x00001000",
                "name": "f",
                "size": 8,
                "status": "STUB",
                "match_percent": 80.0,
                "delta": 9,
            },
            {
                "va": "0x00002000",
                "name": "g",
                "size": 8,
                "status": "COMPILE_ERROR",
                "match_percent": 0.0,
                "delta": 0,
            },
        ]
        fail_details = [
            (_ann(0x1000), "9B diff"),
            (_ann(0x2000), "cl crashed"),
        ]
        out = self._call(monkeypatch, results=results, fail_details=fail_details)
        assert "9B diff" in out
        assert "cl crashed" in out
        assert "COMPILE_ERROR" in out
        assert "80.0%" in out

    def test_both_tables_print_one_similarity_and_no_delta_without_an_object(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def row(va: str, name: str, status: str, similarity: float | None) -> dict[str, Any]:
            return {
                "va": va,
                "name": name,
                "size": 8,
                "status": status,
                "match_percent": 0.0,
                "delta": 4 if similarity else 0,
                "similarity": similarity,
            }

        results = [
            row("0x00001000", "f", "SIZE_MISMATCH", 61.5),
            row("0x00002000", "g", "COMPILE_ERROR", None),
        ]
        fail_details = [(_ann(0x1000), "size mismatch"), (_ann(0x2000), "cl crashed")]
        out = self._call(monkeypatch, summary=True, results=results, fail_details=fail_details)
        assert out.count("61.5%") == 2, out
        assert "0 B" not in out, out

    def test_one_shared_reason_is_printed_once(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Three functions with one cause are one problem; a single failure keeps its row."""
        fail_details = [(_ann(0x1000 + 16 * i), "cl: file not found") for i in range(3)]
        fail_details.append((_ann(0x2000), "9 B differ"))
        results = [
            {"va": f"0x{va:08x}", "name": "f", "size": 8, "status": "COMPILE_ERROR"}
            for va in (0x1000, 0x1010, 0x1020)
        ]
        results.append({"va": "0x00002000", "name": "g", "size": 8, "status": "STUB"})
        out = self._call(monkeypatch, results=results, fail_details=fail_details)
        assert out.count("cl: file not found") == 1
        assert "COMPILE_ERROR in 3 functions" in out
        assert all(f"0x{va:08x}" in out for va in (0x1000, 0x1010, 0x1020))
        assert out.count("9 B differ") == 1

    def test_a_shared_reason_names_twelve_functions_and_counts_the_rest(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fail_details = [(_ann(0x1000 + 16 * i), "no toolchain") for i in range(30)]
        results = [
            {"va": f"0x{0x1000 + 16 * i:08x}", "name": "f", "size": 8, "status": "NOT_RUN"}
            for i in range(30)
        ]
        out = " ".join(self._call(monkeypatch, results=results, fail_details=fail_details).split())
        assert "0x000010b0, and 18 more" in out
        assert "0x000010c0" not in out


class TestVerifyWatch:
    def test_watch_dispatches_retest(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.verify.cli import app

        monkeypatch.setattr("rebrew.cli.stdin_is_tty", lambda: True)
        cfg = _cfg(tmp_path)
        monkeypatch.setattr("rebrew.verify.cli.require_config", lambda **kw: cfg)
        calls = {"n": 0}

        def _watch(sources, retest, **kwargs):
            calls["n"] += 1
            retest()  # invoke once to prove the nested main() path works

        monkeypatch.setattr("rebrew.utils.watch_files", _watch)
        monkeypatch.setattr("rebrew.source.discovery.iter_sources", lambda d, cfg=None: [])
        monkeypatch.setattr(
            "rebrew.verify.cli.prepare_entries",
            lambda *a, **k: ([], 0, 0, [], [], 0, [], [], [], {}, 0),
        )
        monkeypatch.setattr(
            "rebrew.verify.cli.run_verification", lambda *a, **k: (0, 0, [], [], [])
        )
        monkeypatch.setattr("rebrew.verify.cache.load_baseline", lambda _cfg: (None, None))
        monkeypatch.setattr("rebrew.verify.cli.save_verify_cache", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.verify.cli._apply_or_preview_status", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.verify.cli._print_results", lambda *a, **k: None)
        result = CliRunner().invoke(app, ["--watch"])
        assert result.exit_code == 0
        assert calls["n"] == 1


class TestRemoteServiceFailureIsNoVerdict:
    """A remote compile the service could not run says nothing about the source."""

    @pytest.mark.parametrize(
        "refusal",
        [
            {"kind": "service", "error_code": "capacity", "retryable": True},
            # The jobs owner's spent budget, and a refused credential: not retried.
            {"kind": "http", "status_code": 403},
            {"kind": "http", "status_code": 401},
            {"kind": "protocol"},
            # Headers a bundle cannot ship: the source was never sent.
            {"kind": "validation"},
        ],
        ids=["capacity", "budget", "credential", "protocol", "bundle"],
    )
    @pytest.mark.parametrize("stored", ["NEAR_MATCHING", "STUB"])
    def test_status_and_cache_keep_the_last_verdict(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        stored: str,
        refusal: dict[str, Any],
    ) -> None:
        """A service refusal preserves the last stored byte verdict.

        The run emits NOT_RUN with a structured error and exits 1. Capacity
        refusals and the jobs owner's budget refusal (HTTP 403) previously
        reached the COMPILE_ERROR path.
        """
        from rebrew.compiler.compile import classify_compare_result
        from rebrew.compiler.recompile_client import RecompileError
        from rebrew.metadata.functions import get_entry, save_metadata
        from rebrew.verify.cache import load_verify_cache
        from rebrew.verify.cli import app

        cfg = _cfg(tmp_path)
        (cfg.reversed_dir / "f.c").write_text("int my_func(void) { return 1; }\n", encoding="utf-8")
        save_metadata(tmp_path, {("SERVER", 0x1000): {"status": stored, "size": 64}})
        monkeypatch.setattr("rebrew.verify.cli.require_config", lambda **kw: cfg)
        entry = _ann(0x1000, status=stored)
        monkeypatch.setattr(
            "rebrew.verify.cli.prepare_entries",
            lambda *a, **k: ([entry], 0, 0, [], [], 0, [], [], [], {}, 0),
        )
        error = RecompileError("recompile service could not compile", **refusal)

        def _verify(e: Any, cfg: Any, cache: Any = None, **kw: Any) -> Any:
            # What compile_and_compare returns for a service refusal.
            return classify_compare_result(
                False,
                f"COMPILE_ERROR: recompile service error: {error}",
                b"\x90" * 64,
                None,
                None,
                error=error,
            )

        monkeypatch.setattr("rebrew.verify.cli.verify_entry", _verify)
        monkeypatch.setattr("rebrew.compiler.cache.get_compile_cache", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.compare.coff_reloc.build_name_to_va", lambda cfg: {})
        monkeypatch.setattr("rebrew.verify.cache.load_baseline", lambda _cfg: (None, None))
        monkeypatch.setattr("rebrew.verify.cli._print_results", lambda *a, **k: None)

        result = CliRunner().invoke(app, ["--json"])

        assert result.exit_code == 1
        (row,) = cli_payload(result)["results"]
        assert row["status"] == "NOT_RUN" and row["passed"] is False
        assert row["message"].startswith("not run (service unavailable): ")
        summary = cli_payload(result)["summary"]
        assert (summary["not_run"], summary["compile_error"]) == (1, 0)
        assert row["error"] == error.to_dict()
        assert get_entry(tmp_path, 0x1000, "SERVER").get("status") == stored
        cached = load_verify_cache(cfg.root / ".rebrew" / "verify_cache.toml", cfg)
        # No verdict was measured, so no cache row for 0x1000 may serve one
        # later. Assert the cache document actually loaded: a ``None`` here
        # (verify wrote no usable cache) previously skipped this check
        # entirely, reading as "the stale verdict was dropped" when nothing
        # was written at all; unrelated rows are not this test's concern.
        assert cached is not None, "verify wrote no loadable cache document"
        assert "0x00001000" not in cached.entries, cached.entries.keys()

    def test_batch_cache_patch_skips_a_service_failure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``rebrew test --all`` patches cached verdicts from its rows."""
        import rebrew.verify.cache as vc_mod
        from rebrew.verify.cli import patch_cache_from_results

        monkeypatch.setattr(vc_mod, "_VERIFY_CACHE_MEMO", {})
        (tmp_path / ".rebrew").mkdir()
        path = tmp_path / ".rebrew" / "verify_cache.toml"
        row = {"status": "NEAR_MATCHING", "va": "0x00001000", "match_percent": 80.0, "delta": 7}
        path.write_text(cache_text({"entries": {"0x00001000": row}}), encoding="utf-8")
        cfg = SimpleNamespace(root=tmp_path, target_name="GAME", reversed_dir=tmp_path)
        monkeypatch.setattr(vc_mod, "cache_identity_matches", lambda _raw, _cfg: True)
        failure = {"error_code": "capacity", "kind": "service", "retryable": True}
        patch_cache_from_results(
            cfg, [{"va": "0x00001000", "status": "COMPILE_ERROR", "error": failure}]
        )
        cached = tomllib.loads(path.read_text(encoding="utf-8"))["entries"]["0x00001000"]
        assert cached["status"] == "NEAR_MATCHING"

    def test_batch_cache_patch_failure_is_best_effort(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A cache-write failure warns and continues, like sibling callers.

        STATUS is already persisted by the batch; the cache is a derived
        view. Propagating would crash ``test --all`` after promotion and
        lose its JSON report and exit-code contract.
        """
        import logging

        import rebrew.verify.cache as vc_mod
        from rebrew.verify.cli import patch_cache_from_results

        def _denied(_cfg: object, _patches: object) -> None:
            raise OSError("cache locked: disk full")

        monkeypatch.setattr(vc_mod, "patch_verify_cache_entries", _denied)
        cfg = SimpleNamespace(root=tmp_path, target_name="GAME", reversed_dir=tmp_path)
        with caplog.at_level(logging.WARNING, logger="rebrew.verify.cli"):
            patch_cache_from_results(cfg, [{"va": "0x00001000", "status": "EXACT", "delta": 0}])
        assert "Verify-cache patch failed for 1 entries" in caplog.text


class TestProvenIsNotAPass:
    """PROVEN is semantic equivalence, not a byte match: verify reports and
    records the byte verdict for a PROVEN function like for any other."""

    @staticmethod
    def _run(
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        byte_status: str,
        flags: list[str],
    ) -> tuple[Any, SimpleNamespace]:
        from rebrew.metadata.functions import save_metadata
        from rebrew.verify.cli import app

        cfg = _cfg(tmp_path)
        (cfg.reversed_dir / "f.c").write_text("int my_func(void) { return 1; }\n", encoding="utf-8")
        save_metadata(
            tmp_path,
            {("SERVER", 0x1000): {"status": "PROVEN", "size": 64, "blocker": "reg alloc"}},
        )
        monkeypatch.setattr("rebrew.verify.cli.require_config", lambda **kw: cfg)
        proven_entry = _ann(0x1000, status="PROVEN", blocker="reg alloc")
        monkeypatch.setattr(
            "rebrew.verify.cli.prepare_entries",
            lambda *a, **k: ([proven_entry], 0, 0, [], [], 0, [], [], [], {}, 0),
        )
        passed = byte_status in ("EXACT", "RELOC")
        results = [{"va": "0x00001000", "filepath": "f.c", "status": byte_status, "passed": passed}]
        fail_details = [] if passed else [(proven_entry, "9B diff")]
        deferred = [(proven_entry, byte_status, 0 if passed else 9)]
        monkeypatch.setattr(
            "rebrew.verify.cli.run_verification",
            lambda *a, **k: (int(passed), int(not passed), fail_details, results, deferred),
        )
        monkeypatch.setattr("rebrew.verify.cache.load_baseline", lambda _cfg: (None, None))
        monkeypatch.setattr("rebrew.verify.cli._print_results", lambda *a, **k: None)
        return CliRunner().invoke(app, flags), cfg

    @pytest.mark.parametrize("byte_status", ["NEAR_MATCHING", "STUB"])
    def test_byte_verdict_reported_and_recorded(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, byte_status: str
    ) -> None:
        from rebrew.metadata.functions import get_entry
        from rebrew.verify.cache import load_verify_cache

        result, cfg = self._run(tmp_path, monkeypatch, byte_status, ["--json"])
        assert result.exit_code == 1
        data = cli_payload(result)
        assert data["results"][0]["status"] == byte_status
        assert data["results"][0]["passed"] is False
        assert data["summary"]["passed"] == 0
        assert data["summary"]["failed"] == 1
        assert data["summary"]["byte_matched"] == 0
        assert "proven" not in data["summary"]
        # Demoted without force, blocker kept (not a byte match).
        entry = get_entry(tmp_path, 0x1000, "SERVER")
        assert entry.get("status") == byte_status
        assert entry.get("blocker") == "reg alloc"
        loaded = load_verify_cache(cfg.root / ".rebrew" / "verify_cache.toml", cfg)
        assert loaded is not None
        assert loaded.entries["0x00001000"].status == byte_status

    def test_tooling_failure_does_not_replace_proven(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A COMPILE_ERROR is a failing tool, not a byte verdict: verify
        still reports the failure, but the earned PROVEN survives it."""
        from rebrew.metadata.functions import get_entry

        result, _cfg = self._run(tmp_path, monkeypatch, "COMPILE_ERROR", ["--json"])
        assert result.exit_code == 1
        data = cli_payload(result)
        assert data["results"][0]["status"] == "COMPILE_ERROR"
        assert data["summary"]["failed"] == 1
        entry = get_entry(tmp_path, 0x1000, "SERVER")
        assert entry.get("status") == "PROVEN"

    def test_byte_match_replaces_proven(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.functions import get_entry

        result, _cfg_ns = self._run(tmp_path, monkeypatch, "EXACT", ["--json"])
        assert result.exit_code == 0
        assert cli_payload(result)["summary"]["passed"] == 1
        entry = get_entry(tmp_path, 0x1000, "SERVER")
        assert entry.get("status") == "EXACT"
        assert "blocker" not in entry

    def test_dry_run_keeps_proven(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.metadata.functions import get_entry

        self._run(tmp_path, monkeypatch, "NEAR_MATCHING", ["--json", "--dry-run"])
        assert get_entry(tmp_path, 0x1000, "SERVER").get("status") == "PROVEN"


class TestRunVerification:
    def _patch(self, monkeypatch: pytest.MonkeyPatch, results: dict) -> None:
        from rebrew.compiler.compile import CompareResult

        def _verify(e, cfg, cache=None, name_to_va=None, context=None, **kw):
            r = results.get(e.va, {})
            return CompareResult(
                matched=r.get("matched", True),
                status=r.get("status", "EXACT"),
                match_percent=r.get("match_percent", 100.0),
                delta=r.get("delta", 0),
                obj_bytes=b"\x90" * 8,
                reloc_offsets=[],
                message=r.get("message", ""),
            )

        monkeypatch.setattr("rebrew.verify.cli.verify_entry", _verify)
        monkeypatch.setattr("rebrew.compiler.cache.get_compile_cache", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.compare.coff_reloc.build_name_to_va", lambda cfg: {})

    def test_all_passed(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.verify.cli import run_verification

        self._patch(monkeypatch, {})
        entries = [_ann(0x1000), _ann(0x2000)]
        passed, failed, fail_details, results, deferred = run_verification(
            entries, _cfg(tmp_path), jobs=2, total=2, cached_count=0, json_output=True
        )
        assert passed == 2
        assert failed == 0
        assert len(results) == 2
        assert all(r["passed"] is True for r in results)
        assert len(deferred) == 2

    @pytest.mark.parametrize("json_output", [False, True])
    @pytest.mark.parametrize(("jobs", "expected"), [(2, 2), (80, 3), (0, 1)])
    def test_passes_effective_jobs_to_precompile(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        json_output: bool,
        jobs: int,
        expected: int,
    ) -> None:
        from rebrew.verify.cli import run_verification

        self._patch(monkeypatch, {})
        observed: list[int] = []

        def batch(*_args: Any, jobs: int, **_kwargs: Any) -> dict[int, str]:
            observed.append(jobs)
            return {}

        monkeypatch.setattr("rebrew.compiler.compile.precompile_batch", batch)
        entries = [_ann(0x1000 + index) for index in range(3)]
        passed, *_ = run_verification(
            entries, _cfg(tmp_path), jobs=jobs, total=3, cached_count=0, json_output=json_output
        )

        assert passed == 3
        assert observed == [expected]

    def test_counts_reach_the_parent_from_the_total_to_the_last_function(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The op worker relays these counts as the verification's progress.

        Without them a whole-target verification of 316 functions read 0% for
        its 18 minutes and looked hung.  The total is known before the first
        compile; cached verdicts count as done from the start.
        """
        from rebrew.call_progress import PROGRESS_FD_ENV, ProgressPipe
        from rebrew.verify.cli import run_verification

        self._patch(monkeypatch, {})
        pipe = ProgressPipe()
        try:
            monkeypatch.setenv(PROGRESS_FD_ENV, str(pipe.write_fd))
            seen_before_compiles: list[tuple[int, int] | None] = []
            from rebrew.verify.cli import verify_entry as fake_verify

            def _first_sees_the_total(e, *a, **k):
                if not seen_before_compiles:
                    seen_before_compiles.append(pipe.poll())
                return fake_verify(e, *a, **k)

            monkeypatch.setattr("rebrew.verify.cli.verify_entry", _first_sees_the_total)
            run_verification(
                [_ann(0x1000 + i) for i in range(3)],
                _cfg(tmp_path),
                jobs=1,
                total=5,
                cached_count=2,
                json_output=True,
            )
            assert seen_before_compiles == [(2, 5)]
            assert pipe.poll() == (5, 5)
        finally:
            pipe.close()

    def test_batch_larger_than_jobs_processes_all(self, tmp_path, monkeypatch) -> None:
        """The bounded submit-as-you-go loop must process EVERY entry, not
        just the first pool's worth — a regression test for the refill
        indentation bug that silently dropped all but the last batch."""
        from rebrew.verify.cli import run_verification

        self._patch(monkeypatch, {})
        entries = [_ann(0x1000 + i) for i in range(7)]
        passed, failed, fail_details, results, deferred = run_verification(
            entries, _cfg(tmp_path), jobs=2, total=7, cached_count=0, json_output=True
        )
        assert passed == 7
        assert failed == 0
        assert len(results) == 7
        assert len(deferred) == 7
        assert {r["va"] for r in results} == {f"0x{0x1000 + i:08x}" for i in range(7)}

    def test_parallel_output_matches_serial_for_odd_counts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Banded verify must equal the one-thread output byte for byte.

        Odd counts (fewer rows than workers, more rows than workers) with a
        failure mixed in: the threaded run's sorted JSON rows, counts and
        sorted deferred fixes must match the serial run exactly, and the
        threaded run must really use worker threads (else it compares the
        serial path with itself).  Each entry is verified exactly once per
        run.
        """
        from rebrew.verify.cli import run_verification

        main_thread = threading.get_ident()
        for count in (1, 2, 5, 7):
            results_map = {
                0x1000 + i * 0x1000: {
                    "matched": i % 2 == 0,
                    "status": "EXACT" if i % 2 == 0 else "STUB",
                    "delta": i if i % 2 else 0,
                    "message": f"m{i}",
                }
                for i in range(count)
            }
            self._patch(monkeypatch, results_map)
            seen: list[int] = []
            seen_lock = threading.Lock()
            worker_threads: set[int] = set()

            def _counting_verify(
                e,
                cfg,
                cache=None,
                name_to_va=None,
                context=None,
                *,
                _seen=seen,
                _lock=seen_lock,
                _threads=worker_threads,
                _results=results_map,
                **kw,
            ):
                with _lock:
                    _seen.append(e.va)
                    _threads.add(threading.get_ident())
                r = _results.get(e.va, {})
                from rebrew.compiler.compile import CompareResult

                return CompareResult(
                    matched=r.get("matched", True),
                    status=r.get("status", "EXACT"),
                    match_percent=r.get("match_percent", 100.0),
                    delta=r.get("delta", 0),
                    obj_bytes=b"\x90" * 8,
                    reloc_offsets=[],
                    message=r.get("message", ""),
                )

            monkeypatch.setattr("rebrew.verify.cli.verify_entry", _counting_verify)
            entries = [_ann(0x1000 + i * 0x1000) for i in range(count)]
            cfg = _cfg(tmp_path)
            parallel = run_verification(
                entries, cfg, jobs=3, total=count, cached_count=0, json_output=True
            )
            parallel_seen = list(seen)
            if count > 1:
                assert worker_threads - {main_thread}
            seen.clear()
            serial = run_verification(
                entries, cfg, jobs=1, total=count, cached_count=0, json_output=True
            )
            expected_vas = [e.va for e in entries]
            assert sorted(seen) == sorted(parallel_seen) == sorted(expected_vas)
            # Planted fault: dropping the first entry must fail the every-job compare.
            if count > 1:
                assert sorted(parallel_seen) != sorted(expected_vas[1:])

            def _norm(out):
                p, f, fd, rows, deferred = out
                return (
                    p,
                    f,
                    [(e.va, msg) for e, msg in fd],
                    rows,
                    [(e.va, status, delta) for e, status, delta in deferred],
                )

            assert _norm(parallel) == _norm(serial)

    def test_interrupted_pool_keeps_batch_objects_for_its_workers(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An interrupted pool leaves workers running, so their .obj dirs stay.

        ``interruptible_pool`` deliberately does not join in-flight workers on
        an exception.  Cleaning the batch staging dirs in that state deletes
        the files those workers are still compiling against.
        """
        from rebrew.compiler import compile as compile_mod
        from rebrew.verify.cli import run_verification

        batch_dir = tmp_path / "batch-objs"
        batch_dir.mkdir()
        monkeypatch.setattr(compile_mod, "_BATCH_OBJ_DIRS", [batch_dir])

        @contextlib.contextmanager
        def _interrupted_pool(_workers: int):
            yield SimpleNamespace()
            raise KeyboardInterrupt

        monkeypatch.setattr("rebrew.verify.cli.interruptible_pool", _interrupted_pool)
        with pytest.raises(KeyboardInterrupt):
            run_verification(
                [],
                _cfg(tmp_path),
                jobs=1,
                total=0,
                cached_count=0,
                json_output=True,
                name_to_va={},
            )
        assert batch_dir.is_dir()

    def test_outcome_lists_are_independent_of_completion_order(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A parallel run returns its lists in a fixed order.

        The pool drains in completion order and ``done`` is a set, so an
        unsorted walk would hand the STATUS batch a per-run ordering — and
        it creates missing metadata entries in that order, so two runs over
        the same corpus write rebrew-functions.toml differently.
        """
        from rebrew.verify.cli import run_verification

        self._patch(
            monkeypatch,
            {
                0x1000: {"matched": False, "status": "STUB", "delta": 5, "message": "a"},
                0x2000: {"matched": False, "status": "STUB", "delta": 5, "message": "b"},
                0x3000: {"matched": False, "status": "STUB", "delta": 5, "message": "c"},
            },
        )
        from rebrew.verify.cli import verify_entry as real_verify

        # Completion order is forced to be the reverse of entry order: entry i
        # blocks until entry i+1 has finished.  A sleep-based gap only proves
        # the order when the scheduler keeps the promised margin.
        finished = [threading.Event() for _ in range(3)]

        def _slow_verify(e, *a, **k):
            i = (e.va - 0x1000) // 0x1000
            if i < 2:
                assert finished[i + 1].wait(timeout=10), (
                    f"entry 0x{e.va:x} finished before its successor: "
                    "the entries were not verified in parallel"
                )
            finished[i].set()
            return real_verify(e, *a, **k)

        monkeypatch.setattr("rebrew.verify.cli.verify_entry", _slow_verify)
        passed, failed, fail_details, results, deferred = run_verification(
            [_ann(0x1000), _ann(0x2000), _ann(0x3000)],
            _cfg(tmp_path),
            jobs=3,
            total=3,
            cached_count=0,
            json_output=True,
        )
        assert (passed, failed) == (0, 3)
        assert [d[0].va for d in deferred] == [0x1000, 0x2000, 0x3000]
        assert [d[0].va for d in fail_details] == [0x1000, 0x2000, 0x3000]
        assert [int(r["va"], 16) for r in results] == [0x1000, 0x2000, 0x3000]

    def test_failures_recorded(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.verify.cli import run_verification

        self._patch(
            monkeypatch,
            {
                0x1000: {
                    "matched": False,
                    "status": "STUB",
                    "match_percent": 80.0,
                    "delta": 5,
                    "message": "5B diff",
                }
            },
        )
        passed, failed, fail_details, results, deferred = run_verification(
            [_ann(0x1000)], _cfg(tmp_path), jobs=1, total=1, cached_count=0, json_output=True
        )
        assert passed == 0
        assert failed == 1
        assert fail_details[0][1] == "5B diff"
        assert results[0]["status"] == "STUB"
        assert deferred[0][1] == "STUB"
        assert deferred[0][2] == 5

    def test_internal_error_gets_own_status(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A worker crash is a tooling failure, not a code verdict: it gets
        INTERNAL_ERROR status and fails the gate closed in both modes — it IS
        counted in fail_details (plain verify exits 1; --compare reports it as
        a regression).  It is still not deferred for a STATUS write (the
        function's real status must survive)."""
        from rebrew.verify.cli import run_verification

        calls: list[SourceBinding] = []

        def _boom(e: SourceBinding, cfg: object, **kwargs: object) -> None:
            calls.append(e)
            raise RuntimeError("crash")

        monkeypatch.setattr("rebrew.verify.cli.verify_entry", _boom)
        monkeypatch.setattr("rebrew.compiler.cache.get_compile_cache", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.compare.coff_reloc.build_name_to_va", lambda cfg: {})
        passed, failed, fail_details, results, deferred = run_verification(
            [_ann(0x1000)], _cfg(tmp_path), jobs=1, total=1, cached_count=0, json_output=True
        )
        assert passed == 0
        assert failed == 1
        assert [entry.va for entry in calls] == [0x1000]
        assert results[0]["status"] == "INTERNAL_ERROR"
        assert results[0]["message"] == "INTERNAL_ERROR: crash"
        # Fail closed: the crash lands in the failure list so both gates trip.
        assert len(fail_details) == 1
        assert fail_details[0][1] == "INTERNAL_ERROR: crash"
        assert deferred == []

    @pytest.mark.parametrize(
        ("kind", "status", "new_status", "expected"),
        [
            # The comparator returns STUB for a placeholder, so this body is written.
            ("STUB", "STUB", "SIZE_MISMATCH", "SIZE_MISMATCH"),
            # Nothing was measured: the placeholder status still holds.
            ("STUB", "STUB", "MISSING_SIZE", "STUB"),
            # EXACT regressing to SIZE_MISMATCH is real signal.
            ("FUNCTION", "EXACT", "SIZE_MISMATCH", "SIZE_MISMATCH"),
        ],
    )
    def test_size_mismatch_promotion(
        self, tmp_path: Path, kind: str, status: str, new_status: str, expected: str
    ) -> None:
        from rebrew.metadata.functions import get_entry, update_source_status
        from rebrew.verify.cli import apply_status_updates

        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "f.c",
            "/* ADDRESS: SERVER 0x1000 */\nint my_func(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": kind}},
        )
        update_source_status(cfg.metadata_dir, status, "SERVER", 0x1000)
        entry = _ann(0x1000, status=status)
        apply_status_updates([(entry, new_status, 0)], cfg)
        assert get_entry(cfg.metadata_dir, 0x1000, "SERVER").get("status") == expected


class TestDiffReportsVaNormalization:
    """VA format drift (0x1000 vs 0x00001000) must not break diffing."""

    def test_format_drift_detects_change(self) -> None:
        from rebrew.verify.cli import diff_reports

        previous = {"results": [{"va": "0x1000", "name": "a", "status": "EXACT", "delta": 0}]}
        current = {"results": [{"va": "0x00001000", "name": "a", "status": "STUB", "delta": 5}]}
        diff = diff_reports(previous, current)
        # A real regression, not a bogus "new" entry.
        assert diff["regressions"] == [
            {
                "va": "0x00001000",
                "name": "a",
                "previous_status": "EXACT",
                "current_status": "STUB",
                "delta": 5,
            }
        ]
        assert diff["new"] == []
        assert diff["removed"] == []

    def test_format_drift_unchanged(self) -> None:
        from rebrew.verify.cli import diff_reports

        previous = {"results": [{"va": "0x1000", "name": "a", "status": "EXACT"}]}
        current = {"results": [{"va": "0x00001000", "name": "a", "status": "EXACT"}]}
        diff = diff_reports(previous, current)
        assert diff["unchanged_count"] == 1
        assert diff["regressions"] == []
        assert diff["new"] == []

    def test_int_va_matches_hex(self) -> None:
        from rebrew.verify.cli import diff_reports

        previous = {"results": [{"va": 0x1000, "name": "a", "status": "EXACT"}]}
        current = {"results": [{"va": "0x00001000", "name": "a", "status": "EXACT"}]}
        diff = diff_reports(previous, current)
        assert diff["unchanged_count"] == 1


class TestStatusOrderDiffing:
    """Same-rank status changes and match-percent drops are real
    regressions/improvements the gate must see."""

    def test_same_rank_status_change_is_regression(self) -> None:
        from rebrew.verify.cli import diff_reports

        previous = {"results": [{"va": "0x1000", "name": "a", "status": "NEAR_MATCHING"}]}
        current = {"results": [{"va": "0x1000", "name": "a", "status": "STUB"}]}
        diff = diff_reports(previous, current)
        assert diff["regressions"][0]["current_status"] == "STUB"
        assert diff["regressions"][0]["previous_status"] == "NEAR_MATCHING"
        assert diff["unchanged_count"] == 0

    def test_same_rank_improvement(self) -> None:
        from rebrew.verify.cli import diff_reports

        previous = {"results": [{"va": "0x1000", "name": "a", "status": "STUB"}]}
        current = {"results": [{"va": "0x1000", "name": "a", "status": "NEAR_MATCHING"}]}
        diff = diff_reports(previous, current)
        assert diff["improvements"][0]["current_status"] == "NEAR_MATCHING"

    def test_match_percent_drop_is_regression(self) -> None:
        from rebrew.verify.cli import diff_reports

        previous = {
            "results": [
                {"va": "0x1000", "name": "a", "status": "NEAR_MATCHING", "match_percent": 95.0}
            ]
        }
        current = {
            "results": [
                {"va": "0x1000", "name": "a", "status": "NEAR_MATCHING", "match_percent": 40.0}
            ]
        }
        diff = diff_reports(previous, current)
        assert len(diff["regressions"]) == 1
        assert diff["regressions"][0]["current_match_percent"] == 40.0

    def test_match_percent_display_floors(self) -> None:
        """A displayed 99.96% must not round up to 100.0."""
        from rebrew.verify.cli import diff_reports

        previous = {
            "results": [
                {"va": "0x1000", "name": "a", "status": "NEAR_MATCHING", "match_percent": 99.96}
            ]
        }
        current = {
            "results": [
                {"va": "0x1000", "name": "a", "status": "NEAR_MATCHING", "match_percent": 40.04}
            ]
        }
        diff = diff_reports(previous, current)
        row = diff["regressions"][0]
        assert row["previous_match_percent"] == 99.9
        assert row["current_match_percent"] == 40.0

    def test_small_match_percent_change_not_regression(self) -> None:
        from rebrew.verify.cli import diff_reports

        previous = {
            "results": [
                {"va": "0x1000", "name": "a", "status": "NEAR_MATCHING", "match_percent": 95.0}
            ]
        }
        current = {
            "results": [
                {"va": "0x1000", "name": "a", "status": "NEAR_MATCHING", "match_percent": 93.0}
            ]
        }
        diff = diff_reports(previous, current)
        assert diff["regressions"] == []

    def test_nan_match_percent_not_regression(self) -> None:
        """NaN comparisons are always false — must not invent a regression."""
        from rebrew.verify.cli import diff_reports

        previous = {
            "results": [
                {"va": "0x1000", "name": "a", "status": "NEAR_MATCHING", "match_percent": 95.0}
            ]
        }
        current = {
            "results": [
                {
                    "va": "0x1000",
                    "name": "a",
                    "status": "NEAR_MATCHING",
                    "match_percent": float("nan"),
                }
            ]
        }
        diff = diff_reports(previous, current)
        assert diff["regressions"] == []
        assert diff["unchanged_count"] == 1

    def test_mixed_int_str_va_keys_no_crash(self) -> None:
        from rebrew.verify.cli import diff_reports

        previous = {"results": [{"va": "0x1000", "name": "a", "status": "EXACT"}]}
        current = {
            "results": [
                {"va": 0x1000, "name": "a", "status": "EXACT"},
                {"va": "0x2000", "name": "b", "status": "STUB"},
            ]
        }
        diff = diff_reports(previous, current)  # must not raise
        assert diff["unchanged_count"] == 1
        assert diff["new"][0]["va"] == "0x00002000"


class TestCompareBaseline:
    def test_regressed_compare_run_preserves_baseline(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A failing --compare run must NOT overwrite the last good baseline.

        The baseline IS the reference for future --compare runs; a
        regressed run that advances it would let the gate self-heal on the
        next invocation (the regression becomes "pre-existing").
        """
        from rebrew.verify.cache import save_baseline
        from rebrew.verify.cli import app

        cfg = _cfg(tmp_path)
        baseline = {
            "schema_version": 2,
            "target": "SERVER",
            "results": [],
            "summary": {"total": 1, "passed": 1, "failed": 0},
        }
        save_baseline(cfg, baseline)
        baseline_path = cfg.root / ".rebrew" / "verify_baseline.toml"
        monkeypatch.setattr("rebrew.verify.cli.require_config", lambda **kw: cfg)
        entry = _ann(0x1000)
        monkeypatch.setattr(
            "rebrew.verify.cli.prepare_entries",
            lambda *a, **k: ([entry], 0, 1, [], [], 0, [], [], [], {}, 0),
        )
        results = [{"va": "0x00001000", "status": "COMPILE_ERROR", "passed": False}]
        monkeypatch.setattr(
            "rebrew.verify.cli.run_verification", lambda *a, **k: (0, 1, [], results, [])
        )
        previous = {
            "schema_version": 2,
            "results": [{"va": "0x00001000", "status": "EXACT", "passed": True}],
            "summary": {"total": 1, "passed": 1, "failed": 0},
        }
        monkeypatch.setattr("rebrew.verify.cache.load_baseline", lambda _cfg: (previous, None))
        # save_verify_cache is intentionally NOT mocked: a failed gate run
        # must not write the compile cache either, so a CI failure records
        # no new state.
        monkeypatch.setattr("rebrew.verify.cli._apply_or_preview_status", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.verify.cli._print_results", lambda *a, **k: None)

        result = CliRunner().invoke(app, ["--compare", "--json"])
        # Gate fails (regression EXACT -> COMPILE_ERROR).
        assert result.exit_code == 1
        # The baseline on disk is untouched.
        on_disk = tomllib.loads(baseline_path.read_text(encoding="utf-8"))
        assert on_disk["results"] == []
        # And no verify cache was written by the failed run.
        assert not (cfg.root / ".rebrew" / "verify_cache.toml").exists()

    def test_passing_compare_run_advances_baseline(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A clean --compare run records the new report as the baseline."""
        from rebrew.verify.cache import save_baseline
        from rebrew.verify.cli import app

        cfg = _cfg(tmp_path)
        save_baseline(
            cfg,
            {
                "schema_version": 2,
                "target": "SERVER",
                "results": [],
                "summary": {"total": 0, "passed": 0, "failed": 0},
            },
        )
        monkeypatch.setattr("rebrew.verify.cli.require_config", lambda **kw: cfg)
        entry = _ann(0x1000)
        monkeypatch.setattr(
            "rebrew.verify.cli.prepare_entries",
            lambda *a, **k: ([entry], 1, 0, [], [], 0, [], [], [], {}, 0),
        )
        results = [{"va": "0x00001000", "status": "EXACT", "passed": True}]
        monkeypatch.setattr(
            "rebrew.verify.cli.run_verification", lambda *a, **k: (1, 0, [], results, [])
        )
        previous = {
            "schema_version": 2,
            "results": [],
            "summary": {"total": 0, "passed": 0, "failed": 0},
        }
        monkeypatch.setattr("rebrew.verify.cache.load_baseline", lambda _cfg: (previous, None))
        monkeypatch.setattr("rebrew.verify.cli.save_verify_cache", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.verify.cli._apply_or_preview_status", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.verify.cli._print_results", lambda *a, **k: None)

        result = CliRunner().invoke(app, ["--compare", "--json"])
        assert result.exit_code == 0
        on_disk = tomllib.loads((cfg.root / ".rebrew" / "verify_baseline.toml").read_text())
        # Baseline advanced to the new report.
        assert on_disk["summary"]["total"] == 1
        assert on_disk["results"][0]["status"] == "EXACT"


class TestFixSizes:
    """--fix-sizes corrects stale annotation SIZE from the binary-derived size."""

    def test_repair_and_preview_flags_say_when_nothing_changes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from bin_util import make_coff_obj, make_pe

        from rebrew.compiler import compile as compiler
        from rebrew.compiler.toolchain import RunResult
        from rebrew.metadata.functions import (
            get_entry,
            load_metadata,
            save_metadata,
            set_fields_batch,
            update_source_status,
        )
        from rebrew.verify import cli as verify

        cfg = _cfg(tmp_path, compiler_profile="msvc-6.0", compile_timeout=3)
        code = b"\x31\xc0\x40\xc3"
        cfg.target_binary.write_bytes(make_pe(code))
        write_source(
            cfg.reversed_dir / "f.c",
            "/* ADDRESS: SERVER 0x401000 */\nint my_func(void) { return 1; }\n",
            metadata_fields={"SERVER.0x401000": {"size": len(code), "status": "STUB"}},
            metadata_dir=cfg.metadata_dir,
        )
        (cfg.reversed_dir / "function_structure.json").write_text(
            json.dumps([{"va": 0x401000, "size": len(code), "name": "my_func"}]), encoding="utf-8"
        )

        def build(spec, args, *, workdir, **kwargs):
            output = next(arg[3:] for arg in args if arg.startswith("/Fo"))
            (workdir / output).write_bytes(make_coff_obj(code, func_symbol="_my_func"))
            return RunResult(0, "", "", "docker")

        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        monkeypatch.setattr(verify, "require_config", lambda **kwargs: cfg)
        monkeypatch.setattr(compiler, "cached_image_digest", lambda *args, **kwargs: "")
        monkeypatch.setattr(compiler, "run_toolchain", build)

        def run(*options: str) -> str:
            result = CliRunner().invoke(verify.app, ["--no-cache", *options])
            assert result.exit_code == 0, result.output or repr(result.exception)
            return result.stderr

        assert "Dry run: would set STATUS of 0x00401000" in run("--dry-run")
        assert "Dry run" not in run()
        text = run("--dry-run", "--fix-sizes", "--prune-orphans")
        assert "Dry run: no STATUS would change\n" in text
        assert "No SIZE to fix: each recorded size is the one read from the binary.\n" in text
        assert "No orphaned metadata blocks.\n" in text

        update_source_status(cfg.metadata_dir, "MISSING_SIZE", "SERVER", 0x403000)
        # A store written before size writes removed the status.
        rows = load_metadata(cfg.metadata_dir)
        rows["SERVER", 0x403000]["size"] = 6
        save_metadata(cfg.metadata_dir, rows)
        assert "Would remove the status MISSING_SIZE of 1 row" in run("--dry-run", "--fix-sizes")
        assert "status" in get_entry(cfg.metadata_dir, 0x403000, "SERVER")
        assert "Removed the status MISSING_SIZE of 1 row" in run("--fix-sizes")
        assert "status" not in get_entry(cfg.metadata_dir, 0x403000, "SERVER")
        assert "Deleted 1 orphaned metadata block\n" in run("--prune-orphans")

        orphan = {"module": "SERVER", "va": 0x402000, "fields": {"size": 4}}
        set_fields_batch(cfg.metadata_dir, [orphan])
        text = " ".join(run("--dry-run", "--prune-orphans").split())
        assert "Dry run: 1 orphaned metadata block would be deleted; rebrew orphans list" in text
        assert get_entry(cfg.metadata_dir, 0x402000, "SERVER")
        assert "Deleted 1 orphaned metadata block\n" in run("--prune-orphans")
        assert not get_entry(cfg.metadata_dir, 0x402000, "SERVER")

    def test_cli_keeps_an_extent_that_just_matched(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from bin_util import make_coff_obj, make_pe

        from rebrew.compiler import compile as compiler
        from rebrew.compiler.toolchain import RunResult
        from rebrew.metadata.functions import get_entry
        from rebrew.verify import cli as verify

        cfg = _cfg(tmp_path, compiler_profile="msvc-6.0", compile_timeout=3)
        code = b"\x31\xc0\x40\xc3"
        cfg.target_binary.write_bytes(make_pe(code))
        write_source(
            cfg.reversed_dir / "f.c",
            "/* ADDRESS: SERVER 0x401000 */\nint my_func(void) { return 1; }\n",
            metadata_fields={"SERVER.0x401000": {"size": len(code), "status": "STUB"}},
            metadata_dir=cfg.metadata_dir,
        )
        (cfg.reversed_dir / "function_structure.json").write_text(
            json.dumps([{"va": 0x401000, "size": 11, "name": "my_func"}]), encoding="utf-8"
        )

        def build(spec, args, *, workdir, **kwargs):
            output = next(arg[3:] for arg in args if arg.startswith("/Fo"))
            (workdir / output).write_bytes(make_coff_obj(code, func_symbol="_my_func"))
            return RunResult(0, "", "", "docker")

        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        monkeypatch.setattr(verify, "require_config", lambda **kwargs: cfg)
        monkeypatch.setattr(compiler, "cached_image_digest", lambda *args, **kwargs: "")
        monkeypatch.setattr(compiler, "run_toolchain", build)
        result = CliRunner().invoke(verify.app, ["--json", "--no-cache", "--fix-sizes"])
        assert result.exit_code == 0, result.output or repr(result.exception)
        report = cli_payload(result)
        assert report["results"][0]["status"] == "EXACT"
        assert report["sizes_fixed"] == 0
        row = get_entry(cfg.metadata_dir, 0x401000, "SERVER")
        assert row["size"] == len(code)
        assert row["verification"]["reference_size"] == str(len(code))

    def test_applies_size_fix(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import get_entry
        from rebrew.verify.cli import _apply_size_fixes

        cfg = _cfg(tmp_path)
        divergences = [
            {
                "va": "0x1000",
                "annotation_size": 64,
                "binary_size": 128,
                "name": "f",
                "module": "SERVER",
            }
        ]
        assert _apply_size_fixes(cfg, divergences, dry_run=False) == 1
        assert get_entry(cfg.metadata_dir, 0x1000, "SERVER").get("size") == 128

    def test_dry_run_writes_nothing(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import get_entry, update_field
        from rebrew.verify.cli import _apply_size_fixes

        cfg = _cfg(tmp_path)
        update_field(cfg.metadata_dir, 0x1000, "size", 64, module="SERVER")
        divergences = [
            {
                "va": "0x1000",
                "annotation_size": 64,
                "binary_size": 128,
                "name": "f",
                "module": "SERVER",
            }
        ]
        assert _apply_size_fixes(cfg, divergences, dry_run=True) == 0
        assert get_entry(cfg.metadata_dir, 0x1000, "SERVER").get("size") == 64

    def test_module_falls_back_to_marker(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import get_entry
        from rebrew.verify.cli import _apply_size_fixes

        cfg = _cfg(tmp_path)  # marker = "SERVER"
        divergences = [
            {"va": "0x2000", "annotation_size": 8, "binary_size": 16, "name": "g"}  # no module
        ]
        assert _apply_size_fixes(cfg, divergences, dry_run=False) == 1
        assert get_entry(cfg.metadata_dir, 0x2000, "SERVER").get("size") == 16

    def test_no_promote_skips_size_write(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``--no-promote`` writes nothing to rebrew-functions.toml, SIZE included."""
        import rebrew.verify.cli as verify_mod
        from rebrew.metadata.functions import get_entry, update_field
        from rebrew.verify.cli import BatchResult, _save_report

        cfg = _cfg(tmp_path)
        update_field(cfg.metadata_dir, 0x1000, "size", 64, module="SERVER")
        calls: list[bool] = []
        real_apply = verify_mod._apply_size_fixes

        def _capture(cfg_arg, divergences, dry_run):
            calls.append(dry_run)
            return real_apply(cfg_arg, divergences, dry_run)

        monkeypatch.setattr(verify_mod, "_apply_size_fixes", _capture)
        monkeypatch.setattr(verify_mod, "save_verify_cache", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.verify.cache.save_baseline", lambda *a, **k: None)

        batch = BatchResult(
            entries=[],
            total=0,
            passed=0,
            failed=0,
            fail_details=[],
            results=[],
            deferred=[],
            size_divergences=[
                {
                    "va": "0x1000",
                    "annotation_size": 64,
                    "binary_size": 128,
                    "name": "f",
                    "module": "SERVER",
                    "status": "STUB",
                }
            ],
            missing_sizes=[],
            duplicate_vas=[],
            library_excluded=0,
            excluded_keys=set(),
        )
        _save_report(
            cfg,
            batch,
            data_report=None,
            text_report=None,
            whole_report=None,
            previous_report=None,
            diff_warning=None,
            diff_mode=False,
            summary=False,
            output_path=None,
            dry_run=False,
            no_promote=True,
            json_output=True,
            compile_context=None,
            fix_sizes=True,
            orphans_pruned=0,
        )
        assert calls == [True]
        assert get_entry(cfg.metadata_dir, 0x1000, "SERVER").get("size") == 64


class TestVerifyEntry16BitFloor:
    def test_low_va_valid_for_x86_16(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A 16-bit DOS target (MZ, x86_16) addresses code from segment 0 —
        VA 0x42e is valid and must pass the floor check (the compile itself
        then runs, rather than being rejected as INVALID_VA)."""
        import rebrew.compiler.compile
        import rebrew.formats.binary_loader
        import rebrew.verify.cli as verify_mod

        cfg = _cfg(tmp_path, arch="x86_16")
        (cfg.reversed_dir / "f.c").write_text("int x;\n", encoding="utf-8")
        monkeypatch.setattr(
            rebrew.formats.binary_loader, "extract_raw_bytes", lambda *a, **k: b"\x90" * 38
        )
        monkeypatch.setattr(
            rebrew.compiler.compile,
            "compile_and_compare",
            lambda *a, **k: rebrew.compiler.compile.CompareResult(
                matched=False,
                status="SIZE_MISMATCH",
                match_percent=0.0,
                delta=0,
                obj_bytes=None,
                reloc_offsets=None,
                message="",
            ),
        )
        result = verify_mod.verify_entry(_ann(0x42E, size=38), cfg)  # type: ignore[arg-type]
        assert result.status == "SIZE_MISMATCH"

    def test_low_va_still_invalid_for_x86_32(self, tmp_path: Path) -> None:
        from rebrew.verify.cli import verify_entry

        cfg = _cfg(tmp_path, arch="x86_32")
        (cfg.reversed_dir / "f.c").write_text("int x;\n", encoding="utf-8")
        result = verify_entry(_ann(0x42E, size=38), cfg)  # type: ignore[arg-type]
        assert result.status == "INVALID_VA"


class TestVerifySymbolField:
    """`rebrew verify --json` records carry an empty `symbol` for every
    function (`rebrew test --json` fills it) — the batch result dict never
    set the key.  The record must include the decorated symbol (the
    annotation's symbol, else `_name`), matching verify_entry's own
    fallback."""

    def test_batch_record_carries_symbol(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.verify.cli as verify_mod
        from rebrew.compiler.compile import CompareResult

        cfg = _cfg(tmp_path)
        entry = _ann(0x1000)
        entry.symbol = "_my_func"  # explicit symbol  # type: ignore[attr-defined]
        ok = CompareResult(
            matched=True,
            status="EXACT",
            match_percent=100.0,
            delta=0,
            obj_bytes=b"\x90" * 8,
            reloc_offsets=[],
        )
        monkeypatch.setattr(verify_mod, "verify_entry", lambda e, c, **kw: ok)

        _passed, _failed, _details, results, _fixes = verify_mod.run_verification(
            [entry], cfg, jobs=1, total=1, cached_count=0, json_output=True
        )
        assert len(results) == 1
        assert results[0]["symbol"] == "_my_func"

    def test_symbol_falls_back_to_underscore_name(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.verify.cli as verify_mod
        from rebrew.compiler.compile import CompareResult

        cfg = _cfg(tmp_path)
        entry = _ann(0x1000)
        entry.symbol = ""  # no decorated symbol  # type: ignore[attr-defined]
        ok = CompareResult(
            matched=False,
            status="STUB",
            match_percent=0.0,
            delta=8,
            obj_bytes=b"\x90" * 8,
            reloc_offsets=[],
        )
        monkeypatch.setattr(verify_mod, "verify_entry", lambda e, c, **kw: ok)

        _passed, _failed, _details, results, _fixes = verify_mod.run_verification(
            [entry], cfg, jobs=1, total=1, cached_count=0, json_output=True
        )
        assert results[0]["symbol"] == "_my_func"

    def test_empty_symbol_keeps_a_decorated_convention(self) -> None:
        """An empty symbol still uses the prototype's decoration.

        The fallback was always ``_name``. ``__vectorcall hook(int)`` is
        ``hook@@4``, and ``__fastcall keeps(int)`` is ``@keeps@4``. A cdecl
        name that already starts with ``_`` is not given a second one.
        """
        import rebrew.verify.cli as verify_mod

        hook = SourceBinding(
            va=0x1000,
            name="hook",
            symbol="",
            prototype="void __vectorcall hook(int a)",
            module="SERVER",
            kind="FUNCTION",
        )
        assert verify_mod._entry_symbol(hook) == "hook@@4"
        keeps = SourceBinding(
            va=0x2000,
            name="keeps",
            symbol="",
            prototype="void __fastcall keeps(int a)",
            module="SERVER",
            kind="FUNCTION",
        )
        assert verify_mod._entry_symbol(keeps) == "@keeps@4"
        underlined = SourceBinding(
            va=0x3000,
            name="_foo",
            symbol="",
            prototype="int _foo(void)",
            module="SERVER",
            kind="FUNCTION",
        )
        assert verify_mod._entry_symbol(underlined) == "_foo"
        stdcall = SourceBinding(
            va=0x4000,
            name="bar",
            symbol="",
            prototype="int __stdcall bar(int a)",
            module="SERVER",
            kind="FUNCTION",
        )
        assert verify_mod._entry_symbol(stdcall) == "_bar@4"


class TestProjectSource:
    @pytest.mark.parametrize(
        ("root", "source"),
        [
            ("/a/b", "/a/b/c/d.c"),
            ("/a/b", "/a/bc/d.c"),
            ("/", "/x/y.c"),
            ("/a/b", "/a/b"),
            ("/a/b", "/z/d.c"),
        ],
    )
    def test_matches_pathlib(self, root: str, source: str) -> None:
        from rebrew.verify.cli import _project_source

        src = Path(source)
        expected = (
            src.relative_to(Path(root)).as_posix() if src.is_relative_to(Path(root)) else None
        )
        assert _project_source(SimpleNamespace(root=Path(root)), src) == expected


class TestInventoryCount:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [('[{"va": 1}, {"va": 2}]', 2), ('[{"size": NaN}]', 1), ("{}", 0), ("not JSON", 0)],
    )
    def test_counts_raw_rows(self, tmp_path: Path, text: str, expected: int) -> None:
        from rebrew.verify.cli import _inventory_count

        (tmp_path / "function_structure.json").write_text(text, encoding="utf-8")
        assert _inventory_count(SimpleNamespace(), tmp_path) == expected


class TestReportInventory:
    @pytest.mark.parametrize("inventory_count", [9, 0])
    def test_report_summary_inventory_count(self, inventory_count: int) -> None:
        """Report annotation and inventory counts so a coarse inventory is clear."""
        from rebrew.verify.cli import build_report

        cfg = SimpleNamespace(target_name="SERVER", target_binary=Path("/x"))
        kw = {"inventory_count": inventory_count} if inventory_count else {}
        report = build_report(
            cfg,
            [],
            1,
            0,
            1,
            [],
            [],
            [],
            dry_run=False,
            compile_context=None,
            provenance="verify",
            **kw,
        )
        assert report["summary"]["total"] == 1
        assert report["summary"]["inventory_count"] == inventory_count

    def test_report_timestamp_comes_from_the_injected_instant(self) -> None:
        """The report is the artifact a replay is diffed against, so its one
        wall-clock field has to be suppliable: two captures of the same run
        under a fixed instant are byte-identical."""
        from datetime import UTC, datetime

        from rebrew.verify.cli import build_report

        cfg = SimpleNamespace(target_name="SERVER", target_binary=Path("/x"))
        stamp = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
        reports = [
            build_report(
                cfg,
                [],
                1,
                0,
                1,
                [],
                [],
                [],
                dry_run=False,
                compile_context=None,
                provenance="verify",
                now=stamp,
            )
            for _ in range(2)
        ]
        assert reports[0] == reports[1]
        assert reports[0]["timestamp"] == stamp.isoformat()


class TestLibraryAttributedPasses:
    """verify's passes include library-attributed functions that `rebrew
    status` leaves out of progress; both outputs must say how many."""

    @pytest.mark.parametrize(
        ("total", "passed", "library_total", "library_passed", "headline", "breakdown"),
        [
            (
                262,
                262,
                2,
                2,
                "262 of 262 functions matched",
                "Functions: 260 of 260 matched\n  Compiled libraries: 2 of 2 matched",
            ),
            (
                281,
                277,
                18,
                18,
                "277 of 281 functions matched, 4 unmatched",
                "Functions: 259 of 263 matched\n  Compiled libraries: 18 of 18 matched",
            ),
            (
                262,
                261,
                2,
                1,
                "261 of 262 functions matched, 1 unmatched",
                "Functions: 260 of 260 matched\n  Compiled libraries: 1 of 2 matched",
            ),
            (
                262,
                259,
                2,
                1,
                "259 of 262 functions matched, 3 unmatched",
                "Functions: 258 of 260 matched\n  Compiled libraries: 1 of 2 matched",
            ),
            (
                2,
                2,
                2,
                2,
                "2 of 2 functions matched",
                "Functions: 0 of 0 matched\n  Compiled libraries: 2 of 2 matched",
            ),
            (260, 260, 0, 0, "260 of 260 functions matched", None),
        ],
    )
    def test_summary_total_matches_progress_and_report(
        self,
        monkeypatch: pytest.MonkeyPatch,
        total: int,
        passed: int,
        library_total: int,
        library_passed: int,
        headline: str,
        breakdown: str | None,
    ) -> None:
        from io import StringIO

        from rich.console import Console

        import rebrew.verify.cli as verify_mod
        from rebrew.verify.cli import _print_results

        buf = StringIO()
        monkeypatch.setattr(
            verify_mod,
            "console",
            Console(file=buf, force_terminal=True, width=120, no_color=True, highlight=False),
        )
        _print_results(
            [],
            [],
            None,
            None,
            False,
            False,
            total,
            passed,
            total - passed,
            library_passed=library_passed,
            library_total=library_total,
        )
        out = buf.getvalue()
        assert f"\n{headline}\n" in out
        if breakdown is None:
            assert "Game:" not in out
            assert "Compiled libraries:" not in out
        else:
            assert breakdown in out

    def test_report_counts_library_passes(self) -> None:
        from rebrew.verify.cli import build_report

        cfg = SimpleNamespace(target_name="SERVER", target_binary=Path("/x"))
        report = build_report(
            cfg,
            [],
            279,
            4,
            283,
            [],
            [],
            [],
            dry_run=False,
            compile_context=None,
            provenance="verify",
            library_passed=22,
            library_total=22,
        )
        assert report["summary"]["library_passed"] == 22
        assert report["summary"]["library_total"] == 22


class TestInventoryMergeOpeners:
    """Every prologue shape discover knows about also ends a merge scan."""

    @staticmethod
    def _after_ret(opener: bytes) -> bytes:
        return b"\xc3" + b"\x90" * 3 + opener + b"\x00" * 16

    def test_seh_fs0_opener(self) -> None:
        from rebrew.verify.cli import _looks_like_inventory_merge

        probe = self._after_ret(b"\x64\xa1\x00\x00\x00\x00")
        assert _looks_like_inventory_merge(probe, 0, 1, len(probe))

    def test_register_save_opener(self) -> None:
        from rebrew.verify.cli import _looks_like_inventory_merge

        probe = self._after_ret(b"\x57\x8b\x7c\x24\x08")  # push edi; mov edi,[esp+8]
        assert _looks_like_inventory_merge(probe, 0, 1, len(probe))


class TestVerifyCacheEntryTypes:
    """A hand-edited cache entry of the wrong type is a corrupt cache.

    ``VerifyCache.from_dict`` callers (verify, status, todo, prove) catch
    ``TypeError`` and ignore the cache; an unchecked ``module = 5`` reached
    ``unicodedata.normalize`` in verify and a ``status = 5`` reached
    ``str.strip`` in status, both as tracebacks.
    """

    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("status", 5),
            ("module", 5),
            ("size", "x"),
            ("size", True),
            ("passed", 1),
            ("match_percent", "50"),
            ("relocation_bindings", "x"),
        ],
    )
    def test_wrong_field_type_raises(self, field: str, value: object) -> None:
        from rebrew.verify.cache import VerifyCache

        raw = {"version": 2, "entries": {"0x1000": {"status": "EXACT", field: value}}}
        with pytest.raises(TypeError, match=f"verify cache field '{field}'"):
            VerifyCache.from_dict(raw)

    def test_annotated_types_load(self) -> None:
        """Every annotated type loads, an integer for a float field included."""
        from rebrew.verify.cache import VerifyCache

        entry = {
            "status": "EXACT",
            "va": 0x1000,
            "size": 16,
            "delta": None,
            "match_percent": 100,
            "passed": True,
            "relocation_bindings": [{"offset": 1}],
            "context_hash": None,
        }
        data = VerifyCache.from_dict({"version": 2, "entries": {"0x1000": entry}})
        assert data.entries["0x1000"].match_percent == 100
        assert data.entries["0x1000"].passed is True

    @pytest.mark.parametrize("version", [True, 2.9, "x", None])
    def test_corrupt_version_does_not_look_like_schema_2(self, version: object) -> None:
        """``int(True)``/``int(2.9)`` must not invent CACHE_VERSION from a corrupt header."""
        from rebrew.verify.cache import CACHE_VERSION, VerifyCache

        data = VerifyCache.from_dict({"version": version, "entries": {}})
        assert data.version != CACHE_VERSION
