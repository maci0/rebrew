"""Tests for --json output across CLI tools.

Validates JSON structure and content for diff_functions(as_dict=True),
result dictionaries from ``rebrew test`` and JSON from ``rebrew binary asm``
and ``rebrew library scan-signatures``.
"""

import hashlib
import json
from types import SimpleNamespace
from typing import Any
lazy from pathlib import Path

import pytest
from cli_json import cli_payload
from source_util import write_source
from status_util import accept_status_batch

from rebrew.cli import EXIT_ERROR, EXIT_MISMATCH
from rebrew.compare.coff_reloc import CoffRelocRecord, object_relocation_digest
from rebrew.compiler.compile import CompareResult
from rebrew.matcher.scoring import diff_functions
from rebrew.verify.test import build_result_dict_from_compare
from rebrew.verify.test import emit_test_batch as _run_all_batch

# ---------------------------------------------------------------------------
# diff_functions helper, as_dict form
# ---------------------------------------------------------------------------


class TestDiffFunctionsAsDict:
    """Test diff_functions returns structured dict when as_dict=True."""

    def test_identical_bytes(self) -> None:
        """Identical bytes should produce all '==' matches, zero structural diffs."""
        code = b"\x55\x8b\xec\x83\xec\x10\x5d\xc3"
        result = diff_functions(code, code, as_dict=True)
        assert result is not None
        assert result["target_size"] == len(code)
        assert result["candidate_size"] == len(code)
        assert result["summary"]["structural"] == 0
        assert result["summary"]["reloc"] == 0
        assert result["summary"]["exact"] == result["summary"]["total"]
        assert result["summary"] == {
            "exact": 5,
            "reloc": 0,
            "reg": 0,
            "structural": 0,
            "invalid": 0,
            "total": 5,
        }
        assert all(insn["match"] == "==" for insn in result["instructions"])
        assert isinstance(result["instructions"], list)
        assert len(result["instructions"]) == result["summary"]["total"]

    def test_different_bytes(self) -> None:
        """Different bytes should produce structural diffs."""
        target = b"\x55\x8b\xec\x83\xec\x10\x5d\xc3"
        candidate = b"\x55\x8b\xec\x83\xec\x20\x5d\xc3"
        result = diff_functions(target, candidate, as_dict=True)
        assert result is not None
        assert result["summary"] == {
            "exact": 4,
            "reloc": 0,
            "reg": 0,
            "structural": 1,
            "invalid": 0,
            "total": 5,
        }
        assert "**" in {insn["match"] for insn in result["instructions"]}

    def test_instruction_structure(self) -> None:
        """Each instruction entry should have expected keys."""
        code = b"\x55\x8b\xec\x5d\xc3"
        result = diff_functions(code, code, as_dict=True)
        assert result is not None
        assert result["instructions"]
        for insn in result["instructions"]:
            assert "index" in insn
            assert "match" in insn
            # Identical inputs: both sides are present on every row.
            for side in ("target", "candidate"):
                assert insn[side] is not None
                assert "bytes" in insn[side]
                assert "disasm" in insn[side]

    def test_returns_none_when_not_as_dict(self) -> None:
        """Without as_dict, diff_functions prints and returns None."""
        code = b"\x55\x8b\xec\x5d\xc3"
        result = diff_functions(code, code, as_dict=False)
        assert result is None

    def test_json_serializable(self) -> None:
        """Result dict should be JSON-serializable."""
        code = b"\x55\x8b\xec\x83\xec\x10\x5d\xc3"
        result = diff_functions(code, code, as_dict=True)
        serialized = json.dumps(result)
        parsed = json.loads(serialized)
        assert parsed["target_size"] == len(code)

    def test_empty_bytes(self) -> None:
        """Empty bytes should return valid structure."""
        result = diff_functions(b"", b"", as_dict=True)
        assert result is not None
        assert result["target_size"] == 0
        assert result["candidate_size"] == 0
        assert result["summary"]["total"] == 0
        assert result["instructions"] == []

    def test_size_mismatch(self) -> None:
        """Different-sized inputs should still produce valid output."""
        target = b"\x55\x8b\xec\x5d\xc3"
        candidate = b"\x55\x8b\xec\x83\xec\x10\x5d\xc3"
        result = diff_functions(target, candidate, as_dict=True)
        assert result is not None
        # Exact sizes, not ``!=``: swapped target/candidate fields also
        # satisfy ``!=`` while reporting the diff backwards.
        assert result["target_size"] == len(target)
        assert result["candidate_size"] == len(candidate)
        assert result["candidate_size"] - result["target_size"] == 3
        assert len(result["instructions"]) == result["summary"]["total"]

    def test_with_reloc_offsets(self) -> None:
        """Reloc offsets should affect match classification.

        Use an imm32 that auto-normalize does *not* treat as a reloc so the
        ``reloc_offsets`` argument is what flips ``**`` → ``~~``.  (call rel32
        is already classified ``~~`` without explicit offsets.)
        """
        # mov eax, imm32 — differing address-like immediates
        target = b"\x55\x8b\xec\xb8\x00\x00\x00\x10\x5d\xc3"
        candidate = b"\x55\x8b\xec\xb8\x00\x10\x00\x10\x5d\xc3"
        without = diff_functions(target, candidate, as_dict=True)
        assert without is not None
        assert without["summary"] == {
            "exact": 4,
            "reloc": 0,
            "reg": 0,
            "structural": 1,
            "invalid": 0,
            "total": 5,
        }
        assert [insn["match"] for insn in without["instructions"]] == [
            "==",
            "==",
            "**",
            "==",
            "==",
        ]

        with_reloc = diff_functions(target, candidate, reloc_offsets=[4], as_dict=True)
        assert with_reloc is not None
        assert with_reloc["summary"]["structural"] == 0
        assert with_reloc["summary"]["reloc"] == 1
        matches = [insn["match"] for insn in with_reloc["instructions"]]
        assert "~~" in matches
        assert "**" not in matches

    def test_summary_counts_add_up(self) -> None:
        """exact + reloc + structural should equal total."""
        target = b"\x55\x8b\xec\x83\xec\x10\x5d\xc3"
        candidate = b"\x55\x8b\xec\x83\xec\x20\x5d\xc3"
        result = diff_functions(target, candidate, as_dict=True)
        assert result is not None
        s = result["summary"]
        assert s == {"exact": 4, "reloc": 0, "reg": 0, "structural": 1, "invalid": 0, "total": 5}
        assert s["exact"] + s["reloc"] + s["structural"] == s["total"]

    def test_instruction_count_matches_total(self) -> None:
        """Number of instruction entries should equal summary total."""
        code = b"\x55\x8b\xec\x83\xec\x10\x5d\xc3"
        result = diff_functions(code, code, as_dict=True)
        assert result is not None
        assert len(result["instructions"]) == result["summary"]["total"]

    def test_match_values(self) -> None:
        """Match field should be '==', '~~', '**', or None."""
        target = b"\x55\x8b\xec\x83\xec\x10\x5d\xc3"
        candidate = b"\x55\x8b\xec\x83\xec\x20\x5d\xc3"
        result = diff_functions(target, candidate, as_dict=True)
        assert result is not None
        valid_matches = {"==", "~~", "**", None}
        for insn in result["instructions"]:
            assert insn["match"] in valid_matches


# ---------------------------------------------------------------------------
# build_result_dict (rebrew test)
# ---------------------------------------------------------------------------


class TestBuildResultDict:
    """Test the rebrew test JSON result dict builder (via the canonical
    CompareResult-based entry point)."""

    def _cmp(
        self,
        *,
        matched: bool,
        status: str,
        match_percent: float,
        obj_bytes: bytes,
        reloc_offsets: list[int] | None = None,
        inv_reloc_offsets: list[int] | None = None,
    ) -> CompareResult:
        return CompareResult(
            matched=matched,
            status=status,
            match_percent=match_percent,
            delta=0,
            obj_bytes=obj_bytes,
            reloc_offsets=reloc_offsets,
            inv_reloc_offsets=inv_reloc_offsets,
            message="",
        )

    def test_exact_match(self) -> None:
        data = b"\x55\x8b\xec\x5d\xc3"
        result = build_result_dict_from_compare(
            "src/test.c",
            "_func",
            "0x10001000",
            5,
            self._cmp(matched=True, status="EXACT", match_percent=100.0, obj_bytes=data),
            data,
        )
        assert result["status"] == "EXACT"
        assert result["match_count"] == 5
        assert result["mismatches"] == []
        assert result["obj_size"] == 5

    def test_object_evidence_keeps_the_tail_and_typed_relocations(self) -> None:
        start = b"\x90\x90"
        full = start + b"\xc3"
        cmp = self._cmp(matched=False, status="SIZE_MISMATCH", match_percent=100.0, obj_bytes=start)
        cmp.full_obj_size = len(full)
        cmp.full_obj_bytes = full
        first = CoffRelocRecord(1, 6, "_a")
        second = CoffRelocRecord(7, 20, "_b")
        cmp.object_relocation_sha256 = object_relocation_digest([first, second])
        report = build_result_dict_from_compare(
            "unit.c", "_f", "0x1000", 2, cmp, start, include_object_evidence=True
        )
        assert report["object_evidence"]["sha256"] == hashlib.sha256(full).hexdigest()
        assert report["object_evidence"]["relocation_sha256"] == object_relocation_digest(
            [second, first]
        )
        assert cmp.object_relocation_sha256 != object_relocation_digest(
            [CoffRelocRecord(1, 6, "_a", addend=4), second]
        )

    def test_reloc_match(self) -> None:
        data = b"\x00" * 10
        result = build_result_dict_from_compare(
            "src/test.c",
            "_func",
            "0x10001000",
            10,
            self._cmp(
                matched=True, status="RELOC", match_percent=100.0, obj_bytes=data, reloc_offsets=[2]
            ),
            data,
        )
        assert result["status"] == "RELOC"
        assert result["reloc_count"] == 1

    def test_stub_status(self) -> None:
        target = b"\x55\x8b\xec\x5d\xc3"
        candidate = b"\x55\x8b\xec\xaa\xaa"
        result = build_result_dict_from_compare(
            "src/test.c",
            "_func",
            "0x10001000",
            5,
            self._cmp(matched=False, status="STUB", match_percent=40.0, obj_bytes=candidate),
            target,
        )
        assert result["status"] == "STUB"
        assert len(result["mismatches"]) == 2
        assert result["mismatches"][0]["offset"] == 3

    def test_mismatch_excludes_relocs(self) -> None:
        """Mismatches list should not include bytes covered by relocations."""
        target = b"\xe8\x10\x00\x00\x00"
        candidate = b"\xe8\x20\x00\x00\x00"
        result = build_result_dict_from_compare(
            "src/test.c",
            "_func",
            "0x10001000",
            5,
            self._cmp(
                matched=False,
                status="STUB",
                match_percent=80.0,
                obj_bytes=candidate,
                reloc_offsets=[1],
            ),
            target,
        )
        # Bytes 1-4 are reloc, so no mismatches should be reported there
        mismatch_offsets = {m["offset"] for m in result["mismatches"]}
        assert 1 not in mismatch_offsets
        assert 2 not in mismatch_offsets
        assert 3 not in mismatch_offsets
        assert 4 not in mismatch_offsets

    def test_include_mismatches_false_keeps_every_other_field(self) -> None:
        """Skipping the mismatch list must not change any other field.

        The non-JSON path of ``rebrew test`` reads status and the skip
        reason only, so it opts out of the per-byte list; everything the
        terminal and --json paths share has to be identical either way.
        """
        target = b"\x55\x8b\xec\x5d\xc3"
        candidate = b"\x55\x8b\xec\xaa\xaa"
        args = (
            "src/test.c",
            "_func",
            "0x10001000",
            5,
            self._cmp(matched=False, status="STUB", match_percent=40.0, obj_bytes=candidate),
            target,
        )
        with_mismatches = build_result_dict_from_compare(*args)
        without = build_result_dict_from_compare(*args, include_mismatches=False)
        assert without["mismatches"] == []
        assert len(with_mismatches["mismatches"]) == 2
        assert {k: v for k, v in without.items() if k != "mismatches"} == {
            k: v for k, v in with_mismatches.items() if k != "mismatches"
        }

    def test_json_serializable(self) -> None:
        data = b"\x55\x8b\xec"
        result = build_result_dict_from_compare(
            "src/test.c",
            "_func",
            "0x10001000",
            3,
            self._cmp(matched=True, status="EXACT", match_percent=66.7, obj_bytes=data),
            data,
        )
        serialized = json.dumps(result)
        parsed = json.loads(serialized)
        assert parsed["source"] == "src/test.c"

    def test_all_required_keys(self) -> None:
        """Result dict should have all documented keys."""
        data = b"\x55\x8b\xec"
        result = build_result_dict_from_compare(
            "src/test.c",
            "_func",
            "0x10001000",
            3,
            self._cmp(matched=True, status="EXACT", match_percent=66.7, obj_bytes=data),
            data,
        )
        required_keys = {
            "source",
            "symbol",
            "va",
            "size",
            "status",
            "match_count",
            "total",
            "reloc_count",
            "obj_size",
            "mismatches",
            "context_hash",
            "compile",
        }
        assert required_keys == set(result.keys())
        # No --context on this path: the digest is honestly null, not a
        # fabricated stand-in for "compiled without one".
        assert result["context_hash"] is None


class TestRebrewTestBatchJson:
    """`test --all --json` emits the shared report shape (see build_report)."""

    def test_empty_batch_outputs_json(self, monkeypatch: Any, capsys: Any, tmp_path: Path) -> None:
        cfg = SimpleNamespace(default_jobs=1, root=tmp_path, reversed_dir=tmp_path / "src")

        monkeypatch.setattr(
            "rebrew.verify.cli.prepare_entries",
            lambda *args, **kwargs: ([], 0, 0, [], [], 0, [], [], [], {}, 0),
        )

        _run_all_batch(
            cfg,
            batch_dir=None,
            origin_filter=None,
            dry_run=False,
            no_promote=False,
            json_output=True,
            jobs=cfg.default_jobs,
        )

        payload = json.loads(capsys.readouterr().out)
        assert payload["provenance"] == "test"
        assert payload["summary"] == {
            "total": 0,
            "passed": 0,
            "failed": 0,
            "exact": 0,
            "reloc": 0,
            "stub": 0,
            "matching": 0,
            "size_mismatch": 0,
            "compile_error": 0,
            "not_run": 0,
            "missing_file": 0,
            "byte_matched": 0,
            "library_passed": 0,
            "library_total": 0,
            "library_providers": {"compiled": 0, "prebuilt": 0, "unresolved": 0},
            "library_excluded": 0,
            "orphans_pruned": 0,
            "inventory_count": 0,
        }
        assert payload["results"] == []

    def test_failed_batch_raises_mismatch_exit(
        self, monkeypatch: Any, capsys: Any, tmp_path: Path
    ) -> None:
        """Regression: rebrew test --all exited 0
        even when every function failed — a false green for CI gates.  It must
        exit EXIT_MISMATCH on failures, EXIT_ERROR on compile errors."""
        import typer

        from rebrew.metadata.bindings import SourceBinding

        cfg = SimpleNamespace(default_jobs=1, root=tmp_path, reversed_dir=tmp_path / "src")

        def _fake_entries(*a: Any, **k: Any) -> Any:
            return (
                [SourceBinding(va=0x1000, name="a", status="STUB", size=10, filepath="a.c")],
                0,
                1,
                [(object(), "1B diff")],
                [{"va": "0x00001000", "status": "NEAR_MATCHING", "passed": False}],
                0,
                [],
                [],
                [],
                {},
                0,
            )

        monkeypatch.setattr("rebrew.verify.cli.prepare_entries", _fake_entries)
        monkeypatch.setattr(
            "rebrew.verify.cli.run_verification", lambda *a, **k: (0, 1, [], [], [])
        )
        monkeypatch.setattr("rebrew.verify.cli.apply_status_updates", lambda *a, **k: None)

        with pytest.raises(typer.Exit) as exc:
            _run_all_batch(
                cfg,
                batch_dir=None,
                origin_filter=None,
                dry_run=False,
                no_promote=True,
                json_output=True,
                jobs=cfg.default_jobs,
            )
        assert exc.value.exit_code == EXIT_MISMATCH

    def test_compile_error_batch_raises_error_exit(self, monkeypatch: Any, tmp_path: Path) -> None:
        import typer

        from rebrew.metadata.bindings import SourceBinding

        cfg = SimpleNamespace(default_jobs=1, root=tmp_path, reversed_dir=tmp_path / "src")

        def _fake_entries(*a: Any, **k: Any) -> Any:
            return (
                [SourceBinding(va=0x1000, name="a", status="STUB", size=10, filepath="a.c")],
                0,
                1,
                [(object(), "syntax error")],
                [{"va": "0x00001000", "status": "COMPILE_ERROR", "passed": False}],
                0,
                [],
                [],
                [],
                {},
                0,
            )

        monkeypatch.setattr("rebrew.verify.cli.prepare_entries", _fake_entries)
        monkeypatch.setattr(
            "rebrew.verify.cli.run_verification",
            lambda *a, **k: (
                0,
                1,
                [],
                [{"va": "0x00001000", "status": "COMPILE_ERROR", "passed": False}],
                [],
            ),
        )
        monkeypatch.setattr("rebrew.verify.cli.apply_status_updates", lambda *a, **k: None)

        with pytest.raises(typer.Exit) as exc:
            _run_all_batch(
                cfg,
                batch_dir=None,
                origin_filter=None,
                dry_run=False,
                no_promote=True,
                json_output=True,
                jobs=cfg.default_jobs,
            )
        assert exc.value.exit_code == EXIT_ERROR


# ---------------------------------------------------------------------------
# JSON schemas for rebrew binary asm and rebrew library scan-signatures
# ---------------------------------------------------------------------------


class TestAsmJsonSchema:
    """``rebrew binary asm show --json`` payload, built by the real dump path.

    The keys are the ones ``rebrew.binary.asm._run_hex_mode`` prints; a field rename
    or a dropped annotation must fail here.
    """

    _CODE = b"\x55\x8b\xec\x5d\xc3"

    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        from capstone import CS_ARCH_X86, CS_MODE_32

        src = tmp_path / "src" / "SERVER"
        src.mkdir(parents=True, exist_ok=True)
        return SimpleNamespace(
            root=tmp_path,
            target_name="SERVER",
            target_binary=tmp_path / "fake.dll",
            reversed_dir=src,
            metadata_dir=tmp_path,
            module="SERVER",
            source_ext=".c",
            compiler_profile="msvc",
            capstone_arch=CS_ARCH_X86,
            capstone_mode=CS_MODE_32,
        )

    def test_asm_schema(self, tmp_path: Path, monkeypatch: Any, capsys: Any) -> None:
        from rebrew.binary.asm import _run_hex_mode

        cfg = self._cfg(tmp_path)
        (tmp_path / "fake.dll").write_bytes(b"MZ")
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes", lambda *a, **k: self._CODE
        )
        _run_hex_mode(0x10003DA0, len(self._CODE), cfg, False, True)
        payload = json.loads(capsys.readouterr().out)
        assert payload["va"] == "0x10003da0"
        assert payload["size"] == len(self._CODE)
        assert payload["truncated"] is False
        assert payload["instruction_count"] == len(payload["instructions"])
        assert payload["instruction_count"] == 4  # push/mov/pop/ret
        first = payload["instructions"][0]
        assert set(first) == {"address", "bytes", "mnemonic", "operands"}
        assert first["address"] == "0x10003da0"
        assert first["mnemonic"] == "push"
        assert first["bytes"] == "55"

    def test_asm_truncation_fields(self, tmp_path: Path, monkeypatch: Any, capsys: Any) -> None:
        """A short image reports the request and the truncation, not a short dump."""
        from rebrew.binary.asm import _run_hex_mode

        cfg = self._cfg(tmp_path)
        (tmp_path / "fake.dll").write_bytes(b"MZ")
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes", lambda *a, **k: self._CODE
        )
        _run_hex_mode(0x10003DA0, 100, cfg, False, True)
        payload = json.loads(capsys.readouterr().out)
        assert payload["truncated"] is True
        assert payload["requested_size"] == 100
        assert payload["size"] == len(self._CODE)


class TestFlirtJsonSchema:
    """``rebrew library scan-signatures --json`` payloads, produced by the real command."""

    _PROJECT_TOML = """\
[project]
name = "flirt-probe"
default_target = "SERVER"
jobs = 1

[targets."SERVER"]
binary = "original/mini_pe.exe"
format = "pe"
arch = "x86_32"
reversed_dir = "src/SERVER"
bin_dir = "bin/SERVER"
source_ext = ".c"
module = "SERVER"
"""

    def _project(self, tmp_path: Path) -> Path:
        from bin_util import make_pe

        root = tmp_path / "project"
        (root / "original").mkdir(parents=True)
        (root / "src" / "SERVER").mkdir(parents=True)
        (root / "rebrew-project.toml").write_text(self._PROJECT_TOML, encoding="utf-8")
        (root / "original" / "mini_pe.exe").write_bytes(make_pe(b"\xc3"))
        return root

    def test_missing_signatures_error_json(self, tmp_path: Path, monkeypatch: Any) -> None:
        """No signatures loaded is a JSON error object, not a bare traceback."""
        from typer.testing import CliRunner

        import rebrew.library.flirt as flirt_mod
        from rebrew.library.flirt import app

        root = self._project(tmp_path)
        monkeypatch.chdir(root)
        monkeypatch.setattr(flirt_mod, "_flirt_sigs_repo", lambda: root / "no-sigs")
        monkeypatch.setattr(flirt_mod, "flirt", object())
        monkeypatch.delenv("REBREW_FLIRT_SIGS_DIR", raising=False)
        # A wide terminal keeps rich from wrapping the JSON across lines.
        result = CliRunner().invoke(app, ["--json"], env={"COLUMNS": "400"})
        assert result.exit_code != 0
        payload = cli_payload(result)
        assert "error" in payload
        assert "signature" in payload["error"].lower()


class TestRebrewTestBatchDir:
    """test --all --dir filters relative to reversed_dir (documented contract)."""

    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        return SimpleNamespace(
            default_jobs=1,
            root=tmp_path,
            reversed_dir=tmp_path / "src" / "server.dll",
            metadata_dir=tmp_path / "src",
            module="SERVER",
            source_ext=".c",
        )

    def test_batch_dir_filters_reversed_dir_relative(
        self, monkeypatch: Any, tmp_path: Path, capsys: Any
    ) -> None:
        from rebrew.metadata.bindings import SourceBinding
        from rebrew.verify.test import emit_test_batch as _run_all_batch

        cfg = self._cfg(tmp_path)
        (cfg.reversed_dir / "Units" / "mem").mkdir(parents=True)
        (cfg.reversed_dir / "Game").mkdir(parents=True)

        def _fake_entries(*a: Any, **k: Any) -> Any:
            return (
                [
                    SourceBinding(
                        va=0x1000, name="a", status="STUB", size=10, filepath="Units/mem/a.c"
                    ),
                    SourceBinding(va=0x2000, name="b", status="STUB", size=10, filepath="Game/b.c"),
                ],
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
            )

        monkeypatch.setattr("rebrew.verify.cli.prepare_entries", _fake_entries)
        monkeypatch.setattr(
            "rebrew.verify.cli.run_verification",
            lambda *a, **k: (0, 0, [], [], []),
        )
        monkeypatch.setattr("rebrew.verify.cli.apply_status_updates", lambda *a, **k: None)

        # Dry-run JSON lists the filtered candidates: only the reversed_dir-
        # relative "Units" entry survives.
        _run_all_batch(
            cfg,
            batch_dir="Units",
            origin_filter=None,
            dry_run=True,
            no_promote=True,
            json_output=True,
            jobs=cfg.default_jobs,
        )
        payload = json.loads(capsys.readouterr().out)
        assert payload["files"] == ["Units/mem/a.c"]

    def test_batch_dir_excludes_sibling_prefix(
        self, monkeypatch: Any, tmp_path: Path, capsys: Any
    ) -> None:
        """`Units` must not match the sibling `Units_extra` (a raw string
        prefix did)."""
        from rebrew.metadata.bindings import SourceBinding
        from rebrew.verify.test import emit_test_batch as _run_all_batch

        cfg = self._cfg(tmp_path)
        (cfg.reversed_dir / "Units" / "mem").mkdir(parents=True)
        (cfg.reversed_dir / "Units_extra").mkdir(parents=True)

        def _fake_entries(*a: Any, **k: Any) -> Any:
            return (
                [
                    SourceBinding(
                        va=0x1000, name="a", status="STUB", size=10, filepath="Units/mem/a.c"
                    ),
                    SourceBinding(
                        va=0x2000, name="b", status="STUB", size=10, filepath="Units_extra/b.c"
                    ),
                ],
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
            )

        monkeypatch.setattr("rebrew.verify.cli.prepare_entries", _fake_entries)
        monkeypatch.setattr(
            "rebrew.verify.cli.run_verification", lambda *a, **k: (0, 0, [], [], [])
        )
        monkeypatch.setattr("rebrew.verify.cli.apply_status_updates", lambda *a, **k: None)

        _run_all_batch(
            cfg,
            batch_dir="Units",
            origin_filter=None,
            dry_run=True,
            no_promote=True,
            json_output=True,
            jobs=cfg.default_jobs,
        )
        payload = json.loads(capsys.readouterr().out)
        assert payload["files"] == ["Units/mem/a.c"]

    def test_batch_dir_with_dotdot_resolves(
        self, monkeypatch: Any, tmp_path: Path, capsys: Any
    ) -> None:
        """A `..`-bearing root still matches after resolution."""
        from rebrew.metadata.bindings import SourceBinding
        from rebrew.verify.test import emit_test_batch as _run_all_batch

        cfg = self._cfg(tmp_path)
        (cfg.reversed_dir / "Units" / "mem").mkdir(parents=True)

        def _fake_entries(*a: Any, **k: Any) -> Any:
            return (
                [
                    SourceBinding(
                        va=0x1000, name="a", status="STUB", size=10, filepath="Units/mem/a.c"
                    ),
                ],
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
            )

        monkeypatch.setattr("rebrew.verify.cli.prepare_entries", _fake_entries)
        monkeypatch.setattr(
            "rebrew.verify.cli.run_verification", lambda *a, **k: (0, 0, [], [], [])
        )
        monkeypatch.setattr("rebrew.verify.cli.apply_status_updates", lambda *a, **k: None)

        _run_all_batch(
            cfg,
            batch_dir="Units/mem/../mem",
            origin_filter=None,
            dry_run=True,
            no_promote=True,
            json_output=True,
            jobs=cfg.default_jobs,
        )
        payload = json.loads(capsys.readouterr().out)
        assert payload["files"] == ["Units/mem/a.c"]


class TestRebrewTestBatchDryRunJson:
    def test_dry_run_empty_batch_uses_total(
        self, monkeypatch: Any, capsys: Any, tmp_path: Path
    ) -> None:
        import json

        from rebrew.verify.test import emit_test_batch as _run_all_batch

        cfg = SimpleNamespace(default_jobs=1, root=tmp_path, reversed_dir=tmp_path / "src")
        monkeypatch.setattr(
            "rebrew.verify.cli.prepare_entries",
            lambda *args, **kwargs: ([], 0, 0, [], [], 0, [], [], [], {}, 0),
        )
        _run_all_batch(
            cfg,
            batch_dir=None,
            origin_filter=None,
            dry_run=True,
            no_promote=False,
            json_output=True,
            jobs=cfg.default_jobs,
        )
        data = json.loads(capsys.readouterr().out)
        assert data == {"total": 0, "files": [], "functions": []}

    def test_dry_run_functions_sorted_by_filepath(
        self, monkeypatch: Any, capsys: Any, tmp_path: Path
    ) -> None:
        import json
        from types import SimpleNamespace

        from rebrew.verify.test import emit_test_batch as _run_all_batch

        entries = [
            SimpleNamespace(va=0x2000, name="z_fn", filepath="z.c", status="STUB"),
            SimpleNamespace(va=0x1000, name="a_fn", filepath="a.c", status="EXACT"),
        ]
        cfg = SimpleNamespace(default_jobs=1, root=tmp_path, reversed_dir=tmp_path / "src")
        monkeypatch.setattr(
            "rebrew.verify.cli.prepare_entries",
            lambda *args, **kwargs: (entries, 0, 0, [], [], 0, [], [], [], {}),
        )
        _run_all_batch(
            cfg,
            batch_dir=None,
            origin_filter=None,
            dry_run=True,
            no_promote=False,
            json_output=True,
            jobs=cfg.default_jobs,
        )
        data = json.loads(capsys.readouterr().out)
        assert [f["filepath"] for f in data["functions"]] == ["a.c", "z.c"]
        assert [f["va"] for f in data["functions"]] == ["0x00001000", "0x00002000"]

    def test_dry_run_includes_function_details(
        self, monkeypatch: Any, capsys: Any, tmp_path: Path
    ) -> None:
        import json
        from types import SimpleNamespace

        from rebrew.verify.test import emit_test_batch as _run_all_batch

        entry = SimpleNamespace(
            va=0x10001130,
            name="SendBroadcastPacket",
            filepath="Units/net/broadcast.c",
            status="RELOC",
        )
        cfg = SimpleNamespace(default_jobs=1, root=tmp_path, reversed_dir=tmp_path / "src")
        monkeypatch.setattr(
            "rebrew.verify.cli.prepare_entries",
            lambda *args, **kwargs: ([entry], 0, 0, [], [], 0, [], [], [], {}),
        )
        _run_all_batch(
            cfg,
            batch_dir=None,
            origin_filter=None,
            dry_run=True,
            no_promote=False,
            json_output=True,
            jobs=cfg.default_jobs,
        )
        data = json.loads(capsys.readouterr().out)
        assert data["total"] == 1
        assert data["files"] == ["Units/net/broadcast.c"]
        assert data["functions"] == [
            {
                "va": "0x10001130",
                "name": "SendBroadcastPacket",
                "filepath": "Units/net/broadcast.c",
                "current_status": "RELOC",
            }
        ]


class TestRebrewTestBatchCachePatch:
    """The `test --all` cache patch must store verification verdicts only:
    an INTERNAL_ERROR worker crash is not one and is never cached."""

    def test_patch_skips_internal_error(
        self, monkeypatch: Any, capsys: Any, tmp_path: Path
    ) -> None:
        from types import SimpleNamespace

        import typer

        from rebrew.verify.test import emit_test_batch as _run_all_batch

        entries = [
            SimpleNamespace(va=0x1000, name="a", filepath="a.c", status="STUB"),
            SimpleNamespace(va=0x2000, name="b", filepath="b.c", status="STUB"),
        ]
        cfg = SimpleNamespace(default_jobs=1, root=tmp_path, reversed_dir=tmp_path / "src")
        monkeypatch.setattr(
            "rebrew.verify.cli.prepare_entries",
            lambda *a, **k: (entries, 0, 0, [], [], 0, [], [], [], {}, 0),
        )
        monkeypatch.setattr(
            "rebrew.verify.cli.run_verification",
            lambda *a, **k: (
                1,
                1,
                [],
                [
                    {"va": "0x00001000", "status": "EXACT", "match_percent": 100.0, "delta": 0},
                    {"va": "0x00002000", "status": "INTERNAL_ERROR", "match_percent": 0.0},
                ],
                [],
            ),
        )
        monkeypatch.setattr("rebrew.verify.cli.apply_status_updates", lambda *a, **k: None)
        captured: list[list[dict[str, Any]]] = []
        monkeypatch.setattr(
            "rebrew.verify.cache.patch_verify_cache_entries",
            lambda cfg_, patches: captured.append(patches),
        )

        with pytest.raises(typer.Exit):
            _run_all_batch(
                cfg,
                batch_dir=None,
                origin_filter=None,
                dry_run=False,
                no_promote=False,
                json_output=True,
                jobs=cfg.default_jobs,
            )
        assert [p["va"] for p in captured[0]] == [0x1000]


class TestForceStatus:
    """STATUS writes from rebrew test: PROVEN yields to the byte verdict,
    parked SKIP needs --force-status."""

    def _patch(
        self, monkeypatch: Any, tmp_path: Path, result_status: str, seed: str = "PROVEN"
    ) -> SimpleNamespace:
        from rebrew.compiler.compile import CompareResult
        from rebrew.metadata.bindings import SourceBinding
        from rebrew.metadata.functions import update_source_status

        cfg = SimpleNamespace(
            target_binary=tmp_path / "x.dll",
            reversed_dir=tmp_path / "src",
            metadata_dir=tmp_path,
            root=tmp_path,
            target_name="SERVER",
            module="SERVER",
            default_jobs=1,
        )
        cfg.reversed_dir.mkdir(exist_ok=True)
        write_source(
            cfg.reversed_dir / "my_func.c",
            "/* ADDRESS: SERVER 0x1000 */\nint __cdecl my_func(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
            metadata_dir=tmp_path,
        )
        update_source_status(cfg.metadata_dir, seed, "SERVER", 0x1000)

        monkeypatch.setattr(
            "rebrew.verify.test.require_config", lambda target=None, json_mode=False: cfg
        )
        monkeypatch.setattr("rebrew.verify.test.require_source_arg", lambda cfg, s, **_kw: s)
        monkeypatch.setattr("rebrew.verify.test.build_name_to_va", lambda cfg, **_kw: {})
        monkeypatch.setattr("rebrew.verify.test.extract_raw_bytes", lambda *a, **k: b"\x55\x8b\xec")
        ann = SourceBinding(
            va=0x1000,
            name="my_func",
            symbol="_my_func",
            module="SERVER",
            status=seed,
            size=3,
            kind="FUNCTION",
            filepath="my_func.c",
            cflags="",
        )
        monkeypatch.setattr("rebrew.verify.test.read_source_bindings", lambda *a, **k: [ann])
        cmp = CompareResult(
            matched=False,
            status=result_status,
            match_percent=10.0,
            delta=2,
            obj_bytes=b"\x90",
            reloc_offsets=[],
            message="9B diff",
        )
        monkeypatch.setattr("rebrew.verify.test.compile_and_compare", lambda *a, **k: cmp)
        monkeypatch.setattr("rebrew.verify.test._patch_verify_cache", lambda *a, **k: None)
        return cfg

    @pytest.mark.parametrize("byte_status", ["STUB", "NEAR_MATCHING"])
    def test_proven_demoted_without_force(
        self, tmp_path: Path, monkeypatch: Any, byte_status: str
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.metadata.functions import get_entry
        from rebrew.verify.test import app

        cfg = self._patch(monkeypatch, tmp_path, byte_status)
        src = cfg.reversed_dir / "my_func.c"
        result = CliRunner().invoke(app, ["--va", "0x1000", "--size", "3", "--json", str(src)])
        assert result.exit_code == 1
        assert get_entry(cfg.metadata_dir, 0x1000, "SERVER").get("status") == byte_status
        assert "metadata: warning:" not in result.output

    def test_force_status_unparks_skip(self, tmp_path: Path, monkeypatch: Any) -> None:
        from typer.testing import CliRunner

        from rebrew.metadata.functions import get_entry
        from rebrew.verify.test import app

        cfg = self._patch(monkeypatch, tmp_path, "STUB", seed="SKIP")
        src = cfg.reversed_dir / "my_func.c"
        args = ["--va", "0x1000", "--size", "3", "--json", str(src)]
        first = CliRunner().invoke(app, args)
        assert first.exit_code == 1
        assert get_entry(cfg.metadata_dir, 0x1000, "SERVER").get("status") == "SKIP"
        CliRunner().invoke(app, ["--force-status", *args])
        assert get_entry(cfg.metadata_dir, 0x1000, "SERVER").get("status") == "STUB"

    def test_force_status_rejected_in_batch(self, tmp_path: Path, monkeypatch: Any) -> None:
        from typer.testing import CliRunner

        from rebrew.verify.test import app

        self._patch(monkeypatch, tmp_path, "STUB")
        result = CliRunner().invoke(app, ["--all", "--force-status", "--json"])
        assert result.exit_code == 2
        assert "single-function only" in result.output

    def test_dry_run_previews_and_does_not_write(self, tmp_path: Path, monkeypatch: Any) -> None:
        from typer.testing import CliRunner

        from rebrew.metadata.functions import get_entry
        from rebrew.verify.test import app

        cfg = self._patch(monkeypatch, tmp_path, "STUB")
        src = cfg.reversed_dir / "my_func.c"
        result = CliRunner().invoke(
            app, ["--va", "0x1000", "--size", "3", "--dry-run", "--json", str(src)]
        )
        assert result.exit_code == 1  # STUB mismatch
        # --dry-run must not write STATUS — PROVEN stays.
        assert get_entry(cfg.metadata_dir, 0x1000, "SERVER").get("status") == "PROVEN"

    def test_multi_function_dry_run_does_not_promote(
        self, tmp_path: Path, monkeypatch: Any, capsys: Any
    ) -> None:
        """Multi-function files had no dry-run awareness at all — promote wrote
        STATUS unconditionally. dry_run must preview and not write there too."""
        from pathlib import Path

        import rebrew.verify.test as test_mod
        from rebrew.metadata.bindings import SourceBinding

        cfg = SimpleNamespace(
            target_binary=tmp_path / "x.dll",
            metadata_dir=tmp_path,
            reversed_dir=tmp_path / "src",
            default_jobs=1,
        )
        anns = [
            SourceBinding(
                va=0x1000,
                name="a",
                symbol="_a",
                module="SERVER",
                status="STUB",
                size=3,
                kind="FUNCTION",
                filepath="multi.c",
                cflags="",
            ),
            SourceBinding(
                va=0x2000,
                name="b",
                symbol="_b",
                module="SERVER",
                status="STUB",
                size=3,
                kind="FUNCTION",
                filepath="multi.c",
                cflags="",
            ),
        ]
        monkeypatch.setattr(
            "rebrew.verify.test.compile_to_obj", lambda *a, **k: (Path("fake.obj"), "")
        )
        monkeypatch.setattr("rebrew.verify.test.extract_raw_bytes", lambda *a, **k: b"\x55\x8b\xec")
        monkeypatch.setattr(
            "rebrew.verify.test.parse_obj_symbol_and_relocs",
            lambda *a, **k: (b"\x55\x8b\xec", {}, []),
        )
        calls: list[list[dict[str, Any]]] = []

        def _capture_status_batch(
            _metadata_dir: Any,
            updates: list[dict[str, Any]],
            *,
            status_outcomes: list[bool] | None = None,
        ) -> int:
            calls.append(updates)
            if status_outcomes is not None:
                status_outcomes[:] = [True] * len(updates)
            return len(updates)

        monkeypatch.setattr("rebrew.verify.test.update_statuses_batch", _capture_status_batch)
        monkeypatch.setattr("rebrew.verify.test._patch_verify_cache", lambda *a, **k: None)

        test_mod._test_multi(
            cfg, "multi.c", anns, None, no_promote=False, dry_run=True, json_output=False
        )
        assert calls == []  # nothing written
        assert "would update STATUS" in capsys.readouterr().err

        test_mod._test_multi(
            cfg, "multi.c", anns, None, no_promote=False, dry_run=False, json_output=False
        )
        assert len(calls) == 1  # one real metadata write promotes both
        assert len(calls[0]) == 2


class TestSinglePathExitCodes:
    """Single-function `rebrew test` honors the documented exit-code contract
    (epilog): EXTRACT_ERROR exits 2 like COMPILE_ERROR, not 1."""

    def _cfg(self, tmp_path: Path, monkeypatch: Any, cmp: CompareResult) -> None:
        import rebrew.verify.test as testmod

        cfg = SimpleNamespace(
            target_binary=tmp_path / "x.bin",
            reversed_dir=tmp_path,
            metadata_dir=tmp_path,
            root=tmp_path,
            target_name="X",
            module="X",
            default_jobs=1,
        )
        (tmp_path / "x.bin").write_bytes(b"\x90" * 8)
        src = tmp_path / "f.c"
        write_source(
            src,
            "/* ADDRESS: X 0x1000 */\nint f(void) { return 1; }\n",
            encoding="utf-8",
            metadata_fields={"X.0x1000": {"kind": "FUNCTION"}},
            metadata_dir=tmp_path,
        )
        monkeypatch.setattr(
            "rebrew.verify.test.require_config", lambda target=None, json_mode=False: cfg
        )
        monkeypatch.setattr("rebrew.verify.test.require_source_arg", lambda cfg, s, **_kw: s)
        monkeypatch.setattr(
            "rebrew.verify.test.build_name_to_va", lambda cfg, **_kw: {"_f": 0x1000}
        )
        monkeypatch.setattr("rebrew.verify.test.extract_raw_bytes", lambda *a, **k: b"\x90" * 8)
        monkeypatch.setattr(
            "rebrew.compiler.overrides.resolve_compile_overrides", lambda *a, **k: (None, "/O2")
        )
        monkeypatch.setattr("rebrew.verify.test.compile_and_compare", lambda *a, **k: cmp)
        monkeypatch.setattr(testmod, "_patch_verify_cache", lambda *a, **k: None)

    def _cmp(self, status: str) -> CompareResult:
        return CompareResult(
            matched=status in ("EXACT", "RELOC"),
            status=status,
            match_percent=10.0,
            delta=2,
            obj_bytes=b"\x90",
            reloc_offsets=[],
            message=status,
        )

    @pytest.mark.parametrize(
        ("status", "exit_code"),
        [("EXTRACT_ERROR", EXIT_ERROR), ("NEAR_MATCHING", EXIT_MISMATCH)],
    )
    def test_exit_code(self, tmp_path: Path, monkeypatch: Any, status: str, exit_code: int) -> None:
        import typer

        import rebrew.verify.test as testmod

        self._cfg(tmp_path, monkeypatch, self._cmp(status))
        with pytest.raises(typer.Exit) as exc:
            testmod.main(
                str(tmp_path / "f.c"),
                va="0x1000",
                size=8,
                symbol="_f",
                target_bin=None,
                cflags=None,
                toolchain=None,
                all_sources=False,
                batch_dir=None,
                origin=None,
                dry_run=False,
                jobs=None,
                no_promote=True,
                force_status=False,
                fix_sizes=False,
                linked=False,
                watch=False,
                context=None,
                json_output=True,
                target=None,
            )
        assert exc.value.exit_code == exit_code

    def test_multi_isolates_unexpected_exception(self, tmp_path: Path, monkeypatch: Any) -> None:
        """A non-(ValueError, OSError) raise in one symbol's parse/compare is
        isolated to that symbol as EXTRACT_ERROR — the batch continues and
        exits 2, never crashing with a traceback."""
        import typer

        import rebrew.verify.test as testmod
        from rebrew.metadata.bindings import SourceBinding

        cfg = SimpleNamespace(
            target_binary=tmp_path / "x.bin",
            metadata_dir=tmp_path,
            reversed_dir=tmp_path,
            default_jobs=1,
        )
        (tmp_path / "x.bin").write_bytes(b"\x90" * 8)
        (tmp_path / "f.c").write_text("int f(void){return 1;}\n", encoding="utf-8")

        def _boom(obj_path: str, sym: str) -> object:
            raise RuntimeError("unexpected LIEF failure")

        monkeypatch.setattr(testmod, "compile_to_obj", lambda *a, **k: ("f.obj", ""))
        monkeypatch.setattr(testmod, "parse_obj_symbol_and_relocs", _boom)
        monkeypatch.setattr(testmod, "extract_raw_bytes", lambda *a, **k: b"\x90" * 8)
        monkeypatch.setattr(testmod, "update_statuses_batch", accept_status_batch)
        monkeypatch.setattr(testmod, "_patch_verify_cache", lambda *a, **k: None)
        ann = SourceBinding(
            va=0x1000,
            name="f",
            symbol="_f",
            module="X",
            status="STUB",
            size=8,
            kind="FUNCTION",
            filepath="f.c",
            cflags="",
        )
        with pytest.raises(typer.Exit) as exc:
            testmod._test_multi(cfg, str(tmp_path / "f.c"), [ann], None, json_output=True)
        assert exc.value.exit_code == EXIT_ERROR

    def test_target_bin_resolves_section_va(self, tmp_path: Path, monkeypatch: Any) -> None:
        """--target-bin runs resolve section_va from the FUNCTION marker so
        REL32 call targets are validated, not silently masked."""

        import rebrew.verify.test as testmod

        captured: dict[str, Any] = {}
        cmp = CompareResult(
            matched=True,
            status="EXACT",
            match_percent=100.0,
            delta=0,
            obj_bytes=b"\x90" * 8,
            reloc_offsets=[],
            message="match",
        )

        def _capture(*a: Any, **k: Any) -> CompareResult:
            captured["kwargs"] = dict(k)
            captured["nargs"] = len(a)
            return cmp

        blob = tmp_path / "t.bin"
        blob.write_bytes(b"\x90" * 8)
        self._cfg(tmp_path, monkeypatch, self._cmp("EXACT"))
        monkeypatch.setattr("rebrew.verify.test.compile_and_compare", _capture)
        # By keyword: a positional call shifts onto whatever option is added before
        # --json (it read --instructions as True and --json as None).  The options
        # left out arrive as typer OptionInfo and must read as their defaults.
        testmod.main(
            str(tmp_path / "f.c"),
            va=None,
            symbol=None,
            target_bin=str(blob),
            size=None,
            cflags=None,
            toolchain=None,
            all_sources=False,
            batch_dir=None,
            origin=None,
            dry_run=False,
            jobs=None,
            no_promote=True,
            force_status=False,
            fix_sizes=False,
            linked=False,
            watch=False,
            context=None,
            json_output=True,
            target=None,
        )
        assert captured["kwargs"].get("section_va") == 0x1000


class TestRebrewTestBatchDirShared:
    """`--dir src/shared` scopes the shared tree (project-relative first)."""

    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        return SimpleNamespace(
            default_jobs=1,
            root=tmp_path,
            reversed_dir=tmp_path / "src" / "server.dll",
            metadata_dir=tmp_path / "src",
            module="SERVER",
            source_ext=".c",
        )

    def test_batch_dir_scopes_shared_tree(
        self, monkeypatch: Any, tmp_path: Path, capsys: Any
    ) -> None:
        from rebrew.metadata.bindings import SourceBinding
        from rebrew.verify.test import emit_test_batch as _run_all_batch

        cfg = self._cfg(tmp_path)
        (cfg.reversed_dir / "Units").mkdir(parents=True)
        (tmp_path / "src" / "shared").mkdir(parents=True)

        def _fake_entries(*a: Any, **k: Any) -> Any:
            return (
                [
                    SourceBinding(
                        va=0x1000, name="a", status="STUB", size=10, filepath="Units/a.c"
                    ),
                    SourceBinding(
                        va=0x2000,
                        name="s",
                        status="STUB",
                        size=10,
                        filepath="../shared/s.c",
                    ),
                ],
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
            )

        monkeypatch.setattr("rebrew.verify.cli.prepare_entries", _fake_entries)
        monkeypatch.setattr(
            "rebrew.verify.cli.run_verification",
            lambda *a, **k: (0, 0, [], [], []),
        )
        monkeypatch.setattr("rebrew.verify.cli.apply_status_updates", lambda *a, **k: None)

        _run_all_batch(
            cfg,
            batch_dir="src/shared",
            origin_filter=None,
            dry_run=True,
            no_promote=True,
            json_output=True,
            jobs=cfg.default_jobs,
        )
        payload = json.loads(capsys.readouterr().out)
        assert payload["files"] == ["../shared/s.c"]


class TestMultiFunctionCompileError:
    """A multi-function file reports a compile failure with the single path's kinds."""

    @pytest.mark.parametrize(
        ("backend_error", "kind"), [(False, "toolchain_rejected"), (True, "failure")]
    )
    def test_kind(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, backend_error: bool, kind: str
    ) -> None:
        from bin_util import make_pe
        from typer.testing import CliRunner

        from rebrew.app.main import app
        from rebrew.errors import RebrewError

        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\nname="multi"\ndefault_target="good"\nshared_dir=""\n'
            '[compiler]\nprofile="msvc-6.0"\nincludes=""\nlibs=""\n'
            '[targets.good]\nbinary="game.exe"\nreversed_dir="src"\nmodule="GOOD"\n'
        )
        (tmp_path / "game.exe").write_bytes(make_pe(b"\xc3\xc3"))
        source = tmp_path / "src" / "two.c"
        source.parent.mkdir()
        write_source(
            source,
            "/* ADDRESS: GOOD 0x401000 */\nint a(void) { return 0; }\n"
            "/* ADDRESS: GOOD 0x401001 */\nint b(void) { return 0; }\n",
            metadata_dir=tmp_path,
            metadata_fields={
                "GOOD.0x401000": {"kind": "FUNCTION", "name": "a", "size": 1},
                "GOOD.0x401001": {"kind": "FUNCTION", "name": "b", "size": 1},
            },
        )

        def compile_to_obj(*args: object, **kwargs: Any) -> tuple[None, str]:
            if backend_error:
                kwargs["backend_errors"].append(RebrewError("runner crashed"))
            return None, "two.c(2): error C2143: syntax error"

        monkeypatch.setattr("rebrew.verify.test.compile_to_obj", compile_to_obj)
        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(app, ["test", "src/two.c", "--json", "--no-promote"])
        assert result.exit_code == EXIT_ERROR, result.output
        error = json.loads(result.stderr.strip().splitlines()[-1])["error"]
        assert error["kind"] == kind
        assert "syntax error" in error["message"]
