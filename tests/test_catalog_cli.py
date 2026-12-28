"""Tests for catalog/cli.py — the catalog orchestrator command surface."""

import json
import re
import subprocess
import sys
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock
lazy from pathlib import Path

import pytest
from cli_json import cli_payload
from source_util import write_source, write_store_fixture
from typer.testing import CliRunner

import rebrew.catalog.cli as catalog_cli
import rebrew.catalog.pipeline as catalog_pipeline
from rebrew.catalog.cli import run_catalog
from rebrew.config import load_config

runner = CliRunner()


def _patch(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> SimpleNamespace:
    cfg = SimpleNamespace(
        target_binary=tmp_path / "x.dll",
        reversed_dir=tmp_path / "src",
        root=tmp_path,
        target_name="T",
        metadata_dir=tmp_path,
        db_dir=tmp_path / "db",
    )
    cfg.reversed_dir.mkdir(exist_ok=True)
    monkeypatch.setattr(
        catalog_cli, "require_config", lambda target=None, json_mode=False, root=None: cfg
    )
    import rebrew.catalog.pipeline as catalog_pipeline

    monkeypatch.setattr(catalog_pipeline, "scan_reversed_dir", lambda _d, cfg=None, **_kw: [])
    monkeypatch.setattr(catalog_pipeline, "cached_function_list", lambda _cfg: [])
    monkeypatch.setattr(catalog_pipeline, "build_function_registry", lambda *a, **k: {})
    monkeypatch.setattr(catalog_pipeline, "get_text_section_size", lambda _p: 0x1000)
    monkeypatch.setattr(
        catalog_pipeline,
        "build_coverage_data",
        lambda *a, **k: {"sections": {".text": {"va": 0, "cells": []}}, "summary": {}},
    )
    # The summary's progress lines are `rebrew status`'s; stub its collector.
    from rebrew.status import StatusReport

    monkeypatch.setattr(
        "rebrew.status.collect.collect_status",
        lambda cfg: StatusReport(
            target="T",
            total_functions=4,
            status_counts={"EXACT": 1, "RELOC": 1, "NEAR_MATCHING": 1, "STUB": 1},
        ),
    )
    return cfg


class TestCatalogCli:
    def test_catalog_writes_no_coverage_document(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The document is `rebrew coverage export`'s to write; catalog only reports."""
        cfg = _patch(monkeypatch, tmp_path)
        r = runner.invoke(catalog_cli.app, [])
        assert r.exit_code == 0
        assert not list(cfg.db_dir.glob("data_*.json"))
        assert not list(cfg.db_dir.glob("*_functions.csv"))
        assert not list(cfg.db_dir.glob("coverage-*.toml"))

    def test_scan_reads_inventory_bindings(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _patch(monkeypatch, tmp_path)
        from rebrew.metadata.bindings import SourceBinding

        entry = SourceBinding(va=0x401000, similarity=None)
        scan = Mock(return_value=[entry])
        monkeypatch.setattr(catalog_pipeline, "scan_reversed_dir", scan)
        result = catalog_pipeline.build_catalog_data(cfg, with_data=False, progress=False)
        scan.assert_called_once_with(
            cfg.reversed_dir,
            cfg=cfg,
            inventory_only=True,
            similarity=True,
            slim_metadata=True,
        )
        # The mock interaction alone passes even if build_catalog_data
        # drops the scan result; pin that entries reach the returned dict.
        assert result["entries"] == [entry]
        assert result["counts"]["inventory"] == 0
        assert result["data"] is None
        assert result["binary_missing"] is True

    def test_binary_directory_is_reported_missing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _patch(monkeypatch, tmp_path)
        cfg.target_binary = tmp_path
        result = catalog_pipeline.build_catalog_data(cfg, with_data=False, progress=False)
        assert result["binary_missing"]
        assert result["text_size"] == 0

    def test_nonfinite_similarity_not_written_to_grid(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A NaN/inf/huge entry similarity must not reach the grid document.

        The checker stores a 0-100 percent; dividing a corrupt value by
        100 emitted NaN/Infinity (unrepresentable in JSON) or raised
        OverflowError, aborting the whole catalog build.
        """
        _patch(monkeypatch, tmp_path)

        class _Entry(dict[str, object]):
            @property
            def va(self) -> int:
                value = self["va"]
                assert isinstance(value, int)
                return value

            @property
            def similarity(self) -> object:
                return self["similarity"]

        entries = [
            _Entry(va=0x1000, similarity=float("nan")),
            _Entry(va=0x2000, similarity=50.0),
            _Entry(va=0x3000, similarity=10**400),
            _Entry(va=0x4000, similarity=True),
        ]
        data: dict[str, dict[str, dict[str, object]]] = {
            "functions": {
                "0x00001000": {},
                "0x00002000": {},
                "0x00003000": {},
                "0x00004000": {},
            },
            "sections": {},
            "summary": {},
        }
        monkeypatch.setattr(
            catalog_pipeline, "scan_reversed_dir", lambda _d, cfg=None, **_kw: entries
        )
        monkeypatch.setattr(catalog_pipeline, "build_coverage_data", lambda *a, **k: data)
        cfg = SimpleNamespace(
            target_binary=tmp_path / "x.dll",
            reversed_dir=tmp_path / "src",
            root=tmp_path,
            target_name="T",
            metadata_dir=tmp_path,
        )
        result = catalog_pipeline.build_catalog_data(cfg, with_data=True, progress=False)
        functions = result["data"]["functions"]
        assert "similarity" not in functions["0x00001000"]
        assert functions["0x00002000"]["similarity"] == 0.5
        assert "similarity" not in functions["0x00003000"]
        assert "similarity" not in functions["0x00004000"]

    def test_json_summary_to_stdout(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _patch(monkeypatch, tmp_path)
        r = runner.invoke(catalog_cli.app, ["--json"])
        assert r.exit_code == 0
        payload = cli_payload(r)
        expected = {
            "target": "T",
            "annotations": 0,
            "unique_vas": 0,
            "registry": 0,
            "identified_bytes": 0,
            # No fabricated 0x24000 fallback: with the binary missing the
            # size is 0 and the payload says so.
            "text_size": 0,
            "identified_pct": 0.0,
        }
        assert {k: v for k, v in payload.items() if k != "warning"} == expected
        assert payload["warning"].startswith("target binary missing (")
        assert "the size of .text is unknown" in payload["warning"]

    def test_export_ghidra_prints_instructions(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _patch(monkeypatch, tmp_path)
        r = runner.invoke(catalog_cli.app, ["--export-ghidra"])
        assert r.exit_code == 0
        assert "get-functions" in r.output

    def test_export_ghidra_json_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """--export-ghidra prints instructions and emits no JSON document —
        combining it with --json would break the JSON contract, so the
        combination is refused up front."""
        _patch(monkeypatch, tmp_path)
        r = runner.invoke(catalog_cli.app, ["--export-ghidra", "--json"])
        assert r.exit_code != 0
        assert "cannot be combined with --json" in r.output

    def test_default_runs_the_summary(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _patch(monkeypatch, tmp_path)
        r = runner.invoke(catalog_cli.app, [])
        assert r.exit_code == 0
        assert re.search(r"^\d+ of \d+ functions? matched$", r.output, re.MULTILINE)

    def test_fix_sizes_updates_metadata(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """--fix-sizes must raise an undersized SIZE annotation to the
        registry's canonical size — the metadata entry ends up holding the
        canonical value and the run reports one update."""
        cfg = _patch(monkeypatch, tmp_path)
        cfg.source_ext = ".c"
        cfg.module = "T"
        func_c = cfg.reversed_dir / "func.c"
        write_source(
            func_c,
            "/* ADDRESS: T 0x1000 */\n\nint f_a(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"T.0x1000": {"kind": "FUNCTION", "size": 32}},
        )
        # --fix-sizes picks files to re-parse from the pipeline's scan, so this
        # case needs the real scan.
        from rebrew.catalog.loaders import scan_reversed_dir

        monkeypatch.setattr(catalog_pipeline, "scan_reversed_dir", scan_reversed_dir)
        monkeypatch.setattr(
            catalog_pipeline,
            "build_function_registry",
            lambda *a, **k: {
                0x1000: {
                    "detected_by": ["list"],
                    "size_by_tool": {},
                    "list_name": "f_a",
                    "ghidra_name": "",
                    "is_thunk": False,
                    "is_export": False,
                    "canonical_size": 64,
                    "size_reason": "truncation",
                }
            },
        )
        monkeypatch.setattr("rebrew.cli.stdin_is_tty", lambda: True)
        r = runner.invoke(catalog_cli.app, ["--fix-sizes"], input="y\n")
        assert r.exit_code == 0
        assert "Updated 1 SIZE annotation" in r.output
        assert "modify rebrew-functions.toml" in r.stderr
        assert "modify rebrew-functions.toml" not in r.stdout

        from rebrew.metadata.functions import load_metadata

        entry = load_metadata(cfg.metadata_dir).get(("T", 0x1000), {})
        assert entry.get("size") == 64

    def test_fix_sizes_skips_files_with_nothing_stale(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A file whose SIZE already matches the registry is not re-parsed."""
        cfg = _patch(monkeypatch, tmp_path)
        cfg.source_ext = ".c"
        cfg.module = "T"
        write_source(
            cfg.reversed_dir / "func.c",
            "/* ADDRESS: T 0x1000 */\n\nint f_a(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"T.0x1000": {"kind": "FUNCTION", "size": 64}},
        )
        from rebrew.catalog.loaders import scan_reversed_dir

        monkeypatch.setattr(catalog_pipeline, "scan_reversed_dir", scan_reversed_dir)
        monkeypatch.setattr(
            catalog_pipeline,
            "build_function_registry",
            lambda *a, **k: {
                0x1000: {
                    "detected_by": ["list"],
                    "size_by_tool": {},
                    "list_name": "f_a",
                    "ghidra_name": "",
                    "is_thunk": False,
                    "is_export": False,
                    "canonical_size": 64,
                    "size_reason": "truncation",
                }
            },
        )
        parsed: list[Path] = []
        from rebrew.metadata.bindings import read_source_bindings as _real_parse

        def spy(path: Path, *a: Any, **k: Any) -> Any:
            parsed.append(path)
            return _real_parse(path, *a, **k)

        monkeypatch.setattr("rebrew.metadata.bindings.read_source_bindings", spy)
        monkeypatch.setattr("rebrew.cli.stdin_is_tty", lambda: True)
        r = runner.invoke(catalog_cli.app, ["--fix-sizes"], input="y\n")
        assert r.exit_code == 0
        assert "No SIZE annotation to update" in r.output
        assert parsed == []

    def test_fix_sizes_json_requires_force(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _patch(monkeypatch, tmp_path)

        result = runner.invoke(catalog_cli.app, ["--fix-sizes", "--json"])

        assert result.exit_code == 2
        error = json.loads(result.stderr.strip().splitlines()[-1])["error"]
        assert error["kind"] == "confirmation_required"
        assert error["message"] == (
            "--fix-sizes modifies metadata; pass --force to use it in --json mode"
        )


class TestCatalogCliSummary:
    def _entries(self) -> list[dict[str, object]]:
        # Shape mirrors SourceBinding.to_dict() (which always emits size +
        # is_function/is_data alongside kind).
        return [
            {
                "va": 0x1000,
                "module": "GAME",
                "kind": "FUNCTION",
                "status": "EXACT",
                "size": 64,
                "is_function": True,
                "is_data": False,
            },
            {
                "va": 0x2000,
                "module": "GAME",
                "kind": "FUNCTION",
                "status": "RELOC",
                "size": 32,
                "is_function": True,
                "is_data": False,
            },
            {
                "va": 0x3000,
                "module": "ZLIB",
                "kind": "FUNCTION",
                "status": "NEAR_MATCHING",
                "size": 16,
                "is_function": True,
                "is_data": False,
            },
            {
                "va": 0x4000,
                "module": "GAME",
                "kind": "FUNCTION",
                "status": "STUB",
                "size": 8,
                "is_function": True,
                "is_data": False,
            },
            {
                "va": 0x5000,
                "module": "GAME",
                "kind": "DATA",
                "status": "EXACT",
                "size": 4,
                "is_function": False,
                "is_data": True,
            },
        ]

    def test_summary_counts(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _patch(monkeypatch, tmp_path)
        monkeypatch.setattr(
            catalog_pipeline, "scan_reversed_dir", lambda _d, cfg=None, **_kw: self._entries()
        )
        registry = {
            va: {
                "canonical_size": size,
                "is_thunk": va == 0x4000,
                "detected_by": ["list"],
                "size_by_tool": {"list": size},
            }
            for va, size in ((0x1000, 64), (0x2000, 32), (0x3000, 16), (0x4000, 8))
        }
        monkeypatch.setattr(catalog_pipeline, "build_function_registry", lambda *a, **k: registry)
        result = runner.invoke(catalog_cli.app, ["--summary"])
        assert result.exit_code == 0
        rows = [line.split() for line in result.output.splitlines()]
        for status in ("EXACT", "RELOC", "NEAR_MATCHING", "STUB"):
            assert [status, "1"] in rows
        assert "2 of 4 functions matched" in result.output
        assert "4 functions in the inventory, 1 IAT thunk among them\n" in result.output

    def test_summary_over_one_inventory_reports_one_source(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The registry reads one inventory, so the summary counts it once and names no
        second tool agreeing with it (D-engines10-1007)."""
        from rebrew.catalog.loaders import cached_function_list
        from rebrew.catalog.registry import build_function_registry

        cfg = _patch(monkeypatch, tmp_path)
        cfg.dll_exports = {}
        (cfg.reversed_dir / "function_structure.json").write_text(
            json.dumps([{"va": 0x1000, "size": 16, "name": "a"}, {"va": 0x2000, "size": 8}]),
            encoding="utf-8",
        )
        monkeypatch.setattr(catalog_pipeline, "cached_function_list", cached_function_list)
        monkeypatch.setattr(catalog_pipeline, "build_function_registry", build_function_registry)
        result = runner.invoke(catalog_cli.app, ["--summary"])
        assert result.exit_code == 0, result.output
        assert "2 functions in the inventory\n" in result.output
        for second_source in ("Ghidra only", "Both tools", "both:", "Size disagree"):
            assert second_source not in result.output

    @pytest.mark.parametrize("text_va", [0, 0x1000])
    def test_export_ghidra_labels(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text_va: int
    ) -> None:
        import json as _json

        cfg = _patch(monkeypatch, tmp_path)
        cfg.target_binary.touch()
        monkeypatch.setattr(
            catalog_pipeline,
            "build_coverage_data",
            lambda *a, **k: {
                "sections": {
                    ".text": {
                        "va": text_va,
                        "cells": [
                            {"start": 0, "end": 64, "state": "data", "label": "jpt"},
                            {"start": 64, "end": 96, "state": "thunk"},
                            {"start": 96, "end": 128, "state": "none"},
                        ],
                    }
                },
                "summary": {},
            },
        )
        result = runner.invoke(catalog_cli.app, ["--export-ghidra-labels"])
        assert result.exit_code == 0
        labels_path = cfg.reversed_dir / "ghidra_data_labels.json"
        assert labels_path.exists()
        labels = _json.loads(labels_path.read_text(encoding="utf-8"))
        assert labels[0]["label"] == "jpt"
        assert labels[1]["va"] == text_va + 64
        # label defaults to switchdata_<va> when missing
        assert labels[1]["label"] == f"switchdata_{text_va + 64:08x}"


def _write_project(tmp_path: Path) -> Path:
    """Minimal on-disk project: config, one reversed source, one inventory entry."""
    reversed_dir = tmp_path / "original"
    reversed_dir.mkdir()
    write_source(
        reversed_dir / "func.c",
        "/* ADDRESS: GAME 0x10001000 */\n\n\nint f(void) { return 0; }\n",
        encoding="utf-8",
        metadata_fields={"GAME.0x10001000": {"kind": "FUNCTION", "size": 16}},
    )
    (reversed_dir / "function_structure.json").write_text(
        json.dumps([{"va": 0x10001000, "size": 16, "name": "f"}]), encoding="utf-8"
    )
    (tmp_path / "rebrew-project.toml").write_text(
        "[project]\n"
        'default_target = "GAME"\n'
        "\n"
        "[targets.GAME]\n"
        'binary = "bin/game.exe"\n'
        'reversed_dir = "original"\n',
        encoding="utf-8",
    )
    return tmp_path


class TestRunCatalog:
    def test_summary_prints_status_progress(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """The summary's progress lines are `rebrew status`'s. Annotated spans
        print as Identified spans."""
        root = _write_project(tmp_path)
        (root / "original" / "function_structure.json").write_text(
            json.dumps(
                [{"va": 0x10001000, "size": 16, "name": "f"}, {"va": 0x10002000, "size": 16}]
            ),
            encoding="utf-8",
        )
        write_source(
            root / "original" / "library_msvc.h",
            "/* library inventory */\n",
            encoding="utf-8",
            metadata_fields={"GAME.0x10002000": {"kind": "LIBRARY"}},
        )
        write_store_fixture(
            root / "rebrew-functions.toml",
            'format = 3\n["GAME.0x10001000"]\nstatus = "EXACT"\n["GAME.0x10002000"]\nkind = "LIBRARY"\nfile = "original/library_msvc.h"\n',
            encoding="utf-8",
        )
        cfg = load_config(root=root)

        payload = run_catalog(cfg, summary=True)

        err = capsys.readouterr().err
        assert "1 of 1 function matched" in err
        assert "1 library function identified" in err
        assert "Identified spans  " in err
        assert "Coverage:" not in err
        assert "total_functions" not in payload
        assert set(payload) >= {"identified_bytes", "identified_pct"}

    def test_defaults_write_nothing_and_still_report(self, tmp_path: Path) -> None:
        """run_catalog() with every flag left false summarizes and returns the
        payload the CLI prints under --json, writing no artifact: the coverage
        document is coverage export's, and it builds the dict in-process."""
        root = _write_project(tmp_path)
        cfg = load_config(root=root)

        payload = run_catalog(cfg)

        assert payload["target"] == "GAME"
        assert payload["annotations"] == 1
        assert payload["unique_vas"] == 1
        assert payload["registry"] == 1
        assert payload["text_size"] == 0
        assert payload["warning"].startswith("target binary missing")
        # No coverage artifact anywhere under the root; checking only the removed
        # `db/` dir would pass even if run_catalog wrote data_*.json / coverage-*.toml.
        written = {
            path.name
            for path in root.rglob("*")
            if path.is_file() and path.name.startswith(("data_", "coverage-"))
        }
        assert not written, f"run_catalog wrote coverage artifacts: {sorted(written)}"

    def test_missing_binary_keeps_existing_ghidra_labels(self, tmp_path: Path) -> None:
        """Sections are empty without a binary, so an existing labels file is
        kept: writing would replace every label with []."""
        root = _write_project(tmp_path)
        labels = root / "original" / "ghidra_data_labels.json"
        labels.write_text('[{"va": 4096, "size": 4, "label": "g_x"}]\n', encoding="utf-8")
        cfg = load_config(root=root)

        run_catalog(cfg, export_ghidra_labels=True)

        assert json.loads(labels.read_text(encoding="utf-8"))[0]["label"] == "g_x"

    def test_explicit_flag_skips_defaults(self, tmp_path: Path) -> None:
        """An explicit action flag selects only that action; the default set is
        not applied on top of it (single-sourced with the CLI's flag branch)."""
        root = _write_project(tmp_path)
        cfg = load_config(root=root)

        payload = run_catalog(cfg, export_ghidra_labels=True)

        assert (root / "original" / "ghidra_data_labels.json").exists()
        assert payload["target"] == "GAME"


class TestPackageLayering:
    @pytest.mark.parametrize("package", ["rebrew.catalog", "rebrew.ghidra"])
    def test_package_import_does_not_load_cli(self, package: str) -> None:
        code = f"import sys, {package}; print(sorted(m for m in sys.modules if m.endswith('.cli')))"
        out = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True,
            timeout=60,
        ).stdout
        assert f"{package}.cli" not in out
        assert "'rebrew.cli'" not in out
