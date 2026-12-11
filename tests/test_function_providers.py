"""Compiled library identities and evidence for prebuilt link providers."""

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from cli_json import cli_payload
from source_util import write_source

from rebrew.catalog.loaders import scan_reversed_dir
from rebrew.config import ProjectConfig
from rebrew.function_providers import bind_compiled_source, resolve_library_providers
from rebrew.metadata.bindings import SourceBinding
from rebrew.metadata.functions import record_function_rows


def _project(tmp_path: Path) -> ProjectConfig:
    src = tmp_path / "src"
    src.mkdir()
    return ProjectConfig(root=tmp_path, reversed_dir=src, module="GAME", source_ext=".c")


class TestCompiledSources:
    def test_legacy_header_does_not_hide_explicit_compiled_source(self, tmp_path: Path) -> None:
        from rebrew.naming import load_data

        cfg = _project(tmp_path)
        source = tmp_path / "vendor.c"
        source.write_text("int checksum(void) { return 7; }\n")
        write_source(
            cfg.reversed_dir / "library_vendor.h",
            "\n// _checksum\n\n",
            metadata_fields={
                "GAME.0x10001000": {
                    "kind": "LIBRARY",
                    "size": 7,
                    "name": "checksum",
                    "symbol": "_checksum",
                }
            },
        )
        record_function_rows(
            cfg.metadata_dir,
            [
                {
                    "module": "GAME",
                    "va": 0x10001000,
                    "identity": {
                        "file": "vendor.c",
                        "symbol": "_checksum",
                        "name": "checksum",
                        "kind": "LIBRARY",
                    },
                    "fields": {"size": 7},
                }
            ],
        )
        _, existing, covered = load_data(cfg)
        assert existing[0x10001000]["filename"] == "../vendor.c"
        assert covered[0x10001000] == "../vendor.c"

    @pytest.mark.parametrize("dry_run", [False, True])
    def test_binding_command_preserves_library_origin_and_preview_is_read_only(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, dry_run: bool
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.library.cli import app
        from rebrew.metadata.functions import load_metadata

        cfg = _project(tmp_path)
        source = tmp_path / "vendor.c"
        source.write_text("int checksum(void) { return 7; }\n")
        write_source(
            cfg.reversed_dir / "library_vendor.h",
            "\n// checksum\n\n",
            metadata_fields={
                "GAME.0x10001000": {
                    "kind": "LIBRARY",
                    "size": 7,
                    "name": "checksum",
                    "symbol": "checksum",
                }
            },
        )
        monkeypatch.setattr("rebrew.library.cli.require_config", lambda **_kwargs: cfg)
        args = ["bind-source", "0x10001000", str(source), "--symbol", "_checksum", "--json"]
        if dry_run:
            args.append("--dry-run")
        result = CliRunner().invoke(app, args)
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["provider"] == "compiled"
        metadata = load_metadata(cfg.metadata_dir)
        if dry_run:
            assert metadata[("GAME", 0x10001000)]["file"] == "src/library_vendor.h"
        else:
            assert metadata[("GAME", 0x10001000)]["kind"] == "LIBRARY"
            assert metadata[("GAME", 0x10001000)]["file"] == "vendor.c"
            assert metadata[("GAME", 0x10001000)]["status"] == "STUB"

    def test_binding_another_function_replaces_the_name_and_keeps_history(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A LIBRARY row identified as strlen, bound to adler32, must not keep `strlen`."""
        from typer.testing import CliRunner

        from rebrew.library.cli import app
        from rebrew.metadata.functions import load_metadata

        cfg = _project(tmp_path)
        source = tmp_path / "adler32.c"
        source.write_text("int adler32(void) { return 7; }\n")
        write_source(
            cfg.reversed_dir / "library_libc.h",
            "\n// strlen\n\n",
            metadata_fields={
                "GAME.0x10001000": {
                    "kind": "LIBRARY",
                    "size": 7,
                    "name": "strlen",
                    "symbol": "_strlen",
                }
            },
        )
        monkeypatch.setattr("rebrew.library.cli.require_config", lambda **_kwargs: cfg)
        args = ["bind-source", "0x10001000", str(source), "--symbol", "_adler32", "--json"]
        result = CliRunner().invoke(app, args)
        assert result.exit_code == 0, result.output
        row = load_metadata(cfg.metadata_dir)[("GAME", 0x10001000)]
        assert (row["file"], row["symbol"], row["name"]) == ("adler32.c", "_adler32", "adler32")
        assert row.get("binding_history")

    def test_undecorated_symbol_names_the_expected_native_symbol(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.library.cli import app

        cfg = _project(tmp_path)
        source = tmp_path / "vendor.c"
        source.write_text("int checksum(void) { return 7; }\n")
        write_source(
            cfg.reversed_dir / "library_vendor.h",
            "\n// checksum\n\n",
            metadata_fields={"GAME.0x10001000": {"kind": "LIBRARY", "size": 7, "name": "checksum"}},
        )
        monkeypatch.setattr("rebrew.library.cli.require_config", lambda **_kwargs: cfg)
        args = ["bind-source", "0x10001000", str(source), "--symbol", "checksum"]
        result = CliRunner().invoke(app, [*args, "--dry-run", "--json"])
        assert result.exit_code != 0
        assert "_checksum" in cli_payload(result)["error"]

    def test_header_binding_includes_reference_source_without_an_inline_marker(
        self, tmp_path: Path
    ) -> None:
        cfg = _project(tmp_path)
        source = tmp_path / "references" / "vendor.c"
        source.parent.mkdir()
        source.write_text("int checksum(void) { return 7; }\n")
        write_source(
            cfg.reversed_dir / "library_vendor.h",
            "\n// readable_checksum\n\n\n// other\n\n",
            metadata_fields={
                "GAME.0x10001000": {
                    "kind": "LIBRARY",
                    "size": 7,
                    "name": "readable_checksum",
                    "symbol": "readable_checksum",
                },
                "OTHER.0x10002000": {
                    "kind": "LIBRARY",
                    "size": 5,
                    "name": "other",
                    "symbol": "other",
                },
            },
            metadata_dir=cfg.metadata_dir,
        )
        record_function_rows(
            cfg.metadata_dir,
            [
                {
                    "module": "GAME",
                    "va": 0x10001000,
                    "identity": {
                        "file": "references/vendor.c",
                        "symbol": "_checksum",
                        "kind": "LIBRARY",
                    },
                }
            ],
        )
        entries = scan_reversed_dir(cfg.reversed_dir, cfg)
        assert len(entries) == 1
        entry = entries[0]
        assert entry.filepath == "../references/vendor.c"
        assert entry.symbol == "_checksum"
        assert entry.kind == "LIBRARY"
        assert entry.status == "STUB"  # identification is not source verification

        from rebrew.cli import resolve_source_arg
        from rebrew.metadata.bindings import read_source_bindings

        assert resolve_source_arg(cfg, "0x10001000") == source
        write_source(
            source,
            "/* ADDRESS: GAME 0x10003000 */\nint seed = 7;\nint checksum(void) { return seed; }\n",
            metadata_fields={"GAME.0x10003000": {"kind": "DATA"}},
            metadata_dir=cfg.metadata_dir,
        )
        parsed = read_source_bindings(source, target_name="GAME", metadata_dir=cfg.metadata_dir)
        assert {row.va for row in parsed} == {0x10001000, 0x10003000}

    @pytest.mark.parametrize("kind", ["FUNCTION", "LIBRARY"])
    def test_load_data_counts_compiled_source_outside_the_reversed_tree(
        self, tmp_path: Path, kind: str
    ) -> None:
        """Status and todo read naming.load_data. A managed row whose file
        sits outside reversed_dir is still that function: no header and no
        marker in the .c required."""
        from rebrew.naming import load_data

        cfg = _project(tmp_path)
        source = tmp_path / "references" / "zlib" / "adler32.c"
        source.parent.mkdir(parents=True)
        source.write_text("unsigned adler32(void) { return 1; }\n", encoding="utf-8")
        record_function_rows(
            cfg.metadata_dir,
            [
                {
                    "module": "GAME",
                    "va": 0x10001000,
                    "identity": {
                        "file": "references/zlib/adler32.c",
                        "symbol": "_adler32",
                        "name": "adler32",
                        "kind": kind,
                    },
                },
                {
                    "module": "OTHER",
                    "va": 0x10002000,
                    "identity": {
                        "file": "references/zlib/adler32.c",
                        "symbol": "_other",
                        "kind": kind,
                    },
                },
            ],
        )
        _ghidra, existing, covered = load_data(cfg)
        # Exact keys: ``in`` + ``not in`` still pass if a third VA appears.
        assert set(existing) == {0x10001000}
        row = existing[0x10001000]
        assert row["kind"] == kind
        assert row["symbol"] == "_adler32"
        assert row["filename"] == "../references/zlib/adler32.c"
        assert covered[0x10001000] == row["filename"]
        entries = scan_reversed_dir(cfg.reversed_dir, cfg)
        assert [(entry.va, entry.kind) for entry in entries] == [(0x10001000, kind)]
        from rebrew.source.selection import collect_target_sources
        from rebrew.verify.cli import _library_header_rows

        assert collect_target_sources(cfg, "GAME")[0] == [source]
        assert (0x10001000 in _library_header_rows(cfg)) is (kind == "LIBRARY")
        from rebrew.cli import resolve_source_arg

        assert resolve_source_arg(cfg, "0x10001000") == source

    def test_migrated_header_binding_survives_catalog_and_verify_scans(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.library.cli import app
        from rebrew.verify.cli import _library_header_rows

        cfg = _project(tmp_path)
        source = tmp_path / "vendor.c"
        source.write_text("int checksum(void) { return 7; }\n")
        header = cfg.reversed_dir / "library_vendor.h"
        header.write_text("int checksum(void);\n")
        record_function_rows(
            cfg.metadata_dir,
            [
                {
                    "module": module,
                    "va": 0x10001000,
                    "identity": {
                        "file": "library_vendor.h",
                        "symbol": "_checksum",
                        "name": "checksum",
                        "kind": "LIBRARY",
                    },
                    "fields": {"size": 7},
                }
                for module in ["GAME", "OTHER"]
            ],
        )
        monkeypatch.setattr("rebrew.library.cli.require_config", lambda **_kwargs: cfg)
        args = ["bind-source", "0x10001000", str(source), "--symbol", "_checksum", "--json"]
        runner = CliRunner()
        for _ in range(2):
            result = runner.invoke(app, args)
            assert result.exit_code == 0, result.output
        entries = scan_reversed_dir(cfg.reversed_dir, cfg)
        assert len(entries) == 1
        entry = entries[0]
        assert entry.module == "GAME" and entry.va == 0x10001000
        assert entry.filepath == "../vendor.c" and entry.symbol == "_checksum"
        assert entry.kind == "LIBRARY" and entry.size == 7
        assert _library_header_rows(cfg)[entry.va]["symbol"] == "_checksum"

        record_function_rows(
            cfg.metadata_dir,
            [{"module": "GAME", "va": entry.va, "identity": {"symbol": "_changed"}}],
        )
        assert _library_header_rows(cfg)[entry.va]["symbol"] == "_changed"

    def test_library_header_rows_loads_metadata_once_for_all_headers(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata import functions
        from rebrew.verify.cli import _library_header_rows

        cfg = _project(tmp_path)
        records: list[dict[str, Any]] = []
        for index in range(3):
            filename = f"library_vendor_{index}.h"
            (cfg.reversed_dir / filename).write_text("int checksum(void);\n", encoding="utf-8")
            records.append(
                {
                    "module": "GAME",
                    "va": 0x10001000 + index,
                    "identity": {
                        "file": f"src/{filename}",
                        "symbol": f"_checksum_{index}",
                        "name": f"checksum_{index}",
                        "kind": "LIBRARY",
                    },
                }
            )
        record_function_rows(cfg.metadata_dir, records)
        real_load = functions.load_metadata
        calls = 0

        def counted_load(*args: Any, **kwargs: Any) -> Any:
            nonlocal calls
            calls += 1
            return real_load(*args, **kwargs)

        monkeypatch.setattr(functions, "load_metadata", counted_load)
        rows = _library_header_rows(cfg)
        assert calls == 1
        assert {row["symbol"] for row in rows.values()} == {
            "_checksum_0",
            "_checksum_1",
            "_checksum_2",
        }

    def test_missing_bound_source_is_still_a_verification_candidate(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        entry = bind_compiled_source(
            cfg,
            SourceBinding(va=0x10001000, filepath="library_vendor.h", kind="LIBRARY"),
            {"file": "references/missing.c", "symbol": "_missing"},
        )
        from rebrew.verify.cli import verify_entry

        assert verify_entry(entry, cfg).status == "MISSING_FILE"

    @pytest.mark.parametrize("stored", ["../outside.c", "/outside.c"])
    def test_binding_rejects_escaping_identities(self, tmp_path: Path, stored: str) -> None:
        cfg = _project(tmp_path)
        with pytest.raises(ValueError):
            bind_compiled_source(cfg, SourceBinding(), {"file": stored})

    def test_binding_uses_the_metadata_dir_it_is_given(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _project(tmp_path)
        monkeypatch.setattr(
            ProjectConfig,
            "metadata_dir",
            property(lambda _self: pytest.fail("metadata_dir was resolved per row")),
        )
        entry = bind_compiled_source(
            cfg,
            SourceBinding(va=0x1000, kind="FUNCTION"),
            {"file": "src/f.c", "symbol": "_f", "kind": "FUNCTION"},
            metadata_dir=tmp_path,
        )
        assert (entry.filepath, entry.symbol) == ("f.c", "_f")

    def test_binding_rejects_a_symlink_outside_the_project(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        source = tmp_path / "vendor.c"
        source.symlink_to(tmp_path.parent / "outside.c")
        with pytest.raises(ValueError):
            bind_compiled_source(cfg, SourceBinding(), {"file": "vendor.c"})
        from rebrew.function_providers import compiled_source_annotations

        with pytest.raises(ValueError):
            compiled_source_annotations(
                cfg,
                metadata={
                    ("GAME", 0x1000): {
                        "file": "vendor.c",
                        "kind": "FUNCTION",
                        "name": "vendor",
                        "symbol": "_vendor",
                    }
                },
            )

    def test_plain_rows_do_not_walk_display_paths(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An in-tree row under a real directory resolves its display path by prefix.

        The base containment and display prefix depend only on the project
        paths, so doing them per row made the status binding loop walk the
        filesystem once per function.
        """
        from rebrew import function_providers as providers
        from rebrew.utils import rel_display_path

        cfg = _project(tmp_path)
        for i in range(3):
            (cfg.reversed_dir / f"f{i}.c").write_text(f"int f{i}(void) {{ return {i}; }}\n")
        metadata = {
            ("GAME", 0x1000 + i * 0x10): {
                "file": f"src/f{i}.c",
                "kind": "FUNCTION",
                "name": f"f{i}",
                "symbol": f"_f{i}",
            }
            for i in range(3)
        }
        calls = {"n": 0}
        real = rel_display_path

        def counting(*args: Any, **kwargs: Any) -> str:
            calls["n"] += 1
            return str(real(*args, **kwargs))

        monkeypatch.setattr("rebrew.function_providers.rel_display_path", counting)
        rows = providers.compiled_source_annotations(cfg, metadata=metadata)
        assert [row.filepath for row in rows] == ["f0.c", "f1.c", "f2.c"]
        assert calls["n"] == 0


class TestProviderEvidence:
    def test_library_origin_does_not_establish_a_prebuilt_provider(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        headers = {0x10001000: {"name": "vendor", "symbol": "_vendor"}}
        rows = resolve_library_providers(cfg, [], headers, frozenset(headers))
        assert rows[0]["provider"] == "unresolved"

    def test_sources_and_native_archive_members_have_distinct_providers(
        self, tmp_path: Path
    ) -> None:
        cfg = _project(tmp_path)
        cfg.external_libs = {"LIBCMT": "LIBCMT.lib", "VENDOR": "VENDOR.lib"}
        cfg.raw_link = tmp_path / "build" / "game.dll"
        cfg.raw_link.parent.mkdir()
        cfg.raw_link.with_suffix(".map").write_text(
            " 0001:00000010 _vendor 10001010 f VENDOR:vendor.obj\n"
            " 0001:00000020 _runtime 10001020 f LIBCMT:runtime.obj\n"
            " 0001:00000030 _local 10001030 f local.c.obj\n"
        )
        headers = {
            0x10001000: {"name": "vendor", "symbol": "_vendor"},
            0x10002000: {"name": "runtime", "symbol": "_runtime"},
            0x10003000: {"name": "local", "symbol": "_local"},
        }
        entries = [
            SourceBinding(
                va=0x10001000, name="vendor", symbol="_vendor", filepath="../references/vendor.c"
            )
        ]
        rows = resolve_library_providers(cfg, entries, headers, frozenset(headers))
        assert [row["provider"] for row in rows] == ["compiled", "prebuilt", "unresolved"]
        assert rows[1]["library"] == "LIBCMT"
        # The map's linked VA differs: ownership is by native symbol, not VA.
        assert rows[1]["va"] == "0x10002000"

    def test_colliding_archive_symbols_stay_unresolved(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        cfg.external_libs = {"A": "A.lib", "B": "B.lib"}
        cfg.raw_link = tmp_path / "game.dll"
        cfg.raw_link.with_suffix(".map").write_text(
            " 0001:00000010 _same 10001010 f A:a.obj\n 0001:00000020 _same 10001020 f B:b.obj\n"
        )
        headers = {0x10001000: {"name": "same", "symbol": "_same"}}
        rows = resolve_library_providers(cfg, [], headers, frozenset(headers))
        assert rows[0]["provider"] == "unresolved"

    @pytest.mark.parametrize(
        "origin",
        [
            "BUILT_LOCALLY:local.obj",
            "local.c.obj",
            "LIBCMT:runtime.obj\n 0001:00000020 _same 10001020 f local.c.obj",
        ],
    )
    def test_archive_without_prebuilt_or_unique_provider_evidence_stays_unresolved(
        self, tmp_path: Path, origin: str
    ) -> None:
        cfg = _project(tmp_path)
        cfg.external_libs = {"LIBCMT": "LIBCMT.lib"}
        cfg.raw_link = tmp_path / "game.dll"
        cfg.raw_link.with_suffix(".map").write_text(f" 0001:00000010 _same 10001010 f {origin}\n")
        headers = {0x10001000: {"name": "same", "symbol": "_same"}}
        assert (
            resolve_library_providers(cfg, [], headers, frozenset(headers))[0]["provider"]
            == "unresolved"
        )

    def test_report_keeps_verified_library_counts_separate_from_provider_inventory(self) -> None:
        from rebrew.verify.cli import build_report

        report = build_report(
            ProjectConfig(root=Path(".")),
            [],
            3,
            1,
            4,
            [],
            [],
            [],
            dry_run=False,
            compile_context=None,
            provenance="verify",
            library_passed=1,
            library_total=2,
            library_providers=[
                {"provider": "compiled"},
                {"provider": "compiled"},
                {"provider": "prebuilt"},
                {"provider": "unresolved"},
            ],
        )
        assert report["summary"]["library_providers"] == {
            "compiled": 2,
            "prebuilt": 1,
            "unresolved": 1,
        }
        assert report["summary"]["total"] == 4
        assert report["summary"]["library_total"] == 2
        assert report["summary"]["library_passed"] == 1


class TestExactProviderPaths:
    @pytest.mark.parametrize("anchored", [False, True])
    def test_nested_metadata_resolves_library_from_project_root(
        self, tmp_path: Path, anchored: bool
    ) -> None:
        from rebrew.metadata.bindings import read_source_bindings

        source = tmp_path / "lib/native/f.c"
        source.parent.mkdir(parents=True)
        prefix = "/* ADDRESS: GAME 0x00401000 */\n" if anchored else ""
        source.write_text(prefix + "int f(void) { return 0; }\n")
        reversed_dir = tmp_path / "src/game"
        reversed_dir.mkdir(parents=True)
        cfg = ProjectConfig(root=tmp_path, reversed_dir=reversed_dir, module="GAME")
        record_function_rows(
            reversed_dir.parent,
            [
                {
                    "module": "GAME",
                    "va": 0x401000,
                    "identity": {
                        "file": "lib/native/f.c",
                        "kind": "LIBRARY",
                        "name": "f",
                        "symbol": "_f",
                    },
                    "fields": {"size": 4},
                }
            ],
        )
        rows = read_source_bindings(
            source, target_name="GAME", metadata_dir=cfg.metadata_dir, project_root=cfg.root
        )
        assert len(rows) == 1
        assert (rows[0].kind, rows[0].symbol, rows[0].size) == ("LIBRARY", "_f", 4)
        assert rows[0].prototype
        from rebrew.metadata.bindings import file_backed_by_metadata, function_rows_for_file
        from rebrew.metadata.functions import load_metadata

        metadata = load_metadata(cfg.metadata_dir)
        assert function_rows_for_file(source, cfg.metadata_dir, metadata, project_root=cfg.root)
        wrong_namespace = cfg.metadata_dir / "lib/native/f.c"
        assert not function_rows_for_file(
            wrong_namespace, cfg.metadata_dir, metadata, project_root=cfg.root
        )
        assert not file_backed_by_metadata(wrong_namespace, cfg.metadata_dir, project_root=cfg.root)
        scanned = scan_reversed_dir(reversed_dir, cfg)
        assert [(row.va, row.filepath) for row in scanned] == [(0x401000, "../../lib/native/f.c")]
        imposter = reversed_dir / "imposter.c"
        imposter.write_text("/* ADDRESS: GAME 0x00401000 */\nint f(void) { return 1; }\n")
        with pytest.raises(ValueError, match="stored source binding"):
            scan_reversed_dir(reversed_dir, cfg)

    def test_invalid_counterpart_does_not_poison_selected_test(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.bindings import read_source_bindings
        from rebrew.verify.test import _run_test_impl

        source = tmp_path / "src/shared/f.c"
        source.parent.mkdir(parents=True)
        source.write_text(
            "/* ADDRESS: A 0x00401000 */\n/* ADDRESS: B 0x00501000 */\nint f(void) { return 0; }\n"
        )
        reversed_dir = tmp_path / "src/game"
        reversed_dir.mkdir()
        cfg = ProjectConfig(
            root=tmp_path, reversed_dir=reversed_dir, module="A", target_binary=tmp_path / "a.exe"
        )
        record_function_rows(
            reversed_dir.parent,
            [
                {
                    "module": module,
                    "va": va,
                    "identity": {"file": file, "kind": "FUNCTION", "name": "f", "symbol": "_f"},
                    "fields": {"size": 4},
                }
                for module, va, file in [
                    ("A", 0x401000, "shared/f.c"),
                    ("B", 0x501000, "other/f.c"),
                ]
            ],
        )
        rows = read_source_bindings(
            source, target_name="A", metadata_dir=cfg.metadata_dir, project_root=cfg.root
        )
        with pytest.raises(ValueError, match="stored source binding"):
            read_source_bindings(
                source, target_name="B", metadata_dir=cfg.metadata_dir, project_root=cfg.root
            )
        monkeypatch.setattr(
            "rebrew.compiler.overrides.resolve_compile_overrides", lambda *args: (None, "")
        )
        monkeypatch.setattr("rebrew.verify.test._cmake_pin_for", lambda *args: (None, None))

        class ReachedSelectedBytes(Exception):
            pass

        def extract(binary: Path, va: int, size: int) -> bytes:
            assert (binary, va, size) == (cfg.target_binary, 0x401000, 4)
            raise ReachedSelectedBytes

        monkeypatch.setattr("rebrew.verify.test.extract_raw_bytes", extract)
        with pytest.raises(ReachedSelectedBytes):
            _run_test_impl(
                cfg, str(source), lint_annos=rows, name_to_va={}, json_output=True, no_promote=True
            )


class TestBindSourceWithoutPriorClaim:
    """bind-source records a LIBRARY row for a VA with no declaration or row."""

    def test_rowles_va_gets_a_library_row(self, tmp_path: Path) -> None:
        from typer.testing import CliRunner

        from rebrew.library.cli import app
        from rebrew.metadata.functions import get_entry, load_metadata

        cfg = _project(tmp_path)
        source = tmp_path / "references" / "zlib-1.1.3" / "adler32.c"
        source.parent.mkdir(parents=True)
        source.write_text(
            "unsigned long adler32(unsigned long a, const void *b, unsigned n)\n{ return a + n; }\n"
        )
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr("rebrew.library.cli.require_config", lambda **_kwargs: cfg)
            result = CliRunner().invoke(
                app,
                [
                    "bind-source",
                    "0x10001000",
                    str(source),
                    "--symbol",
                    "_adler32",
                    "--json",
                ],
            )
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["provider"] == "compiled"
        row = get_entry(cfg.metadata_dir, 0x10001000, "GAME")
        assert row["kind"] == "LIBRARY"
        assert row["symbol"] == "_adler32"
        assert row["name"] == "adler32"
        assert row["file"] == "references/zlib-1.1.3/adler32.c"
        assert "binding_history" not in row
        assert ("GAME", 0x10001000) in load_metadata(cfg.metadata_dir)

    def test_active_function_claim_is_refused(self, tmp_path: Path) -> None:
        from typer.testing import CliRunner

        from rebrew.library.cli import app
        from rebrew.metadata.functions import record_function_identity

        cfg = _project(tmp_path)
        source = tmp_path / "references" / "adler32.c"
        source.parent.mkdir(parents=True)
        source.write_text("int f(void) { return 0; }\n")
        record_function_identity(
            cfg.metadata_dir,
            module="GAME",
            va=0x10001000,
            file="src/f.c",
            kind="FUNCTION",
            name="f",
            symbol="_f",
        )
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr("rebrew.library.cli.require_config", lambda **_kwargs: cfg)
            result = CliRunner().invoke(
                app,
                ["bind-source", "0x10001000", str(source), "--symbol", "_adler32", "--json"],
            )
        assert result.exit_code == 2
        assert "retire or rebind" in result.output

    def test_retired_claim_keeps_history(self, tmp_path: Path) -> None:
        from typer.testing import CliRunner

        from rebrew.library.cli import app
        from rebrew.metadata.binding_history import change_source_binding
        from rebrew.metadata.functions import get_entry, record_function_identity

        cfg = _project(tmp_path)
        source = tmp_path / "vendor.c"
        source.write_text("int checksum(void) { return 7; }\n")
        record_function_identity(
            cfg.metadata_dir,
            module="GAME",
            va=0x10001000,
            file="src/f.c",
            kind="FUNCTION",
            name="f",
            symbol="_f",
            size=7,
        )
        change_source_binding(cfg.metadata_dir, "GAME", 0x10001000, reason="wrong claim")
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr("rebrew.library.cli.require_config", lambda **_kwargs: cfg)
            result = CliRunner().invoke(
                app,
                ["bind-source", "0x10001000", str(source), "--symbol", "_checksum", "--json"],
            )
        assert result.exit_code == 0, result.output
        row = get_entry(cfg.metadata_dir, 0x10001000, "GAME")
        assert row["kind"] == "LIBRARY" and row["size"] == 7
        assert [event["action"] for event in row["binding_history"]] == ["retire", "rebind"]

    def test_concurrent_claim_is_not_overwritten(self, tmp_path: Path) -> None:
        from unittest.mock import patch

        from typer.testing import CliRunner

        from rebrew.library.cli import app
        from rebrew.metadata import functions
        from rebrew.metadata.functions import get_entry, record_function_identity

        cfg = _project(tmp_path)
        source = tmp_path / "references" / "adler32.c"
        source.parent.mkdir(parents=True)
        source.write_text("int adler32(void) { return 0; }\n")
        real_get_entry = functions.get_entry

        def claim_after_read(*args: Any, **kwargs: Any) -> Any:
            entry = real_get_entry(*args, **kwargs)
            record_function_identity(
                cfg.metadata_dir,
                module="GAME",
                va=0x10001000,
                file="src/f.c",
                kind="FUNCTION",
                name="f",
                symbol="_f",
            )
            return entry

        with pytest.MonkeyPatch.context() as mp:
            mp.setattr("rebrew.library.cli.require_config", lambda **_kwargs: cfg)
            with patch("rebrew.metadata.functions.get_entry", side_effect=claim_after_read):
                result = CliRunner().invoke(
                    app,
                    ["bind-source", "0x10001000", str(source), "--symbol", "_adler32", "--json"],
                )
        assert result.exit_code == 2, result.output
        assert "changed" in result.output
        assert get_entry(cfg.metadata_dir, 0x10001000, "GAME")["file"] == "src/f.c"


@pytest.mark.parametrize(
    ("text", "symbol", "accepted"),
    [
        (
            "#ifndef local\n#define local static\n#endif\nlocal int f(a) int a; { return a; }\n",
            "_f",
            True,
        ),
        (
            "const char * f(a, b)\n    int a; /* count */\n    char *b;\n{\n    return b;\n}\n",
            "_f",
            True,
        ),
        ("int __stdcall f(int a) { return a; }\n", "_f@4", True),
        ("int __stdcall f(int a) { return a; }\n", "_f", False),
        (
            "struct S { int a; int b; }; int __stdcall f(struct S a) { return a.a; }\n",
            "_f@4",
            False,
        ),
        ("int f(void) { return 1; }\n", "_missing", False),
        ("int f(void) { return +; }\n", "_f", False),
        (
            "int f(void) { return 1; }\nint f(void) { return 2; }\n",
            "_f",
            False,
        ),
    ],
)
def test_bind_source_requires_complete_matching_c_definition(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str, symbol: str, accepted: bool
) -> None:
    from typer.testing import CliRunner

    from rebrew.library.cli import app

    cfg = _project(tmp_path)
    source = tmp_path / "vendor.c"
    source.write_text(text)
    monkeypatch.setattr("rebrew.library.cli.require_config", lambda **_kwargs: cfg)
    result = CliRunner().invoke(
        app, ["bind-source", "0x10001000", str(source), "--symbol", symbol, "--dry-run", "--json"]
    )
    if accepted:
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["symbol"] == symbol
        assert payload["dry_run"] is True
    else:
        # Exit 1 (a crash) would also satisfy `not accepted`; only the clean
        # refusal proves this input was rejected for a definition mismatch,
        # not rejected incidentally (or accepted under a wrong symbol).
        assert result.exit_code == 2, result.output
        error = cli_payload(result)["error"]
        if symbol == "_f" and "__stdcall" in text:
            assert f"--symbol {symbol} does not match the definition's native symbol" in error
        else:
            assert "one complete definition with matching C symbol" in error


@pytest.mark.parametrize(
    ("text", "defines"),
    [
        ("int f(int s) {\n#ifdef ESPIPE\nif (s != 3)\n#endif\ns = 1;\nreturn s;\n}", ["ESPIPE"]),
        (
            "int f(void) {\n#if MIN_MATCH != 3\nCall UPDATE_HASH() more times\n#endif\nreturn 1;\n}",
            ["MIN_MATCH=3"],
        ),
        (
            "#define FAR\nstruct st { int a; };\nint f(int s) {struct st FAR *p = (struct st FAR *)0; return s;}",
            [],
        ),
        ("#ifdef A\nint f(void) { return 1; }\n#else\nint f(void) { return 2; }\n#endif\n", ["A"]),
    ],
)
def test_bind_source_checks_target_preprocessed_definition(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str, defines: list[str]
) -> None:
    import shutil
    import subprocess

    from typer.testing import CliRunner

    from rebrew.library.cli import app
    from rebrew.source.binding import has_unique_source_definition

    cc = shutil.which("cc")
    if cc is None:
        pytest.skip("requires a C preprocessor")
    cfg = _project(tmp_path)
    cfg.defines = defines
    source = tmp_path / "vendor.c"
    source.write_text(text + '\n#include "unrelated.h"\n')
    (tmp_path / "unrelated.h").write_text("int f(void) { return 3; }\n")
    assert not has_unique_source_definition(source.read_text(), "f")
    monkeypatch.setattr("rebrew.library.cli.require_config", lambda **_kwargs: cfg)

    def compile_view(
        selected: ProjectConfig, path: Path, flags: list[str], workdir: Path, **kwargs: Any
    ) -> tuple[str, str]:
        assert flags[-1] == "/P" and kwargs["use_cache"] is False
        output = workdir / kwargs["obj_name"]
        subprocess.run(
            [cc, "-E", *(f"-D{item}" for item in selected.defines), path.name, "-o", str(output)],
            cwd=path.parent,
            check=True,
            capture_output=True,
        )
        return str(output), ""

    monkeypatch.setattr("rebrew.compiler.compile.compile_to_obj", compile_view)
    result = CliRunner().invoke(
        app, ["bind-source", "0x10001000", str(source), "--symbol", "_f", "--dry-run", "--json"]
    )
    assert result.exit_code == 0, result.output


def test_bind_source_rejects_source_changed_after_preview(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from typer.testing import CliRunner

    from rebrew.library.cli import app
    from rebrew.metadata.functions import get_entry

    cfg = _project(tmp_path)
    source = tmp_path / "vendor.c"
    source.write_text("int f(void) { return 1; }\n")
    monkeypatch.setattr("rebrew.library.cli.require_config", lambda **_kwargs: cfg)
    args = ["bind-source", "0x10001000", str(source), "--symbol", "_f", "--json"]
    preview = CliRunner().invoke(app, [*args, "--dry-run"])
    assert preview.exit_code == 0, preview.output
    digest = cli_payload(preview)["input_digest"]
    source.write_text("int f(void) { return 2; }\n")
    result = CliRunner().invoke(app, [*args, "--expected-digest", digest])
    assert result.exit_code == 2, result.output
    assert not get_entry(cfg.metadata_dir, 0x10001000, "GAME")


@pytest.mark.parametrize("changed", ["binary", "metadata"])
def test_bind_source_rejects_other_review_input_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, changed: str
) -> None:
    from typer.testing import CliRunner

    from rebrew.library.cli import app
    from rebrew.metadata.functions import get_entry, record_function_identity

    cfg = _project(tmp_path)
    cfg.target_binary = tmp_path / "target.exe"
    cfg.target_binary.write_bytes(b"original")
    source = tmp_path / "vendor.c"
    source.write_text("int f(void) { return 1; }\n")
    monkeypatch.setattr("rebrew.library.cli.require_config", lambda **_kwargs: cfg)
    args = ["bind-source", "0x10001000", str(source), "--symbol", "_f", "--json"]
    preview = CliRunner().invoke(app, [*args, "--dry-run"])
    assert preview.exit_code == 0, preview.output
    digest = cli_payload(preview)["input_digest"]
    if changed == "binary":
        cfg.target_binary.write_bytes(b"changed")
    else:
        record_function_identity(
            cfg.metadata_dir,
            module="GAME",
            va=0x10002000,
            file="src/g.c",
            kind="FUNCTION",
            name="g",
            symbol="_g",
        )
    result = CliRunner().invoke(app, [*args, "--expected-digest", digest])
    assert result.exit_code == 2, result.output
    assert not get_entry(cfg.metadata_dir, 0x10001000, "GAME")


def test_bind_source_rechecks_source_at_locked_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from contextlib import contextmanager

    from typer.testing import CliRunner

    import rebrew.library.cli as module
    from rebrew.metadata.functions import get_entry

    cfg = _project(tmp_path)
    source = tmp_path / "vendor.c"
    source.write_text("int f(void) { return 1; }\n")
    monkeypatch.setattr(module, "require_config", lambda **_kwargs: cfg)
    lock = module.metadata_write_lock

    @contextmanager
    def changed_before_lock(*args: Any, **kwargs: Any):
        with lock(*args, **kwargs):
            source.write_text("int f(void) { return 2; }\n")
            yield

    monkeypatch.setattr(module, "metadata_write_lock", changed_before_lock)
    result = CliRunner().invoke(
        module.app, ["bind-source", "0x10001000", str(source), "--symbol", "_f", "--json"]
    )
    assert result.exit_code == 2, result.output
    assert not get_entry(cfg.metadata_dir, 0x10001000, "GAME")


def test_bind_source_guarded_preview_can_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from typer.testing import CliRunner

    from rebrew.library.cli import app
    from rebrew.metadata.functions import get_entry

    cfg = _project(tmp_path)
    source = tmp_path / "vendor.c"
    source.write_text("static int f(void) { return 1; }\n")
    monkeypatch.setattr("rebrew.library.cli.require_config", lambda **_kwargs: cfg)
    args = ["bind-source", "0x10001000", str(source), "--symbol", "_f", "--json"]
    preview = CliRunner().invoke(app, [*args, "--dry-run"])
    assert preview.exit_code == 0, preview.output
    result = CliRunner().invoke(
        app, [*args, "--expected-digest", cli_payload(preview)["input_digest"]]
    )
    assert result.exit_code == 0, result.output
    assert get_entry(cfg.metadata_dir, 0x10001000, "GAME")["symbol"] == "_f"


def test_bind_source_refuses_unsupported_cpp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from typer.testing import CliRunner

    from rebrew.library.cli import app
    from rebrew.metadata.functions import get_entry

    cfg = _project(tmp_path)
    source = tmp_path / "vendor.cpp"
    source.write_text("int f() { return 1; }\n")
    monkeypatch.setattr("rebrew.library.cli.require_config", lambda **_kwargs: cfg)
    result = CliRunner().invoke(
        app, ["bind-source", "0x10001000", str(source), "--symbol", "_f", "--json"]
    )
    assert result.exit_code == 2, result.output
    assert not get_entry(cfg.metadata_dir, 0x10001000, "GAME")


def test_bind_source_preserves_previous_positional_python_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from rebrew.library.cli import bind_source_cmd
    from rebrew.metadata.functions import get_entry

    cfg = _project(tmp_path)
    source = tmp_path / "vendor.c"
    source.write_text("int f(void) { return 1; }\n")
    monkeypatch.setattr("rebrew.library.cli.require_config", lambda **_kwargs: cfg)
    # Positional order: va, source, symbol, dry_run, json_output, target.
    # dry_run=True must preview without writing metadata.
    bind_source_cmd("0x10001000", source, "_f", True, True, None)
    # Dry-run writes nothing: no entry must exist afterwards.
    assert not get_entry(cfg.metadata_dir, 0x10001000, "GAME")
    # JSON payload was emitted on stdout with the expected fields.
    payload = json.loads(capsys.readouterr().out)
    assert payload["va"] == "0x10001000"
    assert payload["provider"] == "compiled"
    assert payload["dry_run"] is True
    assert payload["symbol"] == "_f"
    assert payload["file"] == "vendor.c"
    assert "input_digest" in payload


def test_library_header_rows_key_spans_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Two configs sharing reversed_dir + metadata but resolving compiled
    # ``file`` identities against different roots must not share cached rows.
    from dataclasses import replace

    from rebrew.verify.cli import (
        _LIBRARY_HEADER_CACHE,
        _library_header_rows,
        clear_library_header_cache,
    )

    cfg = _project(tmp_path)
    other_root = tmp_path / "elsewhere"
    other_root.mkdir()
    alt = replace(cfg, root=other_root)
    clear_library_header_cache()
    _library_header_rows(cfg)
    first = set(_LIBRARY_HEADER_CACHE)
    _library_header_rows(alt)
    assert len(_LIBRARY_HEADER_CACHE) == len(first) + 1


def test_library_header_rows_are_immutable(tmp_path: Path) -> None:
    """Cached rows refuse mutation so verify -j workers cannot corrupt peers."""
    from types import MappingProxyType

    from rebrew.verify.cli import _library_header_rows, clear_library_header_cache

    cfg = _project(tmp_path)
    # Seed one real library row (the same header/metadata shape the scan
    # reads in TestCompiledSources): on an empty project the inner-row
    # refusal below never executes and a mutable-row regression passes.
    (tmp_path / "vendor.c").write_text("int checksum(void) { return 7; }\n")
    write_source(
        cfg.reversed_dir / "library_vendor.h",
        "\n// _checksum\n\n",
        metadata_fields={
            "GAME.0x10001000": {
                "kind": "LIBRARY",
                "size": 7,
                "name": "checksum",
                "symbol": "_checksum",
            }
        },
    )
    record_function_rows(
        cfg.metadata_dir,
        [
            {
                "module": "GAME",
                "va": 0x10001000,
                "identity": {
                    "file": "vendor.c",
                    "symbol": "_checksum",
                    "name": "checksum",
                    "kind": "LIBRARY",
                },
                "fields": {"size": 7},
            }
        ],
    )
    clear_library_header_cache()
    rows = _library_header_rows(cfg)
    assert isinstance(rows, MappingProxyType)
    with pytest.raises(TypeError):
        rows[0xDEAD] = {"kind": "LIBRARY", "module": "", "name": "x", "symbol": "_x"}  # ty: ignore[invalid-assignment] -- MappingProxyType has no __setitem__; TypeError is the assertion
    assert rows, "seeded library row missing; the inner-row check would be vacuous"
    first = next(iter(rows.values()))
    assert isinstance(first, MappingProxyType)
    with pytest.raises(TypeError):
        first["kind"] = "FUNCTION"  # ty: ignore[invalid-assignment] -- MappingProxyType has no __setitem__; TypeError is the assertion
    assert _library_header_rows(cfg) is rows


def test_library_header_cache_survives_concurrent_clear(tmp_path: Path) -> None:
    """Locked clear must not KeyError against a concurrent hit-path reinsert."""
    import threading
    from concurrent.futures import ThreadPoolExecutor

    from rebrew.verify.cli import _library_header_rows, clear_library_header_cache

    cfg = _project(tmp_path)
    clear_library_header_cache()
    assert isinstance(_library_header_rows(cfg), Mapping)
    errors: list[BaseException] = []
    errors_lock = threading.Lock()
    start = threading.Barrier(9, timeout=5)

    def lookup() -> None:
        start.wait()
        try:
            for _ in range(64):
                rows = _library_header_rows(cfg)
                list(rows.items())
        except BaseException as exc:
            with errors_lock:
                errors.append(exc)

    def clear() -> None:
        start.wait()
        try:
            for _ in range(64):
                clear_library_header_cache()
        except BaseException as exc:
            with errors_lock:
                errors.append(exc)

    with ThreadPoolExecutor(max_workers=9) as pool:
        futs = [pool.submit(lookup) for _ in range(8)]
        futs.append(pool.submit(clear))
        for fut in futs:
            fut.result(timeout=10)
    assert errors == []
    assert isinstance(_library_header_rows(cfg), Mapping)
