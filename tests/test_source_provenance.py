"""Source-only assembly evidence stays definition-scoped and never earns a verdict."""

import hashlib
from concurrent.futures import ThreadPoolExecutor
lazy from pathlib import Path

import pytest
from cli_json import cli_payload
from typer.testing import CliRunner

from rebrew.app.main import app
from rebrew.config import ProjectConfig, load_config
from rebrew.lint import lint_file
from rebrew.metadata.source_provenance import (
    SOURCE_PROVENANCE_FILENAME,
    definition_versions,
    document_assembly,
    function_definition_hashes,
    load_source_provenance,
)
lazy from rebrew.source.rename_ops import RenamePlan

SOURCE = (
    "/* ü: offsets must survive masking */\n"
    "static __inline void fill0(void) {\n    __asm { mov eax, 0 }\n}\n"
    "void other(void) {\n    __asm { mov eax, 1 }\n}\n"
)


def _source(root: Path) -> Path:
    file = root / "helpers.c"
    file.write_text(SOURCE, encoding="utf-8")
    return file


class TestMoveFollowsEvidence:
    def test_pure_move_relocates_documented_definitions(self, tmp_path: Path) -> None:
        # A reviewed record is keyed by source path.  Moving the file must carry
        # it, or lint reports the moved whole-function asm as undocumented.
        from rebrew.metadata.source_provenance import rename_source_provenance

        file = _source(tmp_path)
        document_assembly(tmp_path, file, "fill0", "CLIENT", "Original macro at 0x401000")
        moved = tmp_path / "develop" / "helpers.c"
        moved.parent.mkdir()
        moved.write_text(file.read_text(encoding="utf-8"), encoding="utf-8")
        file.unlink()
        rename_source_provenance(tmp_path, {}, move=(file, moved))
        records = load_source_provenance(tmp_path)
        assert [r.file for r in records] == ["develop/helpers.c"]
        assert records[0].symbol == "fill0"

    def test_move_without_recorded_definitions_is_a_noop(self, tmp_path: Path) -> None:
        from rebrew.metadata.source_provenance import rename_source_provenance

        file = _source(tmp_path)
        moved = tmp_path / "moved.c"
        moved.write_text(file.read_text(encoding="utf-8"), encoding="utf-8")
        file.unlink()
        rename_source_provenance(tmp_path, {}, move=(file, moved))
        assert load_source_provenance(tmp_path) == ()


class TestSourceProvenance:
    def test_record_clear_and_noop_preserve_other_target(self, tmp_path: Path) -> None:
        file = _source(tmp_path)
        for module in ("client", "SERVER"):
            document_assembly(tmp_path, file, "fill0", module, "Original macro at 0x401000")
        path = tmp_path / SOURCE_PROVENANCE_FILENAME
        assert {r.module for r in load_source_provenance(tmp_path)} == {"CLIENT", "SERVER"}
        assert path.stat().st_mode & 0o777 == 0o444
        before = path.stat().st_mtime_ns
        document_assembly(tmp_path, file, "fill0", "CLIENT", "Original macro at 0x401000")
        assert path.stat().st_mtime_ns == before
        file.unlink()
        document_assembly(tmp_path, file, "fill0", "CLIENT", None)
        assert [r.module for r in load_source_provenance(tmp_path)] == ["SERVER"]
        document_assembly(tmp_path, file, "fill0", "SERVER", None)
        assert load_source_provenance(tmp_path) == ()
        from rebrew.metadata.functions import load_metadata

        assert load_metadata(tmp_path) == {}
        assert not (tmp_path / "rebrew-data.toml").exists()

    def test_an_nfd_key_from_an_older_store_reads_back_and_migrates_on_write(
        self, tmp_path: Path
    ) -> None:
        # 6.116 stored the file key as the path spelled it, so a macOS (NFD)
        # name landed decomposed; 6.117 refused that store on every load.
        import unicodedata

        from rebrew.metadata.functions import load_metadata

        nfc = unicodedata.normalize("NFC", "café.c")
        nfd = unicodedata.normalize("NFD", nfc)
        file = tmp_path / nfc
        file.write_text(SOURCE, encoding="utf-8")
        document_assembly(tmp_path, file, "fill0", "CLIENT", "Original macro at 0x401000")
        path = tmp_path / SOURCE_PROVENANCE_FILENAME
        path.chmod(0o644)
        path.write_text(path.read_text(encoding="utf-8").replace(nfc, nfd), encoding="utf-8")
        assert nfd in path.read_text(encoding="utf-8")

        assert load_metadata(tmp_path) == {}
        assert [(r.file, r.module) for r in load_source_provenance(tmp_path)] == [(nfc, "CLIENT")]
        document_assembly(tmp_path, file, "fill0", "SERVER", "Original macro at 0x401000")
        text = path.read_text(encoding="utf-8")
        assert nfd not in text
        assert sorted((r.file, r.module) for r in load_source_provenance(tmp_path)) == [
            (nfc, "CLIENT"),
            (nfc, "SERVER"),
        ]

    @staticmethod
    def _both_spellings(tmp_path: Path, nfd_evidence: str) -> tuple[Path, str]:
        """A store recording CLIENT under the NFC key and SERVER plus
        CLIENT (*nfd_evidence*) under the NFD key, as 6.116 could write
        from a typed path and a macOS directory listing."""
        import unicodedata

        import tomlkit

        nfc = unicodedata.normalize("NFC", "café.c")
        file = tmp_path / nfc
        file.write_text(SOURCE, encoding="utf-8")
        document_assembly(tmp_path, file, "fill0", "CLIENT", "Original macro at 0x401000")
        path = tmp_path / SOURCE_PROVENANCE_FILENAME
        path.chmod(0o644)
        doc = tomlkit.parse(path.read_text(encoding="utf-8"))
        definitions = doc["source"]["definitions"]
        entry = definitions[nfc]["fill0"]["CLIENT"].unwrap()
        definitions[unicodedata.normalize("NFD", nfc)] = {
            "fill0": {"SERVER": entry, "CLIENT": {**entry, "evidence": nfd_evidence}}
        }
        path.write_text(tomlkit.dumps(doc), encoding="utf-8")
        return file, nfc

    def test_both_unicode_spellings_of_a_file_read_as_one_before_and_after_a_write(
        self, tmp_path: Path
    ) -> None:
        import unicodedata

        file, nfc = self._both_spellings(tmp_path, "Original macro at 0x401000")
        path = tmp_path / SOURCE_PROVENANCE_FILENAME
        expected = [(nfc, "fill0", "CLIENT"), (nfc, "fill0", "SERVER")]
        before = sorted((r.file, r.symbol, r.module) for r in load_source_provenance(tmp_path))
        assert before == expected
        document_assembly(tmp_path, file, "fill0", "CLIENT", "Original macro at 0x401000")
        assert unicodedata.normalize("NFD", nfc) in path.read_text(encoding="utf-8")
        document_assembly(tmp_path, file, "fill0", "SERVER", "Reviewed again at 0x401000")
        assert unicodedata.normalize("NFD", nfc) not in path.read_text(encoding="utf-8")
        after = sorted((r.file, r.symbol, r.module) for r in load_source_provenance(tmp_path))
        assert after == expected

    def test_both_spellings_recording_one_target_differently_are_refused(
        self, tmp_path: Path
    ) -> None:
        self._both_spellings(tmp_path, "A different review")
        with pytest.raises(ValueError, match="differently under two Unicode spellings"):
            load_source_provenance(tmp_path)

    def test_dry_run_creates_no_store_or_lock(self, tmp_path: Path) -> None:
        file = _source(tmp_path)
        report = document_assembly(
            tmp_path, file, "fill0", "CLIENT", "Original macro", dry_run=True
        )
        assert report["dry_run"]
        assert list(tmp_path.iterdir()) == [file]

    def test_only_definition_changes_invalidate_hash(self) -> None:
        original = function_definition_hashes(SOURCE)
        assert original == function_definition_hashes("/* extra */\n" + SOURCE)
        changed = function_definition_hashes(SOURCE.replace("eax, 0", "eax, 2"))
        assert changed["fill0"] != original["fill0"]
        assert changed["other"] == original["other"]
        assert "fill0" not in function_definition_hashes(SOURCE + SOURCE)

    @pytest.mark.parametrize("evidence", ["", "  ", "x" * 2001])
    def test_invalid_evidence_does_not_write(self, tmp_path: Path, evidence: str) -> None:
        with pytest.raises(ValueError):
            document_assembly(tmp_path, _source(tmp_path), "fill0", "CLIENT", evidence)
        assert not (tmp_path / SOURCE_PROVENANCE_FILENAME).exists()

    @pytest.mark.parametrize("evidence", ["é" * 2000, "e\u0301" * 2000])
    def test_nfd_evidence_at_limit_writes(self, tmp_path: Path, evidence: str) -> None:
        report = document_assembly(tmp_path, _source(tmp_path), "fill0", "CLIENT", evidence)
        assert report["evidence"]["evidence"] == evidence

    @pytest.mark.parametrize(
        "content", ["", "broken = [", "format = 1.0\ndefinitions = {}", "format = 1\nunknown = {}"]
    )
    def test_corrupt_store_is_not_overwritten(self, tmp_path: Path, content: str) -> None:
        file = _source(tmp_path)
        path = tmp_path / SOURCE_PROVENANCE_FILENAME
        path.write_text(content)
        with pytest.raises(ValueError):
            document_assembly(tmp_path, file, "fill0", "CLIENT", "Original macro")
        assert path.read_text() == content

    def test_escape_and_missing_definition_are_rejected(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError):
            document_assembly(tmp_path / "child", _source(tmp_path), "fill0", "CLIENT", "Original")
        with pytest.raises(ValueError, match="unique parseable"):
            document_assembly(tmp_path, tmp_path / "helpers.c", "missing", "CLIENT", "Original")

    def test_concurrent_targets_are_not_lost(self, tmp_path: Path) -> None:
        file = _source(tmp_path)
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [
                pool.submit(document_assembly, tmp_path, file, "fill0", m, "Original")
                for m in ("SERVER", "CLIENT")
            ]
            for future in futures:
                future.result()
        assert {r.module for r in load_source_provenance(tmp_path)} == {"CLIENT", "SERVER"}

    def test_symlinked_store_follows_retargeted_directory(self, tmp_path: Path) -> None:
        stores: list[Path] = []
        for index, module in enumerate(("CLIENT", "SERVER")):
            root = tmp_path / f"project{index}"
            root.mkdir()
            document_assembly(
                root,
                _source(root),
                "fill0",
                module,
                f"evidence for {module}",
            )
            stores.append(root)
        link = tmp_path / "linked-project"
        try:
            link.symlink_to(stores[0], target_is_directory=True)
        except OSError:
            pytest.skip("symlinks unavailable on this host")
        assert [r.module for r in load_source_provenance(link)] == ["CLIENT"]
        link.unlink()
        link.symlink_to(stores[1], target_is_directory=True)
        assert [r.module for r in load_source_provenance(link)] == ["SERVER"]

    def test_symlink_escape_is_rejected(self, tmp_path: Path) -> None:
        file = _source(tmp_path)
        child = tmp_path / "child"
        child.mkdir()
        link = child / "helpers.c"
        link.symlink_to(file)
        with pytest.raises(ValueError):
            document_assembly(child, link, "fill0", "CLIENT", "Original")

    @pytest.mark.parametrize(
        "field,value", [("source_hash", '"wrong"'), ("status", '"EXACT"'), ("evidence", '""')]
    )
    def test_invalid_record_is_rejected_without_overwrite(
        self, tmp_path: Path, field: str, value: str
    ) -> None:
        file = _source(tmp_path)
        path = tmp_path / SOURCE_PROVENANCE_FILENAME
        content = (
            'format = 3\n[source.files]\n[source.definitions."helpers.c".fill0.CLIENT]\n'
            'source_hash = "' + "0" * 64 + '"\nevidence = "Original"\n'
        )
        lines = [line for line in content.splitlines() if not line.startswith(field + " =")]
        content = "\n".join([*lines, f"{field} = {value}", ""])
        path.write_text(content)
        with pytest.raises(ValueError):
            document_assembly(tmp_path, file, "fill0", "CLIENT", "Original")
        assert path.read_text() == content


class TestAssemblyLint:
    def test_evidence_scopes_to_file_symbol_target_and_current_body(self, tmp_path: Path) -> None:
        file = _source(tmp_path)
        cfg = ProjectConfig(root=tmp_path, reversed_dir=tmp_path, module="CLIENT")
        document_assembly(tmp_path, file, "fill0", "CLIENT", "Original macro at 0x401000")
        warnings = [m for _, c, m in lint_file(file, cfg).warnings if c == "W020"]
        assert len(warnings) == 1
        assert "other" in warnings[0]
        cfg.module = "SERVER"
        assert len([c for _, c, _ in lint_file(file, cfg).warnings if c == "W020"]) == 2
        cfg.module = "CLIENT"
        second = tmp_path / "second.c"
        second.write_text(SOURCE)
        assert len([c for _, c, _ in lint_file(second, cfg).warnings if c == "W020"]) == 2
        file.write_text(SOURCE.replace("eax, 0", "eax, 2"))
        assert len([c for _, c, _ in lint_file(file, cfg).warnings if c == "W020"]) == 2

    def test_current_provenance_allows_whole_function_naked_asm(self, tmp_path: Path) -> None:
        file = _source(tmp_path)
        file.write_text("__declspec(naked) void dump(void) { __asm { _emit 0x55 } }\n")
        document_assembly(tmp_path, file, "dump", "CLIENT", "Original assembly")
        cfg = ProjectConfig(root=tmp_path, reversed_dir=tmp_path, module="CLIENT")
        assert not any(c == "E023" for _, c, _ in lint_file(file, cfg).errors)
        file.write_text(file.read_text().replace("0x55", "0x56"))
        assert any(c == "E023" for _, c, _ in lint_file(file, cfg).errors)

    def test_stale_missing_and_foreign_records_are_visible(self, tmp_path: Path) -> None:
        from rebrew.lint.metadata_rules import check_W031_source_provenance

        file = _source(tmp_path)
        cfg = ProjectConfig(root=tmp_path, reversed_dir=tmp_path, module="CLIENT")
        cfg.target_modules = {"CLIENT", "SERVER"}
        for module in ("CLIENT", "SERVER"):
            document_assembly(tmp_path, file, "fill0", module, "Original")
        assert check_W031_source_provenance(cfg) == []
        file.write_text(SOURCE.replace("eax, 0", "eax, 2"))
        results = check_W031_source_provenance(cfg)
        assert len(results[0].warnings) == 1
        assert "stale" in results[0].warnings[0][2]
        assert "CLIENT:helpers.c:fill0" in results[0].warnings[0][2]
        file.unlink()
        assert "cannot be checked" in check_W031_source_provenance(cfg)[0].warnings[0][2]
        _source(tmp_path)
        document_assembly(tmp_path, file, "fill0", "REMOVED", "Original")
        assert "unknown target" in check_W031_source_provenance(cfg)[0].warnings[0][2]

    def test_malformed_store_never_exempts_assembly(self, tmp_path: Path) -> None:

        file = _source(tmp_path)
        cfg = ProjectConfig(root=tmp_path, reversed_dir=tmp_path, module="CLIENT")
        (tmp_path / SOURCE_PROVENANCE_FILENAME).write_text("format = 1.0\ndefinitions = {}")
        with pytest.raises(ValueError, match="format = 3"):
            lint_file(file, cfg)

    def test_legacy_source_encoding_uses_the_same_definition_hash(self, tmp_path: Path) -> None:
        file = _source(tmp_path)
        file.write_bytes(
            SOURCE.replace("__asm { mov eax, 0 }", "/* ü */ __asm { mov eax, 0 }").encode("cp1252")
        )
        cfg = ProjectConfig(root=tmp_path, reversed_dir=tmp_path, module="CLIENT")
        document_assembly(tmp_path, file, "fill0", "CLIENT", "Original macro")
        assert len([c for _, c, _ in lint_file(file, cfg).warnings if c == "W020"]) == 1

    def test_twin_bodies_are_documented_per_target(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.lint.metadata_rules import check_W031_source_provenance

        (tmp_path / "rebrew-project.toml").write_text(
            "".join(
                f'[targets.{name}]\nbinary = "{name}.exe"\nmodule = "{name.upper()}"\n'
                f'reversed_dir = "."\ndefines = ["REBREW_{name.upper()}"]\n'
                for name in ("gold", "tl")
            )
        )
        file = tmp_path / "twin.c"
        twin = (
            "#ifdef REBREW_GOLD\nvoid f(void)\n{\n\t__asm { mov eax, 1 }\n}\n"
            "#else\nvoid f(void)\n{\n\t__asm { mov eax, 2 }\n}\n#endif\n"
        )
        file.write_text(twin)
        monkeypatch.chdir(tmp_path)

        def findings(name: str) -> list[str]:
            cfg = load_config(tmp_path, target=name)
            results = [lint_file(file, cfg), *check_W031_source_provenance(cfg)]
            return [code for r in results for _, code, _ in r.warnings if code in {"W020", "W031"}]

        for name in ("gold", "tl"):
            assert findings(name) == ["W020"]
            result = CliRunner().invoke(
                app,
                ["source", "document-assembly", "twin.c", "--symbol", "f"]
                + ["--evidence", "Reviewed", "--target", name],
            )
            assert result.exit_code == 0, result.output
            assert findings(name) == []
        hashes = {r.module: r.source_hash for r in load_source_provenance(tmp_path)}
        assert len(set(hashes.values())) == 2
        file.write_text(twin.replace("eax, 2", "eax, 3"))
        assert findings("gold") == []
        assert sorted(findings("tl")) == ["W020", "W031"]

    def test_rename_follows_each_twin_body(self, tmp_path: Path) -> None:
        from rebrew.metadata.source_provenance import rename_source_provenance

        twin = "#ifdef A\nint f(void) { return 1; }\n#else\nint f(void) { return 2; }\n#endif\n"
        file = tmp_path / "twin.c"
        file.write_text(twin)
        for module, condition in (("A", ({"A": "1"}, set())), ("B", ({}, {"A"}))):
            document_assembly(tmp_path, file, "f", module, "Reviewed", condition=condition)
        renamed = twin.replace("int f(", "int g(")
        rename_source_provenance(tmp_path, {file: (twin, renamed)}, symbol_rename=("f", "g"))
        records = {r.module: (r.symbol, r.source_hash) for r in load_source_provenance(tmp_path)}
        first, second = definition_versions(renamed)["g"]
        assert records == {"A": ("g", first), "B": ("g", second)}

    def test_rename_merges_disjoint_evidence_for_interleaved_bodies(self, tmp_path: Path) -> None:
        from rebrew.metadata.source_provenance import rename_source_provenance

        file = tmp_path / "render.c"
        before = (
            "#if defined(A)\nint old(void) { return 1; }\n"
            "#elif defined(B)\nint kept(void) { /* old */ return 2; }\n"
            "#elif defined(C)\nint old(void) { return 3; }\n"
            "#else\nint kept(void) { return 4; }\n#endif\n"
        )
        file.write_text(before)
        all_defines = {"A", "B", "C"}
        for module, symbol in (("A", "old"), ("B", "kept"), ("C", "old"), ("D", "kept")):
            defines = {module: "1"} if module in all_defines else {}
            document_assembly(
                tmp_path,
                file,
                symbol,
                module,
                f"Reviewed {module}",
                condition=(defines, all_defines - defines.keys()),
            )
        recorded = {r.module: r.source_hash for r in load_source_provenance(tmp_path)}
        before = before.replace("return 3", "return 30").replace("return 4", "return 40")
        after = before.replace("old", "kept")
        edits: dict[Path, tuple[str, str]] = {file: (before, after)}
        rename_source_provenance(tmp_path, edits, symbol_rename=("old", "kept"), dry_run=True)
        assert {r.module: r.source_hash for r in load_source_provenance(tmp_path)} == recorded
        rename_source_provenance(tmp_path, edits, symbol_rename=("old", "kept"))
        records = {
            r.module: (r.symbol, r.source_hash, r.evidence)
            for r in load_source_provenance(tmp_path)
        }
        versions = definition_versions(after)["kept"]
        assert recorded["B"] != versions[1]
        assert records == {
            "A": ("kept", versions[0], "Reviewed A"),
            "B": ("kept", versions[1], "Reviewed B"),
            "C": ("kept", recorded["C"], "Reviewed C"),
            "D": ("kept", recorded["D"], "Reviewed D"),
        }

    @pytest.mark.parametrize("dry_run", [True, False])
    def test_rename_refuses_overlapping_evidence(self, tmp_path: Path, dry_run: bool) -> None:
        from rebrew.metadata.source_provenance import rename_source_provenance

        file = tmp_path / "overlap.c"
        before = "int old(void) { return 1; }\nint kept(void) { return 2; }\n"
        file.write_text(before)
        for symbol in ("old", "kept"):
            document_assembly(tmp_path, file, symbol, "CLIENT", f"Reviewed {symbol}")
        before_records = load_source_provenance(tmp_path)
        with pytest.raises(ValueError, match="overlap.c:kept.*CLIENT"):
            rename_source_provenance(
                tmp_path,
                {file: (before, before.replace("int old(", "int kept("))},
                symbol_rename=("old", "kept"),
                dry_run=dry_run,
            )
        assert load_source_provenance(tmp_path) == before_records

    def test_macro_assembly_belongs_to_the_functions_that_use_it(self, tmp_path: Path) -> None:
        file = tmp_path / "macro.c"
        file.write_text(
            "#define EMIT(a) \\\n\tdo { \\\n\t\t__asm { mov eax, a } /* one */ \\\n"
            "\t\t__asm { mov ebx, a } \\\n\t} while (0)\n#define TWICE(a) EMIT(a); EMIT(a)\n"
            "#define UNUSED __asm { nop }\n"
            "void direct(void)\n{\n\tEMIT(1);\n}\nvoid nested(void)\n{\n\tTWICE(2);\n}\n"
            "void plain(void)\n{\n}\n#undef EMIT\n"
        )
        cfg = ProjectConfig(root=tmp_path, reversed_dir=tmp_path, module="CLIENT")

        def lines() -> list[int]:
            return [line for line, code, _ in lint_file(file, cfg).warnings if code == "W020"]

        assert lines() == [10, 14]
        document_assembly(tmp_path, file, "direct", "CLIENT", "Original macro")
        assert lines() == [14]

    def test_macro_counts_only_where_it_expands(self, tmp_path: Path) -> None:
        file = tmp_path / "macro.c"
        file.write_text(
            "void EMIT(int);\n#define STOP __asm { int 3 }\n#define EMIT(a) __asm { mov eax, a }\n"
            "void used(void)\n{\n\tSTOP\n}\n#undef STOP\n"
            "int after(void)\n{\n\tint STOP = 0;\n\treturn STOP;\n}\n"
            "void *pointer(void)\n{\n\treturn EMIT;\n}\n"
            "void next_line(void)\n{\n\tEMIT\n\t(1);\n}\n"
        )
        cfg = ProjectConfig(root=tmp_path, reversed_dir=tmp_path, module="CLIENT")
        found = [line for line, code, _ in lint_file(file, cfg).warnings if code == "W020"]
        assert found == [6, 20]

    def test_naked_exemption_covers_only_the_documented_body(self, tmp_path: Path) -> None:
        naked = "__declspec(naked) void f(void)\n{\n\t__asm { mov eax, 1 }\n\t__asm { ret }\n}\n"
        file = tmp_path / "twin.c"
        file.write_text(f"#ifdef A\n{naked}#else\n{naked}#endif\n")
        cfg = ProjectConfig(root=tmp_path, reversed_dir=tmp_path, module="CLIENT")
        condition = ({"A": "1"}, set())
        document_assembly(tmp_path, file, "f", "CLIENT", "Reviewed", condition=condition)
        assert not [code for _, code, _ in lint_file(file, cfg).errors if code == "E023"]
        file.write_text(file.read_text().replace("eax, 1", "eax, 2", 1))
        assert [line for line, code, _ in lint_file(file, cfg).errors if code == "E023"] == [2]

    def test_flags_of_functions_do_not_move_evidence(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.lint.metadata_rules import check_W031_source_provenance
        from rebrew.metadata.functions import record_function_identity, update_field

        (tmp_path / "rebrew-project.toml").write_text(
            "".join(
                f'[targets.{name}]\nbinary = "{name}.exe"\nmodule = "{name.upper()}"\n'
                f'reversed_dir = "."\ndefines = ["{name.upper()}"]\n'
                for name in ("gold", "tl")
            )
        )
        file = tmp_path / "twin.c"
        file.write_text(
            "#ifdef GOLD\nvoid f(void)\n{\n\t__asm { mov eax, 1 }\n}\n"
            "#else\nvoid f(void)\n{\n}\n#endif\n"
            "void g(void)\n{\n#ifdef TL\n\t__asm { nop }\n#endif\n}\n"
        )
        for module, name, va, flags in (
            ("GOLD", "f", 0x401000, "/O2 /DGOLD"),
            ("GOLD", "g", 0x402000, "/O2"),
            ("TL", "g", 0x403000, "/O2 /DTL"),
        ):
            record_function_identity(
                tmp_path,
                module=module,
                va=va,
                file="twin.c",
                name=name,
                symbol=f"_{name}",
                kind="FUNCTION",
                size=8,
            )
            update_field(tmp_path, va, "cflags", flags, module)
        monkeypatch.chdir(tmp_path)
        cfg = load_config(tmp_path, target="gold")
        args = ["source", "document-assembly", "twin.c", "--symbol", "f", "--target", "gold"]
        result = CliRunner().invoke(app, [*args, "--evidence", "Reviewed"])
        assert result.exit_code == 0, result.output
        shared: dict[str, dict[str, str]] = {}
        found = lint_file(file, cfg, provenance_hashes_cache=shared).warnings
        assert [code for _, code, _ in found if code == "W020"] == []
        assert check_W031_source_provenance(cfg, provenance_hashes_cache=shared) == []

    def test_commented_macro_inside_a_function_keeps_the_function(self) -> None:
        source = (
            "void f(void)\n{\n#define M(a) \\\n\tdo { \\\n\t\t__asm { mov eax, a } /* u */ \\\n"
            "\t\t__asm { mov ebx, a } \\\n\t} while (0)\n\tM(1);\n}\nvoid g(void) {}\n"
        )
        hashes = function_definition_hashes(source)
        assert set(hashes) == {"f", "g"}
        body = source[: source.index("void g")].rstrip("\n")
        assert hashes["f"] == hashlib.sha256(body.encode()).hexdigest()


class TestDocumentAssemblyCLI:
    def test_umbrella_record_preview_clear_and_required_choice(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _source(tmp_path)
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\nname = "probe"\ndefault_target = "client"\n'
            '[targets.client]\nbinary = "original.exe"\nmodule = "CLIENT"\nreversed_dir = "."\n'
            '[compiler]\nprofile = "msvc-6.0"\n'
        )
        monkeypatch.chdir(tmp_path)
        runner = CliRunner()
        args = [
            "source",
            "document-assembly",
            "helpers.c",
            "--symbol",
            "fill0",
            "--json",
            "--target",
            "client",
        ]
        assert runner.invoke(app, args).exit_code != 0
        preview = runner.invoke(app, [*args, "--evidence", "Original macro", "--dry-run"])
        assert preview.exit_code == 0, preview.output
        assert cli_payload(preview)["dry_run"]
        assert not (tmp_path / SOURCE_PROVENANCE_FILENAME).exists()
        recorded = runner.invoke(app, [*args, "--evidence", "Original macro"])
        assert recorded.exit_code == 0, recorded.output
        assert cli_payload(recorded)["module"] == "CLIENT"
        assert [r.symbol for r in load_source_provenance(tmp_path)] == ["fill0"]
        cleared = runner.invoke(app, [*args, "--clear"])
        assert cleared.exit_code == 0, cleared.output
        assert load_source_provenance(tmp_path) == ()


class TestRenameProvenance:
    def _plan(self, root: Path, *, move: bool = False) -> tuple[ProjectConfig, RenamePlan]:
        from rebrew.source.rename_ops import plan_symbol_rename

        cfg = ProjectConfig(root=root, reversed_dir=root, module="CLIENT")
        return cfg, plan_symbol_rename(
            cfg,
            "fill0",
            "fill",
            store="function",
            definition_file=root / "helpers.c",
            require_ack=False,
            rename_file=move,
            new_filename="renamed.c" if move else None,
        )

    @pytest.mark.parametrize("stale", [False, True])
    def test_rename_preserves_targets_callers_and_stale_evidence(
        self, tmp_path: Path, stale: bool
    ) -> None:
        from rebrew.source.rename_ops import apply_rename_plan

        file = _source(tmp_path)
        file.write_text(SOURCE + "void caller(void) { fill0(); __asm { nop } }\n")
        for symbol in ("fill0", "caller"):
            for module in ("CLIENT", "SERVER"):
                document_assembly(tmp_path, file, symbol, module, f"Original {symbol} macro")
        old = {(r.symbol, r.module): r for r in load_source_provenance(tmp_path)}
        if stale:
            file.write_text(file.read_text().replace("mov eax, 0", "mov eax, 2"))
        cfg, plan = self._plan(tmp_path)
        apply_rename_plan(cfg, plan)
        hashes = function_definition_hashes(file.read_text())
        records = load_source_provenance(tmp_path)
        assert {(r.symbol, r.module) for r in records} == {
            (s, m) for s in ("fill", "caller") for m in ("CLIENT", "SERVER")
        }
        for record in records:
            before = old[("fill0" if record.symbol == "fill" else record.symbol, record.module)]
            assert record.evidence == before.evidence
            if stale and record.symbol == "fill":
                assert record.source_hash == before.source_hash != hashes[record.symbol]
            else:
                assert record.source_hash == hashes[record.symbol]

    def test_file_move_and_definition_name_follow_the_same_rename(self, tmp_path: Path) -> None:
        from rebrew.source.rename_ops import apply_rename_plan

        file = _source(tmp_path)
        document_assembly(tmp_path, file, "fill0", "CLIENT", "Original macro")
        cfg, plan = self._plan(tmp_path, move=True)
        apply_rename_plan(cfg, plan)
        new_file = tmp_path / "renamed.c"
        assert new_file.exists() and not file.exists()
        (record,) = load_source_provenance(tmp_path)
        assert (record.file, record.symbol) == ("renamed.c", "fill")
        assert record.source_hash == function_definition_hashes(new_file.read_text())["fill"]

    def test_corrupt_store_is_rejected_before_sources_change(self, tmp_path: Path) -> None:
        from rebrew.source.rename_ops import RenameError, apply_rename_plan

        file = _source(tmp_path)
        path = tmp_path / SOURCE_PROVENANCE_FILENAME
        cfg, plan = self._plan(tmp_path)
        path.write_text("invalid = [")
        with pytest.raises(RenameError, match="provenance"):
            apply_rename_plan(cfg, plan)
        assert file.read_text() == SOURCE
        assert path.read_text() == "invalid = ["

    def test_existing_destination_evidence_is_not_overwritten(self, tmp_path: Path) -> None:
        from rebrew.source.rename_ops import RenameError, apply_rename_plan

        file = _source(tmp_path)
        file.write_text(SOURCE + "void fill(void) { __asm { nop } }\n")
        document_assembly(tmp_path, file, "fill", "CLIENT", "Other reviewed macro")
        file.write_text(SOURCE)
        document_assembly(tmp_path, file, "fill0", "CLIENT", "Original macro")
        cfg, plan = self._plan(tmp_path)
        before = (tmp_path / SOURCE_PROVENANCE_FILENAME).read_bytes()
        with pytest.raises(RenameError, match="provenance"):
            apply_rename_plan(cfg, plan)
        assert file.read_text() == SOURCE
        assert (tmp_path / SOURCE_PROVENANCE_FILENAME).read_bytes() == before

    def test_failed_provenance_write_restores_the_source_and_move(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.source.rename_ops import RenameError, apply_rename_plan

        file = _source(tmp_path)
        document_assembly(tmp_path, file, "fill0", "CLIENT", "Original macro")
        path = tmp_path / SOURCE_PROVENANCE_FILENAME
        before = path.read_bytes()
        cfg, plan = self._plan(tmp_path, move=True)

        def fail_write(*args: object, **kwargs: object) -> None:
            raise OSError("cannot write provenance")

        monkeypatch.setattr("rebrew.metadata.files.atomic_write_locked", fail_write)
        with pytest.raises(RenameError, match="cannot write provenance"):
            apply_rename_plan(cfg, plan)
        assert file.read_text() == SOURCE
        assert not (tmp_path / "renamed.c").exists()
        assert path.read_bytes() == before

    def test_data_rename_refreshes_current_evidence_in_users(self, tmp_path: Path) -> None:
        from rebrew.source.rename_ops import apply_rename_plan, plan_symbol_rename

        file = _source(tmp_path)
        file.write_text("int counter;\n" + SOURCE.replace("mov eax, 1", "mov eax, counter"))
        document_assembly(tmp_path, file, "other", "CLIENT", "Original macro")
        cfg = ProjectConfig(root=tmp_path, reversed_dir=tmp_path, module="CLIENT")
        plan = plan_symbol_rename(cfg, "counter", "total", store="data", require_ack=False)
        apply_rename_plan(cfg, plan)
        (record,) = load_source_provenance(tmp_path)
        assert record.symbol == "other" and "mov eax, total" in file.read_text()
        assert record.source_hash == function_definition_hashes(file.read_text())["other"]


@pytest.mark.parametrize(
    "type_name",
    [
        "char*",
        "const char *",
        "unsigned int",
        "struct Item*",
        "ALIAS*",
        "int (*)(int)",
        "int (*)(int, char*)",
        "char (*)[4]",
        "char (*)[sizeof(va_arg(ap, char*))]",
        "char (*)[sizeof(*va_arg(ap, char*))]",
        "char (*)[sizeof(0, va_arg(ap, char*))]",
        "char (*)[sizeof(va_arg(ap, char (*)[sizeof(va_arg(ap, char*))]))]",
    ],
)
def test_definition_hash_accepts_va_arg_types_without_changing_raw_hash(type_name: str) -> None:
    import hashlib

    body = (
        "void pick(int id, ...) { va_list ap; va_start(ap,id); va_arg(ap, "
        + type_name
        + "); va_end(ap); }"
    )
    source = "/* ü before body: va_arg(ap, broken*) */\n" + body + "\n"
    assert function_definition_hashes(source) == {"pick": hashlib.sha256(body.encode()).hexdigest()}
    assert function_definition_hashes(source + source) == {}


def test_definition_hash_selects_conditional_statement_openers() -> None:
    body = """\
void pick(int a, int b) {
#if !defined(FIRST) && !defined(SECOND)
    if (a) {
#else
#if defined(FIRST)
    if (b) {
#else
    if (a + b) {
#endif
#endif
#ifdef UNKNOWN_HEADER_MACRO
        a++;
#else
        b++;
#endif
        __asm { mov eax, 1 }
    }
}"""
    source = "/* ü before body */\n" + body + "\n"
    expected = {"pick": hashlib.sha256(body.encode()).hexdigest()}
    assert function_definition_hashes(source, ({}, {"FIRST", "SECOND"})) == expected
    assert function_definition_hashes(source, ({"FIRST": "1"}, {"SECOND"})) == expected
    assert function_definition_hashes(source, ({"SECOND": "1"}, {"FIRST"})) == expected
    assert function_definition_hashes(source, ({}, set())) == {}
    assert function_definition_hashes(source + source, ({}, {"FIRST", "SECOND"})) == {}
    broken = source.replace("if (b) {", "if (b) { +")
    assert function_definition_hashes(broken, ({"FIRST": "1"}, {"SECOND"})) == {}


def test_definition_hash_selects_conditional_opener_without_else() -> None:
    source = "void pick(int ok) {\n#if FLAG\nif (ok) {\n#endif\nreturn;\n#if FLAG\n}\n#endif\n}"
    expected = {"pick": hashlib.sha256(source.encode()).hexdigest()}
    assert function_definition_hashes(source, ({"FLAG": "1"}, set())) == expected
    assert function_definition_hashes(source, ({}, {"FLAG"})) == expected


@pytest.mark.parametrize(
    "expression",
    [
        "va_arg(ap +, char*)",
        "va_arg(ap char*)",
        "va_arg(ap, char* +)",
        "va_arg(ap, char (*)[sizeof(*va_arg(ap, char* +))])",
        "va_arg(ap, char* junk +)",
        "va_arg(, char*)",
        "va_arg(ap,)",
        "va_arg(ap, char*, int)",
        "va_arg(ap, char*",
        "va_arg(ap,char*); return +",
    ],
)
def test_va_arg_normalization_does_not_admit_malformed_bodies(expression: str) -> None:
    source = "void broken(int id, ...) { " + expression + "; }"
    assert "broken" not in function_definition_hashes(source)


KR_DEFINITIONS = """\
#ifndef local
#  define local static
#endif

local int unzlocal_getByte(fin,pi)
	FILE *fin;
	int *pi;
{
	return 0;
}

extern int ZEXPORT unzStringFileNameCompare (fileName1,fileName2,iCaseSensitivity)
	const char* fileName1;
	const char* fileName2;
	int iCaseSensitivity;
{
	return strcmp(fileName1,fileName2);
}

extern int ZEXPORT unzeof (file)
	unzFile file;
{
	return 0;
}
"""

_COMPARE = """\
extern int ZEXPORT unzStringFileNameCompare (fileName1,fileName2,iCaseSensitivity)
	const char* fileName1;
	const char* fileName2;
	int iCaseSensitivity;
{
	return strcmp(fileName1,fileName2);
}
"""


def test_kr_header_macros_hash_the_definition_bytes() -> None:
    import hashlib

    hashes = function_definition_hashes(KR_DEFINITIONS)
    assert set(hashes) == {
        "unzlocal_getByte",
        "unzStringFileNameCompare",
        "unzeof",
    }
    assert (
        hashes["unzStringFileNameCompare"]
        == hashlib.sha256(_COMPARE.rstrip("\n").encode()).hexdigest()
    )


@pytest.mark.parametrize(
    "source",
    [
        "extern int ZEXPORT unzStringFileNameCompare (const char* fileName1, const char* fileName2, int iCaseSensitivity);\n",
        "/* extern int ZEXPORT unzStringFileNameCompare (fileName1) const char* fileName1; { return 0; } */\n",
        "extern int ZEXPORT unzStringFileNameCompare (const char *fileName1);\n{ return 0; }\n",
        "int unzStringFileNameCompare;\n",
        KR_DEFINITIONS + "\n" + _COMPARE,
        "extern int ZEXPORT unzStringFileNameCompare (fileName1)\n\tconst char* fileName1;\n{ return +; }\n",
        "extern int ZEXPORT unzStringFileNameCompare( {\n\treturn 0;\n}\n",
        "#define local static +\nlocal int unzStringFileNameCompare (a)\n\tint a;\n{ return a; }\n",
    ],
)
def test_kr_hash_refuses_non_definitions(source: str) -> None:
    assert "unzStringFileNameCompare" not in function_definition_hashes(source)


def test_va_arg_hashes_preserve_comments_literals_and_utf8_coordinates() -> None:
    import hashlib

    from rebrew.c_syntax.parser import mask_va_arg_types

    body = 'void pick(int id, ...) { const char* s="va_arg(ap, broken*)"; /* va_arg(ap, broken*) */ va_arg(ap,\n const char* /* ü */); }'
    source = "/* ü */\n" + body
    parsed = mask_va_arg_types(source)
    assert len(parsed.encode()) == len(source.encode())
    assert [i for i, b in enumerate(parsed.encode()) if b == 10] == [
        i for i, b in enumerate(source.encode()) if b == 10
    ]
    assert '"va_arg(ap, broken*)"' in parsed and "/* va_arg(ap, broken*) */" in parsed
    assert function_definition_hashes(source) == {"pick": hashlib.sha256(body.encode()).hexdigest()}
    changed = source.replace("/* ü */);", "/* é */);")
    assert function_definition_hashes(source) != function_definition_hashes(changed)


@pytest.mark.parametrize("dry_run", [False, True])
def test_rename_without_relevant_provenance_skips_roundtrip(tmp_path: Path, dry_run: bool) -> None:
    from unittest.mock import patch

    from rebrew.metadata.source_provenance import rename_source_provenance

    other = _source(tmp_path)
    document_assembly(tmp_path, other, "fill0", "CLIENT", "Original macro")
    unrelated = tmp_path / "unrelated.c"
    before = "int f(void) { return 1; }\n"
    after = "int g(void) { return 1; }\n"
    unrelated.write_text(before)
    store = tmp_path / SOURCE_PROVENANCE_FILENAME
    original = store.read_bytes()
    with patch(
        "rebrew.metadata.source_provenance.load_metadata_for_write", side_effect=AssertionError
    ):
        rename_source_provenance(tmp_path, {unrelated: (before, after)}, dry_run=dry_run)
    assert store.read_bytes() == original
    assert len(load_source_provenance(tmp_path)) == 1


def test_clear_source_read_cache_drops_paths_memo_too() -> None:
    # The paths memo shares the read cache's invalidation contract: a forced
    # re-parse must not leave a stale definition-path set behind.
    from rebrew.metadata import source_provenance as provenance

    key = (Path("store"), "name", Path("root"), (("part", 1, 0, 0, 0),))
    provenance._READ_CACHE[key] = ((), ())
    provenance._PATHS_CACHE[key] = (frozenset({"a.c"}), frozenset())
    provenance.clear_source_read_cache()
    assert provenance._READ_CACHE == {}
    assert provenance._PATHS_CACHE == {}


def test_source_write_invalidates_read_caches(tmp_path: Path) -> None:
    # A writer here replaces the store under the write lock; a same-process
    # read afterwards must not serve the pre-write memos or doc parse.
    from rebrew.metadata import source_provenance as provenance
    from rebrew.metadata.functions import load_metadata

    store_path = tmp_path / "rebrew-functions.toml"
    store_path.write_text("format = 3\n", encoding="utf-8")
    load_metadata(tmp_path, deepcopy=False)
    key = (store_path, "rebrew-functions.toml", tmp_path, ())
    provenance._READ_CACHE[key] = ((), ())
    provenance._PATHS_CACHE[key] = (frozenset({"stale.c"}), frozenset())
    provenance._invalidate_after_write(store_path)
    assert provenance._READ_CACHE == {}
    assert provenance._PATHS_CACHE == {}
    assert load_metadata(tmp_path, deepcopy=False) == {}
