"""Address-only sources bind syntax; dedicated stores own every other field."""

import json
from types import SimpleNamespace
from typing import Any
lazy from pathlib import Path

import pytest
from source_util import write_store_fixture

from rebrew.errors import RebrewError
from rebrew.metadata.bindings import (
    SourceRefusal,
    iter_source_bindings,
    read_source_bindings,
    source_bindings,
)
from rebrew.metadata.data import save_data_metadata
from rebrew.metadata.functions import record_function_identity, update_field
from rebrew.metadata.source_provenance import load_source_files, set_source_file
from rebrew.source.register import plan_registration


def _record(root: Path, module: str, va: int, file: str, name: str, size: int = 7) -> None:
    record_function_identity(
        root,
        module=module,
        va=va,
        file=file,
        name=name,
        symbol="_" + name,
        kind="FUNCTION",
        size=size,
    )


class TestSourceBindings:
    @pytest.mark.parametrize("names", [("stale", "right"), ("right", "stale")])
    def test_conflicting_anchors_refuse_in_either_order(
        self, tmp_path: Path, names: tuple[str, str]
    ) -> None:
        source = tmp_path / "f.c"
        source.write_text(
            "".join(
                f"/* ADDRESS: GAME 0x1000 */\nint {name}(void) {{ return 0; }}\n" for name in names
            )
        )
        _record(tmp_path, "GAME", 0x1000, "f.c", "right")
        with pytest.raises(ValueError, match="address anchor"):
            read_source_bindings(source, "GAME", metadata_dir=tmp_path)

    def test_anchor_module_case_cannot_bypass_stored_source_conflict(self, tmp_path: Path) -> None:
        source = tmp_path / "other.c"
        source.write_text("// ADDRESS: game 0x1000\nint other(void) { return 0; }\n")
        _record(tmp_path, "GAME", 0x1000, "owner.c", "owner")

        with pytest.raises(ValueError, match="conflicts with the stored source binding"):
            read_source_bindings(source, target_name="GAME", metadata_dir=tmp_path)

    def test_anchor_module_case_respects_retired_identity(self, tmp_path: Path) -> None:
        from rebrew.metadata.binding_history import change_source_binding

        source = tmp_path / "owner.c"
        source.write_text("// ADDRESS: game 0x1000\nint owner(void) { return 0; }\n")
        _record(tmp_path, "GAME", 0x1000, "owner.c", "owner")
        change_source_binding(tmp_path, "GAME", 0x1000, reason="wrong identity")

        assert read_source_bindings(source, target_name="GAME", metadata_dir=tmp_path) == []

    def test_batch_conflict_refuses_the_batch(self, tmp_path: Path) -> None:
        source = tmp_path / "f.c"
        source.write_text("// ADDRESS: S 0x1000\nint f(void) { return 0; }\n")
        _record(tmp_path, "S", 0x1000, ".scratch/f.c", "f")
        valid = tmp_path / "g.c"
        valid.write_text("// ADDRESS: S 0x2000\nint g(void) { return 1; }\n")

        with pytest.raises(
            ValueError,
            match="address anchor conflicts with the stored source binding '.scratch/f.c'",
        ) as refused:
            iter_source_bindings([source, valid], metadata_dir=tmp_path)
        assert str(source) in str(refused.value)

    def test_invalid_anchor_reports_source_path(self, tmp_path: Path) -> None:
        source = tmp_path / "misplaced.c"
        source.write_text("// ADDRESS: S 0x1000\n#include <string.h>\nint f(void) { return 1; }\n")

        with pytest.raises(ValueError, match="address must precede") as error:
            read_source_bindings(source, metadata_dir=tmp_path)

        assert str(source) in str(error.value)
        assert "line 1" in str(error.value)

    def test_metadata_only_and_anchored_definitions_coexist(self, tmp_path: Path) -> None:
        source = tmp_path / "both.c"
        source.write_text(
            "int first(void) { return 1; }\n// ADDRESS: S 0x2000\nint second(void) { return 2; }\n"
        )
        _record(tmp_path, "S", 0x1000, "both.c", "first", 5)
        _record(tmp_path, "S", 0x2000, "both.c", "second", 8)
        update_field(tmp_path, 0x2000, "cflags", "/O1", module="S")
        bindings = read_source_bindings(source, metadata_dir=tmp_path)
        assert {(b.name, b.va, b.size, b.cflags) for b in bindings} == {
            ("first", 0x1000, 5, ""),
            ("second", 0x2000, 8, "/O1"),
        }

    def test_multiple_targets_for_functions_and_data(self, tmp_path: Path) -> None:
        source = tmp_path / "shared.c"
        source.write_text(
            "// ADDRESS: S 0x1000\n// ADDRESS: C 0x2000\nint f(void) { return g; }\n"
            "// ADDRESS: S 0x3000\n// ADDRESS: C 0x4000\nconst int g = 3;\n"
        )
        _record(tmp_path, "S", 0x1000, "shared.c", "f", 7)
        _record(tmp_path, "C", 0x2000, "shared.c", "f", 9)
        save_data_metadata(
            tmp_path,
            {
                ("S", 0x3000): {"file": "shared.c", "name": "g", "kind": "DATA", "size": 4},
                ("C", 0x4000): {"file": "shared.c", "name": "g", "kind": "DATA", "size": 4},
            },
            expected_hash=None,
        )
        for module, addresses in [("S", {0x1000, 0x3000}), ("C", {0x2000, 0x4000})]:
            bindings = read_source_bindings(source, target_name=module, metadata_dir=tmp_path)
            assert {b.va for b in bindings} == addresses
            assert sum(b.is_data for b in bindings) == 1

    @pytest.mark.parametrize(
        "tag",
        [
            "FUNCTION: S 0x1000",
            "SIZE: 12",
            "CFLAGS: /O2",
            "SOURCE: naked",
            "STRUCT: State",
            "CALLERS: send",
            "STATUS: EXACT",
            "STATUS_HISTORY: forged",
            "SUPPORT: S link shim",
        ],
    )
    def test_old_source_metadata_is_rejected(self, tmp_path: Path, tag: str) -> None:
        source = tmp_path / "f.c"
        source.write_text(f"// {tag}\nint f(void) {{ return 0; }}\n")
        _record(tmp_path, "S", 0x1000, "f.c", "f")
        with pytest.raises(ValueError, match="not a source field"):
            read_source_bindings(source, metadata_dir=tmp_path)

    @pytest.mark.parametrize(
        ("text", "line"),
        [
            ("/* f */\n// STATUS: EXACT\nint f(void) { return 0; }\n", 2),
            ("// ADDRESS: S nope\nint f(void) { return 0; }\n", None),
        ],
        ids=["forbidden-comment", "unparsable-anchor"],
    )
    def test_a_refusal_carries_its_source_and_line(
        self, tmp_path: Path, text: str, line: int | None
    ) -> None:
        """The path and line ride the refusal as fields, not only in its message."""
        source = tmp_path / "f.c"
        source.write_text(text)
        _record(tmp_path, "S", 0x1000, "f.c", "f")
        with pytest.raises(SourceRefusal) as refused:
            read_source_bindings(source, metadata_dir=tmp_path)
        assert (refused.value.path, refused.value.line) == (str(source), line)
        payload = refused.value.to_dict()
        assert (payload["path"], payload.get("line")) == (str(source), line)
        rebuilt = RebrewError.from_dict(payload)
        assert isinstance(rebuilt, SourceRefusal)
        assert (rebuilt.path, rebuilt.line) == (str(source), line)

    def test_state_comes_from_metadata_even_with_multiple_function_rows(
        self, tmp_path: Path
    ) -> None:
        source = tmp_path / "f.c"
        source.write_text("int f(void) { return 0; }\nint g(void) { return 1; }\n")
        for va, name in [(0x1000, "f"), (0x2000, "g")]:
            _record(tmp_path, "S", va, "f.c", name)
        for key, value in [("source", "naked"), ("struct", "State"), ("callers", "send")]:
            update_field(tmp_path, 0x1000, key, value, module="S")
        bindings = {b.name: b for b in read_source_bindings(source, metadata_dir=tmp_path)}
        assert (bindings["f"].source, bindings["f"].struct, bindings["f"].callers) == (
            "naked",
            "State",
            "send",
        )
        assert bindings["g"].source == ""

    def test_pre_read_source_controls_binding(self, tmp_path: Path) -> None:
        source = tmp_path / "f.c"
        source.write_text("int stale(void) { return 0; }\n")
        text = "// ADDRESS: S 0x1000\nint current(void) { return 1; }\n"
        assert source_bindings(text, source, None, None, None)[0].name == "current"

    def test_conflicting_name_is_not_silently_rebound(self, tmp_path: Path) -> None:
        source = tmp_path / "f.c"
        source.write_text("// ADDRESS: S 0x1000\nint wrong(void) { return 0; }\n")
        _record(tmp_path, "S", 0x1000, "f.c", "right")
        # A read skips the record and keeps the rest of the tree readable; a writer refuses.
        from rebrew.metadata.bindings import (
            BindingConflictError,
            binding_conflicts,
            strict_bindings,
        )

        with binding_conflicts() as skipped:
            assert read_source_bindings(source, metadata_dir=tmp_path) == []
        assert skipped == {("S", 0x1000)}
        with strict_bindings(), pytest.raises(BindingConflictError, match="metadata names"):
            read_source_bindings(source, metadata_dir=tmp_path)

    def test_conflict_filter_keeps_neighbors_and_data_at_same_address(self, tmp_path: Path) -> None:
        from rebrew.metadata.bindings import binding_conflicts

        text = "".join(
            f"/* ADDRESS: S 0x{va:x} */\nint f{va}(void) {{ return 0; }}\n"
            for va in reversed(range(4096, 4102))
        )
        rows = {
            ("S", va): {"file": "f.c", "name": f"f{va}" if va % 2 else "old", "kind": "FUNCTION"}
            for va in range(4096, 4102)
        }
        data = {"file": "f.c", "name": "g", "kind": "DATA"}
        with binding_conflicts() as skipped:
            result = source_bindings(
                text,
                tmp_path / "f.c",
                "S",
                None,
                tmp_path,
                function_entries=rows,
                data_entries={("S", 4096): data},
                preloaded_data_rows=[("S", 4096, data)],
            )
        assert [row.name for row in result] == ["f4101", "f4099", "f4097", "g"]
        assert skipped == {("S", 4096), ("S", 4098), ("S", 4100)}

    def test_old_store_schema_has_no_reader(self, tmp_path: Path) -> None:
        source = tmp_path / "f.c"
        source.write_text("int f(void) { return 0; }\n")
        (tmp_path / "rebrew-functions.toml").write_text(
            'format = 1\n["S.0x1000"]\nfile="f.c"\nmarker_type="FUNCTION"\n'
        )
        with pytest.raises(ValueError, match="format = 3"):
            read_source_bindings(source, metadata_dir=tmp_path)

    def test_regular_body_comments_are_not_metadata(self, tmp_path: Path) -> None:
        source = tmp_path / "f.c"
        source.write_text(
            "// ADDRESS: S 0x1000\nint f(void) {\n// NOTE: this explains code\nreturn 0;\n}\n"
        )
        assert read_source_bindings(source)[0].name == "f"


class TestRegistration:
    def test_several_files_register_in_one_store_write(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app
        from rebrew.metadata.functions import load_metadata
        from rebrew.source import register

        (tmp_path / "rebrew-project.toml").write_text("", encoding="utf-8")
        cfg = SimpleNamespace(
            root=tmp_path, metadata_dir=tmp_path, target_modules={"GAME"}, library_modules=set()
        )
        sources = []
        for index, name in enumerate(("a", "b", "c"), start=1):
            path = tmp_path / f"{name}.c"
            path.write_text(
                f"/* ADDRESS: GAME {index:#x}000 */\nint {name}(void) {{ return 0; }}\n"
            )
            sources.append(str(path))
        writes: list[int] = []
        record = register.record_function_rows

        def counted(metadata_dir: Path, rows: list[dict[str, Any]]) -> Any:
            writes.append(len(rows))
            return record(metadata_dir, rows)

        monkeypatch.setattr("rebrew.source.register.require_config", lambda **kwargs: cfg)
        monkeypatch.setattr("rebrew.source.register.record_function_rows", counted)
        support = ["source", "register", *sources, "--support", "why", "--json"]
        assert CliRunner().invoke(app, support).exit_code == 2
        result = CliRunner().invoke(app, ["source", "register", *sources, "--json"])
        assert result.exit_code == 0, result.output
        assert json.loads(result.stdout)["functions"] == 3
        assert writes == [3]
        assert {va: row["file"] for (_, va), row in load_metadata(tmp_path).items()} == {
            0x1000: "a.c",
            0x2000: "b.c",
            0x3000: "c.c",
        }

    def test_a_source_changed_while_planning_refuses_a_functions_only_write(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The planned rows came from text that is no longer on disk."""
        from typer.testing import CliRunner

        from rebrew.app.main import app
        from rebrew.metadata.functions import load_metadata
        from rebrew.source import register

        (tmp_path / "rebrew-project.toml").write_text("", encoding="utf-8")
        cfg = SimpleNamespace(
            root=tmp_path, metadata_dir=tmp_path, target_modules={"GAME"}, library_modules=set()
        )
        source = tmp_path / "a.c"
        source.write_text("/* ADDRESS: GAME 0x1000 */\nint f(void) { return 0; }\n")
        real_plan = register.plan_registration

        def plan_then_edit(cfg_arg: Any, paths: list[Path]) -> Any:
            planned = real_plan(cfg_arg, paths)
            source.write_text("/* ADDRESS: GAME 0x1000 */\nint g(void) { return 0; }\n")
            return planned

        monkeypatch.setattr("rebrew.source.register.require_config", lambda **kwargs: cfg)
        monkeypatch.setattr("rebrew.source.register.plan_registration", plan_then_edit)
        result = CliRunner().invoke(app, ["source", "register", str(source), "--json"])
        assert result.exit_code == 2, result.output
        assert load_metadata(tmp_path) == {}

    @pytest.mark.parametrize("backend", ["toml", "sqlite"])
    @pytest.mark.parametrize("invalid_kind", [True, False], ids=["invalid-kind", "writer-failure"])
    def test_mixed_registration_keeps_both_stores_on_failure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, backend: str, invalid_kind: bool
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app
        from rebrew.metadata.data import load_data_metadata
        from rebrew.metadata.functions import load_metadata
        from rebrew.metadata.storage import metadata_store

        (tmp_path / "rebrew-project.toml").write_text(
            f'[metadata]\nbackend = "{backend}"\n', encoding="utf-8"
        )
        cfg = SimpleNamespace(
            root=tmp_path, metadata_dir=tmp_path, target_modules={"GAME"}, library_modules=set()
        )
        _record(tmp_path, "GAME", 0x3000, "old.c", "old")
        if invalid_kind:
            metadata_store(tmp_path / "rebrew-data.toml").write(
                {"format": 2, "GAME.0x2000": {"kind": "FUNCTION"}}, "test"
            )
        before_functions = load_metadata(tmp_path)
        before_data = load_data_metadata(tmp_path)
        source = tmp_path / "mixed.c"
        source.write_text(
            "/* ADDRESS: GAME 0x1000 */\nint function(void) { return 0; }\n"
            "/* ADDRESS: GAME 0x2000 */\nint variable = 42;\n",
            encoding="utf-8",
        )

        def fail_data_write(*args: Any, **kwargs: Any) -> None:
            raise OSError("data writer failed")

        monkeypatch.setattr("rebrew.source.register.require_config", lambda **kwargs: cfg)
        if not invalid_kind:
            monkeypatch.setattr("rebrew.source.register.record_data_rows", fail_data_write)
        result = CliRunner().invoke(app, ["source", "register", str(source), "--json"])
        assert result.exit_code == 2, result.output
        assert ("kind must be" if invalid_kind else "data writer failed") in result.output
        assert load_metadata(tmp_path) == before_functions
        assert load_data_metadata(tmp_path) == before_data

    @pytest.mark.parametrize("has_owner", [False, True], ids=["configured-spelling", "other-owner"])
    def test_registration_uses_the_canonical_module(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, has_owner: bool
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app
        from rebrew.metadata.functions import load_metadata

        module = "GAME" if has_owner else "game"
        (tmp_path / "rebrew-project.toml").write_text("", encoding="utf-8")
        cfg = SimpleNamespace(
            root=tmp_path, metadata_dir=tmp_path, target_modules={module}, library_modules=set()
        )
        if has_owner:
            _record(tmp_path, module, 0x1000, "owner.c", "owner")
        source = tmp_path / "other.c"
        source.write_text(
            f"/* ADDRESS: {module.swapcase()} 0x1000 */\nint other(void) {{ return 0; }}\n",
            encoding="utf-8",
        )
        monkeypatch.setattr("rebrew.source.register.require_config", lambda **kwargs: cfg)
        result = CliRunner().invoke(app, ["source", "register", str(source), "--json"])
        assert result.exit_code == (2 if has_owner else 0), result.output
        if has_owner:
            assert "already belongs to owner.c" in result.output
        rows = load_metadata(tmp_path)
        assert set(rows) == {(module, 0x1000)}
        assert rows[(module, 0x1000)]["file"] == ("owner.c" if has_owner else "other.c")

    @pytest.mark.parametrize("module", ["LIB", "lib"])
    def test_library_registration_uses_project_relative_provider_identity(
        self, tmp_path: Path, module: str
    ) -> None:
        metadata = tmp_path / "src"
        metadata.mkdir()
        source = tmp_path / "vendor.c"
        source.write_text(f"// ADDRESS: {module} 0x1000\nint library(void) {{ return 0; }}\n")
        cfg = SimpleNamespace(
            root=tmp_path,
            metadata_dir=metadata,
            target_modules={"GAME"},
            library_modules={"LIB"},
            external_libs={},
        )
        functions, data = plan_registration(cfg, [source])
        assert data == []
        assert functions[0]["identity"]["kind"] == "LIBRARY"
        assert functions[0]["identity"]["file"] == "vendor.c"

    @pytest.mark.parametrize(
        ("anchor", "row"),
        [
            ("LIBC.SO", "libc.so.6"),
            ("libc.so.6", "LIBC.SO"),
            ("LIBSTDC_6", "LIBSTDC++-6"),
            ("LIBSTDC++-6", "LIBSTDC_6"),
        ],
    )
    def test_an_anchor_finds_the_row_by_either_name_of_a_library(
        self, tmp_path: Path, anchor: str, row: str
    ) -> None:
        """Versions up to 6.193.0 stored libc.so.6 as LIBC.SO; a project can have both."""
        source = tmp_path / "puts.c"
        source.write_text(f"// ADDRESS: {anchor} 0x1000\nint puts(void) {{ return 0; }}\n")
        write_store_fixture(
            tmp_path / "rebrew-functions.toml",
            f'format = 3\n["{row}.0x00001000"]\nkind = "LIBRARY"\nname = "puts"\nsize = 21\n',
            encoding="utf-8",
        )
        before = (tmp_path / "rebrew-functions.toml").read_bytes()
        (binding,) = read_source_bindings(source, metadata_dir=tmp_path)
        assert (binding.module, binding.kind, binding.size) == (row, "LIBRARY", 21)
        cfg = SimpleNamespace(
            root=tmp_path,
            metadata_dir=tmp_path,
            target_modules={"GAME"},
            library_modules={anchor},
            external_libs={},
        )
        functions, _data = plan_registration(cfg, [source])
        assert functions[0]["module"] == row
        assert functions[0]["identity"]["kind"] == "LIBRARY"
        assert (tmp_path / "rebrew-functions.toml").read_bytes() == before

    def test_registration_never_imports_source_state(self, tmp_path: Path) -> None:
        source = tmp_path / "f.c"
        source.write_text("// ADDRESS: S 0x1000\nint f(void) { return 0; }\n")
        cfg = SimpleNamespace(
            root=tmp_path,
            metadata_dir=tmp_path,
            target_modules={"S"},
            library_modules=set(),
            external_libs={},
        )
        functions, data = plan_registration(cfg, [source])
        assert functions[0]["identity"]["kind"] == "FUNCTION"
        assert "fields" not in functions[0]
        assert data == []
        assert not (tmp_path / "rebrew-functions.toml").exists()

    def test_registration_refreshes_matching_calling_convention(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import save_metadata

        source = tmp_path / "main.c"
        source.write_text(
            "/* ADDRESS: S 0x1000 */\n"
            "int __stdcall main(void *instance, void *previous, char *command, int show)\n"
            "{ return 0; }\n"
            "/* ADDRESS: S 0x1004 */\n"
            "int other(void) { return 1; }\n"
        )
        save_metadata(
            tmp_path,
            {
                ("S", 0x1000): {
                    "file": "main.c",
                    "name": "main",
                    "symbol": "_main",
                    "kind": "FUNCTION",
                },
                ("S", 0x1004): {
                    "file": "main.c",
                    "name": "other",
                    "symbol": "_holdrand",
                    "kind": "FUNCTION",
                },
            },
        )
        cfg = SimpleNamespace(
            root=tmp_path,
            metadata_dir=tmp_path,
            target_modules={"S"},
            library_modules=set(),
            external_libs={},
        )
        functions, _data = plan_registration(cfg, [source])
        symbols = {row["va"]: row["identity"]["symbol"] for row in functions}
        assert symbols[0x1000] == "_main@16"
        assert symbols[0x1004] == "_holdrand"

    def test_duplicate_address_different_definitions_refuses_before_writes(
        self, tmp_path: Path
    ) -> None:
        paths = []
        for name in ("f", "g"):
            source = tmp_path / f"{name}.c"
            source.write_text(f"// ADDRESS: S 0x1000\nint {name}(void) {{ return 0; }}\n")
            paths.append(source)
        cfg = SimpleNamespace(
            root=tmp_path,
            metadata_dir=tmp_path,
            target_modules={"S"},
            library_modules=set(),
            external_libs={},
        )
        with pytest.raises(ValueError, match="several declarations"):
            plan_registration(cfg, paths)
        assert not (tmp_path / "rebrew-functions.toml").exists()

    def test_support_purpose_is_dedicated_file_metadata(self, tmp_path: Path) -> None:
        set_source_file(tmp_path, "src/shims.c", "S", "native link layout")
        assert [(r.file, r.module, r.purpose) for r in load_source_files(tmp_path)] == [
            ("src/shims.c", "S", "native link layout")
        ]
        assert (tmp_path / "rebrew-functions.toml").stat().st_mode & 0o222 == 0


class TestReviewedReplacement:
    def test_function_replacement_requires_the_reviewed_digest(self, tmp_path: Path) -> None:
        import hashlib

        from rebrew.metadata.functions import load_metadata, save_metadata

        rows = {
            ("S", 0x1000): {
                "file": "f.c",
                "name": "f",
                "status": "EXACT",
                "verification": {"writer": "verify", "input_hash": "a" * 64},
            }
        }
        save_metadata(tmp_path, rows, expected_hash=None)
        path = tmp_path / "rebrew-functions.toml"
        original = path.read_bytes()
        with pytest.raises(ValueError, match="changed since"):
            save_metadata(tmp_path, {}, expected_hash="wrong")
        assert path.read_bytes() == original
        save_metadata(tmp_path, rows, expected_hash=hashlib.sha256(original).hexdigest())
        assert load_metadata(tmp_path) == rows
        assert path.stat().st_mode & 0o777 == 0o444

    def test_data_replacement_requires_the_reviewed_digest(self, tmp_path: Path) -> None:
        import hashlib

        rows = {
            ("S", 0x1000): {
                "file": "f.c",
                "name": "g",
                "size": 4,
                "status": "VERIFIED",
                "verification": {"status": "VERIFIED", "writer": "verify", "input_hash": "a" * 64},
            }
        }
        save_data_metadata(tmp_path, rows, expected_hash=None)
        path = tmp_path / "rebrew-data.toml"
        original = path.read_bytes()
        with pytest.raises(ValueError, match="changed since"):
            save_data_metadata(tmp_path, {}, expected_hash="wrong")
        assert path.read_bytes() == original
        save_data_metadata(tmp_path, rows, expected_hash=hashlib.sha256(original).hexdigest())
        from rebrew.metadata.data import load_data_metadata

        assert load_data_metadata(tmp_path) == rows
        assert path.stat().st_mode & 0o777 == 0o444

    def test_source_replacement_preserves_evidence_and_purposes(self, tmp_path: Path) -> None:
        from rebrew.metadata.source_provenance import (
            AssemblyProvenance,
            SourceFilePurpose,
            load_source_provenance,
            replace_source_metadata,
        )

        evidence = AssemblyProvenance("f.c", "f", "S", "a" * 64, "Reviewed original assembly")
        purpose = SourceFilePurpose("support.c", "S", "native link layout")
        replace_source_metadata(tmp_path, [evidence], [purpose], expected_hash=None)
        assert load_source_provenance(tmp_path) == (evidence,)
        assert load_source_files(tmp_path) == (purpose,)
        before = (tmp_path / "rebrew-functions.toml").read_bytes()
        with pytest.raises(ValueError, match="changed since"):
            replace_source_metadata(tmp_path, [], [], expected_hash=None)
        assert (tmp_path / "rebrew-functions.toml").read_bytes() == before


class TestIdentityOnlyScan:
    def test_identity_scan_skips_unneeded_prototypes_but_validates_anchors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata import bindings

        source = tmp_path / "identity.c"
        text = "int f(void) { return 1; }\n"
        source.write_text(text)
        _record(tmp_path, "S", 0x1000, "identity.c", "f")

        def _unexpected(*args: object, **kwargs: object) -> None:
            raise AssertionError("identity-only scan extracted a prototype")

        monkeypatch.setattr(bindings, "_DefinitionPrototypes", _unexpected)
        rows = source_bindings(text, source, "S", None, tmp_path, with_prototypes=False)
        assert [(row.name, row.va, row.size) for row in rows] == [("f", 0x1000, 7)]
        with pytest.raises(ValueError, match="exactly one"):
            source_bindings(
                "// ADDRESS: S 0x1000\nint a,b;", source, "S", None, tmp_path, with_prototypes=False
            )


class TestFallbackDefinitionPrototypes:
    def test_missing_names_do_not_hide_a_later_fallback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("rebrew.c_syntax.parser.function_signatures", lambda text: {})
        rows = {
            ("TL", i): {"file": "x.c", "kind": "FUNCTION", "name": name}
            for i, name in enumerate(("gone", "gone_too", "present"), 4096)
        }
        result = source_bindings(
            "int present (void) {\n    return 0;\n}\n",
            tmp_path / "x.c",
            "TL",
            None,
            tmp_path,
            function_entries=rows,
            data_entries={},
        )
        assert [row.prototype for row in result] == ["", "", "int present (void)"]

    def test_finds_brace_after_blank_lines_without_accepting_declarations(
        self, tmp_path: Path
    ) -> None:
        from rebrew.metadata.bindings import _DefinitionPrototypes

        prototypes = _DefinitionPrototypes(tmp_path / "source.c", "")
        prototypes._lines = ["int target(void);", "int target(void)", "", "  {", "}"]
        assert prototypes.get("target") == "int target(void)"
        assert prototypes.get("missing") == ""


class TestBatchMetadataReuse:
    def test_inventory_scan_does_not_reload_the_function_store_per_source(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.metadata.functions as functions

        source = tmp_path / "anchor_only.c"
        source.write_text("// ADDRESS: S 0x1000\nint f(void) { return 0; }\n")
        original = functions.load_metadata
        calls: list[Path] = []

        def counting(directory: Any, *, deepcopy: bool = True) -> Any:
            calls.append(directory)
            return original(directory, deepcopy=deepcopy)

        monkeypatch.setattr(functions, "load_metadata", counting)
        results = iter_source_bindings(
            [source], target="S", metadata_dir=tmp_path, inventory_only=True
        )
        assert [(ann.name, ann.va) for _, annos in results for ann in annos] == [("f", 0x1000)]
        assert len(calls) == 1


class TestInventoryReadChecksTheSource:
    """An inventory read refuses and drops what the full read refuses and drops."""

    @staticmethod
    def _inventory(root: Path, source: Path) -> list[tuple[str, int]]:
        results = iter_source_bindings(
            [source.resolve()],
            target="GAME",
            metadata_dir=root,
            project_root=root,
            inventory_only=True,
        )
        return [(ann.name, ann.va) for _, annos in results for ann in annos]

    @pytest.mark.parametrize("check_sources", [True, False])
    def test_inventory_honors_explicit_symbol_only_with_source_checks(
        self, tmp_path: Path, check_sources: bool
    ) -> None:
        source = tmp_path / "a.c"
        source.write_text("// ADDRESS: GAME 0x401000\n// SYMBOL: _explicit\nvoid f(void) {}\n")
        _record(tmp_path, "GAME", 0x401000, "a.c", "f")
        results = iter_source_bindings(
            [source],
            target="GAME",
            metadata_dir=tmp_path,
            project_root=tmp_path,
            inventory_only=True,
            check_sources=check_sources,
        )
        assert [ann.symbol for _, rows in results for ann in rows] == [
            "_explicit" if check_sources else "_f"
        ]

    def test_an_anchor_a_reviewed_rebind_retired_keeps_the_record(self, tmp_path: Path) -> None:
        from rebrew.metadata.binding_history import change_source_binding
        from rebrew.metadata.bindings import binding_conflicts

        source = tmp_path / "a.c"
        source.write_text("/* ADDRESS: GAME 0x401000 */\nvoid old_fn(void) {}\n")
        _record(tmp_path, "GAME", 0x401000, "a.c", "old_fn")
        change_source_binding(
            tmp_path,
            "GAME",
            0x401000,
            reason="renamed",
            identity={"file": "a.c", "name": "new_fn", "symbol": "_new_fn", "kind": "FUNCTION"},
            project_root=tmp_path,
        )
        with binding_conflicts() as conflicts:
            assert self._inventory(tmp_path, source) == [("new_fn", 0x401000)]
        assert conflicts == set()

    @pytest.mark.parametrize(
        "text",
        [
            "/* ADDRESS: GAME 0x1000 */\nint right(void) { return 0; }\n"
            "/* ADDRESS: GAME 0x1000 */\nint stale(void) { return 0; }\n",
            "/* ADDRESS: GAME 0x1000 */\n/* STATUS: EXACT */\nint right(void) { return 0; }\n",
        ],
    )
    def test_a_source_the_full_read_refuses_is_refused(self, tmp_path: Path, text: str) -> None:
        source = tmp_path / "f.c"
        source.write_text(text)
        _record(tmp_path, "GAME", 0x1000, "f.c", "right")
        with pytest.raises(ValueError):
            read_source_bindings(source, "GAME", metadata_dir=tmp_path)
        with pytest.raises(ValueError):
            self._inventory(tmp_path, source)

    @pytest.mark.parametrize(
        ("row_elsewhere", "expected"),
        [(False, [("right", 0x1000), ("extra", 0x2000)]), (True, None)],
    )
    def test_an_anchor_without_a_row_in_the_file_binds_as_the_full_read(
        self, tmp_path: Path, row_elsewhere: bool, expected: list[tuple[str, int]] | None
    ) -> None:
        """The full read binds the unregistered anchor, or refuses one whose row names g.c."""
        source = tmp_path / "f.c"
        source.write_text(
            "/* ADDRESS: GAME 0x1000 */\nint right(void) { return 0; }\n"
            "/* ADDRESS: GAME 0x2000 */\nint extra(void) { return 1; }\n"
        )
        _record(tmp_path, "GAME", 0x1000, "f.c", "right")
        if row_elsewhere:
            _record(tmp_path, "GAME", 0x2000, "g.c", "extra")
        if expected is None:
            with pytest.raises(ValueError, match="conflicts with the stored source binding 'g.c'"):
                self._inventory(tmp_path, source)
        else:
            assert self._inventory(tmp_path, source) == expected

    def test_catalog_scan_drops_a_contradicted_record(self, tmp_path: Path) -> None:
        from rebrew.catalog.loaders import scan_reversed_dir
        from rebrew.metadata.bindings import binding_conflicts

        (tmp_path / "f.c").write_text("// ADDRESS: S 0x1000\nint wrong(void) { return 0; }\n")
        _record(tmp_path, "S", 0x1000, "f.c", "right")
        with binding_conflicts() as conflicts:
            rows = scan_reversed_dir(tmp_path, None, inventory_only=True, similarity=False)
        assert rows == []
        assert conflicts == {("S", 0x1000)}


class TestSymlinkedSourceKey:
    @pytest.mark.parametrize("inventory_only", [False, True])
    def test_data_rows_stored_under_the_link_name_are_found(
        self, tmp_path: Path, inventory_only: bool
    ) -> None:
        (tmp_path / "real.c").write_text("int g_x;\nvoid f(void) {}\n")
        link = tmp_path / "link.c"
        link.symlink_to("real.c")
        _record(tmp_path, "GAME", 0x401000, "link.c", "f", size=8)
        save_data_metadata(
            tmp_path,
            {("GAME", 0x500000): {"file": "link.c", "name": "g_x", "kind": "DATA", "size": 4}},
            expected_hash=None,
        )
        results = iter_source_bindings(
            [link], metadata_dir=tmp_path, project_root=tmp_path, inventory_only=inventory_only
        )
        assert sorted((ann.kind, ann.va) for _, annos in results for ann in annos) == [
            ("DATA", 0x500000),
            ("FUNCTION", 0x401000),
        ]

    def test_an_anchor_free_link_whose_only_rows_are_data_is_metadata_backed(
        self, tmp_path: Path
    ) -> None:
        from rebrew.metadata.bindings import file_backed_by_metadata
        from rebrew.metadata.data import load_data_metadata

        (tmp_path / "real.c").write_text("int g_x;\n")
        link = tmp_path / "link.c"
        link.symlink_to("real.c")
        save_data_metadata(
            tmp_path,
            {("GAME", 0x500000): {"file": "link.c", "name": "g_x", "kind": "DATA", "size": 4}},
            expected_hash=None,
        )
        assert file_backed_by_metadata(link, tmp_path)
        assert file_backed_by_metadata(
            link, tmp_path, data_entries=load_data_metadata(tmp_path, deepcopy=False)
        )


class TestLibraryInventoryBindingsStats:
    def test_rows_sharing_a_header_stat_it_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pathlib import Path as _Path

        from rebrew.metadata.bindings import library_inventory_bindings

        entries = {
            ("LIB", 0x1000 + i * 16): {
                "kind": "LIBRARY",
                "file": "library_crt.h",
                "symbol": f"_f{i}",
                "name": f"f{i}",
            }
            for i in range(50)
        }
        stats: list[str] = []
        real_is_file = _Path.is_file

        def _counting(self: _Path) -> bool:
            stats.append(str(self))
            return real_is_file(self)

        monkeypatch.setattr(_Path, "is_file", _counting)
        rows = library_inventory_bindings(tmp_path, tmp_path, function_entries=entries)
        assert len(rows) == 50
        assert sum("library_crt.h" in path for path in stats) <= 2
