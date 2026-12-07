"""End-to-end sync reconciliation, evidence retention and failure recovery."""

from datetime import UTC, datetime
from typing import Any
lazy from pathlib import Path

import pytest
import tomlkit
from source_util import write_source

from rebrew.binsync.export import export_state, print_export_result
from rebrew.binsync.importer import import_state
from rebrew.binsync.serial import dump_artifact, load_artifact, new_struct, write_state_text
from rebrew.binsync.state import load_sync_baseline, sync_baseline_path
from rebrew.config import load_config
from rebrew.metadata.data import get_data_entry, set_data_fields_batch
from rebrew.metadata.functions import get_entry, remove_field, update_field, update_source_status

pytest.importorskip("declib")


def _project(root: Path) -> Any:
    (root / "rebrew-project.toml").write_text(
        '[project]\ndefault_target="server"\n'
        '[targets.server]\nbinary="server.dll"\nreversed_dir="src"\n'
    )
    (root / "src").mkdir()
    write_source(
        root / "src/foo.c",
        "/* ADDRESS: SERVER 0x1000 */\nint foo(void) { return 1; }\n",
        metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
    )
    update_source_status(root, "EXACT", "SERVER", 0x1000, updated_by="verify")
    return load_config(root=root)


def _remote_name(state: Path, name: str) -> None:
    path = state / "functions/00001000.toml"
    func = load_artifact(path, "function")
    func.header.name = name
    dump_artifact(path, func)


def _pull(cfg: Any, state: Path, **options: Any) -> dict[str, Any]:
    return import_state(cfg, state, dry_run=False, json_output=True, **options)


class TestThreeWaySync:
    def test_function_store_schema_does_not_change_sync_transport(self, tmp_path: Path) -> None:
        from rebrew.metadata.source_provenance import load_source_files, set_source_file
        from rebrew.utils import load_tomllib

        cfg = _project(tmp_path)
        (cfg.reversed_dir / "support.c").write_text("static int helper(void) { return 0; }\n")
        set_source_file(cfg.metadata_dir, "src/support.c", "SERVER", "native link support")
        purposes = load_source_files(cfg.metadata_dir)
        function = get_entry(cfg.metadata_dir, 0x1000, "SERVER")
        assert load_tomllib(cfg.metadata_dir / "rebrew-functions.toml")["format"] == 3
        state = tmp_path / "state"

        export_state(cfg, state, dry_run=False)
        assert load_tomllib(state / "manifest.toml")["metadata_schema"] == 2
        export_state(cfg, state, dry_run=False)
        _pull(cfg, state)

        assert load_source_files(cfg.metadata_dir) == purposes
        assert get_entry(cfg.metadata_dir, 0x1000, "SERVER") == function

    def test_old_member_only_baseline_allows_tail_padding_repair(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "types.h").write_text("typedef struct { int id; char tag; } Padded;\n")
        state = tmp_path / "state"
        export_state(cfg, state, dry_run=False)
        path = state / "structs/Padded.toml"
        artifact = load_artifact(path, "struct")
        artifact.size = 5
        dump_artifact(path, artifact)
        baseline_path = sync_baseline_path(cfg, state)
        doc = tomlkit.parse(baseline_path.read_text())
        record = doc["records"]["struct.Padded"]
        record["definition"] = record["definition"]["members"]
        baseline_path.chmod(0o644)
        baseline_path.write_text(tomlkit.dumps(doc))

        result = export_state(cfg, state, dry_run=False)
        assert load_artifact(path, "struct").size == 8
        assert not any(result["health"]["pending"].values())
        before = (path.read_bytes(), path.stat().st_mtime_ns, baseline_path.read_bytes())
        export_state(cfg, state, dry_run=False)
        assert before == (path.read_bytes(), path.stat().st_mtime_ns, baseline_path.read_bytes())

    def test_baseline_with_utf8_bom_loads(self, tmp_path: Path) -> None:
        """A BOM-prefixed baseline sidecar (Windows editor) loads; tomllib.load rejects it."""
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "types.h").write_text("typedef struct { int id; } Padded;\n")
        state = tmp_path / "state"
        export_state(cfg, state, dry_run=False)
        bom_path = sync_baseline_path(cfg, state)
        before = load_sync_baseline(cfg, state)
        bom_path.chmod(0o644)
        bom_path.write_bytes(b"\xef\xbb\xbf" + bom_path.read_bytes())
        assert load_sync_baseline(cfg, state) == before

    @pytest.mark.parametrize("member", [5, {"offset": [0], "size": 4}, {"size": 4}])
    def test_damaged_member_only_baseline_is_refused(self, tmp_path: Path, member: Any) -> None:
        """The old member-only shape is migrated by summing member extents; a
        member that is not an ``{offset, size}`` table of integers is a damaged
        sidecar (``ValueError``), not a ``TypeError`` out of ``binsync push``."""
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "types.h").write_text("typedef struct { int id; char tag; } Padded;\n")
        state = tmp_path / "state"
        export_state(cfg, state, dry_run=False)
        baseline_path = sync_baseline_path(cfg, state)
        doc = tomlkit.parse(baseline_path.read_text())
        doc["records"]["struct.Padded"]["definition"] = {"id": member}
        baseline_path.chmod(0o644)
        baseline_path.write_text(tomlkit.dumps(doc))

        with pytest.raises(ValueError, match="invalid sync baseline struct struct.Padded"):
            load_sync_baseline(cfg, state)

    def test_remote_size_only_change_is_retained_and_reported(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        header = cfg.reversed_dir / "types.h"
        original = "typedef struct { int id; char tag; } Padded;\n"
        header.write_text(original)
        state = tmp_path / "state"
        export_state(cfg, state, dry_run=False)
        path = state / "structs/Padded.toml"
        artifact = load_artifact(path, "struct")
        artifact.size = 12
        dump_artifact(path, artifact)
        baseline = load_sync_baseline(cfg, state)

        result = _pull(cfg, state)
        assert result["skipped"] == 1
        assert result["applied_structs"] == 0
        assert "size changed" in result["skipped_details"][0]["reason"]
        assert header.read_text() == original
        assert load_sync_baseline(cfg, state) == baseline
        result = export_state(cfg, state, dry_run=False)
        assert load_artifact(path, "struct").size == 12
        assert result["health"]["pending"]["pull"] == 1

    def test_local_note_survives_pull_and_push_is_idempotent(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        state = tmp_path / "state"
        update_field(cfg.metadata_dir, 0x1000, "note", "base", "SERVER", updated_by="data")
        export_state(cfg, state, dry_run=False)
        update_field(cfg.metadata_dir, 0x1000, "note", "local edit", "SERVER", updated_by="data")
        _pull(cfg, state)
        assert get_entry(cfg.metadata_dir, 0x1000, "SERVER")["note"] == "local edit"
        export_state(cfg, state, dry_run=False)
        paths = list(state.rglob("*.toml")) + [sync_baseline_path(cfg, state)]
        before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in paths}
        result = export_state(cfg, state, dry_run=False)
        assert {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in paths} == before
        assert not any(result["health"]["pending"].values())
        shared_name = load_artifact(state / "functions/00001000.toml", "function").name
        update_field(cfg.metadata_dir, 0x1000, "ghidra", shared_name, "SERVER", updated_by="data")
        assert not any(export_state(cfg, state, dry_run=False)["health"]["pending"].values())
        remove_field(cfg.metadata_dir, 0x1000, "note", "SERVER")
        result = export_state(cfg, state, dry_run=False)
        assert (state / "comments.toml").read_text() == ""
        assert not any(result["health"]["pending"].values())
        _pull(cfg, state)
        assert "note" not in get_entry(cfg.metadata_dir, 0x1000, "SERVER")

    def test_remote_rename_and_signature_land_and_reimport_is_noop(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        state = tmp_path / "state"
        export_state(cfg, state, dry_run=False)
        path = state / "functions/00001000.toml"
        func = load_artifact(path, "function")
        func.header.name = "_Renamed"
        func.header.type = "int __cdecl Renamed(int x)"
        dump_artifact(path, func)
        result = _pull(cfg, state)
        assert result["applied_names"] == result["applied_prototypes"] == 1
        text = (cfg.reversed_dir / "Renamed.c").read_text()
        assert "int __cdecl Renamed(int x)" in text
        entry = get_entry(cfg.metadata_dir, 0x1000, "SERVER")
        assert entry["status"] == "EXACT"
        assert entry["origins"]["name"]["tool"] == "binsync"
        result = _pull(cfg, state)
        assert result["applied_names"] == result["applied_prototypes"] == 0

    def test_two_changed_names_conflict_and_push_preserves_remote(
        self, tmp_path: Path, capsys: Any
    ) -> None:
        cfg = _project(tmp_path)
        state = tmp_path / "state"
        export_state(cfg, state, dry_run=False)
        source = cfg.reversed_dir / "foo.c"
        source.write_text(source.read_text().replace("foo", "Local"))
        from rebrew.metadata.functions import record_function_rows

        record_function_rows(
            cfg.metadata_dir,
            [{"module": "SERVER", "va": 0x1000, "identity": {"name": "Local", "symbol": "_Local"}}],
            overwrite_name=True,
        )
        _remote_name(state, "_Remote")
        baseline = sync_baseline_path(cfg, state).read_bytes()
        result = _pull(cfg, state)
        assert result["conflicts"] == 1
        assert "Local" in source.read_text()
        result = export_state(cfg, state, dry_run=False)
        assert load_artifact(state / "functions/00001000.toml", "function").name == "_Remote"
        assert result["health"]["pending"]["conflict"] == 1
        assert sync_baseline_path(cfg, state).read_bytes() == baseline
        print_export_result(result, json_output=False, dry_run=False)
        assert "function.SERVER.0x1000 name: conflict" in capsys.readouterr().err

    def test_failed_rename_does_not_advance_baseline(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        cfg = _project(tmp_path)
        state = tmp_path / "state"
        export_state(cfg, state, dry_run=False)
        _remote_name(state, "_Remote")
        before = load_sync_baseline(cfg, state)
        monkeypatch.setattr("rebrew.binsync.importer.apply_binsync_func_name", lambda *a: False)
        assert _pull(cfg, state)["skipped"] == 1
        assert load_sync_baseline(cfg, state) == before

    @pytest.mark.parametrize(
        "artifact",
        [
            "functions/00001000.toml",
            "global_vars.toml",
            "structs/Point.toml",
            "enums.toml",
            "typedefs.toml",
        ],
    )
    def test_remote_removal_is_reported_without_resurrection(
        self, tmp_path: Path, artifact: str
    ) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "types.h").write_text(
            "typedef struct { int x; } Point;\n"
            "typedef enum { RED = 1, BLUE = 2 } Color;\n"
            "typedef unsigned int Count;\n"
        )
        write_source(
            cfg.reversed_dir / "g.c",
            "/* ADDRESS: SERVER 0x2000 */\nint g;\n",
            metadata_fields={"SERVER.0x2000": {"kind": "GLOBAL"}},
        )
        state = tmp_path / "state"
        export_state(cfg, state, dry_run=False)
        path = state / artifact
        path.unlink()
        result = export_state(cfg, state, dry_run=False)
        assert not path.exists()
        assert result["health"]["pending"]["deletion_required"] >= 1

    def test_remote_type_update_replaces_existing_definition(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        header = cfg.reversed_dir / "types.h"
        header.write_text("typedef struct { int x; } Point;\n")
        state = tmp_path / "state"
        export_state(cfg, state, dry_run=False)
        dump_artifact(state / "structs/Point.toml", new_struct("Point", 1, {0: ("x", "char", 1)}))
        result = _pull(cfg, state)
        assert result["applied_structs"] == 1
        assert "char x;" in header.read_text()
        assert _pull(cfg, state)["applied_structs"] == 0

    @pytest.mark.parametrize("mismatch", ["binary", "binary_file", "schema"])
    def test_binary_and_schema_mismatch_refuse_writes(self, tmp_path: Path, mismatch: str) -> None:
        cfg = _project(tmp_path)
        state = tmp_path / "state"
        cfg.target_binary.write_bytes(b"image-a")
        export_state(cfg, state, dry_run=False)
        if mismatch == "binary":
            cfg.target_binary.write_bytes(b"image-b")
        elif mismatch == "binary_file":
            write_state_text(state / "binary_hash", "0" * 32)
        else:
            path = state / "manifest.toml"
            doc = tomlkit.parse(path.read_text())
            doc["metadata_schema"] = 999
            path.chmod(0o644)
            path.write_text(tomlkit.dumps(doc))
        before = {p: p.read_bytes() for p in state.rglob("*.toml")}
        issue = "schema_mismatch" if mismatch == "schema" else "binary_mismatch"
        with pytest.raises(ValueError, match=issue):
            _pull(cfg, state)
        with pytest.raises(ValueError, match=issue):
            export_state(cfg, state, dry_run=False)
        assert {p: p.read_bytes() for p in state.rglob("*.toml")} == before

    def test_preview_does_not_create_state_or_baseline(self, tmp_path: Path) -> None:
        from rebrew.binsync.state import sync_baseline_path

        cfg = _project(tmp_path)
        state = tmp_path / "state"
        export_state(cfg, state, dry_run=True)
        assert not state.exists()
        # Derived read caches may create .rebrew; the sync baseline is durable.
        assert not sync_baseline_path(cfg, state).exists()


class TestDurableEvidence:
    @pytest.mark.parametrize("change", ["none", "during", "batch"])
    def test_verify_captures_inputs_before_compilation(
        self, tmp_path: Path, monkeypatch: Any, change: str
    ) -> None:
        from rebrew.compiler.compile import CompareResult
        from rebrew.metadata.bindings import SourceBinding
        from rebrew.verify.cli import run_verification, verify_entry

        cfg = _project(tmp_path)
        source = cfg.reversed_dir / "foo.c"
        entry = SourceBinding(va=0x1000, module="SERVER", symbol="foo", filepath="foo.c", size=1)
        monkeypatch.setattr("rebrew.formats.binary_loader.extract_raw_bytes", lambda *a: b"\xc3")

        def compare(*args: Any, **kwargs: Any) -> Any:
            assert bool(entry.comparison_inputs) == (change != "batch")
            if change == "during":
                source.write_text(source.read_text().replace("return 1", "return 2"))
            return CompareResult(
                matched=True,
                status="EXACT",
                match_percent=100,
                delta=0,
                obj_bytes=b"\xc3",
                reloc_offsets=[],
            )

        monkeypatch.setattr("rebrew.compiler.compile.compile_and_compare", compare)
        if change == "batch":

            def precompile(*args: Any, **kwargs: Any) -> Any:
                source.write_text(source.read_text().replace("return 1", "return 2"))
                return {id(entry): "precompiled.obj"}

            monkeypatch.setattr("rebrew.compiler.compile.precompile_batch", precompile)
            monkeypatch.setattr("rebrew.compiler.cache.get_project_cache", lambda *a: None)
            passed, failed, *_ = run_verification([entry], cfg, 1, 1, 0, True, name_to_va={})
            assert (passed, failed) == (1, 0)
        else:
            assert verify_entry(entry, cfg).status == "EXACT"
        assert bool(entry.comparison_inputs) == (change == "none")

    def test_notes_and_rechecks_preserve_measurement_and_edit_stamps(self, tmp_path: Path) -> None:
        evidence = {"status": "EXACT", "writer": "verify", "input_hash": "a" * 64}
        first = datetime(2026, 1, 1, tzinfo=UTC)
        later = datetime(2026, 2, 1, tzinfo=UTC)
        update_source_status(
            tmp_path,
            "EXACT",
            "SERVER",
            0x1000,
            updated_by="verify",
            verification=evidence,
            now=first,
        )
        update_field(tmp_path, 0x1000, "note", "edited", "SERVER", updated_by="data", now=later)
        entry = get_entry(tmp_path, 0x1000, "SERVER")
        assert entry["verification"]["measured_at"] == first.isoformat()
        before = (tmp_path / "rebrew-functions.toml").read_bytes()
        update_source_status(
            tmp_path,
            "EXACT",
            "SERVER",
            0x1000,
            updated_by="verify",
            verification=evidence,
            now=later,
        )
        assert (tmp_path / "rebrew-functions.toml").read_bytes() == before
        update_source_status(
            tmp_path,
            "EXACT",
            "SERVER",
            0x1000,
            updated_by="verify",
            verification={**evidence, "input_hash": "b" * 64},
            now=later,
        )
        after = get_entry(tmp_path, 0x1000, "SERVER")
        assert after["updated_by"] == "data"
        assert after["verification"]["input_hash"] == "b" * 64

    def test_invalid_global_size_cannot_partially_import_name(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        write_source(
            cfg.reversed_dir / "g.c",
            "/* ADDRESS: SERVER 0x2000 */\nint g;\n",
            metadata_fields={"SERVER.0x2000": {"kind": "GLOBAL"}},
        )
        set_data_fields_batch(
            cfg.metadata_dir,
            [
                {
                    "module": "SERVER",
                    "va": 0x2000,
                    "fields": {
                        "name": "g",
                        "size": 4,
                        "type": "int",
                        "section": ".data",
                        "status": "VERIFIED",
                    },
                    "updated_by": "verify",
                }
            ],
        )
        state = tmp_path / "state"
        export_state(cfg, state, dry_run=False)
        from rebrew.binsync.serial import dump_many, new_global_variable

        dump_many(
            state / "global_vars.toml",
            "global_variable",
            [new_global_variable(0x2000, "Remote", "int", -1)],
        )
        before = get_data_entry(cfg.metadata_dir, 0x2000, "SERVER")
        _pull(cfg, state)
        assert get_data_entry(cfg.metadata_dir, 0x2000, "SERVER") == before
