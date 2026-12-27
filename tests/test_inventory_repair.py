"""Selected inventory repairs preserve unrelated evidence and reject stale inputs."""

import hashlib
import json
import shutil
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from bin_util import make_pe

from rebrew.catalog.inventory import preview_verified_extents, repair_inventory_extents
from rebrew.config import ProjectConfig
from rebrew.metadata.functions import record_function_identity, save_metadata, update_source_status


def _project(tmp_path: Path) -> tuple[ProjectConfig, Path]:
    binary = tmp_path / "reference.exe"
    shutil.copy(Path(__file__).parent / "fixtures/mini_pe.exe", binary)
    source = tmp_path / "src"
    source.mkdir()
    inventory = source / "function_structure.json"
    inventory.write_text(
        json.dumps(
            [
                {"va": 0x401000, "size": 40, "name": "first", "reviewed_note": "keep"},
                {"va": 0x401020, "size": 16, "name": "other", "extra": {"confidence": 7}},
            ]
        )
    )
    return ProjectConfig(
        root=tmp_path, reversed_dir=source, target_binary=binary, module="GAME"
    ), inventory


class TestInventoryRepair:
    def test_preview_sweeps_only_verified_rows_and_preserves_container_order(
        self, tmp_path: Path
    ) -> None:
        cfg, inventory = _project(tmp_path)
        base = 0x401000
        cfg.target_binary.write_bytes(make_pe(b"A" * 32))
        inventory.write_text(
            json.dumps(
                [
                    {"va": base + offset, "size": length}
                    for offset, length in [(5, 6), (1, 4), (0, 8), (10, 4), (15, 1), (18, 1)]
                ]
            )
        )
        rows = {}
        for offset in (2, 4, 5, 8, 11, 15, 17):
            size = 3 if offset == 17 else 1
            row: dict[str, Any] = {"kind": "FUNCTION", "size": size, "status": "EXACT"}
            if offset != 4:
                row["verification"] = {
                    "status": "EXACT",
                    "reference_size": str(size),
                    "reference_hash": hashlib.sha256(b"A" * size).hexdigest(),
                }
            rows["GAME", base + offset] = row
        save_metadata(cfg.metadata_dir, rows, expected_hash=None)
        items = preview_verified_extents(cfg)["items"]
        assert [item["va"] for item in items] == [
            hex(base + offset) for offset in (2, 4, 5, 8, 11, 17)
        ]
        assert list(items[0]["updates"].items()) == [
            (hex(base + 2), 1),
            (hex(base), 2),
            (hex(base + 1), 1),
        ]
        assert items[1]["state"] == "unverified"
        assert items[2]["updates"] == {hex(base + 5): 1, hex(base): 5}
        assert items[2]["trailing_end"] == hex(base + 11)
        assert items[3]["updates"] == {hex(base + 8): 1, hex(base + 5): 3}
        assert items[4]["updates"] == {hex(base + 11): 1, hex(base + 10): 1}
        assert items[5]["updates"] == {hex(base + 17): 3}
        assert items[5]["retire"] == [hex(base + 18)]

    def test_selected_repair_preserves_other_rows_and_verdicts(self, tmp_path: Path) -> None:
        cfg, inventory = _project(tmp_path)
        original = json.loads(inventory.read_text())
        record_function_identity(
            cfg.metadata_dir,
            module="GAME",
            va=0x401000,
            file="src/f.c",
            kind="FUNCTION",
            name="f",
            symbol="_f",
            size=16,
        )
        update_source_status(cfg.metadata_dir, "EXACT", va=0x401000, module="GAME")
        metadata = cfg.metadata_dir / "rebrew-functions.toml"
        metadata_before = metadata.read_bytes(), metadata.stat().st_mtime_ns
        snapshot = inventory.read_bytes(), inventory.stat().st_mtime_ns
        preview = repair_inventory_extents(
            cfg, {0x401000: 16}, reason="complete native body", dry_run=True
        )
        assert (inventory.read_bytes(), inventory.stat().st_mtime_ns) == snapshot
        assert not inventory.with_suffix(".json.lock").exists()
        result = repair_inventory_extents(
            cfg,
            {0x401000: 16},
            reason="complete native body",
            expected_digest=preview["input_digest"],
        )
        document = json.loads(inventory.read_text())
        assert document[1] == original[1]
        assert document[0]["reviewed_note"] == "keep"
        assert document[0]["size"] == 16
        assert document[0]["extent_history"][0]["old_size"] == 40
        assert result["measurements_changed"] is False
        assert (metadata.read_bytes(), metadata.stat().st_mtime_ns) == metadata_before

    def test_reason_at_nfc_char_limit(self, tmp_path: Path) -> None:
        """The 1-2000 character reason limit counts NFC code points."""
        cfg, inventory = _project(tmp_path)
        before = inventory.read_bytes(), inventory.stat().st_mtime_ns
        repair_inventory_extents(cfg, {0x401000: 16}, reason="e\u0301" * 2000, dry_run=True)
        assert (inventory.read_bytes(), inventory.stat().st_mtime_ns) == before
        with pytest.raises(ValueError, match="1 to 2,000 characters"):
            repair_inventory_extents(cfg, {0x401000: 16}, reason="e\u0301" * 2001, dry_run=True)

    @pytest.mark.parametrize(
        "updates",
        [
            {0x401000: 0},
            {0x401000: 0x1000},
            {0x401000: 33},
            {0x401010: 4},
            {0x401000: 16, 0x401020: -1},
        ],
    )
    @pytest.mark.parametrize("dry_run", [True, False])
    def test_invalid_batch_changes_nothing(
        self, tmp_path: Path, updates: dict[int, int], dry_run: bool
    ) -> None:
        cfg, inventory = _project(tmp_path)
        before = inventory.read_bytes(), inventory.stat().st_mtime_ns
        with pytest.raises(ValueError):
            repair_inventory_extents(cfg, updates, reason="native evidence", dry_run=dry_run)
        assert (inventory.read_bytes(), inventory.stat().st_mtime_ns) == before
        assert not inventory.with_suffix(".json.lock").exists()

    @pytest.mark.parametrize("changed", ["binary", "inventory"])
    def test_complete_input_digest_rejects_changed_review(
        self, tmp_path: Path, changed: str
    ) -> None:
        cfg, inventory = _project(tmp_path)
        preview = repair_inventory_extents(cfg, {0x401000: 16}, reason="proof", dry_run=True)
        if changed == "binary":
            data = cfg.target_binary.read_bytes()
            cfg.target_binary.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        else:
            inventory.write_text(inventory.read_text() + "\n")
        before = inventory.read_bytes(), inventory.stat().st_mtime_ns
        with pytest.raises(ValueError, match="inputs changed"):
            repair_inventory_extents(
                cfg, {0x401000: 16}, reason="proof", expected_digest=preview["input_digest"]
            )
        assert (inventory.read_bytes(), inventory.stat().st_mtime_ns) == before

    def test_multiple_rows_publish_once(self, tmp_path: Path) -> None:
        from rebrew.utils import atomic_write_text

        cfg, inventory = _project(tmp_path)
        with patch("rebrew.catalog.inventory.atomic_write_text", wraps=atomic_write_text) as write:
            repair_inventory_extents(cfg, {0x401000: 16, 0x401020: 8}, reason="native boundaries")
        assert write.call_count == 1
        # Observable effect of the single publish: both extents applied,
        # other rows/fields untouched. Count alone passes if the one write
        # persisted an unchanged or truncated document.
        document = json.loads(inventory.read_text())
        assert [row["size"] for row in document] == [16, 8]
        assert [row["name"] for row in document] == ["first", "other"]
        assert document[0]["reviewed_note"] == "keep"

    @pytest.mark.parametrize(
        "document",
        [
            [{"va": 0x401000, "size": 16}, {"va": 0x401000, "size": 4}],
            [{"va": 0x401000, "size": 16, "_generated_by": "rebrew coverage catalog"}],
            [{"va": 0x401000, "size": 16}, "invalid row"],
        ],
    )
    def test_invalid_native_store_is_not_rewritten(  # type: ignore[misc]
        self, tmp_path: Path, document: list[Any]
    ) -> None:
        cfg, inventory = _project(tmp_path)
        inventory.write_text(json.dumps(document))
        before = inventory.read_bytes(), inventory.stat().st_mtime_ns
        with pytest.raises(ValueError):
            repair_inventory_extents(cfg, {0x401000: 8}, reason="proof", dry_run=True)
        assert (inventory.read_bytes(), inventory.stat().st_mtime_ns) == before


class TestReviewedAdmission:
    def test_cli_admission_is_explicit_and_read_only_in_preview(self, tmp_path: Path) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app

        cfg, inventory = _project(tmp_path)
        before = inventory.read_bytes(), inventory.stat().st_mtime_ns
        with patch("rebrew.binary.inventory_repair.require_config", return_value=cfg):
            result = CliRunner().invoke(
                app,
                [
                    "binary",
                    "repair-extents",
                    "0x401030=3",
                    "--add-missing",
                    "--reason",
                    "native proof",
                    "--dry-run",
                    "--json",
                ],
            )
        assert result.exit_code == 0, result.output
        assert json.loads(result.stdout)["repairs"][0]["old_size"] is None
        assert (inventory.read_bytes(), inventory.stat().st_mtime_ns) == before

    def test_sync_rows_carries_a_shrunk_extent_into_the_row(self, tmp_path: Path) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app
        from rebrew.metadata.functions import get_entry

        cfg, _inventory = _project(tmp_path)
        record_function_identity(
            cfg.metadata_dir,
            module="GAME",
            va=0x401000,
            file="src/f.c",
            kind="FUNCTION",
            name="f",
            symbol="_f",
            size=16,
        )
        with patch("rebrew.binary.inventory_repair.require_config", return_value=cfg):
            result = CliRunner().invoke(
                app,
                ["binary", "repair-extents", "0x401000=8", "--reason", "jump plus fill", "--json"],
            )
        assert result.exit_code == 0, result.output
        assert get_entry(cfg.metadata_dir, 0x401000, module="GAME")["size"] == 16

        with patch("rebrew.binary.inventory_repair.require_config", return_value=cfg):
            result = CliRunner().invoke(
                app,
                [
                    "binary",
                    "repair-extents",
                    "0x401000=8",
                    "--reason",
                    "jump plus fill",
                    "--sync-rows",
                    "--json",
                ],
            )
        assert result.exit_code == 0, result.output
        assert json.loads(result.stdout)["rows_synced"] == 1
        assert get_entry(cfg.metadata_dir, 0x401000, module="GAME")["size"] == 8

    def test_admission_preserves_existing_row_order(self, tmp_path: Path) -> None:
        cfg, inventory = _project(tmp_path)
        original = list(reversed(json.loads(inventory.read_text())))
        inventory.write_text(json.dumps(original))
        repair_inventory_extents(cfg, {0x401030: 3}, reason="native proof", add_missing=True)
        rows = json.loads(inventory.read_text())
        assert [r for r in rows if r["va"] != 0x401030] == original

    def test_admit_missing_function_preserves_existing_evidence(self, tmp_path: Path) -> None:
        cfg, inventory = _project(tmp_path)
        original = json.loads(inventory.read_text())
        snapshot = inventory.read_bytes(), inventory.stat().st_mtime_ns
        updates = {0x401000: 16, 0x401010: 3}
        preview = repair_inventory_extents(
            cfg, updates, reason="reviewed native entries", add_missing=True, dry_run=True
        )
        assert (inventory.read_bytes(), inventory.stat().st_mtime_ns) == snapshot
        assert not inventory.with_suffix(".json.lock").exists()
        repair_inventory_extents(
            cfg,
            updates,
            reason="reviewed native entries",
            add_missing=True,
            expected_digest=preview["input_digest"],
        )
        rows = json.loads(inventory.read_text())
        assert [r["va"] for r in rows] == [0x401000, 0x401010, 0x401020]
        assert rows[0]["reviewed_note"] == "keep"
        assert rows[2] == original[1]
        assert rows[1]["name"] == "fcn.00401010"
        assert rows[1]["size"] == 3
        assert rows[1]["extent_history"][0]["old_size"] is None
        assert not (cfg.metadata_dir / "rebrew-functions.toml").exists()
        before = inventory.read_bytes(), inventory.stat().st_mtime_ns
        result = repair_inventory_extents(
            cfg, updates, reason="reviewed native entries", add_missing=True
        )
        assert result["repairs"] == []
        assert (inventory.read_bytes(), inventory.stat().st_mtime_ns) == before

    @pytest.mark.parametrize("updates", [{0x401010: 3}, {0x40101F: 3}, {0x900000: 3}])
    def test_admission_rejects_overlap_and_noncode_without_writes(
        self, tmp_path: Path, updates: dict[int, int]
    ) -> None:
        cfg, inventory = _project(tmp_path)
        before = inventory.read_bytes(), inventory.stat().st_mtime_ns
        with pytest.raises(ValueError):
            repair_inventory_extents(
                cfg, updates, reason="reviewed native entry", add_missing=True, dry_run=True
            )
        assert (inventory.read_bytes(), inventory.stat().st_mtime_ns) == before

    @pytest.mark.parametrize("changed", ["updates", "reason", "add_missing"])
    def test_preview_binds_the_reviewed_operation(self, tmp_path: Path, changed: str) -> None:
        cfg, inventory = _project(tmp_path)
        preview = repair_inventory_extents(cfg, {0x401000: 16}, reason="native proof", dry_run=True)
        before = inventory.read_bytes(), inventory.stat().st_mtime_ns
        with pytest.raises(ValueError, match="inputs changed"):
            repair_inventory_extents(
                cfg,
                {0x401000: 8 if changed == "updates" else 16},
                reason="different proof" if changed == "reason" else "native proof",
                add_missing=changed == "add_missing",
                expected_digest=preview["input_digest"],
            )
        assert (inventory.read_bytes(), inventory.stat().st_mtime_ns) == before


class TestActualFileExtent:
    def test_truncated_binary_cannot_invent_file_backed_bytes(self, tmp_path: Path) -> None:
        from rebrew.formats.binary_loader import load_binary

        cfg, inventory = _project(tmp_path)
        section = load_binary(cfg.target_binary).sections[".text"]
        cfg.target_binary.write_bytes(cfg.target_binary.read_bytes()[: section.file_offset + 4])
        before = inventory.read_bytes(), inventory.stat().st_mtime_ns
        with pytest.raises(ValueError, match="complete file-backed executable span"):
            repair_inventory_extents(cfg, {0x401000: 16}, reason="proof", dry_run=True)
        assert (inventory.read_bytes(), inventory.stat().st_mtime_ns) == before
        assert not inventory.with_suffix(".json.lock").exists()


class TestReviewedInventoryProtection:
    def test_rediscovery_does_not_erase_reviewed_rows(self, tmp_path: Path) -> None:
        import typer

        from rebrew.binary.discover import Discovery, main

        cfg, inventory = _project(tmp_path)
        repair_inventory_extents(cfg, {0x401000: 16}, reason="native body evidence")
        before = inventory.read_bytes(), inventory.stat().st_mtime_ns
        with (
            patch("rebrew.binary.discover.resolve_binary_arg", return_value=cfg.target_binary),
            patch(
                "rebrew.binary.discover.discover_functions",
                return_value=Discovery(functions=[(0x401000, 40, "f")]),
            ),
            pytest.raises(typer.Exit) as caught,
        ):
            main(
                binary=cfg.target_binary,
                output=str(inventory),
                min_size=1,
                json_output=True,
                target=None,
            )
        assert caught.value.exit_code == 2
        assert (inventory.read_bytes(), inventory.stat().st_mtime_ns) == before


def _contiguous_project(tmp_path: Path) -> tuple[ProjectConfig, Path]:
    """Inventory whose rows tile one file-backed code span."""
    binary = tmp_path / "reference.exe"
    shutil.copy(Path(__file__).parent / "fixtures/mini_pe.exe", binary)
    source = tmp_path / "src"
    source.mkdir()
    inventory = source / "function_structure.json"
    inventory.write_text(
        json.dumps(
            [
                {"va": 0x401000, "size": 16, "name": "first"},
                {"va": 0x401010, "size": 8, "name": "arm"},
                {"va": 0x401018, "size": 8, "name": "tail"},
            ]
        )
    )
    return ProjectConfig(
        root=tmp_path, reversed_dir=source, target_binary=binary, module="GAME"
    ), inventory


class TestInventoryMerge:
    def test_interleaved_chains_can_absorb_an_earlier_head(self, tmp_path: Path) -> None:
        cfg, inventory = _contiguous_project(tmp_path)
        a, b, c, d, e = range(0x401000, 0x401014, 4)
        rows = [{"va": va, "size": 4} for va in (d, b, e, a, c)]
        inventory.write_text(json.dumps(rows))
        pairs = [(c, d), (a, b), (a, c), (a, e)]
        result = repair_inventory_extents(cfg, {}, reason="one routine", merges=pairs)
        assert [event["new_size"] for event in result["merges"]] == [8, 8, 16, 20]
        (head,) = json.loads(inventory.read_text())
        assert head["size"] == 20
        evidence = [item["merged"] for item in head["extent_history"]]
        assert [item["va"] for item in evidence] == [b, c, e]
        assert evidence[1]["extent_history"][0]["merged"]["va"] == d

    def test_mixed_replay_and_new_merges_preserve_receipts(self, tmp_path: Path) -> None:
        cfg, inventory = _contiguous_project(tmp_path)
        rows = json.loads(inventory.read_text())
        base = rows[0]["va"]
        history = [
            {"merged": {"va": []}},
            {"merged": {"va": base + 4}},
            {"merged": {"va": float(base + 8)}},
        ]
        rows[0]["extent_history"] = history
        inventory.write_text(json.dumps(rows))
        pairs = [(base, base + i) for i in (4, 16, 8, 24)]
        result = repair_inventory_extents(cfg, {}, reason="test", merges=pairs)
        assert [m.get("already_applied", False) for m in result["merges"]] == [
            True,
            False,
            True,
            False,
        ]
        (head,) = json.loads(inventory.read_text())
        assert head["extent_history"][:3] == history
        before = inventory.read_bytes()
        replay = repair_inventory_extents(cfg, {}, reason="test", merges=pairs)
        assert not replay["changed"]
        assert inventory.read_bytes() == before

    def test_malformed_history_cannot_establish_a_replay(self, tmp_path: Path) -> None:
        cfg, inventory = _contiguous_project(tmp_path)
        rows = json.loads(inventory.read_text())
        rows[0]["extent_history"] = [None, {"merged": {"va": {}}}, {"merged": []}]
        inventory.write_text(json.dumps(rows))
        before = inventory.read_bytes()
        with pytest.raises(ValueError, match="is absent"):
            repair_inventory_extents(cfg, {}, reason="test", merges=[(0x401000, 0x401008)])
        with pytest.raises(ValueError, match="extent_history"):
            repair_inventory_extents(cfg, {}, reason="test", merges=[(0x401000, 0x401010)])
        assert inventory.read_bytes() == before

    def test_merge_absorbs_the_next_row_and_keeps_its_history(self, tmp_path: Path) -> None:
        cfg, inventory = _contiguous_project(tmp_path)
        result = repair_inventory_extents(
            cfg, {}, reason="one routine", merges=[(0x401000, 0x401010)]
        )
        document = json.loads(inventory.read_text())
        assert [row["va"] for row in document] == [0x401000, 0x401018]
        assert document[0]["size"] == 24
        event = document[0]["extent_history"][-1]
        assert event["old_size"] == 16
        assert event["new_size"] == 24
        assert event["merged"]["va"] == 0x401010
        assert event["merged"]["name"] == "arm"
        assert result["merges"] == [
            {"va": "0x401000", "tail": "0x401010", "old_size": 16, "new_size": 24}
        ]
        assert result["repairs"] == []
        assert result["measurements_changed"] is False

    def test_merge_replay_is_already_applied_noop(self, tmp_path: Path) -> None:
        cfg, inventory = _contiguous_project(tmp_path)
        repair_inventory_extents(cfg, {}, reason="one routine", merges=[(0x401000, 0x401010)])
        before = inventory.read_bytes(), inventory.stat().st_mtime_ns
        result = repair_inventory_extents(
            cfg, {}, reason="one routine", merges=[(0x401000, 0x401010)]
        )
        assert result["merges"] == [
            {
                "va": "0x401000",
                "tail": "0x401010",
                "old_size": None,
                "new_size": 24,
                "already_applied": True,
            }
        ]
        assert result["repairs"] == []
        assert (inventory.read_bytes(), inventory.stat().st_mtime_ns) == before
        # A tail never recorded in the head's history still fails.
        with pytest.raises(ValueError, match="absent"):
            repair_inventory_extents(cfg, {}, reason="x", merges=[(0x401000, 0x401099)])

    def test_chained_merges_apply_in_order(self, tmp_path: Path) -> None:
        cfg, inventory = _contiguous_project(tmp_path)
        preview = repair_inventory_extents(
            cfg,
            {},
            reason="one routine",
            merges=[(0x401000, 0x401010), (0x401000, 0x401018)],
            dry_run=True,
        )
        before = inventory.read_bytes(), inventory.stat().st_mtime_ns
        repair_inventory_extents(
            cfg,
            {},
            reason="one routine",
            merges=[(0x401000, 0x401010), (0x401000, 0x401018)],
            expected_digest=preview["input_digest"],
        )
        document = json.loads(inventory.read_text())
        assert [row["va"] for row in document] == [0x401000]
        assert document[0]["size"] == 32
        assert [event["merged"]["va"] for event in document[0]["extent_history"]] == [
            0x401010,
            0x401018,
        ]
        assert (inventory.read_bytes(), inventory.stat().st_mtime_ns) != before

    @pytest.mark.parametrize(
        "merges",
        [
            [(0x401000, 0x401020)],  # not the immediate next row
            [(0x401008, 0x401010)],  # head is not an inventory row
            [(0x401010, 0x401000)],  # head does not precede tail
            [(0x401000, 0x401010), (0x401000, 0x401010)],  # duplicate pair
        ],
    )
    @pytest.mark.parametrize("dry_run", [True, False])
    def test_invalid_merges_change_nothing(
        self, tmp_path: Path, merges: list[tuple[int, int]], dry_run: bool
    ) -> None:
        cfg, inventory = _contiguous_project(tmp_path)
        before = inventory.read_bytes(), inventory.stat().st_mtime_ns
        with pytest.raises(ValueError):
            repair_inventory_extents(cfg, {}, reason="proof", merges=merges, dry_run=dry_run)
        assert (inventory.read_bytes(), inventory.stat().st_mtime_ns) == before
        assert not inventory.with_suffix(".json.lock").exists()

    @pytest.mark.parametrize("dry_run", [True, False])
    def test_merge_rejects_intervening_overlapping_row(self, tmp_path: Path, dry_run: bool) -> None:
        cfg, inventory = _contiguous_project(tmp_path)
        rows = json.loads(inventory.read_text())
        rows[0]["size"] = 24
        inventory.write_text(json.dumps(rows))
        before = inventory.read_bytes(), inventory.stat().st_mtime_ns
        with pytest.raises(ValueError, match="next"):
            repair_inventory_extents(
                cfg, {}, reason="proof", merges=[(0x401000, 0x401018)], dry_run=dry_run
            )
        assert (inventory.read_bytes(), inventory.stat().st_mtime_ns) == before

    def test_merge_rejects_tail_overlapping_next_row(self, tmp_path: Path) -> None:
        cfg, inventory = _contiguous_project(tmp_path)
        rows = json.loads(inventory.read_text())
        rows[1]["size"] = 16
        inventory.write_text(json.dumps(rows))
        before = inventory.read_bytes(), inventory.stat().st_mtime_ns
        with pytest.raises(ValueError, match="next"):
            repair_inventory_extents(
                cfg, {}, reason="proof", merges=[(0x401000, 0x401010)], dry_run=True
            )
        assert (inventory.read_bytes(), inventory.stat().st_mtime_ns) == before

    def test_merge_and_resize_of_one_row_is_refused(self, tmp_path: Path) -> None:
        cfg, inventory = _contiguous_project(tmp_path)
        before = inventory.read_bytes(), inventory.stat().st_mtime_ns
        with pytest.raises(ValueError, match="both merged and resized"):
            repair_inventory_extents(
                cfg, {0x401000: 8}, reason="proof", merges=[(0x401000, 0x401010)]
            )
        assert (inventory.read_bytes(), inventory.stat().st_mtime_ns) == before

    def test_preview_digest_binds_the_merge_list(self, tmp_path: Path) -> None:
        cfg, inventory = _contiguous_project(tmp_path)
        preview = repair_inventory_extents(
            cfg, {}, reason="one routine", merges=[(0x401000, 0x401010)], dry_run=True
        )
        before = inventory.read_bytes(), inventory.stat().st_mtime_ns
        with pytest.raises(ValueError, match="inputs changed"):
            repair_inventory_extents(
                cfg,
                {},
                reason="one routine",
                merges=[(0x401000, 0x401018)],
                expected_digest=preview["input_digest"],
            )
        assert (inventory.read_bytes(), inventory.stat().st_mtime_ns) == before

    def test_merge_leaves_source_metadata_untouched(self, tmp_path: Path) -> None:
        cfg, inventory = _contiguous_project(tmp_path)
        record_function_identity(
            cfg.metadata_dir,
            module="GAME",
            va=0x401000,
            file="src/f.c",
            kind="FUNCTION",
            name="f",
            symbol="_f",
            size=16,
        )
        metadata = cfg.metadata_dir / "rebrew-functions.toml"
        before = metadata.read_bytes(), metadata.stat().st_mtime_ns
        repair_inventory_extents(cfg, {}, reason="one routine", merges=[(0x401000, 0x401010)])
        assert (metadata.read_bytes(), metadata.stat().st_mtime_ns) == before


class TestMergeCli:
    def test_cli_merge_without_size_specs(self, tmp_path: Path) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app

        cfg, inventory = _contiguous_project(tmp_path)
        before = inventory.read_bytes(), inventory.stat().st_mtime_ns
        with patch("rebrew.binary.inventory_repair.require_config", return_value=cfg):
            result = CliRunner().invoke(
                app,
                [
                    "binary",
                    "repair-extents",
                    "--merge",
                    "0x401000=0x401010",
                    "--reason",
                    "one routine",
                    "--dry-run",
                    "--json",
                ],
            )
        assert result.exit_code == 0, result.output
        payload = json.loads(result.stdout)
        assert payload["merges"][0]["tail"] == "0x401010"
        assert (inventory.read_bytes(), inventory.stat().st_mtime_ns) == before

    def test_cli_rejects_a_merge_without_equals(self, tmp_path: Path) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app

        cfg, inventory = _contiguous_project(tmp_path)
        before = inventory.read_bytes(), inventory.stat().st_mtime_ns
        with patch("rebrew.binary.inventory_repair.require_config", return_value=cfg):
            result = CliRunner().invoke(
                app,
                [
                    "binary",
                    "repair-extents",
                    "--merge",
                    "0x401000:0x401010",
                    "--reason",
                    "one routine",
                    "--json",
                ],
            )
        # A ':' separator is a usage error (exit 2) naming the expected form,
        # before any inventory write. `!= 0` would also accept exit 1 or a crash.
        assert result.exit_code == 2
        assert "merges require 0xHEAD=0xTAIL" in result.stderr
        assert (inventory.read_bytes(), inventory.stat().st_mtime_ns) == before


class TestReviewedRetirement:
    def test_retirement_and_enclosing_replacement_keep_receipt(self, tmp_path: Path) -> None:
        cfg, inventory = _project(tmp_path)
        original = json.loads(inventory.read_text())
        before = inventory.read_bytes(), inventory.stat().st_mtime_ns
        preview = repair_inventory_extents(
            cfg,
            {0x401000: 48},
            retire=[0x401020],
            reason="interior discovery artifact",
            dry_run=True,
        )
        assert (inventory.read_bytes(), inventory.stat().st_mtime_ns) == before
        assert preview["retirements"][0]["row"] == original[1]
        result = repair_inventory_extents(
            cfg,
            {0x401000: 48},
            retire=[0x401020],
            reason="interior discovery artifact",
            expected_digest=preview["input_digest"],
        )
        assert result["retirements"] == preview["retirements"]
        assert len(json.loads(inventory.read_text())) == 1
        assert json.loads(inventory.read_text())[0]["size"] == 48
        assert result["measurements_changed"] is False

    def test_replayed_retirement_converges_without_rewrite(self, tmp_path: Path) -> None:
        cfg, inventory = _project(tmp_path)
        preview = repair_inventory_extents(
            cfg,
            {0x401000: 48},
            retire=[0x401020],
            reason="interior discovery artifact",
            dry_run=True,
        )
        repair_inventory_extents(
            cfg,
            {0x401000: 48},
            retire=[0x401020],
            reason="interior discovery artifact",
            expected_digest=preview["input_digest"],
        )
        before = inventory.read_bytes(), inventory.stat().st_mtime_ns
        replay_preview = repair_inventory_extents(
            cfg,
            {0x401000: 48},
            retire=[0x401020],
            reason="interior discovery artifact",
            dry_run=True,
        )
        assert replay_preview["retirements"][0]["already_applied"] is True
        result = repair_inventory_extents(
            cfg,
            {0x401000: 48},
            retire=[0x401020],
            reason="interior discovery artifact",
            expected_digest=replay_preview["input_digest"],
        )
        assert result["retirements"][0]["already_applied"] is True
        assert (inventory.read_bytes(), inventory.stat().st_mtime_ns) == before

    def test_missing_head_can_replace_retired_interior_row(self, tmp_path: Path) -> None:
        cfg, inventory = _project(tmp_path)
        preview = repair_inventory_extents(
            cfg,
            {0x401000: 16, 0x401010: 32},
            retire=[0x401020],
            add_missing=True,
            reason="recover complete function",
            dry_run=True,
        )
        repair_inventory_extents(
            cfg,
            {0x401000: 16, 0x401010: 32},
            retire=[0x401020],
            add_missing=True,
            reason="recover complete function",
            expected_digest=preview["input_digest"],
        )
        assert [row["va"] for row in json.loads(inventory.read_text())] == [0x401000, 0x401010]

    @pytest.mark.parametrize("retire", [[0x401020], [0x401020, 0x401020], [0x401099], [True]])
    def test_unreviewed_or_invalid_retirement_never_writes(
        self, tmp_path: Path, retire: list[int]
    ) -> None:
        cfg, inventory = _project(tmp_path)
        before = inventory.read_bytes(), inventory.stat().st_mtime_ns
        with pytest.raises(ValueError):
            repair_inventory_extents(cfg, {}, retire=retire, reason="proof")
        assert (inventory.read_bytes(), inventory.stat().st_mtime_ns) == before

    @pytest.mark.parametrize(
        "corrupt",
        [
            [{"va": True, "size": 40, "name": "bad"}],
            [{"va": 0x401000, "size": True, "name": "bad"}],
            [{"va": 0x401000, "size": 12.9, "name": "bad"}],
        ],
    )
    def test_bool_or_truncated_float_row_fields_are_rejected(
        self, tmp_path: Path, corrupt: list[dict[str, Any]]
    ) -> None:
        """JSON true / 12.9 must not become VA 1 or a truncated size 12."""
        cfg, inventory = _project(tmp_path)
        inventory.write_text(json.dumps(corrupt))
        before = inventory.read_bytes(), inventory.stat().st_mtime_ns
        with pytest.raises(ValueError, match="must be an integer"):
            repair_inventory_extents(cfg, {0x401000: 16}, reason="proof", dry_run=True)
        assert (inventory.read_bytes(), inventory.stat().st_mtime_ns) == before

    def test_cli_retirement_requires_reviewed_digest(self, tmp_path: Path) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app

        cfg, inventory = _project(tmp_path)
        args = ["binary", "repair-extents", "--retire", "0x401020", "--reason", "proof", "--json"]
        with patch("rebrew.binary.inventory_repair.require_config", return_value=cfg):
            preview = CliRunner().invoke(app, [*args, "--dry-run"])
            assert preview.exit_code == 0, preview.output
            report = json.loads(preview.stdout)
            assert report["retirements"][0]["row"]["extra"] == {"confidence": 7}
            result = CliRunner().invoke(app, [*args, "--expected-digest", report["input_digest"]])
            assert result.exit_code == 0, result.output
        assert [row["va"] for row in json.loads(inventory.read_text())] == [0x401000]

    def test_cli_refuses_an_address_never_retired_inside_an_extent(self, tmp_path: Path) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app

        cfg, inventory = _project(tmp_path)
        before = inventory.read_bytes(), inventory.stat().st_mtime_ns
        args = ["binary", "repair-extents", "--retire", "0x401010", "--reason", "typo", "--json"]
        with patch("rebrew.binary.inventory_repair.require_config", return_value=cfg):
            result = CliRunner().invoke(app, [*args, "--dry-run"])
        assert result.exit_code == 2, result.output
        assert "retirement address 0x401010 is absent from inventory" in result.output
        assert (inventory.read_bytes(), inventory.stat().st_mtime_ns) == before

    def test_retirements_use_earliest_owner_and_preserve_history(self, tmp_path: Path) -> None:
        cfg, inventory = _project(tmp_path)
        # The long row outlives nested rows. Its exclusive end belongs to
        # the later overlapping row. The final retirement has no owner.
        rows = [
            {"va": 40, "size": 40},
            {"va": 10, "size": 50, "extent_history": [{"note": "preserve"}]},
            {"va": 42, "size": 1},
            {"va": 110, "size": 1},
        ]
        retired = [80, 60, 45, 5, 59]
        inventory.write_text(json.dumps(rows + [{"va": va, "size": 1} for va in retired]))
        preview = repair_inventory_extents(cfg, {}, retire=retired, reason="test", dry_run=True)
        result = repair_inventory_extents(
            cfg, {}, retire=retired, reason="test", expected_digest=preview["input_digest"]
        )
        assert retired == [80, 60, 45, 5, 59]
        assert [r["row"]["va"] for r in result["retirements"]] == sorted(retired)
        saved = json.loads(inventory.read_text())
        assert saved[1]["extent_history"][0] == {"note": "preserve"}
        assert [e["retired"]["va"] for e in saved[1]["extent_history"][1:]] == [45, 59]
        assert [e["retired"]["va"] for e in saved[0]["extent_history"]] == [60]
        assert saved[2:] == rows[2:]

    def test_replay_and_new_retirement_share_an_owner(self, tmp_path: Path) -> None:
        cfg, inventory = _project(tmp_path)
        inventory.write_text(
            json.dumps(
                [
                    {"va": 10, "size": 100, "extent_history": [{"retired": {"va": 40}}]},
                    {"va": 20, "size": 1},
                    {"va": 60, "size": 1},
                ]
            )
        )
        retire = [60, 40, 20]
        preview = repair_inventory_extents(cfg, {}, retire=retire, reason="retry", dry_run=True)
        assert preview["retirements"][1]["already_applied"]
        repair_inventory_extents(
            cfg, {}, retire=retire, reason="retry", expected_digest=preview["input_digest"]
        )
        events = json.loads(inventory.read_text())[0]["extent_history"]
        assert [e["retired"]["va"] for e in events] == [40, 20, 60]

    def test_invalid_owner_history_refuses_retirement(self, tmp_path: Path) -> None:
        cfg, inventory = _project(tmp_path)
        rows = json.loads(inventory.read_text())
        rows[0]["extent_history"] = [None]
        inventory.write_text(json.dumps(rows))
        before = inventory.read_bytes()
        with pytest.raises(ValueError, match="extent_history"):
            repair_inventory_extents(cfg, {}, retire=[0x401020], reason="test", dry_run=True)
        assert inventory.read_bytes() == before

    def test_retirement_is_recorded_on_the_covering_row(self, tmp_path: Path) -> None:
        cfg, inventory = _project(tmp_path)
        preview = repair_inventory_extents(
            cfg, {0x401000: 48}, retire=[0x401020], reason="interior", dry_run=True
        )
        repair_inventory_extents(
            cfg,
            {0x401000: 48},
            retire=[0x401020],
            reason="interior",
            expected_digest=preview["input_digest"],
        )
        event = json.loads(inventory.read_text())[0]["extent_history"][-1]
        assert event["retired"] == {"va": 0x401020, "size": 16, "name": "other"}
        assert (event["old_size"], event["new_size"], event["reason"]) == (48, 48, "interior")

    def test_retirement_digest_covers_the_retired_rows(self, tmp_path: Path) -> None:
        cfg, inventory = _project(tmp_path)
        preview = repair_inventory_extents(cfg, {}, retire=[0x401020], reason="proof", dry_run=True)
        with pytest.raises(ValueError, match="inputs changed"):
            repair_inventory_extents(
                cfg, {}, retire=[0x401000], reason="proof", expected_digest=preview["input_digest"]
            )
        assert len(json.loads(inventory.read_text())) == 2


class TestChangedAtStamp:
    def test_naive_now_is_stored_as_utc(self, tmp_path: Path) -> None:
        from datetime import datetime

        cfg, inventory = _project(tmp_path)
        preview = repair_inventory_extents(
            cfg,
            {0x401000: 16},
            reason="native body",
            dry_run=True,
            now=datetime(2025, 11, 2, 1, 30),  # ruff: ignore[call-datetime-without-tzinfo] -- naive datetime is the provenance stamp under test
        )
        assert preview["repairs"][0]["changed_at"] == "2025-11-02T01:30:00+00:00"

    def test_foreign_offset_now_is_stored_in_utc(self, tmp_path: Path) -> None:
        from datetime import datetime, timedelta, timezone

        cfg, _inventory = _project(tmp_path)
        preview = repair_inventory_extents(
            cfg,
            {0x401000: 16},
            reason="native body",
            dry_run=True,
            now=datetime(2025, 6, 1, 12, 0, tzinfo=timezone(timedelta(hours=-4))),
        )
        assert preview["repairs"][0]["changed_at"] == "2025-06-01T16:00:00+00:00"


class TestSyncRows:
    def _rows(self, cfg: ProjectConfig) -> None:
        for va, name, size in [(0x401000, "first", 16), (0x401018, "tail", 8)]:
            record_function_identity(
                cfg.metadata_dir,
                module="GAME",
                va=va,
                file="src/f.c",
                kind="FUNCTION",
                name=name,
                symbol=f"_{name}",
                size=size,
            )

    def _repair(self, cfg: ProjectConfig, *args: str) -> Any:
        from typer.testing import CliRunner

        from rebrew.app.main import app

        with patch("rebrew.binary.inventory_repair.require_config", return_value=cfg):
            return CliRunner().invoke(
                app, ["binary", "repair-extents", *args, "--reason", "r", "--sync-rows", "--json"]
            )

    def test_merged_head_row_takes_the_merged_size(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import get_entry

        cfg, _inventory = _contiguous_project(tmp_path)
        self._rows(cfg)
        result = self._repair(cfg, "--merge", "0x401000=0x401010")
        assert result.exit_code == 0, result.output
        assert json.loads(result.stdout)["rows_synced"] == 1
        assert get_entry(cfg.metadata_dir, 0x401000, module="GAME")["size"] == 24

    def test_rows_sync_in_one_store_write(self, tmp_path: Path) -> None:
        import rebrew.metadata.functions as functions

        cfg, _inventory = _contiguous_project(tmp_path)
        self._rows(cfg)
        calls: list[int] = []
        original = functions.set_fields_batch

        def counted(metadata_dir: Any, updates: list[dict[str, Any]], **kwargs: Any) -> int:
            calls.append(len(updates))
            return original(metadata_dir, updates, **kwargs)

        with patch.object(functions, "set_fields_batch", counted):
            result = self._repair(cfg, "0x401000=12", "0x401018=6")
        assert result.exit_code == 0, result.output
        assert calls == [2]
        assert json.loads(result.stdout)["rows_synced"] == 2
