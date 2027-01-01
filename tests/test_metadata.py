"""Tests for rebrew.metadata.functions — per-directory metadata store."""

from __future__ import annotations

import tomllib
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from source_util import write_source, write_store_fixture

from rebrew.metadata.document import parse_metadata_key as _parse_key
from rebrew.metadata.document import qualified_key as _qualified_key
from rebrew.metadata.functions import (
    METADATA_FILENAME,
    _delete_field,
    _set_field,
    delete_metadata_entry,
    get_entry,
    is_metadata_key,
    load_metadata,
    merge_into_binding,
    metadata_path,
    remove_field,
    remove_fields_batch,
    save_metadata,
    update_field,
    update_source_status,
    update_statuses_batch,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_annotation(**kwargs: object) -> SimpleNamespace:
    """Make a minimal SourceBinding-like object for merge tests."""
    defaults: dict[str, object] = {
        "va": 0x01006364,
        "module": "SERVER",
        "size": 0,
        "cflags": "",
        "status": "",
        "blocker": "",
        "blocker_delta": None,
        "note": "",
        "ghidra": "",
        "globals_list": [],
        "section": "",
        "source": "",
    }
    defaults.update(kwargs)
    return SimpleNamespace(**defaults)


# ---------------------------------------------------------------------------
# metadata_path
# ---------------------------------------------------------------------------


class TestMetadataPath:
    def test_returns_toml_in_directory(self, tmp_path: Path) -> None:
        result = metadata_path(tmp_path)
        assert result == tmp_path / METADATA_FILENAME
        assert result.name == METADATA_FILENAME


# ---------------------------------------------------------------------------
# is_metadata_key
# ---------------------------------------------------------------------------


class TestIsMetadataKey:
    def test_status(self) -> None:
        assert is_metadata_key("STATUS") is True

    def test_size(self) -> None:
        assert is_metadata_key("SIZE") is True

    def test_cflags(self) -> None:
        assert is_metadata_key("CFLAGS") is True

    def test_blocker(self) -> None:
        assert is_metadata_key("BLOCKER") is True

    def test_note(self) -> None:
        assert is_metadata_key("NOTE") is True

    def test_ghidra(self) -> None:
        assert is_metadata_key("GHIDRA") is True

    def test_origin_not_metadata(self) -> None:
        # ORIGIN is outside the function metadata field set.
        assert is_metadata_key("ORIGIN") is False

    def test_marker_not_metadata(self) -> None:
        assert is_metadata_key("FUNCTION") is False
        assert is_metadata_key("LIBRARY") is False

    def test_case_insensitive(self) -> None:
        assert is_metadata_key("status") is True
        assert is_metadata_key("CfLaGs") is True


# ---------------------------------------------------------------------------
# Key helpers: _qualified_key and _parse_key
# ---------------------------------------------------------------------------


class TestKeyHelpers:
    def test_qualified_key_with_module(self) -> None:
        assert _qualified_key("SERVER", 0x01006364) == "SERVER.0x01006364"

    def test_parse_qualified_key(self) -> None:
        result = _parse_key("SERVER.0x01006364")
        assert result == ("SERVER", 0x01006364)

    def test_parse_unrecognised_key(self) -> None:
        assert _parse_key("not_a_key") is None
        assert _parse_key("SERVER") is None
        assert (
            _parse_key("0x01006364") is None
        )  # bare VA keys require module prefix (e.g. "SERVER.0x01006364")
        assert _parse_key("junk.junk") is None


# ---------------------------------------------------------------------------
# load_metadata / save_metadata round-trip
# ---------------------------------------------------------------------------


class TestLoadSaveMetadata:
    def test_missing_file_returns_empty(self, tmp_path: Path) -> None:
        result = load_metadata(tmp_path)
        assert result == {}

    def test_round_trip_qualified_keys(self, tmp_path: Path) -> None:
        data = {
            ("SERVER", 0x01006364): {"size": 80, "cflags": "/O1 /Gd", "status": "NEAR_MATCHING"},
            ("SERVER", 0x01006400): {"size": 120, "cflags": "/O2 /Gd", "status": "EXACT"},
        }
        save_metadata(tmp_path, data)
        loaded = load_metadata(tmp_path)
        assert loaded[("SERVER", 0x01006364)]["size"] == 80
        assert loaded[("SERVER", 0x01006364)]["status"] == "NEAR_MATCHING"
        assert loaded[("SERVER", 0x01006400)]["cflags"] == "/O2 /Gd"

    def test_empty_entries_skipped(self, tmp_path: Path) -> None:
        data = {
            ("SERVER", 0x01006364): {"size": 80, "status": "EXACT"},
            ("SERVER", 0x0DEAD000): {},  # empty — should be skipped
        }
        save_metadata(tmp_path, data)
        loaded = load_metadata(tmp_path)
        assert ("SERVER", 0x01006364) in loaded
        assert ("SERVER", 0x0DEAD000) not in loaded

    def test_same_va_different_modules_coexist(self, tmp_path: Path) -> None:
        """Cross-target same-VA entries share a file, never a row."""
        data = {
            ("SERVER", 0x01006364): {"size": 80, "status": "EXACT"},
            ("GOLD", 0x01006364): {"size": 96, "status": "NEAR_MATCHING"},
        }
        save_metadata(tmp_path, data)
        loaded = load_metadata(tmp_path)
        assert loaded[("SERVER", 0x01006364)]["status"] == "EXACT"
        assert loaded[("GOLD", 0x01006364)]["status"] == "NEAR_MATCHING"
        assert loaded[("GOLD", 0x01006364)]["size"] == 96

    def test_sorted_output(self, tmp_path: Path) -> None:
        data = {
            ("SERVER", 0x02000000): {"size": 10, "status": "EXACT"},
            ("SERVER", 0x01000000): {"size": 20, "status": "NEAR_MATCHING"},
            ("GOLD", 0x03000000): {"size": 30, "status": "STUB"},
        }
        save_metadata(tmp_path, data)
        text = (tmp_path / METADATA_FILENAME).read_text()
        # Exact header order: GOLD before SERVER (module sort), then VA sort
        # within SERVER. ``idx_low < idx_high`` alone would pass with GOLD
        # interleaved or SERVER rows reversed across modules.
        headers = [
            line.strip().strip("[]").strip('"')
            for line in text.splitlines()
            if line.strip().startswith(("[", '["'))
        ]
        assert headers == [
            "GOLD.0x03000000",
            "SERVER.0x01000000",
            "SERVER.0x02000000",
        ], text
        loaded = load_metadata(tmp_path)
        assert sorted(loaded) == [
            ("GOLD", 0x03000000),
            ("SERVER", 0x01000000),
            ("SERVER", 0x02000000),
        ]

    def test_multi_target_no_collision(self, tmp_path: Path) -> None:
        """Two different modules at the same VA coexist in one metadata."""
        data = {
            ("SERVER", 0x10008880): {"size": 42, "status": "EXACT"},
            ("CLIENT", 0x10008880): {"size": 42, "status": "NEAR_MATCHING"},
        }
        save_metadata(tmp_path, data)
        loaded = load_metadata(tmp_path)
        assert loaded[("SERVER", 0x10008880)]["status"] == "EXACT"
        assert loaded[("CLIENT", 0x10008880)]["status"] == "NEAR_MATCHING"


# ---------------------------------------------------------------------------
# get_entry
# ---------------------------------------------------------------------------


class TestGetEntry:
    def test_binding_nested_values_are_isolated_from_cache(self, tmp_path: Path) -> None:
        from rebrew.metadata.bindings import read_source_bindings
        from rebrew.metadata.functions import record_function_identity

        source = tmp_path / "f.c"
        source.write_text("int f(void) { return 0; }\n")
        record_function_identity(
            tmp_path, module="SERVER", va=0x1000, file="f.c", name="f", kind="FUNCTION"
        )
        fields = {
            "origins": {"name": {"provider": "original"}},
            "locals": {"-4": {"name": "counter"}},
            "prove_constraints": {"args": {"0": [1, 2]}},
        }
        for key, value in fields.items():
            update_field(tmp_path, 0x1000, key, value, "SERVER")
        binding = read_source_bindings(source, metadata_dir=tmp_path)[0]
        binding.origins["name"]["provider"] = "changed"
        binding.locals["-4"]["name"] = "changed"
        binding.prove_constraints["args"]["0"].append(3)

        row = get_entry(tmp_path, 0x1000, "SERVER")
        assert {key: row[key] for key in fields} == fields

    def test_missing_va(self, tmp_path: Path) -> None:
        save_metadata(tmp_path, {("SERVER", 0x01006364): {"size": 80, "status": "EXACT"}})
        assert get_entry(tmp_path, 0x99999999, module="SERVER") == {}

    def test_present_va_with_module(self, tmp_path: Path) -> None:
        save_metadata(tmp_path, {("SERVER", 0x01006364): {"size": 80, "status": "EXACT"}})
        entry = get_entry(tmp_path, 0x01006364, module="SERVER")
        assert entry["status"] == "EXACT"
        assert entry["size"] == 80

    def test_nfd_filename_matches_nfc_stored_file(self, tmp_path: Path) -> None:
        # A decomposing volume yields NFD scan_files paths; stored identities
        # are NFC. Unless the file index keys both NFC, the cafe.c row never
        # binds to the file on disk.
        import unicodedata

        from rebrew.metadata.bindings import read_source_bindings

        nfd_name = unicodedata.normalize("NFD", "caf\u00e9.c")
        source = tmp_path / nfd_name
        source.write_text("int f(void) { return 0; }\n")
        save_metadata(
            tmp_path,
            {
                (
                    "SERVER",
                    0x1000,
                ): {
                    "file": "caf\u00e9.c",
                    "kind": "FUNCTION",
                    "name": "f",
                    "symbol": "f",
                    "size": 8,
                }
            },
        )
        bindings = read_source_bindings(source, metadata_dir=tmp_path)
        assert [b.va for b in bindings] == [0x1000]

    def test_present_va_with_nfd_module(self, tmp_path: Path) -> None:
        # Saved under NFC module name
        save_metadata(tmp_path, {("MOD_\u00e9", 0x01006364): {"size": 80, "status": "EXACT"}})
        # Looked up with NFD module name
        entry = get_entry(tmp_path, 0x01006364, module="MOD_\u0065\u0301")
        assert entry["status"] == "EXACT"
        assert entry["size"] == 80

    def test_no_metadata(self, tmp_path: Path) -> None:
        assert get_entry(tmp_path, 0x01006364, module="SERVER") == {}

    def test_nested_values_are_isolated(self, tmp_path: Path) -> None:
        fields = {
            "globals": ["g_counter"],
            "locals": {"-4": {"name": "counter", "type": "int"}},
            "prove_constraints": {"args": {"0": [1, 2]}},
        }
        save_metadata(tmp_path, {("SERVER", 0x01006364): fields})
        before = metadata_path(tmp_path).read_bytes()

        entry = get_entry(tmp_path, 0x01006364, module="SERVER")
        entry["globals"].append("g_other")
        entry["locals"]["-4"]["name"] = "changed"
        entry["prove_constraints"]["args"]["0"].append(3)

        assert metadata_path(tmp_path).read_bytes() == before
        assert get_entry(tmp_path, 0x01006364, module="SERVER") == fields
        assert load_metadata(tmp_path)[("SERVER", 0x01006364)] == fields


# ---------------------------------------------------------------------------
# delete_metadata_entry
# ---------------------------------------------------------------------------


class TestDeleteMetadataEntry:
    """delete_metadata_entry removes the whole (module, va) entry — used by
    intake's stale-stub pruning; a wrong deletion would silently drop status."""

    def test_removes_existing_entry(self, tmp_path: Path) -> None:
        save_metadata(
            tmp_path,
            {
                ("SERVER", 0x01006364): {"size": 80, "status": "EXACT"},
                ("SERVER", 0x01006400): {"size": 120, "status": "STUB"},
            },
        )
        assert delete_metadata_entry(tmp_path, 0x01006364, "SERVER") is True
        assert get_entry(tmp_path, 0x01006364, "SERVER") == {}
        # Sibling entries must survive.
        assert get_entry(tmp_path, 0x01006400, "SERVER")["status"] == "STUB"

    def test_missing_entry_returns_false(self, tmp_path: Path) -> None:
        save_metadata(tmp_path, {("SERVER", 0x01006364): {"size": 80}})
        assert delete_metadata_entry(tmp_path, 0x99999999, "SERVER") is False
        assert get_entry(tmp_path, 0x01006364, "SERVER")["size"] == 80

    def test_missing_file_returns_false(self, tmp_path: Path) -> None:
        assert delete_metadata_entry(tmp_path, 0x01006364, "SERVER") is False
        assert not (tmp_path / METADATA_FILENAME).exists()

    def test_same_va_other_module_untouched(self, tmp_path: Path) -> None:
        save_metadata(
            tmp_path,
            {
                ("SERVER", 0x10008880): {"status": "EXACT"},
                ("CLIENT", 0x10008880): {"status": "STUB"},
            },
        )
        assert delete_metadata_entry(tmp_path, 0x10008880, "CLIENT") is True
        assert get_entry(tmp_path, 0x10008880, "SERVER")["status"] == "EXACT"

    # ---------------------------------------------------------------------------
    # update_field
    # ---------------------------------------------------------------------------

    def test_updates_existing_entry(self, tmp_path: Path) -> None:
        save_metadata(tmp_path, {("SERVER", 0x01006364): {"size": 80, "status": "NEAR_MATCHING"}})
        _set_field(tmp_path, 0x01006364, "status", "EXACT", module="SERVER")
        entry = get_entry(tmp_path, 0x01006364, module="SERVER")
        assert entry["status"] == "EXACT"
        assert entry["size"] == 80  # untouched

    def test_adds_new_field_to_existing_entry(self, tmp_path: Path) -> None:
        save_metadata(tmp_path, {("SERVER", 0x01006364): {"size": 80, "status": "NEAR_MATCHING"}})
        _set_field(tmp_path, 0x01006364, "blocker", "1B diff", module="SERVER")
        entry = get_entry(tmp_path, 0x01006364, module="SERVER")
        assert entry["blocker"] == "1B diff"
        assert entry["status"] == "NEAR_MATCHING"

    def test_adds_entry_to_existing_file(self, tmp_path: Path) -> None:
        save_metadata(tmp_path, {("SERVER", 0x01000000): {"size": 10, "status": "EXACT"}})
        _set_field(tmp_path, 0x02000000, "status", "NEAR_MATCHING", module="SERVER")
        loaded = load_metadata(tmp_path)
        assert ("SERVER", 0x01000000) in loaded
        assert ("SERVER", 0x02000000) in loaded

    def test_idempotent(self, tmp_path: Path) -> None:
        _set_field(tmp_path, 0x01006364, "status", "EXACT", module="SERVER")
        _set_field(tmp_path, 0x01006364, "status", "EXACT", module="SERVER")
        entry = get_entry(tmp_path, 0x01006364, module="SERVER")
        assert entry["status"] == "EXACT"

    def test_updates_non_canonical_key_in_place(self, tmp_path: Path) -> None:
        """A store spelling the key SERVER.0x1000 must gain the field, not a
        second canonically-spelled table: the loader parses both spellings to
        one (module, va), so a duplicate would split the entry."""
        path = tmp_path / METADATA_FILENAME
        write_store_fixture(
            path, 'format = 3\n["SERVER.0x1000"]\nstatus = "STUB"\n', encoding="utf-8"
        )

        _set_field(tmp_path, 0x1000, "cflags", "/O2", module="SERVER")

        text = path.read_text(encoding="utf-8")
        assert "SERVER.0x00001000" not in text
        assert get_entry(tmp_path, 0x1000, module="SERVER") == {
            "status": "STUB",
            "cflags": "/O2",
        }


# ---------------------------------------------------------------------------
# delete_field
# ---------------------------------------------------------------------------


class TestDeleteField:
    def test_removes_field(self, tmp_path: Path) -> None:
        save_metadata(
            tmp_path,
            {("SERVER", 0x01006364): {"size": 80, "status": "NEAR_MATCHING", "blocker": "1B diff"}},
        )
        _delete_field(tmp_path, 0x01006364, "blocker", module="SERVER")
        entry = get_entry(tmp_path, 0x01006364, module="SERVER")
        assert "blocker" not in entry
        assert entry["status"] == "NEAR_MATCHING"

    def test_noop_on_missing_key(self, tmp_path: Path) -> None:
        save_metadata(tmp_path, {("SERVER", 0x01006364): {"size": 80, "status": "NEAR_MATCHING"}})
        _delete_field(tmp_path, 0x01006364, "blocker", module="SERVER")
        # Existing fields untouched.
        entry = get_entry(tmp_path, 0x01006364, module="SERVER")
        assert entry["size"] == 80
        assert entry["status"] == "NEAR_MATCHING"

    def test_noop_on_missing_va(self, tmp_path: Path) -> None:
        save_metadata(tmp_path, {("SERVER", 0x01006364): {"size": 80}})
        _delete_field(tmp_path, 0x99999999, "status", module="SERVER")
        # Untouched key still has its original field.
        assert get_entry(tmp_path, 0x01006364, module="SERVER")["size"] == 80

    def test_noop_when_no_file(self, tmp_path: Path) -> None:
        _delete_field(tmp_path, 0x01006364, "status", module="SERVER")
        # No metadata file is created on a no-op delete.
        assert not (tmp_path / METADATA_FILENAME).exists()

    def test_removes_field_from_non_canonical_key(self, tmp_path: Path) -> None:
        path = tmp_path / METADATA_FILENAME
        write_store_fixture(
            path,
            'format = 3\n["SERVER.0x1000"]\nstatus = "STUB"\nblocker = "register allocation"\n',
            encoding="utf-8",
        )

        assert _delete_field(tmp_path, 0x1000, "blocker", module="SERVER") is True
        assert get_entry(tmp_path, 0x1000, module="SERVER") == {"status": "STUB"}
        assert "SERVER.0x00001000" not in path.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# update_field / remove_field (public API with STATUS blocking)
# ---------------------------------------------------------------------------


class TestUpdateField:
    @pytest.mark.parametrize("value", [-1, "-1"])
    def test_negative_size_is_rejected_before_writing(
        self, tmp_path: Path, value: int | str
    ) -> None:
        update_field(tmp_path, 0x1000, "size", 4, "SERVER")
        path = tmp_path / "rebrew-functions.toml"
        before = path.read_bytes()
        with pytest.raises(ValueError, match="non-negative"):
            update_field(tmp_path, 0x1000, "size", value, "SERVER")
        assert path.read_bytes() == before

    def test_raw_write_no_guard(self, tmp_path: Path) -> None:
        _set_field(tmp_path, 0x01006364, "status", "EXACT", module="SERVER")
        entry = get_entry(tmp_path, 0x01006364, module="SERVER")
        assert entry["status"] == "EXACT"

    def test_updates_non_status_field(self, tmp_path: Path) -> None:
        save_metadata(tmp_path, {("SERVER", 0x01006364): {"size": 80, "status": "NEAR_MATCHING"}})
        update_field(tmp_path, 0x01006364, "blocker", "1B diff", module="SERVER")
        entry = get_entry(tmp_path, 0x01006364, module="SERVER")
        assert entry["blocker"] == "1B diff"

    def test_status_blocked_via_update_field(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="update_source_status"):
            update_field(tmp_path, 0x01006364, "status", "EXACT", module="SERVER")

    def test_status_blocked_via_update_field_uppercase(self, tmp_path: Path) -> None:
        """Upper-case STATUS must hit the same gate as lower-case status.

        A case-sensitive check would write a sibling ``STATUS`` TOML key and
        leave the real ``status`` (and the promotion gate) untouched.
        """
        save_metadata(tmp_path, {("SERVER", 0x1000): {"status": "PROVEN"}})
        with pytest.raises(ValueError, match="update_source_status"):
            update_field(tmp_path, 0x1000, "STATUS", "NEAR_MATCHING", module="SERVER")
        entry = get_entry(tmp_path, 0x1000, "SERVER")
        assert entry.get("status") == "PROVEN"
        assert "STATUS" not in entry

    def test_uppercase_blocker_normalizes(self, tmp_path: Path) -> None:
        """Mixed-case field names must store under the canonical lower-case key."""
        update_field(tmp_path, 0x1000, "BLOCKER", "1B diff", module="SERVER")
        entry = get_entry(tmp_path, 0x1000, "SERVER")
        assert entry.get("blocker") == "1B diff"
        assert "BLOCKER" not in entry

    def test_unknown_key_rejected(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="unknown metadata field"):
            update_field(tmp_path, 0x1000, "author", "x", module="SERVER")
        assert get_entry(tmp_path, 0x1000, "SERVER") == {}

    def test_wrong_type_rejected(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="must be"):
            update_field(tmp_path, 0x1000, "size", [1], module="SERVER")
        with pytest.raises(ValueError, match="must be"):
            update_field(tmp_path, 0x1000, "cflags", 42, module="SERVER")

    def test_hex_size_string_coerced(self, tmp_path: Path) -> None:
        update_field(tmp_path, 0x1000, "size", "0x2A", module="SERVER")
        assert get_entry(tmp_path, 0x1000, "SERVER").get("size") == 42

    def test_same_value_is_noop(self, tmp_path: Path) -> None:
        """Re-setting an unchanged field must not rewrite rebrew-functions.toml."""
        from rebrew.metadata.functions import METADATA_FILENAME

        update_field(tmp_path, 0x1000, "blocker", "1B diff", module="SERVER")
        path = tmp_path / METADATA_FILENAME
        before = path.read_bytes()
        before_mtime = path.stat().st_mtime_ns
        update_field(tmp_path, 0x1000, "blocker", "1B diff", module="SERVER")
        assert path.read_bytes() == before
        assert path.stat().st_mtime_ns == before_mtime

    def test_unknown_key_rejected_on_remove(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="unknown metadata field"):
            remove_field(tmp_path, 0x1000, "author", module="SERVER")

    def test_cache_returns_copies_not_aliases(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import load_metadata

        save_metadata(tmp_path, {("SERVER", 0x1000): {"size": 80, "note": "n"}})
        first = load_metadata(tmp_path)
        first[("SERVER", 0x1000)]["size"] = 999
        first[("SERVER", 0x1000)]["note"] = "mutated"
        assert load_metadata(tmp_path)[("SERVER", 0x1000)] == {"size": 80, "note": "n"}

    def test_empty_module_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="non-empty module"):
            update_source_status(tmp_path, "EXACT", "", 0x1000)

    def test_batch_rejects_malformed_rows(self, tmp_path: Path) -> None:
        # All-or-nothing: a malformed row fails the call and no row is written.
        for bad in (
            {"module": "T", "new_status": "STUB"},
            {"module": "", "va": 0x2000, "new_status": "STUB"},
            {"module": "T", "va": 0x3000},
        ):
            with pytest.raises(ValueError):
                update_statuses_batch(
                    tmp_path,
                    [{"module": "T", "va": 0x1000, "new_status": "STUB"}, bad],
                )
            assert get_entry(tmp_path, 0x1000, "T") == {}

    def test_mutate_recovers_corrupt_via_preserve_path(self, tmp_path: Path) -> None:
        path = tmp_path / METADATA_FILENAME
        path.write_text("{broken")
        with pytest.raises(ValueError):
            remove_field(tmp_path, 0x1000, "size", "SERVER")
        assert path.read_text() == "{broken"


class TestRemoveField:
    def test_removes_non_status_field(self, tmp_path: Path) -> None:
        save_metadata(
            tmp_path,
            {("SERVER", 0x01006364): {"size": 80, "status": "NEAR_MATCHING", "blocker": "old"}},
        )
        remove_field(tmp_path, 0x01006364, "blocker", module="SERVER")
        entry = get_entry(tmp_path, 0x01006364, module="SERVER")
        assert "blocker" not in entry

    def test_status_blocked_via_remove_field(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="Cannot delete STATUS"):
            remove_field(tmp_path, 0x01006364, "status", module="SERVER")

    def test_status_blocked_via_remove_field_uppercase(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="Cannot delete STATUS"):
            remove_field(tmp_path, 0x01006364, "STATUS", module="SERVER")

    def test_remove_fields_batch_drops_cflags(self, tmp_path: Path) -> None:
        save_metadata(
            tmp_path,
            {
                ("SERVER", 0x1000): {"status": "EXACT", "cflags": "/O2 /Gd", "size": 16},
                ("SERVER", 0x2000): {"status": "EXACT", "cflags": "/O2 /Gd"},
                ("GAME", 0x3000): {"status": "EXACT", "cflags": "/O1"},
            },
        )
        n = remove_fields_batch(
            tmp_path,
            [
                {"module": "SERVER", "va": 0x1000, "keys": ["cflags"]},
                {"module": "SERVER", "va": 0x2000, "keys": ["cflags"]},
            ],
        )
        assert n == 2
        assert "cflags" not in get_entry(tmp_path, 0x1000, "SERVER")
        assert get_entry(tmp_path, 0x1000, "SERVER")["size"] == 16
        assert "cflags" not in get_entry(tmp_path, 0x2000, "SERVER")
        assert get_entry(tmp_path, 0x3000, "GAME")["cflags"] == "/O1"

    def test_remove_fields_batch_rejects_status(self, tmp_path: Path) -> None:
        save_metadata(tmp_path, {("SERVER", 0x1000): {"status": "EXACT", "cflags": "/O2"}})
        with pytest.raises(ValueError, match="Cannot delete STATUS"):
            remove_fields_batch(tmp_path, [{"module": "SERVER", "va": 0x1000, "keys": ["status"]}])

    def test_remove_fields_batch_rejects_unknown_key(self, tmp_path: Path) -> None:
        save_metadata(tmp_path, {("SERVER", 0x1000): {"status": "EXACT", "cflags": "/O2"}})
        with pytest.raises(ValueError, match="unknown metadata field"):
            remove_fields_batch(tmp_path, [{"module": "SERVER", "va": 0x1000, "keys": ["cflag"]}])


class TestRecordMigratedMarkers:
    """The function row writer records new identities and updates existing rows."""

    def test_writes_identity_and_fields_for_a_new_entry(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import record_function_rows

        record_function_rows(
            tmp_path,
            [
                {
                    "module": "SERVER",
                    "va": 0x1000,
                    "identity": {"file": "sub_1000.c", "symbol": "_fn", "kind": "func"},
                    "fields": {"size": 16, "cflags": "/O2"},
                }
            ],
        )
        entry = get_entry(tmp_path, 0x1000, "SERVER")
        assert entry == {
            "file": "sub_1000.c",
            "symbol": "_fn",
            "kind": "func",
            "size": 16,
            "cflags": "/O2",
        }

    def test_merges_into_an_existing_entry_without_dropping_it(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import record_function_rows

        save_metadata(tmp_path, {("SERVER", 0x1000): {"status": "EXACT", "note": "kept"}})
        record_function_rows(
            tmp_path,
            [{"module": "SERVER", "va": 0x1000, "identity": {"file": "sub_1000.c"}}],
        )
        entry = get_entry(tmp_path, 0x1000, "SERVER")
        assert entry["file"] == "sub_1000.c"
        assert entry["status"] == "EXACT"
        assert entry["note"] == "kept"

    def test_keeps_the_existing_name_and_skips_empty_values(self, tmp_path: Path) -> None:
        """`name` is the one identity key that must not overwrite a hand-set
        one, and an empty value is not worth writing at all."""
        from rebrew.metadata.functions import record_function_rows

        save_metadata(tmp_path, {("SERVER", 0x1000): {"name": "Sub_1000"}})
        record_function_rows(
            tmp_path,
            [
                {
                    "module": "SERVER",
                    "va": 0x1000,
                    "identity": {"name": "_fn", "symbol": "", "file": "sub_1000.c"},
                }
            ],
        )
        entry = get_entry(tmp_path, 0x1000, "SERVER")
        assert entry["name"] == "Sub_1000"
        assert entry["file"] == "sub_1000.c"
        assert "symbol" not in entry

    def test_sets_name_when_absent(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import record_function_rows

        record_function_rows(
            tmp_path, [{"module": "SERVER", "va": 0x1000, "identity": {"name": "_fn"}}]
        )
        assert get_entry(tmp_path, 0x1000, "SERVER")["name"] == "_fn"

    def test_strips_control_chars_like_set_fields(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import record_function_rows

        record_function_rows(
            tmp_path,
            [
                {
                    "module": "SERVER",
                    "va": 0x1000,
                    "identity": {"file": "sub_1000.c"},
                    "fields": {"note": "see\x1b[0m dump"},
                }
            ],
        )
        assert get_entry(tmp_path, 0x1000, "SERVER")["note"] == "see[0m dump"
        assert load_metadata(tmp_path)[("SERVER", 0x1000)]["note"] == "see[0m dump"

    def test_rejects_an_unknown_identity_field(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import record_function_rows

        with pytest.raises(ValueError, match="unknown function identity field 'cflags'"):
            record_function_rows(
                tmp_path, [{"module": "SERVER", "va": 0x1000, "identity": {"cflags": "/O2"}}]
            )
        assert get_entry(tmp_path, 0x1000, "SERVER") == {}

    def test_rejects_status_and_a_missing_module(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import record_function_rows

        with pytest.raises(ValueError, match="update_statuses_batch"):
            record_function_rows(
                tmp_path, [{"module": "SERVER", "va": 0x1000, "fields": {"status": "EXACT"}}]
            )
        with pytest.raises(ValueError, match="non-empty module"):
            record_function_rows(tmp_path, [{"va": 0x1000, "identity": {"file": "a.c"}}])

    def test_no_rows_writes_nothing(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import record_function_rows

        record_function_rows(tmp_path, [])
        assert not metadata_path(tmp_path).exists()


# ---------------------------------------------------------------------------
# merge_into_binding
# ---------------------------------------------------------------------------


class TestMergeIntoAnnotation:
    def test_merges_all_scalar_fields(self, tmp_path: Path) -> None:
        save_metadata(
            tmp_path,
            {
                ("SERVER", 0x01006364): {
                    "size": 80,
                    "cflags": "/O1 /Gd",
                    "status": "NEAR_MATCHING",
                    "blocker": "1B diff",
                    "blocker_delta": 1,
                    "note": "check xref",
                    "ghidra": "IsUtf8",
                    "source": "SBHEAP.C:100",
                }
            },
        )
        ann = _make_annotation(va=0x01006364, module="SERVER")
        merge_into_binding(ann, tmp_path)  # type: ignore[arg-type]
        assert ann.size == 80
        assert ann.cflags == "/O1 /Gd"
        assert ann.status == "NEAR_MATCHING"
        assert ann.blocker == "1B diff"
        assert ann.blocker_delta == 1
        assert ann.note == "check xref"
        assert ann.ghidra == "IsUtf8"
        assert ann.source == "SBHEAP.C:100"

    def test_section_not_owned_by_function_metadata(self, tmp_path: Path) -> None:
        save_metadata(tmp_path, {("SERVER", 0x01006364): {"section": ".text", "size": 80}})
        ann = _make_annotation(va=0x01006364, module="SERVER", section="")
        with pytest.raises(ValueError, match="unknown metadata fields"):
            merge_into_binding(ann, tmp_path)

    def test_metadata_wins_over_inline(self, tmp_path: Path) -> None:
        save_metadata(tmp_path, {("SERVER", 0x01006364): {"status": "EXACT", "size": 90}})
        ann = _make_annotation(va=0x01006364, module="SERVER", status="NEAR_MATCHING", size=80)
        merge_into_binding(ann, tmp_path)  # type: ignore[arg-type]
        assert ann.status == "EXACT"
        assert ann.size == 90

    def test_no_metadata_leaves_annotation_unchanged(self, tmp_path: Path) -> None:
        ann = _make_annotation(va=0x01006364, module="SERVER", status="NEAR_MATCHING", size=80)
        merge_into_binding(ann, tmp_path)  # type: ignore[arg-type]
        assert ann.status == "NEAR_MATCHING"
        assert ann.size == 80

    def test_partial_entry_leaves_unset_fields_unchanged(self, tmp_path: Path) -> None:
        save_metadata(tmp_path, {("SERVER", 0x01006364): {"status": "EXACT"}})
        ann = _make_annotation(
            va=0x01006364, module="SERVER", status="NEAR_MATCHING", size=80, cflags="/O2 /Gd"
        )
        merge_into_binding(ann, tmp_path)  # type: ignore[arg-type]
        assert ann.status == "EXACT"  # metadata wins
        assert ann.size == 80  # unchanged
        assert ann.cflags == "/O2 /Gd"  # unchanged

    def test_globals_from_list(self, tmp_path: Path) -> None:
        save_metadata(tmp_path, {("SERVER", 0x01006364): {"globals": ["g_foo", "g_bar"]}})
        ann = _make_annotation(va=0x01006364, module="SERVER")
        merge_into_binding(ann, tmp_path)  # type: ignore[arg-type]
        assert ann.globals_list == ["g_foo", "g_bar"]

    def test_globals_from_comma_string(self, tmp_path: Path) -> None:
        # Tolerate comma-string globals (inline annotation style)
        save_metadata(tmp_path, {("SERVER", 0x01006364): {"globals": "g_foo, g_bar"}})
        ann = _make_annotation(va=0x01006364, module="SERVER")
        merge_into_binding(ann, tmp_path)  # type: ignore[arg-type]
        assert ann.globals_list == ["g_foo", "g_bar"]

    def test_returns_same_object(self, tmp_path: Path) -> None:
        save_metadata(tmp_path, {("SERVER", 0x01006364): {"status": "EXACT"}})
        ann = _make_annotation(va=0x01006364, module="SERVER")
        result = merge_into_binding(ann, tmp_path)  # type: ignore[arg-type]
        assert result is ann

    def test_va_not_in_metadata_is_noop(self, tmp_path: Path) -> None:
        save_metadata(tmp_path, {("SERVER", 0x01006000): {"status": "EXACT"}})
        ann = _make_annotation(va=0x01006364, module="SERVER", status="NEAR_MATCHING")
        merge_into_binding(ann, tmp_path)  # type: ignore[arg-type]
        assert ann.status == "NEAR_MATCHING"  # not touched

    def test_multi_target_merge_isolated(self, tmp_path: Path) -> None:
        """Two different modules at same VA merge independently."""
        save_metadata(
            tmp_path,
            {
                ("SERVER", 0x10008880): {"status": "EXACT", "size": 42},
                ("CLIENT", 0x10008880): {"status": "NEAR_MATCHING", "size": 42, "blocker": "regs"},
            },
        )
        ann_server = _make_annotation(va=0x10008880, module="SERVER")
        ann_client = _make_annotation(va=0x10008880, module="CLIENT")
        merge_into_binding(ann_server, tmp_path)  # type: ignore[arg-type]
        merge_into_binding(ann_client, tmp_path)  # type: ignore[arg-type]
        assert ann_server.status == "EXACT"
        assert ann_server.blocker == ""  # CLIENT blocker not leaked into SERVER
        assert ann_client.status == "NEAR_MATCHING"
        assert ann_client.blocker == "regs"


# ---------------------------------------------------------------------------
# Idempotent status updates
# ---------------------------------------------------------------------------


class TestIdempotentStatusUpdate:
    """Verify update_source_status skips write when status matches."""

    def test_no_write_on_same_status(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from unittest.mock import Mock

        update_source_status(tmp_path, "EXACT", "SERVER", 0x10008880)
        path = tmp_path / METADATA_FILENAME
        before = path.read_bytes()
        from rebrew.metadata import files

        writer = Mock(wraps=files.atomic_write_locked)
        monkeypatch.setattr(files, "atomic_write_locked", writer)

        update_source_status(tmp_path, "EXACT", "SERVER", 0x10008880)

        writer.assert_not_called()
        assert path.read_bytes() == before
        assert get_entry(tmp_path, 0x10008880, module="SERVER")["status"] == "EXACT"

    def test_writes_when_status_differs(self, tmp_path: Path) -> None:
        p = tmp_path / "func.c"
        write_source(
            p,
            "/* ADDRESS: SERVER 0x10008880 */\n\n\n\n\n\nint __cdecl bit_reverse(int x) { return x; }\n",
            encoding="utf-8",
            metadata_fields={
                "SERVER.0x10008880": {"kind": "FUNCTION", "size": 31, "cflags": "/O2 /Gd"}
            },
        )
        from rebrew.metadata.functions import get_entry, update_source_status

        update_source_status(tmp_path, "RELOC", "SERVER", 0x10008880)
        entry = get_entry(tmp_path, 0x10008880, module="SERVER")
        assert entry["status"] == "RELOC"
        assert "STATUS:" not in p.read_text(encoding="utf-8")


class TestStatusWriteNonCanonicalKey:
    def test_status_update_lands_on_existing_key_spelling(self, tmp_path: Path) -> None:
        """The status path must not append a canonically-spelled twin of a key
        the store already holds in another spelling."""
        path = tmp_path / METADATA_FILENAME
        write_store_fixture(path, 'format = 3\n["SERVER.0x1000"]\nsize = 42\n', encoding="utf-8")

        from rebrew.metadata.functions import update_source_status

        update_source_status(tmp_path, "EXACT", "SERVER", 0x1000)

        text = path.read_text(encoding="utf-8")
        assert "SERVER.0x00001000" not in text
        assert get_entry(tmp_path, 0x1000, module="SERVER") == {"size": 42, "status": "EXACT"}


class TestMetadataEdgeCases:
    def test_load_metadata_corrupt_toml(self, tmp_path: Path) -> None:
        path = tmp_path / METADATA_FILENAME
        original = "{broken"
        path.write_text(original)
        with pytest.raises(ValueError):
            load_metadata(tmp_path)
        assert path.read_text() == original

    def test_load_metadata_skips_non_dict_values(self, tmp_path: Path) -> None:
        path = tmp_path / METADATA_FILENAME
        path.write_text('format = 3\n"SERVER.0x1000" = "scalar"\n')
        with pytest.raises(ValueError, match="MODULE.0xVA"):
            load_metadata(tmp_path)

    def test_load_metadata_mtime_cache_invalidated(self, tmp_path: Path) -> None:
        import rebrew.metadata.functions as md

        md.clear_metadata_cache()
        f = tmp_path / "rebrew-functions.toml"
        write_store_fixture(
            f, 'format = 3\n["SERVER.0x10001000"]\nstatus = "EXACT"\n', encoding="utf-8"
        )
        first = md.load_metadata(tmp_path)
        assert ("SERVER", 0x10001000) in first
        # Rewrite with a new status; mtime change must invalidate the cache.
        import os

        os.utime(f, ns=(1_800_000_000_000_000_000, 1_800_000_000_000_000_000))
        write_store_fixture(
            f, 'format = 3\n["SERVER.0x10001000"]\nstatus = "STUB"\n', encoding="utf-8"
        )
        second = md.load_metadata(tmp_path)
        assert second[("SERVER", 0x10001000)]["status"] == "STUB"

    def test_load_metadata_cache_sees_same_mtime_rewrite(self, tmp_path: Path) -> None:
        """Another process rewriting the TOML inside one mtime tick (coarse
        filesystem, ``cp -p``) must not keep serving the old parse."""
        import os

        import rebrew.metadata.functions as md

        md.clear_metadata_cache()
        f = tmp_path / "rebrew-functions.toml"
        write_store_fixture(
            f, 'format = 3\n["SERVER.0x10001000"]\nstatus = "STUB"\n', encoding="utf-8"
        )
        mtime_ns = f.stat().st_mtime_ns
        assert md.load_metadata(tmp_path)[("SERVER", 0x10001000)]["status"] == "STUB"
        tmp = tmp_path / "new.toml"
        tmp.write_text('format = 3\n["SERVER.0x10001000"]\nstatus = "EXACT"\n', encoding="utf-8")
        os.utime(tmp, ns=(mtime_ns, mtime_ns))
        os.replace(tmp, f)
        assert f.stat().st_mtime_ns == mtime_ns
        assert md.load_metadata(tmp_path)[("SERVER", 0x10001000)]["status"] == "EXACT"


class TestWritePathsCorruptToml:
    @pytest.mark.parametrize("operation", ["field", "status", "remove", "save"])
    def test_corrupt_store_is_never_replaced(self, tmp_path: Path, operation: str) -> None:
        path = tmp_path / METADATA_FILENAME
        original = '{broken\n[SERVER.0x2000]\nstatus = "EXACT"\n'
        path.write_text(original)
        with pytest.raises(ValueError, match="refusing to overwrite"):
            if operation == "field":
                update_field(tmp_path, 0x1000, "size", 42, "SERVER")
            elif operation == "status":
                update_source_status(tmp_path, "EXACT", "SERVER", 0x1000)
            elif operation == "remove":
                remove_field(tmp_path, 0x1000, "size", "SERVER")
            else:
                save_metadata(tmp_path, {("SERVER", 0x1000): {"size": 42}})
        assert path.read_text() == original
        assert not (tmp_path / (METADATA_FILENAME + ".corrupt")).exists()


class TestMergeAnnotationEdges:
    def test_provenance_overlay_preserves_order_and_detaches_nested_values(self) -> None:
        from rebrew.metadata.bindings import SourceBinding
        from rebrew.metadata.functions import apply_metadata_entry

        origins = {"size": "binsync", "name": "manual"}
        inputs = {"flags": ["/O2"]}
        verification = {"reference": inputs, "build": inputs}
        ann = SourceBinding(va=0x1000, module="SERVER", name="f")

        apply_metadata_entry(ann, {"origins": origins, "verification": verification})

        assert list(ann.origins.items()) == list(origins.items())
        assert list(ann.verification) == list(verification)
        assert ann.verification["reference"] is ann.verification["build"]
        ann.origins["size"] = "changed"
        ann.verification["reference"]["flags"].append("/Gd")
        assert origins["size"] == "binsync"
        assert inputs["flags"] == ["/O2"]

    def test_blocker_delta_non_numeric_sets_none(self, tmp_path: Path) -> None:
        from rebrew.metadata.bindings import SourceBinding
        from rebrew.metadata.functions import merge_into_binding, update_field

        update_field(tmp_path, 0x1000, "blocker_delta", "abc", "SERVER")
        ann = SourceBinding(va=0x1000, module="SERVER", name="f")
        merge_into_binding(ann, tmp_path)
        assert ann.blocker_delta is None

    def test_blocker_delta_negative_rejected_by_writer(self) -> None:
        """A byte delta is a magnitude: ``rebrew blocker set --delta -5`` is
        refused, coverage clamps a stored negative to 0, and ``calculate_roi``
        guards it as corrupt — the metadata writer must refuse it too, in
        int and string spellings alike, instead of storing a value every
        reader then misrenders (``-5B diff`` quick-win in todo/batch)."""
        from rebrew.metadata.functions import validate_metadata_field

        assert validate_metadata_field("blocker_delta", 0) == 0
        assert validate_metadata_field("blocker_delta", 5) == 5
        assert validate_metadata_field("blocker_delta", "0x10") == 16
        for bad in (-5, "-5", "-0x5"):
            with pytest.raises(ValueError, match="blocker_delta"):
                validate_metadata_field("blocker_delta", bad)

    def test_size_non_integral_float_left_unset(self, tmp_path: Path) -> None:
        """Hand-edited ``size = 12.9`` must not truncate to 12 on merge."""
        from rebrew.metadata.bindings import SourceBinding
        from rebrew.metadata.functions import METADATA_FILENAME, apply_metadata_entry

        (tmp_path / METADATA_FILENAME).write_text(
            'format = 3\n["SERVER.0x00001000"]\nsize = 12.9\n',
            encoding="utf-8",
        )
        ann = SourceBinding(va=0x1000, module="SERVER", name="f", size=99)
        apply_metadata_entry(ann, {"size": 12.9})
        assert ann.size == 99

    def test_size_inf_does_not_crash_merge(self, tmp_path: Path) -> None:
        """``size = inf`` used to raise OverflowError out of apply_metadata_entry."""
        from rebrew.metadata.bindings import SourceBinding
        from rebrew.metadata.functions import apply_metadata_entry

        ann = SourceBinding(va=0x1000, module="SERVER", name="f", size=99)
        apply_metadata_entry(ann, {"size": float("inf")})
        assert ann.size == 99

    def test_skip_overlays_onto_annotation(self, tmp_path: Path) -> None:
        """``skip`` is a canonical metadata field, so the overlay carries it."""
        from rebrew.metadata.bindings import SourceBinding
        from rebrew.metadata.functions import METADATA_FILENAME, merge_into_binding, update_field

        update_field(tmp_path, 0x1000, "skip", "parked for the archived path", "SERVER")
        ann = SourceBinding(va=0x1000, module="SERVER", name="f")
        merge_into_binding(ann, tmp_path)
        assert ann.skip == "parked for the archived path"

        # A bool/int spelling round-trips as its str form; the SKIP check
        # lowercases before reading the falsy spellings.
        bool_dir = tmp_path / "bool"
        bool_dir.mkdir()
        (bool_dir / METADATA_FILENAME).write_text(
            'format = 3\n["SERVER.0x00001000"]\nskip = false\n', encoding="utf-8"
        )
        ann2 = SourceBinding(va=0x1000, module="SERVER", name="f")
        merge_into_binding(ann2, bool_dir)
        assert ann2.skip.lower() in ("", "0", "false", "no")

    def test_analysis_fills_empty_note(self, tmp_path: Path) -> None:
        from rebrew.metadata.bindings import SourceBinding
        from rebrew.metadata.functions import merge_into_binding, update_field

        update_field(tmp_path, 0x1000, "analysis", "structural note", "SERVER")
        ann = SourceBinding(va=0x1000, module="SERVER", name="f")
        merge_into_binding(ann, tmp_path)
        assert ann.note == "structural note"

    def test_analysis_does_not_override_note(self, tmp_path: Path) -> None:
        from rebrew.metadata.bindings import SourceBinding
        from rebrew.metadata.functions import merge_into_binding, update_field

        update_field(tmp_path, 0x1000, "analysis", "structural note", "SERVER")
        ann = SourceBinding(va=0x1000, module="SERVER", name="f", note="manual note")
        merge_into_binding(ann, tmp_path)
        assert ann.note == "manual note"

    def test_globals_list_merged(self, tmp_path: Path) -> None:
        from rebrew.metadata.bindings import SourceBinding
        from rebrew.metadata.functions import merge_into_binding, update_field

        update_field(tmp_path, 0x1000, "globals", ["g_a", "g_b"], "SERVER")
        ann = SourceBinding(va=0x1000, module="SERVER", name="f")
        merge_into_binding(ann, tmp_path)
        assert ann.globals_list == ["g_a", "g_b"]


class TestConcurrentWrites:
    """Concurrent metadata writers must not lose updates — every thread's
    field survives (the read-modify-write is serialised by the module lock)."""

    def test_parallel_set_field_no_lost_updates(self, tmp_path: Path) -> None:
        import threading

        from rebrew.metadata.functions import load_metadata, update_field

        errors: list[BaseException] = []
        errors_lock = threading.Lock()

        def _writer(i: int) -> None:
            try:
                update_field(tmp_path, 0x1000 + i, "note", f"n{i}", "T")
            except BaseException as exc:
                with errors_lock:
                    errors.append(exc)

        from thread_util import join_all

        threads = [threading.Thread(target=_writer, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        join_all(threads)
        assert errors == []

        md = load_metadata(tmp_path)
        for i in range(8):
            assert md.get(("T", 0x1000 + i), {}).get("note") == f"n{i}", f"lost update {i}"

    def test_parallel_mixed_writers(self, tmp_path: Path) -> None:
        """update_field + remove_field racing on the same file."""
        import threading

        from thread_util import join_all

        from rebrew.metadata.functions import load_metadata, remove_field, update_field

        errors: list[BaseException] = []
        errors_lock = threading.Lock()

        def _writer(i: int) -> None:
            try:
                if i % 3 == 0:
                    _set_field(tmp_path, 0x2000 + i, "note", f"w{i}", "T")
                elif i % 3 == 1:
                    update_field(tmp_path, 0x3000 + i, "cflags", f"/O{i}", "T")
                else:
                    _set_field(tmp_path, 0x4000 + i, "note", f"x{i}", "T")
                    remove_field(tmp_path, 0x4000 + i, "note", "T")
            except BaseException as exc:
                with errors_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=_writer, args=(i,)) for i in range(9)]
        for t in threads:
            t.start()
        join_all(threads)
        assert errors == []

        md = load_metadata(tmp_path)
        # The set-then-remove writers end with no note (deterministic per-key).
        for i in range(9):
            key = (
                "T",
                (0x2000 + i) if i % 3 == 0 else (0x3000 + i) if i % 3 == 1 else (0x4000 + i),
            )
            if i % 3 == 0:
                assert md.get(key, {}).get("note") == f"w{i}"
            elif i % 3 == 1:
                assert md.get(key, {}).get("cflags") == f"/O{i}"
            else:
                assert "note" not in md.get(key, {})


# ---------------------------------------------------------------------------
# Writer-layer promotion policy (update_statuses_batch)
# ---------------------------------------------------------------------------


class TestUnchangedStatusBatch:
    """A batch that changes no row skips the locked editable parse."""

    def test_skips_the_editable_parse(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.metadata.functions as functions_mod

        update = {"module": "T", "va": 0x1000, "new_status": "EXACT"}
        update_statuses_batch(tmp_path, [update])

        def _refuse(*_args: object, **_kwargs: object) -> None:
            raise AssertionError("unchanged batch parsed the store for writing")

        monkeypatch.setattr(functions_mod, "load_metadata_for_write", _refuse)
        outcomes: list[bool] = []
        assert update_statuses_batch(tmp_path, [update], status_outcomes=outcomes) == 0
        assert outcomes == [False]

        with pytest.raises(AssertionError, match="parsed the store"):
            update_statuses_batch(tmp_path, [{**update, "va": 0x2000}])


class TestUpdateStatusesBatchPromotionPolicy:
    """The batch writer must enforce the same canonical promotion policy as
    should_promote_status — a direct writer-layer caller (prove, near-diag,
    future tools) gets STUB protection and SKIP parking without having
    to pre-gate."""

    def _read_status(self, metadata_dir: Path, va: int) -> str:
        return load_metadata(metadata_dir).get(("T", va), {}).get("status", "")

    @pytest.mark.parametrize(
        ("measured", "stored"), [("SIZE_MISMATCH", "SIZE_MISMATCH"), ("MISSING_SIZE", "STUB")]
    )
    def test_only_a_measured_body_replaces_a_stub(
        self, tmp_path: Path, measured: str, stored: str
    ) -> None:
        from rebrew.metadata.functions import update_statuses_batch

        update_statuses_batch(tmp_path, [{"module": "T", "va": 0x1000, "new_status": "STUB"}])
        changed = update_statuses_batch(
            tmp_path, [{"module": "T", "va": 0x1000, "new_status": measured}]
        )
        assert changed == (stored != "STUB")
        assert self._read_status(tmp_path, 0x1000) == stored

    def test_force_overrides_stub_guard(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import update_statuses_batch

        update_statuses_batch(tmp_path, [{"module": "T", "va": 0x1000, "new_status": "STUB"}])
        changed = update_statuses_batch(
            tmp_path,
            [{"module": "T", "va": 0x1000, "new_status": "MISSING_SIZE", "force": True}],
        )
        assert changed == 1
        assert self._read_status(tmp_path, 0x1000) == "MISSING_SIZE"

    @pytest.mark.parametrize("earned", ["EXACT", "RELOC", "PROVEN"])
    @pytest.mark.parametrize("problem", ["MISSING_SIZE", "INVALID_VA"])
    def test_an_annotation_problem_keeps_an_earned_status(
        self, tmp_path: Path, earned: str, problem: str
    ) -> None:
        """A row whose SIZE was removed to re-measure it verifies as MISSING_SIZE; that is no byte verdict."""
        from rebrew.metadata.functions import update_statuses_batch

        update_statuses_batch(tmp_path, [{"module": "T", "va": 0x1000, "new_status": earned}])
        changed = update_statuses_batch(
            tmp_path, [{"module": "T", "va": 0x1000, "new_status": problem}]
        )
        assert changed == 0
        assert self._read_status(tmp_path, 0x1000) == earned

    def test_proven_demoted_to_byte_result(self, tmp_path: Path) -> None:
        """PROVEN is not sticky: the next byte verdict replaces it."""
        from rebrew.metadata.functions import update_statuses_batch

        update_statuses_batch(tmp_path, [{"module": "T", "va": 0x1000, "new_status": "PROVEN"}])
        changed = update_statuses_batch(
            tmp_path, [{"module": "T", "va": 0x1000, "new_status": "NEAR_MATCHING"}]
        )
        assert changed == 1
        assert self._read_status(tmp_path, 0x1000) == "NEAR_MATCHING"

    def test_unknown_status_rejected(self, tmp_path: Path) -> None:
        """Batch writer must refuse statuses outside KNOWN_STATUSES, so verify
        cannot persist a typo."""
        import pytest

        from rebrew.metadata.functions import update_statuses_batch

        with pytest.raises(ValueError, match="unknown STATUS"):
            update_statuses_batch(
                tmp_path, [{"module": "T", "va": 0x1000, "new_status": "INTERNAL_ERROR"}]
            )
        assert self._read_status(tmp_path, 0x1000) == ""

    def test_reports_per_row_outcomes_for_cache_publishers(self, tmp_path: Path) -> None:
        """Batched callers must distinguish accepted rows from parked refusals."""
        save_metadata(
            tmp_path,
            {
                ("T", 0x1000): {"status": "SKIP"},
                ("T", 0x2000): {"status": "STUB"},
                ("T", 0x4000): {"status": "STUB"},
            },
        )
        outcomes = [True]
        changed = update_statuses_batch(
            tmp_path,
            [
                {"module": "T", "va": 0x1000, "new_status": "EXACT"},
                {"module": "T", "va": 0x2000, "new_status": "SIZE_MISMATCH"},
                {"module": "T", "va": 0x3000, "new_status": "EXACT"},
                {"module": "T", "va": 0x4000, "new_status": "MISSING_SIZE"},
            ],
            status_outcomes=outcomes,
        )
        assert changed == 2
        assert outcomes == [False, True, True, False]
        assert self._read_status(tmp_path, 0x1000) == "SKIP"
        assert self._read_status(tmp_path, 0x2000) == "SIZE_MISMATCH"
        assert self._read_status(tmp_path, 0x3000) == "EXACT"
        assert self._read_status(tmp_path, 0x4000) == "STUB"

    def test_same_status_still_clears_stale_blocker(self, tmp_path: Path) -> None:
        """An already-classified entry with a stale blocker is cleaned up by
        the same-status clear_blockers write (the blocker-clearing path must
        not be swallowed by the unchanged-status refusal)."""
        from rebrew.metadata.functions import _set_field, update_statuses_batch

        update_statuses_batch(tmp_path, [{"module": "T", "va": 0x1000, "new_status": "EXACT"}])
        _set_field(tmp_path, 0x1000, "blocker", "stale note", module="T")
        changed = update_statuses_batch(
            tmp_path,
            [{"module": "T", "va": 0x1000, "new_status": "EXACT", "clear_blockers": True}],
        )
        assert changed == 1
        entry = load_metadata(tmp_path).get(("T", 0x1000), {})
        assert entry.get("status") == "EXACT"
        assert "blocker" not in entry

    def test_same_status_still_clears_stale_blocker_delta(self, tmp_path: Path) -> None:
        """An entry carrying only a stale ``blocker_delta`` (no blocker text)
        is cleaned up too — the idempotency guard must not treat the delta as
        invisible state and leave it behind after clear_blockers."""
        from rebrew.metadata.functions import _set_field, update_statuses_batch

        update_statuses_batch(tmp_path, [{"module": "T", "va": 0x1000, "new_status": "EXACT"}])
        _set_field(tmp_path, 0x1000, "blocker_delta", 12, module="T")
        changed = update_statuses_batch(
            tmp_path,
            [{"module": "T", "va": 0x1000, "new_status": "EXACT", "clear_blockers": True}],
        )
        assert changed == 1
        entry = load_metadata(tmp_path).get(("T", 0x1000), {})
        assert entry.get("status") == "EXACT"
        assert "blocker" not in entry
        assert "blocker_delta" not in entry

    def test_lowercase_new_status_normalized(self, tmp_path: Path) -> None:
        """A lower-case status from any caller is persisted in canonical
        upper-case so exact-case consumers never miss it."""
        from rebrew.metadata.functions import update_statuses_batch

        changed = update_statuses_batch(
            tmp_path, [{"module": "T", "va": 0x1000, "new_status": "exact"}]
        )
        assert changed == 1
        assert self._read_status(tmp_path, 0x1000) == "EXACT"

    def test_hand_edited_lowercase_skip_stays_parked(self, tmp_path: Path) -> None:
        """Validation accepts any STATUS case (canonical_status upper-cases it),
        so a hand-edited ``status = "skip"`` must stay parked: a case-sensitive
        comparison here would silently unpark it."""
        from rebrew.metadata.functions import update_statuses_batch

        save_metadata(tmp_path, {("T", 0x1000): {"status": "skip"}})
        changed = update_statuses_batch(
            tmp_path, [{"module": "T", "va": 0x1000, "new_status": "NEAR_MATCHING"}]
        )
        assert changed == 0
        assert self._read_status(tmp_path, 0x1000) == "skip"


# ---------------------------------------------------------------------------
# Case-insensitive promotion policy + canonical merge
# ---------------------------------------------------------------------------


class TestStatusCasePolicy:
    """The promotion policy and the metadata→annotation merge must be
    robust to non-canonical (lower-case) stored statuses."""

    def test_should_promote_is_case_insensitive(self) -> None:
        from rebrew.metadata.functions import should_promote_status

        # PROVEN is not sticky: any differing byte verdict replaces it.
        assert should_promote_status("proven", "EXACT") is True
        assert should_promote_status("proven", "NEAR_MATCHING") is True
        assert should_promote_status("proven", "SIZE_MISMATCH") is True
        assert should_promote_status("proven", "PROVEN") is False
        assert should_promote_status("stub", "SIZE_MISMATCH") is True
        assert should_promote_status("stub", "MISSING_SIZE") is False
        assert should_promote_status("stub", "EXACT") is True
        assert should_promote_status("near_matching", "RELOC") is True
        # Same status differing only by case is a no-op.
        assert should_promote_status("exact", "EXACT") is False
        # SKIP is parked: never auto-unpark, even for a byte match.
        assert should_promote_status("skip", "EXACT") is False
        assert should_promote_status("SKIP", "RELOC") is False

    def test_tooling_failure_does_not_overwrite_earned_status(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import should_promote_status, update_source_status

        # A compile/extract error, a deleted source or an unaddressable VA is
        # not a byte comparison: an earned match or proof survives it.
        for current in ("EXACT", "RELOC", "PROVEN"):
            for new in ("COMPILE_ERROR", "EXTRACT_ERROR", "MISSING_FILE", "INVALID_VA"):
                assert should_promote_status(current, new) is False, (current, new)
        # The same verdicts still stand over unearned work, and a real byte
        # verdict still demotes an earned status.
        for new in ("COMPILE_ERROR", "MISSING_FILE"):
            assert should_promote_status("STUB", new) is True
            assert should_promote_status("NEAR_MATCHING", new) is True
        assert should_promote_status("EXACT", "SIZE_MISMATCH") is True
        assert should_promote_status("EXACT", "NEAR_MATCHING") is True

        # Through the writer, and the refusal is observable to the caller.
        from rebrew.metadata.document import qualified_key

        update_source_status(tmp_path, "EXACT", "NP", 0x1000, updated_by="test")
        assert update_source_status(tmp_path, "COMPILE_ERROR", "NP", 0x1000) is False
        status = tomllib.loads((tmp_path / "rebrew-functions.toml").read_text())
        assert status[qualified_key("NP", 0x1000)]["status"] == "EXACT"
        # A byte verdict does land, and reports that it did.
        assert update_source_status(tmp_path, "NEAR_MATCHING", "NP", 0x1000) is True
        status = tomllib.loads((tmp_path / "rebrew-functions.toml").read_text())
        assert status[qualified_key("NP", 0x1000)]["status"] == "NEAR_MATCHING"

    def test_merge_normalizes_near_match_alias(self, tmp_path: Path) -> None:
        from rebrew.metadata.bindings import SourceBinding
        from rebrew.metadata.functions import merge_into_binding, save_metadata

        save_metadata(tmp_path, {("T", 0x1000): {"status": "NEAR_MATCH"}})
        ann = SourceBinding(va=0x1000, size=10, module="T")
        merge_into_binding(ann, tmp_path)
        assert ann.status == "NEAR_MATCHING"
        from rebrew.metadata.bindings import SourceBinding
        from rebrew.metadata.functions import merge_into_binding, save_metadata

        save_metadata(tmp_path, {("T", 0x1000): {"status": "near_matching"}})
        ann = SourceBinding(va=0x1000, size=10, module="T")
        merge_into_binding(ann, tmp_path)
        assert ann.status == "NEAR_MATCHING"


# ---------------------------------------------------------------------------
# Cross-process metadata write safety
# ---------------------------------------------------------------------------


def _write_statuses_child(metadata_dir: str, worker_id: int, count: int) -> None:
    """Child-process worker: promote *count* unique VAs for *worker_id*.

    Module-level so multiprocessing can import it under the spawn context.
    """
    from rebrew.metadata.functions import update_statuses_batch

    updates = [
        {
            "module": "T",
            "va": 0x1000 + worker_id * count + i,
            "new_status": "EXACT",
        }
        for i in range(count)
    ]
    update_statuses_batch(Path(metadata_dir), updates)


class TestCrossProcessMetadataLock:
    """Concurrent *processes* must not lose STATUS promotions.

    The thread lock is per-process; without the flock sidecar an interleaved
    read-modify-write from two processes silently drops one side's updates.
    Regression: 4 processes x 20 unique VAs each — all 80 must survive.
    """

    def test_concurrent_processes_do_not_lose_updates(self, tmp_path: Path) -> None:
        import multiprocessing as mp

        ctx = mp.get_context("spawn")
        procs = [
            ctx.Process(target=_write_statuses_child, args=(str(tmp_path), w, 20)) for w in range(4)
        ]
        for p in procs:
            p.start()
        for p in procs:
            p.join(timeout=90)
            if p.is_alive():
                # A wedged worker must not outlive the test writing to
                # tmp_path (and hang interpreter exit); kill it, then fail.
                p.terminate()
                p.join(timeout=10)
            assert not p.is_alive(), "worker did not finish within 90s"
            assert p.exitcode == 0, f"worker exited {p.exitcode}"

        md = load_metadata(tmp_path)
        for w in range(4):
            for i in range(20):
                key = ("T", 0x1000 + w * 20 + i)
                assert md.get(key, {}).get("status") == "EXACT", f"lost update for {key}"


class TestProvenance:
    def test_status_write_records_provenance(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import get_entry, update_source_status

        update_source_status(tmp_path, "EXACT", "SERVER", 0x1000, updated_by="verify")
        entry = get_entry(tmp_path, 0x1000, "SERVER")
        assert entry["updated_by"] == "verify"
        assert entry["updated_at"]

    def test_no_provenance_without_tag(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import get_entry, update_source_status

        update_source_status(tmp_path, "EXACT", "SERVER", 0x1000)
        entry = get_entry(tmp_path, 0x1000, "SERVER")
        assert "updated_by" not in entry
        assert "updated_at" not in entry

    def test_field_write_names_its_own_tool(self, tmp_path: Path) -> None:
        """A BLOCKER/NOTE write must not leave the last status writer's tag
        standing: the row names whichever tool wrote it last."""
        from rebrew.metadata.functions import get_entry, update_field, update_source_status

        update_source_status(tmp_path, "NEAR_MATCHING", "SERVER", 0x1000, updated_by="verify")
        update_field(tmp_path, 0x1000, "blocker", "struct diff", "SERVER", updated_by="diff")
        entry = get_entry(tmp_path, 0x1000, "SERVER")
        assert entry["updated_by"] == "diff"
        assert entry["status"] == "NEAR_MATCHING"  # the status itself is untouched

    def test_untagged_field_write_keeps_the_stamp(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import get_entry, update_field, update_source_status

        update_source_status(tmp_path, "NEAR_MATCHING", "SERVER", 0x1000, updated_by="verify")
        first = get_entry(tmp_path, 0x1000, "SERVER")["updated_at"]
        update_field(tmp_path, 0x1000, "note", "hand edit", "SERVER")
        entry = get_entry(tmp_path, 0x1000, "SERVER")
        assert entry["updated_by"] == "verify"
        assert entry["updated_at"] == first

    def test_set_fields_stamps_the_pair(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import get_entry, set_fields

        set_fields(
            tmp_path,
            0x1000,
            {"blocker": "struct diff", "blocker_delta": 12},
            "SERVER",
            updated_by="blocker",
        )
        entry = get_entry(tmp_path, 0x1000, "SERVER")
        assert entry["updated_by"] == "blocker"
        assert entry["updated_at"]

    def test_updated_at_requires_an_aware_stamp_and_normalizes_to_utc(self) -> None:
        from rebrew.metadata.functions import validate_metadata_field

        assert (
            validate_metadata_field("updated_at", "2026-01-01T02:00:00+02:00")
            == "2026-01-01T00:00:00+00:00"
        )
        assert validate_metadata_field("updated_at", "") == ""
        with pytest.raises(ValueError, match="updated_at requires a timezone"):
            validate_metadata_field("updated_at", "2026-01-01T00:00:00")
        with pytest.raises(ValueError, match="updated_at is not an ISO 8601 timestamp"):
            validate_metadata_field("updated_at", "not-a-date")

    def test_verification_measured_at_requires_an_aware_stamp(self) -> None:
        from rebrew.metadata.functions import validate_provenance_table

        evidence = {"status": "EXACT", "writer": "verify", "input_hash": "a" * 64}
        normalized = validate_provenance_table(
            "verification", {**evidence, "measured_at": "2026-01-01T02:00:00+02:00"}
        )
        assert normalized["measured_at"] == "2026-01-01T00:00:00+00:00"
        with pytest.raises(ValueError, match="verification measured_at requires a timezone"):
            validate_provenance_table(
                "verification", {**evidence, "measured_at": "2026-01-01T00:00:00"}
            )

    def test_status_canonicalized_and_vocabulary_enforced(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import validate_metadata_field

        # casefold, not lower: U+017F (ſ) folds to "s" only under casefold.
        assert validate_metadata_field("ſtatus", "exact") == "EXACT"
        # Writers store the casefolded key: lower() leaves ſ intact, so
        # "ſize" must land as the canonical "size" readers look up.
        from rebrew.metadata.functions import set_fields_batch

        assert set_fields_batch(
            tmp_path, [{"module": "GAME", "va": 0x401000, "fields": {"ſize": 42}}]
        )
        assert load_metadata(tmp_path) == {("GAME", 0x401000): {"size": 42}}
        assert validate_metadata_field("status", "exact") == "EXACT"
        assert validate_metadata_field("status", " NEAR_MATCH ") == "NEAR_MATCHING"
        assert validate_metadata_field("status", "") == ""
        for bad in ("BogusStatus", "INTERNAL_ERROR", "NOT_RUN"):
            with pytest.raises(ValueError, match="unknown STATUS"):
                validate_metadata_field("status", bad)
        with pytest.raises(ValueError, match="status must be str"):
            validate_metadata_field("status", 123)  # type: ignore[arg-type]
        # Evidence status shares the stores' vocabulary (data statuses too):
        # readers compare evidence.status to the row status for equality.
        from rebrew.metadata.functions import validate_provenance_table

        ev = {"status": "near_match", "writer": "verify", "input_hash": "a" * 64}
        assert validate_provenance_table("verification", ev)["status"] == "NEAR_MATCHING"
        ev["status"] = "VERIFIED"  # data-store status
        assert validate_provenance_table("verification", ev)["status"] == "VERIFIED"
        for bad in ("BogusStatus", "INTERNAL_ERROR", ""):
            ev["status"] = bad
            with pytest.raises(ValueError, match="verification STATUS|non-empty status"):
                validate_provenance_table("verification", ev)


class TestProvenanceReplay:
    """A replayed run replays its writes, so the stamp is an input, not output.

    The wall clock is the one thing a driver cannot reproduce, so every writer
    that stamps a row takes the instant as an argument; a run driven from a
    seed passes the same one twice and the store lands the same bytes.
    """

    @staticmethod
    def _replay(tmp_path: Path, now: datetime) -> bytes:
        from rebrew.metadata.functions import metadata_path

        update_source_status(
            tmp_path, "NEAR_MATCHING", "SERVER", 0x1000, updated_by="verify", now=now
        )
        update_field(
            tmp_path, 0x1000, "blocker", "struct diff", "SERVER", updated_by="diff", now=now
        )
        update_statuses_batch(
            tmp_path,
            [{"module": "SERVER", "va": 0x2000, "new_status": "EXACT", "updated_by": "verify"}],
            now=now,
        )
        return metadata_path(tmp_path).read_bytes()

    def test_same_instant_replays_the_same_bytes(self, tmp_path: Path) -> None:
        first = self._replay(tmp_path / "a", datetime(2024, 1, 1, tzinfo=UTC))
        second = self._replay(tmp_path / "b", datetime(2024, 1, 1, tzinfo=UTC))
        assert first == second

    def test_the_instant_is_the_one_passed(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import get_entry

        stamp = datetime(2024, 1, 1, 12, 0, tzinfo=UTC)
        self._replay(tmp_path, stamp)
        for va in (0x1000, 0x2000):
            assert get_entry(tmp_path, va, "SERVER")["updated_at"] == stamp.isoformat(
                timespec="seconds"
            )


class TestSetFieldsBatchTomlSafe:
    def test_strips_control_chars_like_set_fields(self, tmp_path: Path) -> None:
        """Batch writes must sanitize strings the same way as set_fields.

        A Ghidra note carrying ESC would otherwise serialize as ``\\e``
        (tomlkit) and break the next parse of the whole metadata file.
        """
        from rebrew.metadata.functions import get_entry, set_fields_batch

        dirty = "see\x1b[0m dump"
        n = set_fields_batch(
            tmp_path,
            [{"module": "SERVER", "va": 0x1000, "fields": {"note": dirty}}],
        )
        assert n == 1
        entry = get_entry(tmp_path, 0x1000, "SERVER")
        assert entry["note"] == "see[0m dump"
        # Round-trip: file must still parse.
        assert load_metadata(tmp_path)[("SERVER", 0x1000)]["note"] == "see[0m dump"


class TestUpdateFieldTomlSafe:
    """Single-field writes such as ``rebrew blocker`` sanitize strings so
    the entire metadata file stays readable."""

    def test_nested_values_and_keys_still_round_trip(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import update_field

        payload = {"slot\x1b": {"name": "a\x1bb", "notes": ["x\udcffy", ("a\x07b",)]}}
        update_field(tmp_path, 0x1000, "locals", payload, "SERVER")
        assert get_entry(tmp_path, 0x1000, "SERVER")["locals"] == {
            "slot": {"name": "ab", "notes": ["x�y", ["ab"]]}
        }
        before = metadata_path(tmp_path).stat().st_mtime_ns
        update_field(tmp_path, 0x1000, "locals", payload, "SERVER")
        assert metadata_path(tmp_path).stat().st_mtime_ns == before

    def test_sanitized_key_collision_leaves_store_untouched(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import update_field

        update_field(tmp_path, 0x1000, "note", "keep", "SERVER")
        before = metadata_path(tmp_path).read_bytes()
        with pytest.raises(ValueError, match="TOML keys collide"):
            update_field(tmp_path, 0x1000, "locals", {"slot": 1, "slot\x1b": 2}, "SERVER")
        assert metadata_path(tmp_path).read_bytes() == before

    def test_update_field_strips_control_chars_and_still_parses(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import update_field

        update_field(tmp_path, 0x1000, "blocker", "ring0\x1b[31m halt", module="SERVER")
        entry = get_entry(tmp_path, 0x1000, "SERVER")
        assert entry["blocker"] == "ring0[31m halt"
        # Round-trip: a control char serialized by tomlkit would break the
        # next parse of the whole metadata file, not just this entry.
        assert load_metadata(tmp_path)[("SERVER", 0x1000)]["blocker"] == "ring0[31m halt"

    def test_tab_and_newline_survive(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import update_field

        update_field(tmp_path, 0x1000, "note", "line one\n\tline two", module="SERVER")
        assert get_entry(tmp_path, 0x1000, "SERVER")["note"] == "line one\n\tline two"
        assert load_metadata(tmp_path)[("SERVER", 0x1000)]["note"] == "line one\n\tline two"

    def test_update_field_reports_a_hit_already_stored_clean(self, tmp_path: Path) -> None:
        """The same-value short-circuit compares the sanitized value, so a
        retry with the same dirty text does not rewrite the file."""
        from rebrew.metadata.functions import update_field

        update_field(tmp_path, 0x1000, "note", "a\x07b", module="SERVER")
        path = metadata_path(tmp_path)
        before = path.stat().st_mtime_ns
        before_bytes = path.read_bytes()
        update_field(tmp_path, 0x1000, "note", "a\x07b", module="SERVER")
        assert path.stat().st_mtime_ns == before
        assert path.read_bytes() == before_bytes
        # Control: a real rewrite lands, so the equality above is the
        # short-circuit, not a no-op write. Compare changed bytes, not mtime:
        # coarse-timestamp filesystems put writes microseconds apart in one tick.
        update_field(tmp_path, 0x1000, "note", "other", module="SERVER")
        assert get_entry(tmp_path, 0x1000, "SERVER")["note"] == "other"
        assert path.read_bytes() != before_bytes

    def test_save_metadata_strips_control_chars(self, tmp_path: Path) -> None:
        """The bulk writer is the one path ``toml_safe`` was missing: a control
        char there cost every entry in the file, since a failed parse reads
        back as an empty store."""
        save_metadata(
            tmp_path,
            {("SERVER", 0x1000): {"status": "STUB", "note": "see\x1b[0m dump"}},
        )
        assert load_metadata(tmp_path)[("SERVER", 0x1000)]["note"] == "see[0m dump"

    def test_lone_surrogate_does_not_abort_the_write(self, tmp_path: Path) -> None:
        """A legacy source read with ``surrogateescape`` yields lone surrogates,
        and tomlkit writes one through as itself, so the ``utf-8`` encode in
        ``atomic_write_locked`` raised ``UnicodeEncodeError`` and lost the
        whole write.  The surrogate becomes U+FFFD, which keeps the position
        of the byte rather than deleting it as a control is deleted.
        """
        from rebrew.metadata.functions import update_field

        update_field(tmp_path, 0x1000, "note", "Caf\udce9", module="SERVER")
        assert get_entry(tmp_path, 0x1000, "SERVER")["note"] == "Caf�"

    def test_save_metadata_replaces_lone_surrogates(self, tmp_path: Path) -> None:
        """The bulk writer shares the gate, so the same value lands the same way."""
        save_metadata(tmp_path, {("SERVER", 0x1000): {"note": "Caf\udce9"}})
        assert load_metadata(tmp_path)[("SERVER", 0x1000)]["note"] == "Caf�"

    def test_surrogate_replacement_does_not_collapse_two_names(self, tmp_path: Path) -> None:
        """Dropping the unencodable character would make a legacy ``Café`` and
        a plain ``Cafe`` one stored note; replacing it keeps them distinct."""
        from rebrew.metadata.functions import update_field

        update_field(tmp_path, 0x1000, "note", "Café", module="SERVER")
        update_field(tmp_path, 0x2000, "note", "Cafe", module="SERVER")
        assert (
            get_entry(tmp_path, 0x1000, "SERVER")["note"]
            != get_entry(tmp_path, 0x2000, "SERVER")["note"]
        )


class TestSetFieldsValidation:
    """set_fields / set_fields_batch must enforce the same type gate as update_field."""

    def test_set_fields_rejects_wrong_type(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import set_fields

        with pytest.raises(ValueError, match="must be"):
            set_fields(tmp_path, 0x1000, {"size": "not-a-number"}, "SERVER")
        assert get_entry(tmp_path, 0x1000, "SERVER") == {}

    def test_set_fields_blocks_uppercase_status(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import set_fields

        with pytest.raises(ValueError, match="update_source_status"):
            set_fields(tmp_path, 0x1000, {"STATUS": "EXACT"}, "SERVER")

    def test_set_fields_batch_blocks_uppercase_status(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import set_fields_batch

        with pytest.raises(ValueError, match="update_statuses_batch"):
            set_fields_batch(
                tmp_path,
                [{"module": "SERVER", "va": 0x1000, "fields": {"STATUS": "EXACT"}}],
            )

    @pytest.mark.parametrize(
        "bad",
        [
            {"va": 0x1000, "fields": {"note": "x"}},
            {"module": "SERVER", "fields": {"note": "x"}},
        ],
    )
    def test_set_fields_batch_rejects_malformed_rows(self, tmp_path: Path, bad: dict) -> None:
        from rebrew.metadata.functions import set_fields_batch

        with pytest.raises(ValueError):
            set_fields_batch(
                tmp_path,
                [{"module": "SERVER", "va": 0x2000, "fields": {"note": "x"}}, bad],
            )
        assert get_entry(tmp_path, 0x2000, "SERVER") == {}


class TestFormatStamp:
    """Each store carries a format stamp its writers add and never rewrite."""

    def test_a_write_stamps_the_format_version(self, tmp_path: Path) -> None:
        from rebrew.metadata.document import FORMAT_KEY
        from rebrew.metadata.functions import update_field

        update_field(tmp_path, 0x1000, "note", "x", "SERVER", updated_by="lint")
        text = (tmp_path / "rebrew-functions.toml").read_text(encoding="utf-8")
        assert f"{FORMAT_KEY} = 3" in text

    def test_a_foreign_stamp_is_preserved(self, tmp_path: Path) -> None:
        path = tmp_path / METADATA_FILENAME
        original = 'format = 99\n["SERVER.0x1000"]\nstatus = "STUB"\n'
        path.write_text(original)
        with pytest.raises(ValueError, match="format = 3"):
            update_field(tmp_path, 0x1000, "note", "x", "SERVER")
        assert path.read_text() == original

    def test_the_tag_vocabulary_is_closed(self) -> None:
        from rebrew.metadata.functions import PROVENANCE_TAGS

        assert {"test", "verify", "prove", "match", "diff", "blocker"} <= PROVENANCE_TAGS
        assert not any(not tag or " " in tag for tag in PROVENANCE_TAGS)


class TestIdentityFileValidator:
    """`file` is joined onto a project root by several consumers."""

    def test_relative_paths_pass_through(self) -> None:
        from rebrew.metadata.functions import validate_identity_file

        assert validate_identity_file("src/server/a.c") == "src/server/a.c"
        assert validate_identity_file("") == ""

    def test_windows_separator_normalizes_to_posix_identity(self) -> None:
        from rebrew.metadata.functions import validate_identity_file

        assert validate_identity_file("dir\\file.c") == "dir/file.c"

    def test_nfd_spelling_normalizes_to_nfc_identity(self) -> None:
        from rebrew.metadata.functions import identity_file, validate_identity_file

        nfd = "cafe\u0301.c"
        nfc = "caf\u00e9.c"
        assert validate_identity_file(nfd) == nfc
        assert identity_file(Path("/tmp/meta") / nfd, "/tmp/meta") == nfc

    def test_identity_name_replacement_is_explicit(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import record_function_identity

        fields = {"module": "SERVER", "va": 0x1000, "file": "src/f.c", "kind": "FUNCTION"}
        record_function_identity(tmp_path, **fields, name="original", symbol="_original")
        update_field(tmp_path, 0x1000, "note", "preserve this evidence", "SERVER")
        record_function_identity(tmp_path, **fields, name="replacement", symbol="_replacement")
        assert get_entry(tmp_path, 0x1000, "SERVER")["name"] == "original"
        record_function_identity(
            tmp_path, **fields, name="replacement", symbol="_replacement", overwrite_name=True
        )
        row = get_entry(tmp_path, 0x1000, "SERVER")
        assert row["name"] == "replacement" and row["symbol"] == "_replacement"
        assert row["note"] == "preserve this evidence"

    def test_absolute_and_escaping_paths_raise(self) -> None:
        from rebrew.metadata.functions import validate_identity_file

        for bad in ("/etc/passwd", "C:/Windows/x.c", "../outside.c", "a/../../b.c"):
            with pytest.raises(ValueError):
                validate_identity_file(bad)

    def test_windows_reserved_and_illegal_components_raise(self) -> None:
        from rebrew.metadata.functions import validate_identity_file
        from rebrew.metadata.source_schema import _is_canonical_identity_file

        for bad in ("aux.c", "dir/NUL.c", "con ", "dir /file.c", "file<.c", "COM1"):
            with pytest.raises(ValueError, match="Windows file identity"):
                validate_identity_file(bad)
            assert not _is_canonical_identity_file(bad)
        for untrimmed in ("\x1f", "\x1fa.c", "a.c\xa0", " a.c", "a.c\n"):
            assert not _is_canonical_identity_file(untrimmed)
        assert validate_identity_file("console.c") == "console.c"
        assert _is_canonical_identity_file("console.c")

    def test_migrate_markers_refuses_an_escaping_path(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import record_function_rows

        with pytest.raises(ValueError, match="escape the project"):
            record_function_rows(
                tmp_path,
                [{"module": "SERVER", "va": 0x1000, "identity": {"file": "../x.c"}}],
            )


class TestAsMetadataInt:
    def test_rejects_float_past_exact_int_range(self) -> None:
        from rebrew.metadata.functions import as_metadata_int

        # Past 2**53 a float cannot name every integer: float(2**60+1) is 2**60,
        # so accepting it would store a VA/size nobody wrote.
        assert as_metadata_int(float(2**53)) == 2**53
        assert as_metadata_int(2**60 + 1) == 2**60 + 1
        with pytest.raises(ValueError, match="expected int"):
            as_metadata_int(float(2**53 + 2))
        with pytest.raises(ValueError, match="expected int"):
            as_metadata_int(float(2**60 + 1))


class TestProvenanceValidation:
    def test_origins_follow_current_sync_rules_and_validate_every_entry(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.functions import SYNC_FIELD_RULES, validate_provenance_table

        monkeypatch.setitem(SYNC_FIELD_RULES, "custom", {"custom_field": ("name", "both")})
        origins = {"name": {"provider": "one"}, "custom_field": {"provider": "two"}}
        assert validate_provenance_table("origins", origins) is origins
        with pytest.raises(ValueError, match="unknown origin field"):
            validate_provenance_table("origins", {**origins, "unknown": {}})
        with pytest.raises(ValueError, match="must contain string facts"):
            validate_provenance_table("origins", {"name": {"provider": 3}})

    @pytest.mark.parametrize("bad", [True, -1, 1.0, "3"])
    def test_verification_counts_reject_bool_negative_and_non_int(self, bad: object) -> None:
        from rebrew.metadata.functions import validate_provenance_table

        evidence = {"status": "EXACT", "writer": "verify", "input_hash": "a" * 64}
        assert validate_provenance_table("verification", {**evidence, "hunks": 0})
        with pytest.raises(ValueError, match="hunks must be a non-negative int"):
            validate_provenance_table("verification", {**evidence, "hunks": bad})


class TestAnsweredMissingSize:
    """Issue #146: ``MISSING_SIZE`` does not outlive the missing size."""

    def _store(self, tmp_path: Path, **fields: Any) -> None:
        row = {"status": "MISSING_SIZE", "kind": "LIBRARY", "name": "chdir", **fields}
        save_metadata(tmp_path, {("T", 0x1000): row})

    @pytest.mark.parametrize("writer", ["field", "fields", "batch"])
    def test_a_size_write_removes_the_status(self, tmp_path: Path, writer: str) -> None:
        from rebrew.metadata.functions import set_fields, set_fields_batch, update_field

        self._store(tmp_path)
        if writer == "field":
            update_field(tmp_path, 0x1000, "size", 6, "T")
        elif writer == "fields":
            set_fields(tmp_path, 0x1000, {"size": 6}, "T")
        else:
            set_fields_batch(tmp_path, [{"module": "T", "va": 0x1000, "fields": {"size": 6}}])
        entry = load_metadata(tmp_path)["T", 0x1000]
        assert entry["size"] == 6
        assert "status" not in entry

    def test_other_writes_and_statuses_stay(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import update_field

        self._store(tmp_path)
        update_field(tmp_path, 0x1000, "note", "x", "T")
        assert load_metadata(tmp_path)["T", 0x1000]["status"] == "MISSING_SIZE"
        self._store(tmp_path, status="STUB")
        update_field(tmp_path, 0x1000, "size", 6, "T")
        assert load_metadata(tmp_path)["T", 0x1000]["status"] == "STUB"

    def test_stale_rows_of_one_module_are_cleared_once(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import clear_answered_missing_sizes

        row = {"status": "MISSING_SIZE", "size": 6}
        save_metadata(
            tmp_path,
            {
                ("T", 0x1000): dict(row),
                ("T", 0x2000): {"status": "MISSING_SIZE"},
                ("OTHER", 0x3000): dict(row),
            },
        )
        assert clear_answered_missing_sizes(tmp_path, "T", dry_run=True) == 1
        assert load_metadata(tmp_path)["T", 0x1000]["status"] == "MISSING_SIZE"
        assert clear_answered_missing_sizes(tmp_path, "T") == 1
        rows = load_metadata(tmp_path)
        assert "status" not in rows["T", 0x1000]
        assert rows["T", 0x1000]["updated_by"] == "fix-sizes"
        assert rows["T", 0x2000]["status"] == "MISSING_SIZE"
        assert rows["OTHER", 0x3000]["status"] == "MISSING_SIZE"
        assert clear_answered_missing_sizes(tmp_path, "T") == 0
