"""Tests for reading, updating, and validating per-directory data metadata."""

from __future__ import annotations

from types import SimpleNamespace
lazy from pathlib import Path

import pytest
from source_util import write_store_fixture

from rebrew.metadata.data import (
    DATA_METADATA_FIELDS,
    DATA_METADATA_FILENAME,
    get_data_entry,
    load_data_metadata,
    merge_into_data_binding,
    set_data_field,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_annotation(**kwargs: object) -> object:
    """Return a minimal SourceBinding-like object for merge tests."""
    defaults = {
        "va": 0x10025000,
        "module": "SERVER",
        "kind": "DATA",
        "size": 0,
        "section": "",
        "note": "",
    }
    defaults.update(kwargs)
    return SimpleNamespace(**defaults)


# ---------------------------------------------------------------------------
# Load / Save
# ---------------------------------------------------------------------------


class TestLoadSaveDataMetadata:
    def test_missing_file_returns_empty(self, tmp_path: Path) -> None:
        result = load_data_metadata(tmp_path)
        assert result == {}

    @pytest.mark.parametrize("reader", ["metadata", "document", "entry"])
    def test_nested_provenance_is_detached(self, tmp_path: Path, reader: str) -> None:
        from rebrew.metadata.data import load_data_document

        set_data_field(tmp_path, 0x1000, "origins", {"name": {"provider": "original"}}, "SERVER")
        if reader == "metadata":
            row = load_data_metadata(tmp_path)[("SERVER", 0x1000)]
        elif reader == "document":
            from rebrew.metadata.document import qualified_key

            row = load_data_document(tmp_path / DATA_METADATA_FILENAME)[
                qualified_key("SERVER", 0x1000)
            ]
        else:
            row = get_data_entry(tmp_path, 0x1000, "SERVER")
        row["origins"]["name"]["provider"] = "changed"
        assert (
            get_data_entry(tmp_path, 0x1000, "SERVER")["origins"]["name"]["provider"] == "original"
        )


# ---------------------------------------------------------------------------
# get_data_entry
# ---------------------------------------------------------------------------


class TestGetDataEntry:
    def test_duplicate_identity_merges_before_section_filter(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import iter_data_symbols

        doc = {"format": 2, "SERVER.0x1000": {"size": 4}, "SERVER.0X00001000": {"size": 8}}
        with pytest.raises(ValueError, match="duplicate metadata"):
            list(iter_data_symbols(doc, None))

    def test_raw_iteration_and_store_loading_share_unicode_identity(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import iter_data_symbols
        from rebrew.utils import load_tomllib

        (tmp_path / DATA_METADATA_FILENAME).write_text(
            'format = 2\n["MO\u0301D.0X1000"]\nname = "g_a"\n', encoding="utf-8"
        )
        raw = load_tomllib(tmp_path / DATA_METADATA_FILENAME)
        assert [(module, va) for module, va, _fields in iter_data_symbols(raw, None)] == list(
            load_data_metadata(tmp_path)
        )

    def test_missing_returns_empty(self, tmp_path: Path) -> None:
        assert get_data_entry(tmp_path, 0x10025000, "SERVER") == {}


# ---------------------------------------------------------------------------
# set_data_field
# ---------------------------------------------------------------------------


class TestSetDataField:
    def test_creates_file_if_absent(self, tmp_path: Path) -> None:
        set_data_field(tmp_path, 0x10025000, "size", 256, "SERVER")
        entry = get_data_entry(tmp_path, 0x10025000, "SERVER")
        assert entry["size"] == 256

    def test_file_left_readonly(self, tmp_path: Path) -> None:
        """rebrew-data.toml is mode 0444 after each write."""
        set_data_field(tmp_path, 0x10025000, "size", 256, "SERVER")
        path = tmp_path / "rebrew-data.toml"
        assert path.exists()
        assert (path.stat().st_mode & 0o777) == 0o444
        set_data_field(tmp_path, 0x10025000, "size", 512, "SERVER")
        assert get_data_entry(tmp_path, 0x10025000, "SERVER")["size"] == 512
        assert (path.stat().st_mode & 0o777) == 0o444

    def test_same_value_is_noop(self, tmp_path: Path) -> None:
        """Re-setting an unchanged field does not rewrite rebrew-data.toml."""
        set_data_field(tmp_path, 0x10025000, "size", 256, "SERVER")
        path = tmp_path / "rebrew-data.toml"
        before = path.read_bytes()
        before_mtime = path.stat().st_mtime_ns
        set_data_field(tmp_path, 0x10025000, "size", 256, "SERVER")
        assert path.read_bytes() == before
        assert path.stat().st_mtime_ns == before_mtime

    def test_overwrites_field(self, tmp_path: Path) -> None:
        set_data_field(tmp_path, 0x10025000, "size", 128, "SERVER")
        set_data_field(tmp_path, 0x10025000, "size", 256, "SERVER")
        assert get_data_entry(tmp_path, 0x10025000, "SERVER")["size"] == 256

    def test_lone_surrogate_name_does_not_abort_the_write(self, tmp_path: Path) -> None:
        """A cp1252 name decoded with ``surrogateescape`` no longer aborts the write with ``UnicodeEncodeError``.

        The data store shares ``toml_safe`` with the function store."""
        set_data_field(tmp_path, 0x10025000, "name", "Caf\udce9", "SERVER")
        assert get_data_entry(tmp_path, 0x10025000, "SERVER")["name"] == "Caf�"

    def test_multiple_fields_same_entry(self, tmp_path: Path) -> None:
        set_data_field(tmp_path, 0x10025000, "size", 256, "SERVER")
        set_data_field(tmp_path, 0x10025000, "section", ".rdata", "SERVER")
        set_data_field(tmp_path, 0x10025000, "note", "sprite table", "SERVER")
        entry = get_data_entry(tmp_path, 0x10025000, "SERVER")
        assert entry["size"] == 256
        assert entry["section"] == ".rdata"
        assert entry["note"] == "sprite table"

    def test_returned_entry_is_isolated_from_cache(self, tmp_path: Path) -> None:
        set_data_field(tmp_path, 0x10025000, "size", 256, "SERVER")
        get_data_entry(tmp_path, 0x10025000, "SERVER")["size"] = 999
        assert get_data_entry(tmp_path, 0x10025000, "SERVER")["size"] == 256

    def test_updates_non_canonical_key_in_place(self, tmp_path: Path) -> None:
        """A stored SERVER.0x24000 key is updated in place, not split from canonical SERVER.0x00024000.

        The loader parses both to one (module, va)."""
        path = tmp_path / DATA_METADATA_FILENAME
        write_store_fixture(
            path, 'format = 2\n["SERVER.0x24000"]\nname = "g_iat_region"\n', encoding="utf-8"
        )

        set_data_field(tmp_path, 0x24000, "section", ".rdata", "SERVER")

        assert "SERVER.0x00024000" not in path.read_text(encoding="utf-8")
        assert get_data_entry(tmp_path, 0x24000, "SERVER") == {
            "name": "g_iat_region",
            "section": ".rdata",
        }

    def test_rejects_function_only_field(self, tmp_path: Path) -> None:
        """BLOCKER/CFLAGS belong to rebrew-functions.toml, never the data store."""
        with pytest.raises(ValueError, match="unknown data metadata field"):
            set_data_field(tmp_path, 0x10025000, "blocker", "x", "SERVER")
        assert not (tmp_path / DATA_METADATA_FILENAME).exists()

    def test_rejects_function_status_value(self, tmp_path: Path) -> None:
        """Data STATUS is a verify --data verdict; RELOC and NEAR_MATCHING are function statuses."""
        with pytest.raises(ValueError, match="invalid data STATUS"):
            set_data_field(tmp_path, 0x10025000, "status", "RELOC", "SERVER")

    @pytest.mark.parametrize(
        ("key", "value", "stored"),
        [
            ("status", "exact", "EXACT"),
            ("status", " Verified ", "VERIFIED"),
            ("status", "drift", "DRIFT"),
            ("status", "Unchecked", "UNCHECKED"),
            ("storage_kind", "Alias", "alias"),
            ("storage_kind", " LITERAL ", "literal"),
            ("kind", "data", "DATA"),
            ("kind", " Global ", "GLOBAL"),
        ],
    )
    def test_enum_drift_is_normalised_to_canonical_spelling(
        self, tmp_path: Path, key: str, value: str, stored: str
    ) -> None:
        """Hand-written casing is drift: writers store the canonical spelling."""
        set_data_field(tmp_path, 0x10025000, key, value, "SERVER")
        assert get_data_entry(tmp_path, 0x10025000, "SERVER")[key] == stored

    @pytest.mark.parametrize(
        ("key", "value"),
        [("status", "STUB"), ("storage_kind", "view"), ("kind", "LIBRARY")],
    )
    def test_unknown_enum_value_still_rejected(self, tmp_path: Path, key: str, value: str) -> None:
        with pytest.raises(ValueError):
            set_data_field(tmp_path, 0x10025000, key, value, "SERVER")


class TestSetDataFieldsBatch:
    @pytest.mark.parametrize("batch", [False, True])
    def test_duplicate_identity_write_leaves_store_untouched(
        self, tmp_path: Path, batch: bool
    ) -> None:
        from rebrew.metadata.data import set_data_fields_batch

        path = tmp_path / DATA_METADATA_FILENAME
        write_store_fixture(
            path,
            'format = 2\n["SERVER.0x00001000"]\nname="g_a"\nstatus="VERIFIED"\n["SERVER.0x1000"]\nstatus="DRIFT"\n',
            encoding="utf-8",
        )
        before = path.read_bytes()
        with pytest.raises(ValueError, match="duplicate metadata keys"):
            if batch:
                set_data_fields_batch(
                    tmp_path, [{"module": "SERVER", "va": 0x1000, "fields": {"status": "VERIFIED"}}]
                )
            else:
                set_data_field(tmp_path, 0x1000, "status", "VERIFIED", "SERVER")
        assert path.read_bytes() == before

    @pytest.mark.parametrize("batch", [False, True])
    @pytest.mark.parametrize(
        "key,value", [("size", -1), ("size", True), ("size", 1.5), ("name", 5)]
    )
    def test_invalid_fields_leave_existing_store_untouched(
        self, tmp_path: Path, batch: bool, key: str, value: float | str
    ) -> None:
        from rebrew.metadata.data import set_data_fields_batch

        set_data_field(tmp_path, 0x1000, "name", "g_a", "SERVER")
        path = tmp_path / DATA_METADATA_FILENAME
        before = path.read_bytes()
        with pytest.raises(ValueError):
            if batch:
                set_data_fields_batch(
                    tmp_path,
                    [
                        {"module": "SERVER", "va": 0x2000, "fields": {"name": "g_b"}},
                        {"module": "SERVER", "va": 0x1000, "fields": {key: value}},
                    ],
                )
            else:
                set_data_field(tmp_path, 0x1000, key, value, "SERVER")
        assert path.read_bytes() == before

    @pytest.mark.parametrize(
        "key,value", [("size", 8), ("type", "int[2]"), ("name", "g_b"), ("section", ".rdata")]
    )
    @pytest.mark.parametrize("batch", [False, True])
    def test_definition_edits_clear_verdict_but_notes_and_noops_keep_it(
        self, tmp_path: Path, key: str, value: int | str, batch: bool
    ) -> None:
        from rebrew.metadata.data import set_data_fields_batch

        set_data_fields_batch(
            tmp_path,
            [
                {
                    "module": "SERVER",
                    "va": 0x1000,
                    "fields": {
                        "name": "g_a",
                        "size": 4,
                        "type": "int",
                        "section": ".data",
                        "status": "VERIFIED",
                    },
                }
            ],
        )
        set_data_field(tmp_path, 0x1000, "size", "0x4", "SERVER")
        set_data_field(tmp_path, 0x1000, "note", "annotation only", "SERVER")
        assert get_data_entry(tmp_path, 0x1000, "SERVER")["status"] == "VERIFIED"
        if batch:
            set_data_fields_batch(
                tmp_path, [{"module": "SERVER", "va": 0x1000, "fields": {key: value}}]
            )
        else:
            set_data_field(tmp_path, 0x1000, key, value, "SERVER")
        assert "status" not in get_data_entry(tmp_path, 0x1000, "SERVER")

    def test_batch_writes_many_entries_once(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import set_data_fields_batch

        n = set_data_fields_batch(
            tmp_path,
            [
                {
                    "module": "SERVER",
                    "va": 0x1000,
                    "fields": {"size": 4, "section": ".data", "status": "VERIFIED"},
                },
                {
                    "module": "SERVER",
                    "va": 0x2000,
                    "fields": {"size": 8, "section": ".bss"},
                },
            ],
        )
        assert n == 2
        assert get_data_entry(tmp_path, 0x1000, "SERVER") == {
            "size": 4,
            "section": ".data",
            "status": "VERIFIED",
        }
        assert get_data_entry(tmp_path, 0x2000, "SERVER") == {
            "size": 8,
            "section": ".bss",
        }

    def test_batch_same_value_is_noop(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import set_data_fields_batch

        set_data_field(tmp_path, 0x1000, "size", 16, "SERVER")
        path = tmp_path / DATA_METADATA_FILENAME
        before = path.read_bytes()
        before_mtime = path.stat().st_mtime_ns
        n = set_data_fields_batch(
            tmp_path,
            [{"module": "SERVER", "va": 0x1000, "fields": {"size": 16}}],
        )
        assert n == 0
        assert path.read_bytes() == before
        assert path.stat().st_mtime_ns == before_mtime

    def test_batch_rejects_unknown_provenance_tag(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import set_data_fields_batch

        with pytest.raises(ValueError, match="unknown provenance tag"):
            set_data_fields_batch(
                tmp_path,
                [
                    {
                        "module": "SERVER",
                        "va": 0x1000,
                        "fields": {"size": 4},
                        "updated_by": "not-a-tag",
                    }
                ],
            )
        assert not (tmp_path / DATA_METADATA_FILENAME).exists()


# ---------------------------------------------------------------------------
# delete_data_field
# ---------------------------------------------------------------------------


class TestMergeIntoDataAnnotation:
    def test_no_entry_leaves_annotation_unchanged(self, tmp_path: Path) -> None:
        ann = _make_annotation(size=256, section=".rdata", note="test")
        merge_into_data_binding(ann, tmp_path)  # type: ignore[arg-type]
        assert ann.size == 256
        assert ann.section == ".rdata"
        assert ann.note == "test"

    def test_merge_carries_the_provenance_pair(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import set_data_fields_batch

        set_data_fields_batch(
            tmp_path,
            [
                {
                    "module": "SERVER",
                    "va": 0x10025000,
                    "fields": {"size": 4, "section": ".data"},
                    "updated_by": "verify",
                }
            ],
        )
        ann = _make_annotation(size=0, section="", note="")
        merge_into_data_binding(ann, tmp_path)  # type: ignore[arg-type]
        assert ann.updated_by == "verify"
        assert ann.updated_at != ""


class TestDataMetadataEdgeCases:
    def test_load_corrupt_toml(self, tmp_path: Path) -> None:
        path = tmp_path / DATA_METADATA_FILENAME
        path.write_text("{broken")
        with pytest.raises(ValueError):
            load_data_metadata(tmp_path)
        assert path.read_text() == "{broken"

    def test_load_skips_non_dict_values(self, tmp_path: Path) -> None:
        path = tmp_path / DATA_METADATA_FILENAME
        path.write_text('format = 2\n"SERVER.0x1000" = "scalar"\n')
        with pytest.raises(ValueError, match="MODULE.0xVA"):
            load_data_metadata(tmp_path)


class TestCorruptTomlRecovery:
    def test_set_data_field_recovers(self, tmp_path: Path) -> None:
        path = tmp_path / DATA_METADATA_FILENAME
        path.write_text("{broken")
        with pytest.raises(ValueError, match="refusing to overwrite"):
            set_data_field(tmp_path, 0x1000, "size", 16, "SERVER")
        assert path.read_text() == "{broken"

    def test_merge_into_data_annotation_no_crash(self, tmp_path: Path) -> None:
        from rebrew.metadata.bindings import SourceBinding
        from rebrew.metadata.data import merge_into_data_binding

        path = tmp_path / DATA_METADATA_FILENAME
        path.write_text("{broken")
        with pytest.raises(ValueError):
            merge_into_data_binding(
                SourceBinding(va=0x1000, module="SERVER", kind="DATA"), tmp_path
            )


class TestDataMetadataCache:
    """load_data_metadata caches by mtime; writes invalidate the cache."""

    def test_repeated_load_served_from_cache(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata import data as dm

        dm._data_metadata_cache.clear()
        parse_calls: list[object] = []
        monkeypatch.setattr(
            "rebrew.metadata.document.parse_metadata_doc",
            lambda doc, **kwargs: parse_calls.append(doc) or {},
        )
        f = tmp_path / "rebrew-data.toml"
        write_store_fixture(f, 'format = 2\n["SERVER.0x1000"]\nsize = 4\n', encoding="utf-8")
        # Second unchanged load hits the cache.
        dm.load_data_metadata(tmp_path)
        dm.load_data_metadata(tmp_path)
        assert len(parse_calls) == 1
        # mtime change forces a re-parse.
        import os

        os.utime(f, (f.stat().st_atime + 2, f.stat().st_mtime + 2))
        dm.load_data_metadata(tmp_path)
        assert len(parse_calls) == 2

    def test_deleted_store_is_dropped_from_the_cache(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A removed rebrew-data.toml does not stay pinned in the process cache."""
        from rebrew.metadata import data as dm

        dm._data_metadata_cache.clear()
        monkeypatch.setattr(
            "rebrew.metadata.document.parse_metadata_doc",
            lambda doc, **kwargs: {("SERVER", 0x1000): {"name": "g_x"}},
        )
        f = tmp_path / "rebrew-data.toml"
        write_store_fixture(f, 'format = 2\n["SERVER.0x1000"]\nname = "g_x"\n', encoding="utf-8")
        assert dm.load_data_metadata(tmp_path) == {("SERVER", 0x1000): {"name": "g_x"}}
        f.unlink()
        assert dm.load_data_metadata(tmp_path) == {}
        assert dm._data_metadata_cache == {}

    def test_bulk_replace_invalidates_file_index(self, tmp_path: Path) -> None:
        """The bulk replace writes directly; the file index must not keep the old rows."""
        from rebrew.metadata import data as dm
        from rebrew.metadata.data import data_file_index, save_data_metadata

        f = tmp_path / "rebrew-data.toml"
        write_store_fixture(
            f,
            'format = 2\n["SERVER.0x1000"]\nfile = "a.c"\nname = "g_old"\nsize = 4\n',
            encoding="utf-8",
        )
        assert data_file_index(tmp_path)["a.c"][0][2]["name"] == "g_old"
        digest = dm.metadata_store(f).digest()
        save_data_metadata(
            tmp_path,
            {
                ("SERVER", 0x1000): {
                    "file": "a.c",
                    "name": "g_new",
                    "kind": "GLOBAL",
                    "size": 4,
                }
            },
            expected_hash=digest,
        )
        assert data_file_index(tmp_path)["a.c"][0][2]["name"] == "g_new"


class TestMetadataFieldsAndScalarEntries:
    def test_set_field_on_scalar_entry_fails_loud(self, tmp_path: Path) -> None:
        """A scalar at the entry key (skipped by the loader) raises ValueError, not an indexing TypeError."""
        import pytest

        from rebrew.metadata.data import set_data_field

        write_store_fixture(
            tmp_path / "rebrew-data.toml",
            'format = 2\n"SERVER.0x10001000" = "scalar"\n',
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="MODULE.0xVA"):
            set_data_field(tmp_path, 0x10001000, "size", 4, "SERVER")


class TestDataProvenance:
    """A data verdict names its measuring tool; the coverage document's `verify_results[]` row is derived and gitignored."""

    def test_status_write_records_provenance(self, tmp_path: Path) -> None:
        set_data_field(tmp_path, 0x10025000, "status", "DRIFT", "SERVER", updated_by="verify")
        entry = get_data_entry(tmp_path, 0x10025000, "SERVER")
        assert entry["updated_by"] == "verify"
        assert entry["updated_at"]

    def test_batch_write_records_provenance(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import set_data_fields_batch

        set_data_fields_batch(
            tmp_path,
            [
                {
                    "module": "SERVER",
                    "va": 0x10025000,
                    "fields": {"status": "VERIFIED"},
                    "updated_by": "verify",
                }
            ],
        )
        entry = get_data_entry(tmp_path, 0x10025000, "SERVER")
        assert entry["updated_by"] == "verify"
        assert entry["updated_at"]

    def test_untagged_write_keeps_the_stamp(self, tmp_path: Path) -> None:
        set_data_field(tmp_path, 0x10025000, "status", "DRIFT", "SERVER", updated_by="verify")
        first = get_data_entry(tmp_path, 0x10025000, "SERVER")["updated_at"]
        set_data_field(tmp_path, 0x10025000, "name", "g_count", "SERVER")
        entry = get_data_entry(tmp_path, 0x10025000, "SERVER")
        assert entry["updated_by"] == "verify"
        assert entry["updated_at"] == first

    def test_provenance_pair_is_ownable_fields(self, tmp_path: Path) -> None:
        """The stamp is storable data, not a comment; unknown keys still raise."""

        import pytest

        assert {"UPDATED_BY", "UPDATED_AT"} <= DATA_METADATA_FIELDS
        set_data_field(tmp_path, 0x10025000, "updated_by", "verify", "SERVER")
        assert get_data_entry(tmp_path, 0x10025000, "SERVER")["updated_by"] == "verify"
        with pytest.raises(ValueError, match="unknown data metadata field"):
            set_data_field(tmp_path, 0x10025000, "bogus", "x", "SERVER")


class TestRecordMigratedDataMarkers:
    """register fills identity without clearing a stored data verdict."""

    def test_fills_a_missing_name_and_keeps_the_verdict(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import record_data_rows

        set_data_field(tmp_path, 0x10025000, "size", 4, "S")
        set_data_field(tmp_path, 0x10025000, "status", "VERIFIED", "S", updated_by="verify")
        stamped = get_data_entry(tmp_path, 0x10025000, "S")
        record_data_rows(
            tmp_path,
            [
                {
                    "module": "S",
                    "va": 0x10025000,
                    "identity": {
                        "file": "src/d.c",
                        "kind": "DATA",
                        "name": "lut",
                    },
                    "fill": {"type": "unsigned char[256]", "size": 256, "section": ".rdata"},
                }
            ],
        )
        entry = get_data_entry(tmp_path, 0x10025000, "S")
        assert entry["status"] == "VERIFIED"
        assert entry["name"] == "lut"
        assert entry["size"] == 4
        assert entry["type"] == "unsigned char[256]"
        assert entry["section"] == ".rdata"
        assert entry["file"] == "src/d.c"
        assert entry["kind"] == "DATA"
        assert entry["updated_by"] == stamped["updated_by"]
        assert entry["updated_at"] == stamped["updated_at"]

    def test_rejects_a_function_kind(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import record_data_rows

        with pytest.raises(ValueError, match="kind must be one of"):
            record_data_rows(
                tmp_path,
                [
                    {
                        "module": "S",
                        "va": 0x1000,
                        "identity": {"file": "src/d.c", "kind": "FUNCTION"},
                    }
                ],
            )
        assert not (tmp_path / "rebrew-data.toml").exists()

    def test_rejects_an_absolute_file(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import record_data_rows

        with pytest.raises(ValueError, match="must be relative to the project"):
            record_data_rows(
                tmp_path,
                [
                    {
                        "module": "S",
                        "va": 0x1000,
                        "identity": {"file": "/etc/passwd", "kind": "DATA"},
                    }
                ],
            )
        assert not (tmp_path / "rebrew-data.toml").exists()

    def test_rejects_status(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import record_data_rows

        with pytest.raises(ValueError, match="data registration does not write STATUS"):
            record_data_rows(
                tmp_path,
                [
                    {
                        "module": "S",
                        "va": 0x1000,
                        "identity": {"status": "VERIFIED", "kind": "DATA"},
                    }
                ],
            )
        assert not (tmp_path / "rebrew-data.toml").exists()


class TestDataAddressOwners:
    def test_overlaps_keep_probe_and_owner_order(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import data_address_owners, save_data_metadata

        save_data_metadata(
            tmp_path,
            {
                ("GAME", 0x1000): {"name": "buffer", "size": 0x20},
                ("GAME", 0x1004): {"name": "slot", "size": 8},
                ("RUNTIME", 0x1004): {"name": "literal", "size": 4, "storage_kind": "literal"},
                ("GAME", 0x1008): {"name": "alias", "size": 8, "storage_kind": "alias"},
            },
            expected_hash=None,
        )
        config = SimpleNamespace(
            metadata_dir=tmp_path, module="GAME", target_name="game", target_modules=("GAME",)
        )
        probes = [0x101D, 0x1008, 0x1004, 0x1009, 0x101C, 0x1004]
        result = data_address_owners(config, probes, width=4)

        assert [item["address"] for item in result] == [f"{probe:#x}" for probe in probes]
        assert [item["state"] for item in result] == [
            "unresolved",
            "ambiguous",
            "ambiguous",
            "resolved",
            "resolved",
            "ambiguous",
        ]
        assert [[owner["name"] for owner in item["owners"]] for item in result] == [
            [],
            ["buffer", "slot"],
            ["buffer", "slot", "literal"],
            ["buffer"],
            ["buffer"],
            ["buffer", "slot", "literal"],
        ]
        assert result[2]["owners"] is not result[5]["owners"]


class TestDataDefinitionHash:
    def test_keeps_the_canonical_json_bytes(self) -> None:
        import json
        from hashlib import sha256

        from rebrew.metadata.data import data_definition_hash

        definition = {
            "module": "CAFÉ",
            "va": 0x1000,
            "arch": "x86_32",
            "size": 8,
            "type": {"z": "char", "a": "int"},
            "section": ".data",
            "storage_kind": "",
            "backing": "",
            "link_symbol": "",
        }
        fields = {
            "size": definition["size"],
            "type": definition["type"],
            "section": definition["section"],
            "name": "ignored",
        }
        expected = sha256(json.dumps(definition, sort_keys=True).encode("utf-8")).hexdigest()
        assert data_definition_hash("CAFÉ", 0x1000, fields) == expected
