"""rebrew.metadata_describe and rebrew.metadata_diff over real TOML and SQLite file sets."""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any
lazy from pathlib import Path

import pytest
from test_apply_candidate import (
    DATA,
    FUNCTIONS,
    PROJECT,
    _request,
    _sqlite_entries,
    _stage,
    promote_in_process,
)
from test_ops import _op_schema, _validate

from rebrew.metadata.sqlite import DATABASE_FILENAME
from rebrew.ops import WorkerConfig, dispatch

pytestmark = pytest.mark.usefixtures("compiling_ops_in_process")

__all__ = ["promote_in_process"]  # the fixture is used by name

DROP_IN = b'["MINI.0x00401040"]\nfile = "src/third.c"\nsymbol = "_third"\nname = "third"\nkind = "STUB"\nsize = 4\nstatus = "STUB"\n'


def _call(config: WorkerConfig, op: str, request: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    _validate(_op_schema(op, "request"), request)
    status, raw = dispatch(config, op, json.dumps(request).encode())
    reply: dict[str, Any] = json.loads(raw)
    if status == 200:
        _validate(_op_schema(op, "response"), reply)
    return status, reply


def _ref(config: WorkerConfig, path: str, data: bytes) -> dict[str, Any]:
    assert config.filestore is not None
    digest = hashlib.sha256(data).hexdigest()
    (config.filestore / "binaries" / digest).write_bytes(data)
    return {"path": path, "digest": digest, "size": len(data), "key": f"binaries/{digest}"}


def _toml_set(config: WorkerConfig) -> list[dict[str, Any]]:
    return [
        _ref(config, path, data)
        for path, data in (
            ("rebrew-project.toml", PROJECT),
            ("rebrew-functions.toml", FUNCTIONS),
            ("rebrew-functions.d/third.toml", DROP_IN),
            ("rebrew-data.toml", DATA),
            ("src/stub.c", b"int stub;\n"),
        )
    ]


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class TestDescribe:
    def test_a_toml_set_lists_its_store_files_and_logical_documents(self, tmp_path: Path) -> None:
        from rebrew.metadata.files import metadata_digest

        config, _ = _stage(tmp_path)
        status, reply = _call(config, "rebrew.metadata_describe", {"files": _toml_set(config)})
        assert status == 200, reply
        assert reply["files"] == [
            {"path": "rebrew-data.toml", "sha256": _sha(DATA)},
            {"path": "rebrew-functions.d/third.toml", "sha256": _sha(DROP_IN)},
            {"path": "rebrew-functions.toml", "sha256": _sha(FUNCTIONS)},
        ]
        staged = tmp_path / "copy"
        (staged / "rebrew-functions.d").mkdir(parents=True)
        (staged / "rebrew-functions.toml").write_bytes(FUNCTIONS)
        (staged / "rebrew-functions.d/third.toml").write_bytes(DROP_IN)
        assert reply["documents"] == [
            {"path": "rebrew-data.toml", "logical_sha256": _sha(DATA)},
            {
                "path": "rebrew-functions.toml",
                "logical_sha256": metadata_digest(staged / "rebrew-functions.toml"),
            },
        ]

    def test_a_sqlite_set_names_its_store_and_the_same_documents(self, tmp_path: Path) -> None:
        config, _ = _stage(tmp_path)
        entries = _sqlite_entries(tmp_path, config)
        status, reply = _call(config, "rebrew.metadata_describe", {"files": entries})
        assert status == 200, reply
        (store,) = [entry for entry in entries if entry["path"] == DATABASE_FILENAME]
        assert reply == {
            "files": [{"path": DATABASE_FILENAME, "sha256": store["digest"]}],
            "documents": [
                {"path": "rebrew-data.toml", "logical_sha256": _sha(DATA)},
                {"path": "rebrew-functions.toml", "logical_sha256": _sha(FUNCTIONS)},
            ],
        }

    def test_sqlite_describe_reuses_the_bulk_document_validation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.sqlite import SqliteStore

        config, _ = _stage(tmp_path)
        entries = _sqlite_entries(tmp_path, config)

        def reread(*args: Any, **kwargs: Any) -> dict[str, Any]:
            raise AssertionError("the bulk database read already parsed every document")

        monkeypatch.setattr(SqliteStore, "read", reread)
        status, reply = _call(config, "rebrew.metadata_describe", {"files": entries})
        assert status == 200, reply
        assert [row["path"] for row in reply["documents"]] == [
            "rebrew-data.toml",
            "rebrew-functions.toml",
        ]

    def test_sqlite_document_reads_use_one_bulk_query(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.sqlite import SqliteStore
        from rebrew.metadata_sets import read_metadata_documents

        config, _ = _stage(tmp_path)
        _sqlite_entries(tmp_path, config)
        isolated = tmp_path / "isolated"
        isolated.mkdir()
        for name in ("rebrew-project.toml", DATABASE_FILENAME):
            (isolated / name).write_bytes((tmp_path / "producer" / name).read_bytes())

        def reread(*args: Any, **kwargs: Any) -> dict[str, Any]:
            raise AssertionError("the bulk database read already parsed every document")

        monkeypatch.setattr(SqliteStore, "read", reread)
        documents = read_metadata_documents(isolated)
        assert set(documents) == {"rebrew-data.toml", "rebrew-functions.toml"}
        assert documents["rebrew-data.toml"]["MINI.0x00402000"]["name"] == "g_counter"

    def test_sqlite_bulk_document_read_still_refuses_malformed_toml(self, tmp_path: Path) -> None:
        import sqlite3

        from rebrew.metadata_sets import MetadataSetError, read_metadata_documents

        config, _ = _stage(tmp_path)
        _sqlite_entries(tmp_path, config)
        isolated = tmp_path / "isolated"
        isolated.mkdir()
        for name in ("rebrew-project.toml", DATABASE_FILENAME):
            (isolated / name).write_bytes((tmp_path / "producer" / name).read_bytes())
        with sqlite3.connect(isolated / DATABASE_FILENAME) as connection:
            connection.execute(
                "UPDATE metadata_documents SET content = ? WHERE path = ?",
                ("format = [", "rebrew-data.toml"),
            )
        with pytest.raises(MetadataSetError, match="invalid isolated metadata"):
            read_metadata_documents(isolated)

    @pytest.mark.parametrize(
        ("change", "detail"),
        [
            ("no-config", "a file set requires rebrew-project.toml"),
            (
                "foreign-toml",
                "invalid metadata set: rebrew-functions.toml is not read by this project's"
                " sqlite metadata",
            ),
            (
                "two-backends",
                "invalid metadata set: metadata requires one local backend, toml or sqlite",
            ),
            ("corrupt-store", "invalid metadata set: "),
        ],
    )
    def test_a_set_rebrew_cannot_read_is_refused(
        self, tmp_path: Path, change: str, detail: str
    ) -> None:
        config, toml_entries = _stage(tmp_path)
        entries = _sqlite_entries(tmp_path, config)
        if change == "no-config":
            entries = entries[1:]
        elif change == "foreign-toml":
            entries.append(toml_entries[2])
        elif change == "two-backends":
            project = PROJECT + b'[metadata]\nread_backends = ["sqlite", "toml"]\n'
            entries[0] = _ref(config, "rebrew-project.toml", project)
        else:
            entries[2] = _ref(config, DATABASE_FILENAME, b"not a database")
        status, reply = _call(config, "rebrew.metadata_describe", {"files": entries})
        assert status == 400, reply
        assert reply["detail"].startswith(detail)


class TestDiff:
    @pytest.mark.parametrize("backend", ["toml", "sqlite"])
    def test_an_applied_candidate_changes_only_its_own_function(
        self, tmp_path: Path, promote_in_process: list[list[str]], backend: str
    ) -> None:
        config, entries = _stage(tmp_path)
        if backend == "sqlite":
            entries = _sqlite_entries(tmp_path, config)
        status, raw = dispatch(config, "rebrew.apply_candidate", _request(entries))
        assert status == 200, raw
        applied = json.loads(raw)
        _validate(_op_schema("rebrew.apply_candidate", "response"), applied)
        published = {item["path"]: base64.b64decode(item["data"]) for item in applied["files"]}
        after = [
            _ref(config, entry["path"], published[entry["path"]])
            if entry["path"] in published
            else entry
            for entry in entries
        ]
        status, reply = _call(config, "rebrew.metadata_diff", {"before": entries, "after": after})
        assert status == 200, reply
        registry = "rebrew-functions.toml" if backend == "toml" else DATABASE_FILENAME
        assert reply["after"] == applied["metadata"]
        assert [item["path"] for item in reply["after"]["files"]] == (
            [registry] if backend == "toml" else [DATABASE_FILENAME]
        )
        assert reply["after"]["files"] == [{"path": registry, "sha256": _sha(published[registry])}]
        assert applied["attested_registry_digest"] == _sha(published[registry])
        (change,) = reply["changes"]
        assert {key: change[key] for key in ("document", "store", "key", "module", "va")} == {
            "document": "rebrew-functions.toml",
            "store": "functions",
            "key": ["MINI.0x00401000"],
            "module": "MINI",
            "va": 0x401000,
        }
        assert change["change"] == "changed"
        fields = {item["field"]: (item["before"], item["after"]) for item in change["fields"]}
        assert fields["name"] == ("fcn_00401000", "add")
        assert fields["symbol"] == ("_fcn_00401000", "_add@8")
        assert fields["kind"] == ("STUB", "FUNCTION")
        assert fields["status"] == ("STUB", "EXACT")
        assert "file" not in fields and "size" not in fields
        assert fields["updated_at"][0] is None and isinstance(fields["updated_at"][1], str)

    def test_the_same_documents_in_two_backends_do_not_differ(self, tmp_path: Path) -> None:
        config, toml_entries = _stage(tmp_path)
        sqlite_entries = _sqlite_entries(tmp_path, config)
        toml_entries.append(_ref(config, "rebrew-data.toml", DATA))
        status, reply = _call(
            config, "rebrew.metadata_diff", {"before": toml_entries, "after": sqlite_entries}
        )
        assert status == 200, reply
        assert reply["changes"] == []
        assert reply["before"]["documents"] == reply["after"]["documents"]
        assert reply["before"]["files"] != reply["after"]["files"]

    def test_added_and_removed_records_and_documents_list_every_field(self, tmp_path: Path) -> None:
        config, _ = _stage(tmp_path)
        before = _toml_set(config)
        changed_functions = FUNCTIONS.replace(b'status = "STUB"\n', b"", 1) + (
            b'\n["MINI.0x00401060"]\nfile = "src/new.c"\nsymbol = "_new"\nname = "new"\n'
            b'kind = "STUB"\nsize = 2\nstatus = "STUB"\nupdated_at = 2026-11-13T10:00:00Z\n'
        )
        after = [
            _ref(config, "rebrew-project.toml", PROJECT),
            _ref(config, "rebrew-functions.toml", changed_functions),
        ]
        status, reply = _call(config, "rebrew.metadata_diff", {"before": before, "after": after})
        assert status == 200, reply
        summary = [(c["document"], c["key"], c["change"]) for c in reply["changes"]]
        assert summary == [
            ("rebrew-data.toml", [], "removed"),
            ("rebrew-data.toml", ["MINI.0x00402000"], "removed"),
            ("rebrew-functions.toml", ["MINI.0x00401000"], "changed"),
            ("rebrew-functions.toml", ["MINI.0x00401040"], "removed"),
            ("rebrew-functions.toml", ["MINI.0x00401060"], "added"),
        ]
        changes = {(c["document"], tuple(c["key"])): c for c in reply["changes"]}
        assert changes["rebrew-data.toml", ()]["fields"] == [
            {"field": "format", "before": 2, "after": None}
        ]
        assert changes["rebrew-data.toml", ()]["va"] is None
        assert changes["rebrew-functions.toml", ("MINI.0x00401000",)]["fields"] == [
            {"field": "status", "before": "STUB", "after": None}
        ]
        added = changes["rebrew-functions.toml", ("MINI.0x00401060",)]
        assert {f["field"]: f["after"] for f in added["fields"]}["updated_at"] == (
            "2026-11-13T10:00:00+00:00"
        )
        assert all(f["before"] is None for f in added["fields"])
        assert added["va"] == 0x401060


class TestJsonValueTime:
    def test_a_naive_toml_datetime_reads_as_utc_in_json(self) -> None:
        """A zone-less TOML datetime must not reach JSON bare.

        Platform parsers read bare ISO text as local time, so a naive
        ``2026-03-08T02:30:00`` (the spring-forward gap in US zones)
        would name a different instant to every consumer than the UTC
        reading this package applies to its own stamps. Aware values
        keep their offset; a bare date or time names no instant and
        stays bare (no zone shift onto the previous day).
        """
        from datetime import UTC, date, datetime, time, timedelta, timezone

        from rebrew.metadata_sets import _json_value

        naive = _json_value(datetime(2026, 3, 8, 2, 30))  # ruff: ignore[call-datetime-without-tzinfo] -- naive datetime is the input under test
        assert naive == "2026-03-08T02:30:00+00:00"
        aware = _json_value(datetime(2026, 1, 1, 7, 0, tzinfo=timezone(timedelta(hours=-5))))
        assert _json_value(datetime(2026, 1, 1, 12, 0, tzinfo=UTC)) == "2026-01-01T12:00:00+00:00"
        assert aware == "2026-01-01T07:00:00-05:00"
        assert _json_value(date(2026, 3, 8)) == "2026-03-08"
        assert _json_value(time(2, 30)) == "02:30:00"


class TestCarryCrlf:
    def test_carry_preserves_the_target_project_line_endings(self, tmp_path: Path) -> None:
        """A CRLF target config must not collapse to LF in the carried project."""
        from rebrew.metadata_sets import carry_metadata

        def _tree(name: str, project: bytes) -> Path:
            root = tmp_path / name
            root.mkdir()
            (root / "rebrew-project.toml").write_bytes(project)
            (root / "rebrew-functions.toml").write_bytes(FUNCTIONS)
            (root / "rebrew-data.toml").write_bytes(DATA)
            return root

        target = _tree(
            "target",
            b'[project]\r\ndefault_target = "mini"\r\n'
            b'[targets.mini]\r\nbinary = "original/mini"\r\nreversed_dir = "src"\r\n'
            b'[compiler]\r\nprofile = "msvc-6.0"\r\n',
        )
        capture = _tree("capture", PROJECT)
        into = tmp_path / "into"
        into.mkdir()
        carry_metadata(capture, target, into)
        text = (into / "rebrew-project.toml").read_bytes()
        assert text.startswith(b'[project]\r\ndefault_target = "mini"\r\n')
        assert b"\n" not in text.replace(b"\r\n", b"")


def test_carry_keeps_the_data_and_type_rows_an_edit_published(tmp_path: Path) -> None:
    """An edited row survives a new analysis; a row intake wrote is the capture's."""
    import tomllib

    from rebrew.metadata_sets import carry_metadata

    edited = b'["MINI.0x00402000"]\nname = "counts"\ntype = "int"\nupdated_by = "rename"\n'
    types = b'[types.mini.shared.point]\nfile = "src/types.h"\n'
    old = b'["MINI.0x00402010"]\nnote = "old"\nupdated_by = "intake"\n'
    gone = b'["MINI.0x00402020"]\nnote = "gone"\nupdated_by = "intake"\n'
    new = b'["MINI.0x00402010"]\nnote = "new"\nupdated_by = "intake"\n'

    def _tree(name: str, documents: dict[str, bytes]) -> Path:
        root = tmp_path / name
        root.mkdir()
        (root / "rebrew-project.toml").write_bytes(PROJECT)
        (root / "rebrew-functions.toml").write_bytes(FUNCTIONS)
        for path, text in documents.items():
            (root / path).write_bytes(text)
        return root

    target = _tree(
        "target",
        {
            "rebrew-data.toml": b"format = 2\n\n" + edited + old + gone,
            "rebrew-types.toml": b"format = 1\n\n" + types,
        },
    )
    capture = _tree("capture", {"rebrew-data.toml": b"format = 2\n\n" + new})
    into = tmp_path / "into"
    into.mkdir()
    carry_metadata(capture, target, into)
    assert tomllib.loads((into / "rebrew-data.toml").read_text()) == {
        "format": 2,
        "MINI.0x00402000": {"name": "counts", "type": "int", "updated_by": "rename"},
        "MINI.0x00402010": {"note": "new", "updated_by": "intake"},
    }
    assert (into / "rebrew-types.toml").read_bytes() == b"format = 1\n\n" + types
