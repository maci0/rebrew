"""Backend contracts, domain parity and reviewed metadata transfers."""

import ast
import hashlib
import multiprocessing
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import tomlkit
from parse_util import package_py_files, package_py_text
from typer.testing import CliRunner

from rebrew.config import load_config, project_toml_lock
from rebrew.metadata.data import get_data_entry, load_data_metadata, set_data_field
from rebrew.metadata.functions import (
    get_entry,
    load_metadata,
    record_function_identity,
    update_field,
    update_source_status,
)
from rebrew.metadata.source_provenance import (
    document_assembly,
    load_source_files,
    load_source_provenance,
    set_source_file,
)
from rebrew.metadata.sqlite import DATABASE_FILENAME, MetadataStorageError, reading
from rebrew.metadata.storage import (
    input_digest,
    metadata_inputs,
    metadata_store,
    metadata_write_lock,
    project_metadata_stores,
)
from rebrew.metadata_transfer import migrate_metadata
from rebrew.workspace.config import walk_up_to_root


def _project(root: Path, backend: str = "toml") -> Any:
    (root / "src").mkdir(exist_ok=True)
    (root / "rebrew-project.toml").write_text(
        '[project]\ndefault_target = "game"\nshared_dir = ""\n'
        '[targets.game]\nbinary = "game.exe"\nreversed_dir = "src"\nmodule = "GAME"\n'
        f'[metadata]\nbackend = "{backend}"\n'
    )
    return load_config(root)


def _increment(root: str, count: int, started: Any = None) -> None:
    directory = Path(root)
    for index in range(count):
        if index == 1 and started is not None:
            started.set()
        with metadata_write_lock(directory, "rebrew-functions.toml"):
            value = get_entry(directory, 0x1000, "GAME").get("size", 0)
            update_field(directory, 0x1000, "SIZE", value + 1, "GAME")


class TestBackendContract:
    def test_corrupt_schema_probe_warns(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A corrupt database is a failed probe, not a silent schema miss."""
        import logging

        from rebrew.metadata.sqlite import _is_upgradable_v5

        location = tmp_path / DATABASE_FILENAME
        location.write_bytes(b"not a sqlite database")
        with caplog.at_level(logging.WARNING, logger="rebrew.metadata.sqlite"):
            assert _is_upgradable_v5(location) is False
        assert "metadata schema probe failed" in caplog.text

    def test_upgradable_probe_enforces_the_statement_budget(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Regression (db-review): the schema-upgrade probes opened their
        # read-only connection without the 30s statement budget every
        # other reader/writer carries, so a corrupt or adversarial
        # database could hang the probe on an unbounded scan instead of
        # failing as "not upgradable".
        from rebrew.metadata import sqlite as sqlite_module
        from rebrew.metadata.sqlite import _is_upgradable_v5

        location = tmp_path / DATABASE_FILENAME
        location.write_bytes(b"not a sqlite database")
        calls: list[sqlite3.Connection] = []
        real_pragmas = sqlite_module.apply_connection_pragmas

        def _counting(connection: sqlite3.Connection) -> None:
            calls.append(connection)
            real_pragmas(connection)

        monkeypatch.setattr(sqlite_module, "apply_connection_pragmas", _counting)
        assert _is_upgradable_v5(location) is False
        assert len(calls) == 1

    @pytest.mark.parametrize("backend", ["toml", "sqlite"])
    def test_writable_reads_preserve_document_comments(self, tmp_path: Path, backend: str) -> None:
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend=backend, root=tmp_path)
        store.write(
            tomlkit.parse('# keep review context\nformat = 2\n["GAME.0x1000"]\nsize = 4\n'), "test"
        )
        doc = store.read("test", roundtrip=True)
        doc["GAME.0x1000"]["size"] = 8
        store.write(doc, "test")
        assert b"# keep review context" in (store.snapshot() or b"")
        assert store.read("test")["GAME.0x1000"]["size"] == 8

    def test_registered_backend_obeys_the_storage_contract(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        import rebrew.metadata.storage as storage
        from rebrew.metadata.files import TomlStore

        class CustomStore(TomlStore):
            name = "custom"

        monkeypatch.setattr(storage, "_BACKENDS", None)
        monkeypatch.setattr(
            storage,
            "iter_optional_provider_dicts",
            lambda *args, **kwargs: iter(
                [(SimpleNamespace(origin="test"), {"custom": CustomStore, "toml": CustomStore})]
            ),
        )
        assert set(storage.refresh_metadata_backends()) == {"toml", "sqlite", "pgsql", "custom"}
        _project(tmp_path, "custom")
        update_field(tmp_path, 0x1000, "NOTE", "plugin", "GAME")
        assert get_entry(tmp_path, 0x1000, "GAME")["note"] == "plugin"
        assert storage.metadata_store(tmp_path / "rebrew-functions.toml").name == "custom"
        assert "duplicate name or invalid factory" in caplog.text

    @pytest.mark.parametrize("backend", ["toml", "sqlite"])
    def test_read_write_snapshot_remove_and_value_types(self, tmp_path: Path, backend: str) -> None:
        path = tmp_path / "rebrew-functions.toml"
        store = metadata_store(path, backend=backend, root=tmp_path)
        assert store.read("test") == {}
        assert store.snapshot() is None and store.digest() is None
        assert not store.exists() and store.fingerprint() == ()
        assert list(tmp_path.iterdir()) == []
        stamp = datetime(2026, 1, 2, tzinfo=UTC)
        document = {
            "format": 2,
            "GAME.0x1000": {
                "note": "café",
                "size": 4,
                "nested": {"when": stamp, "array": [1, "two"]},
            },
        }
        store.write(document, "test")
        assert store.exists() and store.read("test") == document
        assert (
            store.digest() == input_digest(path)
            if backend == "toml"
            else store.digest() is not None
        )
        before = store.fingerprint()
        snapshot = store.snapshot()
        store.write(document, "test")
        assert store.snapshot() == snapshot
        document["GAME.0x1000"]["size"] = 8  # type: ignore[index]
        store.write(document, "test")
        assert store.read("test")["GAME.0x1000"]["size"] == 8
        assert store.fingerprint() != before
        assert store.location.stat().st_mode & 0o777 == 0o444
        if backend == "sqlite":
            # journal_mode=DELETE recovers a crash via the rollback journal
            # with the database inode unchanged; the fingerprint must move
            # when that journal appears or disappears.
            journal = store.location.with_name(store.location.name + "-journal")
            settled = store.fingerprint()
            journal.write_bytes(b"hot journal")
            with_journal = store.fingerprint()
            assert with_journal != settled
            assert any(part[0] == str(journal) for part in with_journal)
            journal.unlink()
            assert store.fingerprint() == settled
        store.remove()
        assert not store.exists() and store.read("test") == {}

    def test_sqlite_writer_pins_durable_journal_and_sync(self, tmp_path: Path) -> None:
        # The primary store's durability must not rest on the sqlite3
        # defaults a future connection forgets to re-pin: the writer
        # path pins DELETE journal + FULL synchronous per transaction.
        import sqlite3 as _sqlite3

        from rebrew.metadata.sqlite import apply_writer_pragmas

        db = tmp_path / "probe.sqlite3"
        conn = _sqlite3.connect(db)
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = OFF")
            apply_writer_pragmas(conn)
            assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
            assert conn.execute("PRAGMA synchronous").fetchone()[0] == 2
        finally:
            conn.close()

    def test_unknown_backend_and_invalid_settings_fail_closed(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-project.toml").write_text('[metadata]\nbackend = "typo"\n')
        with pytest.raises(ValueError, match="unknown metadata backend"):
            load_metadata(tmp_path)
        assert not (tmp_path / DATABASE_FILENAME).exists()

    def test_corrupt_and_future_schema_databases_are_not_replaced(self, tmp_path: Path) -> None:
        path = tmp_path / DATABASE_FILENAME
        path.write_bytes(b"not a sqlite database")
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        for action in (lambda: store.read("test"), lambda: store.write({"format": 2}, "test")):
            with pytest.raises(MetadataStorageError):
                action()
        assert path.read_bytes() == b"not a sqlite database"
        path.unlink()
        with sqlite3.connect(path) as connection:
            connection.execute("PRAGMA user_version = 999")
        with pytest.raises(MetadataStorageError, match="unsupported metadata schema"):
            store.read("test")

    def test_block_check_accepts_and_refuses_what_a_whole_decode_does(self) -> None:
        import random

        from rebrew.metadata import sqlite as sqlite_store

        def _error(check: Any, content: bytes) -> str | None:
            try:
                check(content)
            except UnicodeDecodeError as exc:
                return str(exc)
            return None

        rng = random.Random(5)
        pieces = (b"\n", "\u00e9\u20ac".encode(), b"\xc3", b"\x80", b"\xed\xa0\x80", b"\xc3\n\xa9")
        refused = 0
        for _ in range(400):
            content = bytearray(b"a" * rng.choice((0, 1, 4095, 4096, 4097, 9000)))
            for _ in range(rng.randrange(5)):
                at = rng.choice((rng.randrange(len(content) + 1), min(len(content), 4096)))
                content[at:at] = rng.choice(pieces)
            expected = _error(lambda raw: raw.decode("utf-8"), bytes(content))
            refused += expected is not None
            assert _error(sqlite_store._check_utf8, bytes(content)) == expected
        assert 0 < refused < 400

    def test_a_replaced_database_does_not_inherit_the_open_readers_digest(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import shutil

        from rebrew.metadata import sqlite as sqlite_storage

        roots = [tmp_path / "live", tmp_path / "restored"]
        stores = []
        for root, text in zip(roots, ("format = 3\n", "format = 3\n# restored\n"), strict=True):
            root.mkdir()
            store = metadata_store(root / "rebrew-functions.toml", backend="sqlite", root=root)
            store.write(tomlkit.parse(text), "test")
            stores.append(store)
        live, restored = stores
        expected = restored.digest()
        file_token = sqlite_storage._sqlite_file_token

        def _replace_first(location: Path) -> Any:
            monkeypatch.setattr(sqlite_storage, "_sqlite_file_token", file_token)
            copy = tmp_path / "copy.db"
            shutil.copyfile(roots[1] / DATABASE_FILENAME, copy)
            copy.replace(location)
            return file_token(location)

        with reading():
            assert live.snapshot() is not None
            monkeypatch.setattr(sqlite_storage, "_sqlite_file_token", _replace_first)
            live.digest()
        with reading():
            assert live.digest() == expected

    @pytest.mark.parametrize("encoding", ["UTF-8", "UTF-16le", "UTF-16be"])
    def test_digest_is_the_utf8_hash_in_every_database_encoding(
        self, tmp_path: Path, encoding: str
    ) -> None:
        from rebrew.metadata.sqlite import _LEGACY_DDL, reading

        text = "format = 3\n# caf\u00e9 \U0001f600\n"
        path = tmp_path / DATABASE_FILENAME
        with sqlite3.connect(path) as connection:
            connection.execute(f'PRAGMA encoding = "{encoding}"')
            connection.execute("PRAGMA user_version = 1")
            connection.execute(_LEGACY_DDL)
            connection.execute(
                "INSERT INTO metadata_documents(path, revision, content) VALUES (?, 1, ?)",
                ("rebrew-functions.toml", text),
            )
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        expected = hashlib.sha256(text.encode()).hexdigest()
        for _scope in range(2):
            with reading():
                assert store.digest() == expected

    def test_legacy_schema_upgrade_keeps_every_row(self, tmp_path: Path) -> None:
        from rebrew.metadata.sqlite import _LEGACY_DDL

        path = tmp_path / DATABASE_FILENAME
        rows = (
            ("rebrew-functions.toml", 3, "format = 3\n"),
            ("src/rebrew-data.toml", 1, "format = 2\n"),
        )
        with sqlite3.connect(path) as connection:
            connection.execute("PRAGMA user_version = 1")
            connection.execute(_LEGACY_DDL)
            connection.executemany(
                "INSERT INTO metadata_documents(path, revision, content) VALUES (?, ?, ?)",
                rows,
            )
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        assert store.read("test") == {"format": 3}
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as connection:
            kept = connection.execute(
                "SELECT path, revision, content FROM metadata_documents ORDER BY path"
            ).fetchall()
        assert kept == sorted(rows)

    def test_v2_schema_upgrades_in_place_keeping_every_row(self, tmp_path: Path) -> None:
        from rebrew.metadata.sqlite import _V3_DDL

        path = tmp_path / DATABASE_FILENAME
        rows = (
            ("rebrew-functions.toml", 3, "format = 3\n"),
            ("src/a/rebrew-libraries.toml", 1, "format = 2\n"),
            ("src/b/rebrew-data.toml", 5, "format = 2\n"),
        )
        with sqlite3.connect(path) as connection:
            connection.execute("PRAGMA user_version = 2")
            connection.execute(_V3_DDL)
            connection.executemany(
                "INSERT INTO metadata_documents(path, revision, content) VALUES (?, ?, ?)",
                rows,
            )
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        assert store.read("test") == {"format": 3}
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as connection:
            kept = connection.execute(
                "SELECT path, revision, content FROM metadata_documents ORDER BY path"
            ).fetchall()
            assert kept == sorted(rows)
            # The v2 upgrade chains through v3/v4/v5 to the current (v6) DDL,
            # which stores only ``user_version`` and the table DDL; the
            # path tail indexes are present either way.
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 15
            indexes = {
                name
                for (name,) in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='index'"
                ).fetchall()
            }
            ddl = connection.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='metadata_documents'"
            ).fetchone()[0]
        assert {
            "metadata_documents_path_tail17",
            "metadata_documents_path_tail18",
            "metadata_documents_path_tail22",
            "metadata_documents_path_root",
        } <= indexes
        assert "typeof(path) = 'text'" in " ".join(ddl.split())

    def test_v3_schema_upgrades_in_place_keeping_every_row(self, tmp_path: Path) -> None:
        from rebrew.metadata.sqlite import _V3_DDL, _V10_TAIL_DDLS, _is_upgradable_v3

        path = tmp_path / DATABASE_FILENAME
        rows = (
            ("rebrew-functions.toml", 3, "format = 3\n"),
            ("src/rebrew-data.toml", 1, "format = 2\n"),
        )
        with sqlite3.connect(path) as connection:
            connection.execute("PRAGMA user_version = 3")
            connection.execute(_V3_DDL)
            for ddl in _V10_TAIL_DDLS:
                connection.execute(ddl)
            connection.executemany(
                "INSERT INTO metadata_documents(path, revision, content) VALUES (?, ?, ?)",
                rows,
            )
        assert _is_upgradable_v3(path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        assert store.read("test") == {"format": 3}
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as connection:
            kept = connection.execute(
                "SELECT path, revision, content FROM metadata_documents ORDER BY path"
            ).fetchall()
            assert kept == sorted(rows)
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 15

    def test_v3_schema_with_noncanonical_key_is_rejected_not_rebuilt(self, tmp_path: Path) -> None:
        # A v3 row the current CHECK forbids fails closed: the rebuild's copy
        # INSERT violates the CHECK, rolls back, v3 rows survive untouched.
        from rebrew.metadata.sqlite import _V3_DDL

        path = tmp_path / DATABASE_FILENAME
        rows = (
            ("rebrew-functions.toml", 3, "format = 3\n"),
            ("", 1, "format = 2\n"),
        )
        with sqlite3.connect(path) as connection:
            connection.execute("PRAGMA user_version = 3")
            connection.execute(_V3_DDL)
            connection.executemany(
                "INSERT INTO metadata_documents(path, revision, content) VALUES (?, ?, ?)",
                rows,
            )
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        with pytest.raises(MetadataStorageError):
            store.read("test")
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as connection:
            kept = connection.execute(
                "SELECT path, revision, content FROM metadata_documents ORDER BY path"
            ).fetchall()
            assert kept == sorted(rows)
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 3

    def test_v4_schema_upgrades_in_place_keeping_every_row(self, tmp_path: Path) -> None:
        from rebrew.metadata.sqlite import _V4_DDL, _V10_TAIL_DDLS, _is_upgradable_v4

        path = tmp_path / DATABASE_FILENAME
        rows = (
            ("rebrew-functions.toml", 3, "format = 3\n"),
            ("src/rebrew-data.toml", 1, "format = 2\n"),
        )
        with sqlite3.connect(path) as connection:
            connection.execute("PRAGMA user_version = 4")
            connection.execute(_V4_DDL)
            for ddl in _V10_TAIL_DDLS:
                connection.execute(ddl)
            connection.executemany(
                "INSERT INTO metadata_documents(path, revision, content) VALUES (?, ?, ?)",
                rows,
            )
        assert _is_upgradable_v4(path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        assert store.read("test") == {"format": 3}
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as connection:
            kept = connection.execute(
                "SELECT path, revision, content FROM metadata_documents ORDER BY path"
            ).fetchall()
            assert kept == sorted(rows)
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 15

    def test_v4_schema_with_trailing_segment_key_is_rejected_not_rebuilt(
        self, tmp_path: Path
    ) -> None:
        # ``src/.`` passes the v4 CHECK (its conjuncts anchor on ``%/``) yet
        # ``documents()`` rejects that segment: the v5 rebuild's copy INSERT
        # violates the strengthened CHECK, the transaction rolls back, and
        # the v4 rows survive untouched.
        from rebrew.metadata.sqlite import _V4_DDL, _V10_TAIL_DDLS

        path = tmp_path / DATABASE_FILENAME
        rows = (
            ("rebrew-functions.toml", 3, "format = 3\n"),
            ("src/.", 1, "format = 2\n"),
        )
        with sqlite3.connect(path) as connection:
            connection.execute("PRAGMA user_version = 4")
            connection.execute(_V4_DDL)
            for ddl in _V10_TAIL_DDLS:
                connection.execute(ddl)
            connection.executemany(
                "INSERT INTO metadata_documents(path, revision, content) VALUES (?, ?, ?)",
                rows,
            )
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        with pytest.raises(MetadataStorageError):
            store.read("test")
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as connection:
            kept = connection.execute(
                "SELECT path, revision, content FROM metadata_documents ORDER BY path"
            ).fetchall()
            assert kept == sorted(rows)
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 4

    def test_v5_schema_upgrades_in_place_keeping_every_row(self, tmp_path: Path) -> None:
        from rebrew.metadata.sqlite import _V5_DDL, _V10_TAIL_DDLS, _is_upgradable_v5

        path = tmp_path / DATABASE_FILENAME
        rows = (
            ("rebrew-functions.toml", 3, "format = 3\n"),
            ("src/rebrew-data.toml", 1, "format = 2\n"),
        )
        with sqlite3.connect(path) as connection:
            connection.execute("PRAGMA user_version = 5")
            connection.execute(_V5_DDL)
            for ddl in _V10_TAIL_DDLS:
                connection.execute(ddl)
            connection.executemany(
                "INSERT INTO metadata_documents(path, revision, content) VALUES (?, ?, ?)",
                rows,
            )
        assert _is_upgradable_v5(path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        assert store.read("test") == {"format": 3}
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as connection:
            kept = connection.execute(
                "SELECT path, revision, content FROM metadata_documents ORDER BY path"
            ).fetchall()
            assert kept == sorted(rows)
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 15
            ddl = " ".join(
                connection.execute(
                    "SELECT sql FROM sqlite_master WHERE type='table' AND name='metadata_documents'"
                )
                .fetchone()[0]
                .split()
            )
        assert "typeof(content) = 'text'" in ddl
        assert "typeof(revision) = 'integer'" in ddl

    def test_v6_schema_upgrades_in_place_keeping_every_row(self, tmp_path: Path) -> None:
        from rebrew.metadata.sqlite import _V6_DDL, _V10_TAIL_DDLS, _is_upgradable_v6

        path = tmp_path / DATABASE_FILENAME
        rows = (
            ("rebrew-functions.toml", 3, "format = 3\n"),
            ("src/rebrew-data.toml", 1, "format = 2\n"),
        )
        with sqlite3.connect(path) as connection:
            connection.execute("PRAGMA user_version = 6")
            connection.execute(_V6_DDL)
            for ddl in _V10_TAIL_DDLS:
                connection.execute(ddl)
            connection.executemany(
                "INSERT INTO metadata_documents(path, revision, content) VALUES (?, ?, ?)",
                rows,
            )
        assert _is_upgradable_v6(path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        assert store.documents() == (tmp_path / "rebrew-functions.toml",)
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as connection:
            kept = connection.execute(
                "SELECT path, revision, content FROM metadata_documents ORDER BY path"
            ).fetchall()
            assert kept == sorted(rows)
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 15
            plan = " ".join(
                row[-1]
                for row in connection.execute(
                    "EXPLAIN QUERY PLAN SELECT path FROM metadata_documents "
                    "WHERE instr(path, '/') = 0 ORDER BY path"
                )
            )
        assert "metadata_documents_path_root" in plan

    def test_v7_schema_upgrades_in_place_keeping_every_row(self, tmp_path: Path) -> None:
        import hashlib

        from rebrew.metadata.sqlite import (
            _ROOT_INDEX_DDL,
            _V6_DDL,
            _V10_TAIL_DDLS,
            _is_upgradable_v7,
        )

        path = tmp_path / DATABASE_FILENAME
        rows = (
            ("rebrew-functions.toml", 3, "format = 3\n"),
            ("src/rebrew-data.toml", 1, "format = 2\n"),
        )
        with sqlite3.connect(path) as connection:
            connection.execute("PRAGMA user_version = 7")
            connection.execute(_V6_DDL)
            for ddl in _V10_TAIL_DDLS:
                connection.execute(ddl)
            connection.execute(_ROOT_INDEX_DDL)
            connection.executemany(
                "INSERT INTO metadata_documents(path, revision, content) VALUES (?, ?, ?)",
                rows,
            )
        assert _is_upgradable_v7(path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        assert store.digest() == hashlib.sha256(b"format = 3\n").hexdigest()
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as connection:
            kept = connection.execute(
                "SELECT path, revision, content FROM metadata_documents ORDER BY path"
            ).fetchall()
            assert kept == sorted(rows)
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 15
            shas = dict(
                connection.execute("SELECT path, content_sha256 FROM metadata_documents").fetchall()
            )
        assert shas["rebrew-functions.toml"] == hashlib.sha256(b"format = 3\n").hexdigest()
        # External raw UPDATE must invalidate content_sha256 via trigger so digest() stays fresh.
        path.chmod(0o644)
        with sqlite3.connect(path) as connection:
            connection.execute(
                "UPDATE metadata_documents SET content = 'format = 3\n# edited\n' "
                "WHERE path = 'rebrew-functions.toml'"
            )
            invalidated = connection.execute(
                "SELECT content_sha256 FROM metadata_documents WHERE path = 'rebrew-functions.toml'"
            ).fetchone()[0]
        assert invalidated is None
        assert store.digest() == hashlib.sha256(b"format = 3\n# edited\n").hexdigest()
        # A NULL content_sha256 must not stall revision: NULL != hex is
        # unknown in SQL, so the upsert used to rewrite content and leave
        # revision unchanged. Change content while the hash is still NULL.
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as connection:
            before = connection.execute(
                "SELECT revision, content_sha256 FROM metadata_documents "
                "WHERE path = 'rebrew-functions.toml'"
            ).fetchone()
        assert before[1] is None
        store.write_text("format = 3\n# via store\n")
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as connection:
            changed = connection.execute(
                "SELECT revision, content, content_sha256 FROM metadata_documents "
                "WHERE path = 'rebrew-functions.toml'"
            ).fetchone()
        assert changed[0] == before[0] + 1
        assert changed[1] == "format = 3\n# via store\n"
        assert changed[2] == hashlib.sha256(b"format = 3\n# via store\n").hexdigest()
        # Same body with a NULL hash only restores the digest.
        path.chmod(0o644)
        with sqlite3.connect(path) as connection:
            connection.execute(
                "UPDATE metadata_documents SET content_sha256 = NULL "
                "WHERE path = 'rebrew-functions.toml'"
            )
        store.write_text("format = 3\n# via store\n")
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as connection:
            same = connection.execute(
                "SELECT revision, content_sha256 FROM metadata_documents "
                "WHERE path = 'rebrew-functions.toml'"
            ).fetchone()
        assert same[0] == changed[0]
        assert same[1] == changed[2]

    def test_decoy_content_sha256_is_not_trusted(self, tmp_path: Path) -> None:
        # A hand-written UPDATE can pair new content with a digest of other
        # content; the v9 CHECK admits any lowercase hex. digest() is the
        # reviewed-edit guard identity, so it must hash content rather than
        # report the stored decoy, and a write of the reviewed content must
        # not short-circuit against the decoy.
        _project(tmp_path, "sqlite")
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 3}, "test")
        path = tmp_path / DATABASE_FILENAME
        path.chmod(0o644)
        decoy = hashlib.sha256(b"format = 3\n# reviewed\n").hexdigest()
        with sqlite3.connect(path) as connection:
            connection.execute(
                "UPDATE metadata_documents SET content = ?, content_sha256 = ? "
                "WHERE path = 'rebrew-functions.toml'",
                ("format = 3\n# tampered\n", decoy),
            )
        assert store.digest() == hashlib.sha256(b"format = 3\n# tampered\n").hexdigest()
        named = store.provisioned_documents_named("rebrew-functions.toml")
        assert named == (
            ("rebrew-functions.toml", hashlib.sha256(b"format = 3\n# tampered\n").hexdigest()),
        )
        # Cache-hit trap: warm the parsed-doc cache under the genuine
        # content's digest, then pair other content with that digest in two
        # statements (one UPDATE of both fires no trigger: NEW.sha <> OLD.sha
        # after the first statement). read() must verify before serving the
        # cached parse, or the decoy key keeps serving the stale parse.
        genuine = "format = 3\n"
        store.write_text(genuine)
        assert store.read("test") == {"format": 3}
        path.chmod(0o644)
        with sqlite3.connect(path) as connection:
            connection.execute(
                "UPDATE metadata_documents SET content_sha256 = ? "
                "WHERE path = 'rebrew-functions.toml'",
                ("0" * 64,),
            )
            connection.execute(
                "UPDATE metadata_documents SET content = ?, content_sha256 = ? "
                "WHERE path = 'rebrew-functions.toml'",
                ("format = 4\n", hashlib.sha256(genuine.encode()).hexdigest()),
            )
        path.chmod(0o444)
        assert store.read("test") == {"format": 4}
        store.write_text("format = 3\n# reviewed\n")
        assert store.text() == "format = 3\n# reviewed\n"
        assert store.digest() == decoy

    def test_decoy_digest_matching_new_content_still_advances_revision(
        self, tmp_path: Path
    ) -> None:
        # A hand-paired decoy digest equal to the incoming content's hash
        # must not keep the revision: revision tracks content equality
        # only (PostgreSQL writes the same CASE), so changing content
        # under a matching digest is still a change.
        _project(tmp_path, "sqlite")
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write_text("format = 3\n# v1\n")
        path = tmp_path / DATABASE_FILENAME
        path.chmod(0o644)
        reviewed = "format = 3\n# reviewed\n"
        decoy = hashlib.sha256(reviewed.encode()).hexdigest()
        with sqlite3.connect(path) as connection:
            connection.execute(
                "UPDATE metadata_documents SET content = ?, content_sha256 = ? "
                "WHERE path = 'rebrew-functions.toml'",
                ("format = 3\n# tampered\n", decoy),
            )
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as connection:
            before = connection.execute(
                "SELECT revision FROM metadata_documents WHERE path = 'rebrew-functions.toml'"
            ).fetchone()[0]
        store.write_text(reviewed)
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as connection:
            after = connection.execute(
                "SELECT revision, content FROM metadata_documents "
                "WHERE path = 'rebrew-functions.toml'"
            ).fetchone()
        assert after == (before + 1, reviewed)

    def test_v9_schema_upgrades_in_place_keeping_every_row(self, tmp_path: Path) -> None:
        from rebrew.metadata.sqlite import (
            _ROOT_INDEX_DDL,
            _SHA256_TRIGGER_DDL,
            _V10_TAIL_DDLS,
            _V12_DDL,
            _is_upgradable_v9,
        )

        path = tmp_path / DATABASE_FILENAME
        rows = (
            ("rebrew-functions.toml", 3, "format = 3\n"),
            ("src/rebrew-data.toml", 1, "format = 2\n"),
        )
        with sqlite3.connect(path) as connection:
            connection.execute("PRAGMA user_version = 9")
            connection.execute(_V12_DDL)
            for ddl in _V10_TAIL_DDLS:
                connection.execute(ddl)
            connection.execute(_ROOT_INDEX_DDL)
            connection.execute(_SHA256_TRIGGER_DDL)
            connection.executemany(
                "INSERT INTO metadata_documents(path, revision, content) VALUES (?, ?, ?)",
                rows,
            )
        assert _is_upgradable_v9(path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        assert store.read("test") == {"format": 3}
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as connection:
            kept = connection.execute(
                "SELECT path, revision, content FROM metadata_documents ORDER BY path"
            ).fetchall()
            assert kept == sorted(rows)
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 15
            plan = " ".join(
                row[-1]
                for row in connection.execute(
                    "EXPLAIN QUERY PLAN SELECT id, content FROM metadata_documents "
                    "WHERE content_sha256 IS NULL"
                )
            )
        assert "metadata_documents_sha256_null" in plan

    def test_v10_schema_upgrades_to_covering_tail_indexes(self, tmp_path: Path) -> None:
        from rebrew.metadata.sqlite import (
            _NULL_SHA_INDEX_DDL,
            _ROOT_INDEX_DDL,
            _SHA256_TRIGGER_DDL,
            _V10_TAIL_DDLS,
            _V12_DDL,
            _is_upgradable_v10,
        )

        path = tmp_path / DATABASE_FILENAME
        rows = (
            ("rebrew-functions.toml", 3, "format = 3\n"),
            ("src/rebrew-data.toml", 1, "format = 2\n"),
        )
        with sqlite3.connect(path) as connection:
            connection.execute("PRAGMA user_version = 10")
            connection.execute(_V12_DDL)
            for ddl in _V10_TAIL_DDLS:
                connection.execute(ddl)
            connection.execute(_ROOT_INDEX_DDL)
            connection.execute(_NULL_SHA_INDEX_DDL)
            connection.execute(_SHA256_TRIGGER_DDL)
            connection.executemany(
                "INSERT INTO metadata_documents(path, revision, content) VALUES (?, ?, ?)",
                rows,
            )
        assert _is_upgradable_v10(path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        assert store.read("test") == {"format": 3}
        assert store.provisioned_documents_named("rebrew-libraries.toml") == ()
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as connection:
            kept = connection.execute(
                "SELECT path, revision, content FROM metadata_documents ORDER BY path"
            ).fetchall()
            assert kept == sorted(rows)
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 15
            plan = " ".join(
                row[-1]
                for row in connection.execute(
                    "EXPLAIN QUERY PLAN SELECT path, content_sha256 FROM metadata_documents "
                    "WHERE substr(path, -22) = '/rebrew-functions.toml'"
                )
            )
        assert "COVERING INDEX metadata_documents_path_tail22" in plan

    def test_v11_schema_upgrades_to_covering_path_sha_index(self, tmp_path: Path) -> None:
        from rebrew.metadata.sqlite import (
            _INDEX_DDLS,
            _NULL_SHA_INDEX_DDL,
            _ROOT_INDEX_DDL,
            _SHA256_TRIGGER_DDL,
            _V12_DDL,
            _is_upgradable_v11,
        )

        path = tmp_path / DATABASE_FILENAME
        rows = (
            ("rebrew-functions.toml", 3, "format = 3\n"),
            ("src/rebrew-data.toml", 1, "format = 2\n"),
        )
        with sqlite3.connect(path) as connection:
            connection.execute("PRAGMA user_version = 11")
            connection.execute(_V12_DDL)
            for ddl in _INDEX_DDLS:
                connection.execute(ddl)
            connection.execute(_ROOT_INDEX_DDL)
            connection.execute(_NULL_SHA_INDEX_DDL)
            connection.execute(_SHA256_TRIGGER_DDL)
            connection.executemany(
                "INSERT INTO metadata_documents(path, revision, content) VALUES (?, ?, ?)",
                rows,
            )
        assert _is_upgradable_v11(path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        assert store.read("test") == {"format": 3}
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as connection:
            kept = connection.execute(
                "SELECT path, revision, content FROM metadata_documents ORDER BY path"
            ).fetchall()
            assert kept == sorted(rows)
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 15
            plan = " ".join(
                row[-1]
                for row in connection.execute(
                    "EXPLAIN QUERY PLAN SELECT path, content_sha256 FROM metadata_documents "
                    "ORDER BY path"
                )
            )
        assert "COVERING INDEX metadata_documents_path_sha" in plan

    def test_v12_schema_upgrades_to_backslash_path_guard(self, tmp_path: Path) -> None:
        from rebrew.metadata.sqlite import (
            _INDEX_DDLS,
            _NULL_SHA_INDEX_DDL,
            _PATH_SHA_INDEX_DDL,
            _ROOT_INDEX_DDL,
            _SHA256_TRIGGER_DDL,
            _V12_DDL,
            _is_upgradable_v12,
        )

        rows = (
            ("rebrew-functions.toml", 3, "format = 3\n"),
            ("src/rebrew-data.toml", 1, "format = 2\n"),
        )
        path = tmp_path / DATABASE_FILENAME
        with sqlite3.connect(path) as connection:
            connection.execute("PRAGMA user_version = 12")
            connection.execute(_V12_DDL)
            for ddl in _INDEX_DDLS:
                connection.execute(ddl)
            connection.execute(_ROOT_INDEX_DDL)
            connection.execute(_NULL_SHA_INDEX_DDL)
            connection.execute(_PATH_SHA_INDEX_DDL)
            connection.execute(_SHA256_TRIGGER_DDL)
            connection.executemany(
                "INSERT INTO metadata_documents(path, revision, content) VALUES (?, ?, ?)",
                rows,
            )
        assert _is_upgradable_v12(path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        assert store.read("test") == {"format": 3}
        path.chmod(0o644)
        with sqlite3.connect(path) as connection:
            kept = connection.execute(
                "SELECT path, revision, content FROM metadata_documents ORDER BY path"
            ).fetchall()
            assert kept == sorted(rows)
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 15
            # The v13 CHECK admits no backslash separator.
            with pytest.raises(sqlite3.IntegrityError):
                connection.execute(
                    "INSERT INTO metadata_documents(path, revision, content) VALUES (?, ?, ?)",
                    ("a\\b.toml", 1, "x = 1\n"),
                )

    def test_v12_schema_with_backslash_path_is_rejected_not_dropped(self, tmp_path: Path) -> None:
        from rebrew.metadata.sqlite import (
            _INDEX_DDLS,
            _NULL_SHA_INDEX_DDL,
            _PATH_SHA_INDEX_DDL,
            _ROOT_INDEX_DDL,
            _SHA256_TRIGGER_DDL,
            _V12_DDL,
        )

        path = tmp_path / DATABASE_FILENAME
        with sqlite3.connect(path) as connection:
            connection.execute("PRAGMA user_version = 12")
            connection.execute(_V12_DDL)
            for ddl in _INDEX_DDLS:
                connection.execute(ddl)
            connection.execute(_ROOT_INDEX_DDL)
            connection.execute(_NULL_SHA_INDEX_DDL)
            connection.execute(_PATH_SHA_INDEX_DDL)
            connection.execute(_SHA256_TRIGGER_DDL)
            connection.execute(
                "INSERT INTO metadata_documents(path, revision, content) VALUES (?, ?, ?)",
                ("a\\b.toml", 1, "x = 1\n"),
            )
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        with pytest.raises(MetadataStorageError):
            store.read("test")
        # The failed upgrade rolls back: the v12 database is untouched.
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as connection:
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 12
            assert connection.execute("SELECT path FROM metadata_documents").fetchall() == [
                ("a\\b.toml",)
            ]

    def test_v13_schema_upgrades_to_empty_content_guard(self, tmp_path: Path) -> None:
        from rebrew.metadata.sqlite import (
            _INDEX_DDLS,
            _NULL_SHA_INDEX_DDL,
            _PATH_SHA_INDEX_DDL,
            _ROOT_INDEX_DDL,
            _SHA256_TRIGGER_DDL,
            _V13_DDL,
            _is_upgradable_v13,
        )

        rows = (
            ("rebrew-functions.toml", 3, "format = 3\n"),
            ("src/rebrew-data.toml", 1, "format = 2\n"),
        )
        path = tmp_path / DATABASE_FILENAME
        with sqlite3.connect(path) as connection:
            connection.execute("PRAGMA user_version = 13")
            connection.execute(_V13_DDL)
            for ddl in _INDEX_DDLS:
                connection.execute(ddl)
            connection.execute(_ROOT_INDEX_DDL)
            connection.execute(_NULL_SHA_INDEX_DDL)
            connection.execute(_PATH_SHA_INDEX_DDL)
            connection.execute(_SHA256_TRIGGER_DDL)
            connection.executemany(
                "INSERT INTO metadata_documents(path, revision, content) VALUES (?, ?, ?)",
                rows,
            )
        assert _is_upgradable_v13(path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        assert store.read("test") == {"format": 3}
        path.chmod(0o644)
        with sqlite3.connect(path) as connection:
            kept = connection.execute(
                "SELECT path, revision, content FROM metadata_documents ORDER BY path"
            ).fetchall()
            assert kept == sorted(rows)
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 15
            # The v14 CHECK admits no empty body (writers store "\n"); the chain lands on v15.
            with pytest.raises(sqlite3.IntegrityError):
                connection.execute(
                    "INSERT INTO metadata_documents(path, revision, content) VALUES (?, ?, ?)",
                    ("a.toml", 1, ""),
                )

    def test_v13_upgrade_uses_writer_cache_pragmas(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The writer opened at SQLite's default 2 MiB cache (only pooled
        # readers got the 64 MiB / temp-store pragmas), so the rebuild's
        # index sorts spilled to a temp file and failed with "unable to
        # open database file" at 20k rows where spill is unavailable.
        # The rebuild's connection must hold the pragmas before it writes a row.
        from rebrew.metadata.sqlite import (
            _INDEX_DDLS,
            _NULL_SHA_INDEX_DDL,
            _PATH_SHA_INDEX_DDL,
            _ROOT_INDEX_DDL,
            _SHA256_TRIGGER_DDL,
            _V13_DDL,
        )

        path = tmp_path / DATABASE_FILENAME
        with sqlite3.connect(path) as connection:
            connection.execute("PRAGMA user_version = 13")
            connection.execute(_V13_DDL)
            for ddl in _INDEX_DDLS:
                connection.execute(ddl)
            connection.execute(_ROOT_INDEX_DDL)
            connection.execute(_NULL_SHA_INDEX_DDL)
            connection.execute(_PATH_SHA_INDEX_DDL)
            connection.execute(_SHA256_TRIGGER_DDL)
            connection.executemany(
                "INSERT INTO metadata_documents(path, revision, content) VALUES (?, ?, ?)",
                [
                    (f"mod{index:05d}/sub/rebrew-functions.toml", 1, "format = 3\n")
                    for index in range(200)
                ],
            )
        path.chmod(0o644)
        statements: dict[int, list[str]] = {}

        class Recorded(sqlite3.Connection):
            def execute(self, sql: str, parameters: Any = (), /) -> sqlite3.Cursor:
                statements.setdefault(id(self), []).append(sql)
                return super().execute(sql, parameters)

        connect = sqlite3.connect
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        with monkeypatch.context() as patch:
            patch.setattr(
                sqlite3, "connect", lambda *args, **kw: connect(*args, factory=Recorded, **kw)
            )
            store.write({"format": 3}, "test")
        (upgrade,) = [
            log for log in statements.values() if any("CREATE TABLE" in sql for sql in log)
        ]
        before_rebuild = upgrade[
            : next(index for index, sql in enumerate(upgrade) if "CREATE TABLE" in sql)
        ]
        assert "PRAGMA cache_size = -65536" in before_rebuild
        assert "PRAGMA temp_store = MEMORY" in before_rebuild
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as connection:
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 15
            assert (
                connection.execute("SELECT COUNT(*) FROM metadata_documents").fetchone()[0] == 201
            )

    def test_v13_schema_with_empty_content_is_rejected_not_dropped(self, tmp_path: Path) -> None:
        from rebrew.metadata.sqlite import (
            _INDEX_DDLS,
            _NULL_SHA_INDEX_DDL,
            _PATH_SHA_INDEX_DDL,
            _ROOT_INDEX_DDL,
            _SHA256_TRIGGER_DDL,
            _V13_DDL,
        )

        path = tmp_path / DATABASE_FILENAME
        with sqlite3.connect(path) as connection:
            connection.execute("PRAGMA user_version = 13")
            connection.execute(_V13_DDL)
            for ddl in _INDEX_DDLS:
                connection.execute(ddl)
            connection.execute(_ROOT_INDEX_DDL)
            connection.execute(_NULL_SHA_INDEX_DDL)
            connection.execute(_PATH_SHA_INDEX_DDL)
            connection.execute(_SHA256_TRIGGER_DDL)
            connection.execute(
                "INSERT INTO metadata_documents(path, revision, content) VALUES (?, ?, ?)",
                ("a.toml", 1, ""),
            )
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        with pytest.raises(MetadataStorageError):
            store.read("test")
        # The failed upgrade rolls back: the v13 database is untouched.
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as connection:
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 13
            rows_left = connection.execute(
                "SELECT path, content FROM metadata_documents"
            ).fetchall()
            assert rows_left == [("a.toml", "")]

    def test_v14_schema_upgrades_to_revision_cap(self, tmp_path: Path) -> None:
        from rebrew.metadata.sqlite import (
            _INDEX_DDLS,
            _NULL_SHA_INDEX_DDL,
            _PATH_SHA_INDEX_DDL,
            _ROOT_INDEX_DDL,
            _SHA256_TRIGGER_DDL,
            _V14_DDL,
            _is_upgradable_v14,
        )

        rows = (
            ("rebrew-functions.toml", 3, "format = 3\n"),
            ("src/rebrew-data.toml", 1, "format = 2\n"),
        )
        path = tmp_path / DATABASE_FILENAME
        with sqlite3.connect(path) as connection:
            connection.execute("PRAGMA user_version = 14")
            connection.execute(_V14_DDL)
            for ddl in _INDEX_DDLS:
                connection.execute(ddl)
            connection.execute(_ROOT_INDEX_DDL)
            connection.execute(_NULL_SHA_INDEX_DDL)
            connection.execute(_PATH_SHA_INDEX_DDL)
            connection.execute(_SHA256_TRIGGER_DDL)
            connection.executemany(
                "INSERT INTO metadata_documents(path, revision, content) VALUES (?, ?, ?)",
                rows,
            )
        assert _is_upgradable_v14(path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        assert store.read("test") == {"format": 3}
        path.chmod(0o644)
        with sqlite3.connect(path) as connection:
            kept = connection.execute(
                "SELECT path, revision, content FROM metadata_documents ORDER BY path"
            ).fetchall()
            assert kept == sorted(rows)
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 15
            # The v15 CHECK caps revision below the signed-64 maximum, so the
            # ``revision + 1`` write path can never overflow into REAL.
            with pytest.raises(sqlite3.IntegrityError):
                connection.execute(
                    "INSERT INTO metadata_documents(path, revision, content) VALUES (?, ?, ?)",
                    ("a.toml", 9_223_372_036_854_775_807, "format = 3\n"),
                )

    def test_v14_schema_with_capped_revision_is_rejected_not_dropped(self, tmp_path: Path) -> None:
        from rebrew.metadata.sqlite import (
            _INDEX_DDLS,
            _NULL_SHA_INDEX_DDL,
            _PATH_SHA_INDEX_DDL,
            _ROOT_INDEX_DDL,
            _SHA256_TRIGGER_DDL,
            _V14_DDL,
        )

        path = tmp_path / DATABASE_FILENAME
        with sqlite3.connect(path) as connection:
            connection.execute("PRAGMA user_version = 14")
            connection.execute(_V14_DDL)
            for ddl in _INDEX_DDLS:
                connection.execute(ddl)
            connection.execute(_ROOT_INDEX_DDL)
            connection.execute(_NULL_SHA_INDEX_DDL)
            connection.execute(_PATH_SHA_INDEX_DDL)
            connection.execute(_SHA256_TRIGGER_DDL)
            connection.execute(
                "INSERT INTO metadata_documents(path, revision, content) VALUES (?, ?, ?)",
                ("a.toml", 9_223_372_036_854_775_807, "format = 3\n"),
            )
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        with pytest.raises(MetadataStorageError):
            store.read("test")
        # The failed upgrade rolls back: the v14 database is untouched.
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as connection:
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 14
            rows_left = connection.execute(
                "SELECT path, revision, content FROM metadata_documents"
            ).fetchall()
            assert rows_left == [("a.toml", 9_223_372_036_854_775_807, "format = 3\n")]

    def test_named_digests_plan_has_no_multi_index_or(self, tmp_path: Path) -> None:
        from rebrew.metadata.sqlite import _NAMED_DIGESTS_SQL, SqliteStore

        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 3}, "test")
        root_store = metadata_store(
            tmp_path / "src" / "rebrew-data.toml", backend="sqlite", root=tmp_path
        )
        root_store.write({"format": 2}, "test")
        metadata_store(tmp_path / "rebrew-data.toml", backend="sqlite", root=tmp_path).write(
            {"format": 2}, "test"
        )
        # Both arms ride their indexes with no MULTI-INDEX OR / sort.
        db = tmp_path / DATABASE_FILENAME
        db.chmod(0o644)
        with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as connection:
            for sql in _NAMED_DIGESTS_SQL.values():
                plan = " ".join(
                    row[-1]
                    for row in connection.execute(
                        "EXPLAIN QUERY PLAN " + sql, ("rebrew-data.toml", "/rebrew-data.toml")
                    )
                )
                assert "MULTI-INDEX OR" not in plan, plan
                assert "TEMP B-TREE" not in plan, plan
        assert isinstance(root_store, SqliteStore)
        named = root_store.provisioned_documents_named("rebrew-data.toml")
        assert named is not None
        assert [path for path, _digest in named] == [
            "rebrew-data.toml",
            "src/rebrew-data.toml",
        ]
        assert all(len(digest) == 64 for _path, digest in named)

    def test_v8_schema_upgrades_in_place_and_rejects_non_hex_digest(self, tmp_path: Path) -> None:
        import hashlib

        from rebrew.metadata.sqlite import (
            _ROOT_INDEX_DDL,
            _SHA256_TRIGGER_DDL,
            _V8_DDL,
            _V10_TAIL_DDLS,
            _is_upgradable_v8,
        )

        path = tmp_path / DATABASE_FILENAME
        good = hashlib.sha256(b"format = 3\n").hexdigest()
        rows = (
            ("rebrew-functions.toml", 3, good, "format = 3\n"),
            (
                "src/rebrew-data.toml",
                1,
                hashlib.sha256(b"format = 2\n").hexdigest(),
                "format = 2\n",
            ),
        )
        with sqlite3.connect(path) as connection:
            connection.execute("PRAGMA user_version = 8")
            connection.execute(_V8_DDL)
            for ddl in _V10_TAIL_DDLS:
                connection.execute(ddl)
            connection.execute(_ROOT_INDEX_DDL)
            connection.execute(_SHA256_TRIGGER_DDL)
            connection.executemany(
                "INSERT INTO metadata_documents(path, revision, content_sha256, content) "
                "VALUES (?, ?, ?, ?)",
                rows,
            )
        assert _is_upgradable_v8(path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        assert store.digest() == good
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as connection:
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 15
            kept = connection.execute(
                "SELECT path, revision, content_sha256, content FROM metadata_documents "
                "ORDER BY path"
            ).fetchall()
        assert kept == sorted(rows)

        # A non-hex 64-character digest fails the v9 CHECK and rolls back.
        bad = tmp_path / "bad" / DATABASE_FILENAME
        bad.parent.mkdir()
        with sqlite3.connect(bad) as connection:
            connection.execute("PRAGMA user_version = 8")
            connection.execute(_V8_DDL)
            for ddl in _V10_TAIL_DDLS:
                connection.execute(ddl)
            connection.execute(_ROOT_INDEX_DDL)
            connection.execute(_SHA256_TRIGGER_DDL)
            connection.execute(
                "INSERT INTO metadata_documents(path, revision, content_sha256, content) "
                "VALUES (?, ?, ?, ?)",
                ("rebrew-functions.toml", 1, "G" * 64, "format = 3\n"),
            )
        assert _is_upgradable_v8(bad)
        bad_store = metadata_store(
            bad.parent / "rebrew-functions.toml", backend="sqlite", root=bad.parent
        )
        with pytest.raises(MetadataStorageError):
            bad_store.read("test")
        with sqlite3.connect(f"file:{bad}?mode=ro", uri=True) as connection:
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 8
            assert connection.execute("SELECT content_sha256 FROM metadata_documents").fetchone()[
                0
            ] == ("G" * 64)

    @pytest.mark.parametrize(
        "row",
        [
            ("blob.toml", 1, b"\x00\xff"),
            (b"blobpath.toml", 1, "format = 2\n"),
            ("revtext.toml", "abc", "format = 2\n"),
            ("revfloat.toml", 1.5, "format = 2\n"),
            ("a\x00b.toml", 1, "format = 2\n"),
        ],
    )
    def test_v5_schema_with_mistyped_row_is_rejected_not_rebuilt(
        self, tmp_path: Path, row: Any
    ) -> None:
        # SQLite affinity admits a hand-inserted BLOB/TEXT/REAL into a typed
        # column: the v6 rebuild's copy INSERT violates the typeof CHECK,
        # rolls back, v5 rows survive untouched (reject, never drop or coerce).
        from rebrew.metadata.sqlite import _V5_DDL, _V10_TAIL_DDLS

        path = tmp_path / DATABASE_FILENAME
        rows = (("rebrew-functions.toml", 3, "format = 3\n"), row)
        with sqlite3.connect(path) as connection:
            connection.execute("PRAGMA user_version = 5")
            connection.execute(_V5_DDL)
            for ddl in _V10_TAIL_DDLS:
                connection.execute(ddl)
            connection.executemany(
                "INSERT INTO metadata_documents(path, revision, content) VALUES (?, ?, ?)",
                rows,
            )
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        with pytest.raises(MetadataStorageError):
            store.read("test")
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as connection:
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 5
            assert connection.execute("SELECT COUNT(*) FROM metadata_documents").fetchone()[0] == 2

    def test_mistyped_rows_are_rejected_at_write_time(self, tmp_path: Path) -> None:
        # v6 CHECKs reject affinity-only mismatches on insert: a hand-edited
        # database fails with IntegrityError at the write, not later as a
        # stringified BLOB body, a ValueError from int(revision), or a
        # TypeError in documents() for a BLOB path.
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 3}, "test")
        database = tmp_path / DATABASE_FILENAME
        database.chmod(0o644)
        try:
            with sqlite3.connect(database) as connection:
                for sql, params in (
                    (
                        "INSERT INTO metadata_documents(path, revision, content) "
                        "VALUES ('blob.toml', 1, ?)",
                        (b"\x00\xff",),
                    ),
                    (
                        "INSERT INTO metadata_documents(path, revision, content) "
                        "VALUES (?, 1, 'x')",
                        (b"blobpath.toml",),
                    ),
                    (
                        "INSERT INTO metadata_documents(path, revision, content) "
                        "VALUES ('rev.toml', 'abc', 'x')",
                        (),
                    ),
                    (
                        "INSERT INTO metadata_documents(path, revision, content) "
                        "VALUES ('revf.toml', 1.5, 'x')",
                        (),
                    ),
                    (
                        "INSERT INTO metadata_documents(path, revision, content) "
                        "VALUES (?, 1, 'x')",
                        ("a\x00b.toml",),
                    ),
                ):
                    with pytest.raises(sqlite3.IntegrityError):
                        connection.execute(sql, params)
        finally:
            database.chmod(0o444)
        assert store.read("test") == {"format": 3}

    def test_path_tail_lengths_cover_every_managed_name(self) -> None:
        from rebrew.metadata.files import METADATA_FILENAMES
        from rebrew.metadata.pgsql import _TAIL_LENGTHS as _PG_TAIL_LENGTHS
        from rebrew.metadata.sqlite import _TAIL_LENGTHS

        expected = {len(name) + 1 for name in METADATA_FILENAMES}
        assert set(_TAIL_LENGTHS) == expected
        assert set(_PG_TAIL_LENGTHS) == expected

    def test_named_digests_exclude_case_decoy(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import LIBRARY_METADATA_FILE

        _project(tmp_path, "sqlite")
        store = metadata_store(tmp_path / LIBRARY_METADATA_FILE)
        store.write({"cflags": "/O1"}, "test")
        nested = metadata_store(
            tmp_path / "src/a/rebrew-libraries.toml",
            backend="sqlite",
            root=tmp_path,
        )
        nested.write({"cflags": "/O2"}, "test")
        documents = store.provisioned_documents_named(LIBRARY_METADATA_FILE)
        assert documents is not None
        assert [path for path, _digest in documents] == [
            "rebrew-libraries.toml",
            "src/a/rebrew-libraries.toml",
        ]

    def test_named_digests_fallback_excludes_case_and_wildcard_decoys(self, tmp_path: Path) -> None:
        # A non-managed name takes the unindexed ``_read_named_digests``
        # fallback, where ``LIKE`` (ASCII case-insensitive, ``_`` wildcard)
        # leaks decoys; the exact suffix predicate returns only the true one.
        _project(tmp_path, "sqlite")
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 3}, "test")
        path = tmp_path / DATABASE_FILENAME
        path.chmod(0o644)
        with sqlite3.connect(path) as connection:
            connection.executemany(
                "INSERT INTO metadata_documents(path, revision, content) VALUES (?, 1, ?)",
                [
                    ("src/x/weird_name.toml", "a"),
                    ("src/x/weirdXname.toml", "decoy"),
                    ("src/x/WEIRD_NAME.TOML", "decoy"),
                    ("src/x/xweird_name.toml", "decoy"),
                    ("weird_name.toml", "root"),
                ],
            )
        documents = store.provisioned_documents_named("weird_name.toml")
        assert documents is not None
        assert [doc_path for doc_path, _digest in documents] == [
            "src/x/weird_name.toml",
            "weird_name.toml",
        ]

    def test_named_digests_fallback_scan_is_covering(self, tmp_path: Path) -> None:
        # The non-managed-name fallback has no tail index (it cannot: the
        # name is not one of the four managed ones), so its scan must ride
        # the covering ``(path, content_sha256)`` index and never visit the
        # table -- reading ``content`` overflow pages is what the scan is
        # still allowed to avoid even though it cannot seek.
        _project(tmp_path, "sqlite")
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 3}, "test")
        path = tmp_path / DATABASE_FILENAME
        path.chmod(0o644)
        with sqlite3.connect(path) as connection:
            plan = " ".join(
                str(row[3])
                for row in connection.execute(
                    "EXPLAIN QUERY PLAN "
                    "SELECT path, content_sha256 FROM metadata_documents WHERE path = ? "
                    "UNION ALL "
                    "SELECT path, content_sha256 FROM metadata_documents "
                    "WHERE substr(path, -(length(?)+1)) = ? ORDER BY path",
                    ("weird_name.toml", "weird_name.toml", "/weird_name.toml"),
                )
            )
        assert "COVERING INDEX metadata_documents_path_sha" in plan

    def test_documents_filters_in_sql_and_validates_returned_paths(self, tmp_path: Path) -> None:
        # ``documents`` filters by parent in SQL; paths outside the parent
        # are not returned (and not validated), paths inside it are.
        _project(tmp_path, "sqlite")
        root_store = metadata_store(
            tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path
        )
        root_store.write({"format": 3}, "test")
        nested = metadata_store(
            tmp_path / "src/sub/rebrew-data.toml", backend="sqlite", root=tmp_path
        )
        nested.write({"format": 2}, "test")
        src_store = metadata_store(
            tmp_path / "src/rebrew-functions.toml", backend="sqlite", root=tmp_path
        )
        src_store.write({"format": 3}, "test")
        assert src_store.documents() == (src_store.path,)
        assert src_store.documents(recursive=True) == (src_store.path, nested.path)
        assert root_store.documents() == (root_store.path,)
        path = tmp_path / DATABASE_FILENAME
        path.chmod(0o644)
        # The canonical-key CHECK refuses the row at insert time; the
        # read-side rejection for rows already present (a v3 database) is
        # covered by ``test_v3_schema_with_noncanonical_key_is_rejected``.
        with sqlite3.connect(path) as connection, pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                "INSERT INTO metadata_documents(path, revision, content) "
                "VALUES ('../evil.toml', 1, 'x')"
            )
        assert src_store.documents() == (src_store.path,)
        assert root_store.documents(recursive=True) != ()

    def test_noncanonical_document_key_is_rejected(self, tmp_path: Path) -> None:
        # A hand-inserted row whose key is not a canonical relative path
        # (``''`` resolves to the project root and passed the resolve check)
        # is refused by the canonical-key CHECK at insert time.
        _project(tmp_path, "sqlite")
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 3}, "test")
        path = tmp_path / DATABASE_FILENAME
        path.chmod(0o644)
        with sqlite3.connect(path) as connection, pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                "INSERT INTO metadata_documents(path, revision, content) VALUES ('', 1, 'x')"
            )

    @pytest.mark.parametrize("key", ["src/.", "src/..", "src/a/.", "src/a/.."])
    def test_trailing_dot_segment_key_is_rejected(self, tmp_path: Path, key: str) -> None:
        # ``a/.``/``a/..`` slipped the v4 CHECK (conjuncts anchored on
        # ``%/``) yet ``documents()`` rejects those segments, so one
        # hand-inserted row poisoned its parent listing.  The v5 CHECK
        # refuses them at insert time; canonical keys still land.
        _project(tmp_path, "sqlite")
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 3}, "test")
        path = tmp_path / DATABASE_FILENAME
        path.chmod(0o644)
        with sqlite3.connect(path) as connection, pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                "INSERT INTO metadata_documents(path, revision, content) VALUES (?, 1, 'x')",
                (key,),
            )
        with sqlite3.connect(path) as connection:
            connection.execute(
                "INSERT INTO metadata_documents(path, revision, content) VALUES (?, 1, 'x')",
                ("src/ok.toml",),
            )

    def test_documents_match_the_directory_exactly(self, tmp_path: Path) -> None:
        """``src/`` does not list ``SRC/`` (SQLite ``LIKE`` folds ASCII case), and ``_`` or
        ``%`` in a directory name matches only itself (D-engines12-001)."""
        _project(tmp_path, "sqlite")

        def store(relative: str) -> Any:
            return metadata_store(tmp_path / relative, backend="sqlite", root=tmp_path)

        for relative in (
            "src/rebrew-functions.toml",
            "SRC/rebrew-functions.toml",
            "SRC/x/rebrew-functions.toml",
            "s_c/rebrew-functions.toml",
            "sxc/rebrew-functions.toml",
            "a%/rebrew-functions.toml",
            "ab/rebrew-functions.toml",
        ):
            store(relative).write({"format": 3}, "test")
        src = store("src/rebrew-functions.toml")
        assert src.documents() == src.documents(recursive=True) == (src.path,)
        upper = store("SRC/rebrew-functions.toml")
        assert upper.documents() == (upper.path,)
        assert upper.documents(recursive=True) == (
            upper.path,
            tmp_path / "SRC/x/rebrew-functions.toml",
        )
        for relative in ("s_c/rebrew-functions.toml", "a%/rebrew-functions.toml"):
            wild = store(relative)
            assert wild.documents() == wild.documents(recursive=True) == (wild.path,)

    def test_sqlite_prefixed_decoy_object_fails_schema_check(self, tmp_path: Path) -> None:
        # ``NOT LIKE 'sqlite_%'`` treats ``_`` as a wildcard, so a decoy
        # named ``sqliteXevil`` slipped past the exact-schema check.
        from rebrew.metadata.sqlite import _check_database_schema

        _project(tmp_path, "sqlite")
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 3}, "test")
        path = tmp_path / DATABASE_FILENAME
        path.chmod(0o644)
        with sqlite3.connect(path) as connection:
            connection.execute("CREATE TABLE sqliteXevil(value TEXT)")
        with (
            closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as connection,
            pytest.raises(MetadataStorageError, match="unsupported metadata schema"),
        ):
            _check_database_schema(connection, path)

    def test_provisioned_probe_plan_has_no_multi_index_or(self, tmp_path: Path) -> None:
        # ``UNION ALL`` arms, not ``OR`` (PostgreSQL parity): each arm is a
        # plain autoindex range search, either when only internal rows
        # exist (the path this probe exists to keep cheap) or in general.
        _project(tmp_path, "sqlite")
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 3}, "test")
        db = tmp_path / DATABASE_FILENAME
        db.chmod(0o644)
        probe = (
            "SELECT 1 FROM metadata_documents WHERE path < '.rebrew/' "
            "UNION ALL "
            "SELECT 1 FROM metadata_documents WHERE path >= '.rebrew0' LIMIT 1"
        )
        with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as connection:
            plan = " ".join(row[-1] for row in connection.execute("EXPLAIN QUERY PLAN " + probe))
        assert "MULTI-INDEX OR" not in plan, plan
        assert "SEARCH metadata_documents USING" in plan and "path<" in plan, plan
        assert "path>?" in plan, plan

    def test_provisioned_ignores_only_literal_rebrew_prefix(self, tmp_path: Path) -> None:
        # ``LIKE`` is ASCII case-insensitive: ``.REBREW/`` is not internal
        # state and must count as a provisioned document.
        _project(tmp_path, "sqlite")
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 3}, "test")
        path = tmp_path / DATABASE_FILENAME
        path.chmod(0o644)
        with sqlite3.connect(path) as connection:
            connection.execute("DELETE FROM metadata_documents")
            connection.execute(
                "INSERT INTO metadata_documents(path, revision, content) VALUES (?, 1, 'x')",
                (".REBREW/evil.toml",),
            )
        assert store.provisioned()

    def test_existing_non_rebrew_database_is_not_adopted(self, tmp_path: Path) -> None:
        path = tmp_path / DATABASE_FILENAME
        with sqlite3.connect(path) as connection:
            connection.execute("CREATE TABLE important(value TEXT)")
            connection.execute("INSERT INTO important VALUES ('keep')")
        store = metadata_store(tmp_path / "rebrew-data.toml", backend="sqlite", root=tmp_path)
        with pytest.raises(MetadataStorageError, match="not a Rebrew"):
            store.read("test")
        with pytest.raises(MetadataStorageError, match="not a Rebrew"):
            store.write({"format": 2}, "test")
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as connection:
            assert connection.execute("SELECT value FROM important").fetchone() == ("keep",)


class TestSqliteDomainParity:
    def test_pooled_reader_statement_budget_resets_per_statement(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Regression: the budget deadline was fixed when a pooled
        # ``reading()`` connection opened, so every statement after it
        # elapsed was interrupted. It must re-arm per statement
        # (PostgreSQL ``statement_timeout`` parity). ``documents(recursive=
        # True)`` runs a range scan needing many progress ticks, unlike a
        # fingerprint-cached point read that never ticks.
        #
        # The clock is faked, not slept: ``time.sleep(0.25)`` against a
        # 0.2s budget left the scan itself to finish inside 0.2s, so a
        # loaded runner could interrupt a healthy scan (false failure);
        # and a fake that never advances would let a per-connection
        # deadline pass unseen. The fake clock jumps past the budget
        # while idle, then creeps by a tick per read during the scan —
        # fast enough that a deadline fixed at pool open is long spent,
        # slow enough that the per-statement re-arm keeps it ahead.
        import sqlite3

        from rebrew.metadata import sqlite as sqlite_module
        from rebrew.metadata.sqlite import DATABASE_FILENAME

        _project(tmp_path, "sqlite")
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write_text("format = 3\n")
        database = tmp_path / DATABASE_FILENAME
        database.chmod(0o644)
        with sqlite3.connect(database) as connection:
            connection.executemany(
                "INSERT INTO metadata_documents(path, revision, content) VALUES (?, 1, ?)",
                [(f"src/m{i:05d}/rebrew-data.toml", "format = 2\n") for i in range(5000)],
            )
        database.chmod(0o444)
        monkeypatch.setattr(sqlite_module, "_STATEMENT_BUDGET_S", 0.2)
        clock = {"now": 1_000.0, "step": 0.0}

        def _tick() -> float:
            clock["now"] += clock["step"]
            return clock["now"]

        fake_time = SimpleNamespace(
            monotonic=_tick,
            monotonic_ns=lambda: int(_tick() * 1_000_000_000),
            time_ns=lambda: int(_tick() * 1_000_000_000),
            sleep=sqlite_module.time.sleep,
        )
        monkeypatch.setattr(sqlite_module, "time", fake_time)
        with reading():
            assert store.read("test") == {"format": 3}
            # Idle past the budget: a fixed-at-open deadline is now spent.
            clock["now"] += 5.0
            clock["step"] = 0.001
            # The trace callback re-arms at this statement's start, so the
            # scan's own ticks creep inside the fresh 0.2s window.
            assert len(store.documents(recursive=True)) == 5001

    def test_all_five_owners_read_and_write_selected_backend(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.c_syntax.type_metadata import bind_type, load_types
        from rebrew.library.cli import app
        from rebrew.metadata.functions import find_library_override

        cfg = _project(tmp_path, "sqlite")
        file = tmp_path / "src/a.c"
        file.write_text("int f(void) { return 0; }\n")
        record_function_identity(
            tmp_path, module="GAME", va=0x1000, file="src/a.c", name="f", kind="FUNCTION", size=4
        )
        update_source_status(tmp_path, "EXACT", "GAME", 0x1000, force=True)
        set_data_field(tmp_path, 0x4000, "size", 4, "GAME")
        document_assembly(tmp_path, file, "f", "GAME", "reviewed original")
        set_source_file(tmp_path, "src/helper.c", "GAME", "support")
        header = tmp_path / "src/types.h"
        header.write_text("typedef struct ITEM { int x; } ITEM;\n")
        monkeypatch.setattr("rebrew.c_syntax.type_metadata.compile_type", lambda *args: None)
        monkeypatch.setattr(
            "rebrew.c_syntax.type_metadata._inputs",
            lambda *args: dict.fromkeys(
                ("source_hash", "headers_hash", "context_hash", "binary_hash"), "a" * 64
            ),
        )
        bind_type(cfg, "item", header, "ITEM", 4, 4, "allocation", "native", {})
        result = CliRunner().invoke(app, ["set", str(file.parent), "--cflags=/Od"])
        assert result.exit_code == 0, result.output
        assert get_entry(tmp_path, 0x1000, "GAME")["status"] == "EXACT"
        assert get_data_entry(tmp_path, 0x4000, "GAME")["size"] == 4
        assert load_source_provenance(tmp_path)[0].evidence == "reviewed original"
        assert load_source_files(tmp_path)[0].purpose == "support"
        assert load_types(tmp_path)[0]["id"] == "item"
        override = find_library_override(file.parent, tmp_path)
        assert override is not None and override.cflags == "/Od"
        assert not list(tmp_path.glob("rebrew-functions.toml"))
        assert not list(tmp_path.rglob("rebrew-libraries.toml"))
        assert (tmp_path / DATABASE_FILENAME).is_file()
        assert cfg.metadata_backend == "sqlite"
        assert len(project_metadata_stores(tmp_path, recursive=True)) == 4
        assert tmp_path / DATABASE_FILENAME in metadata_inputs(tmp_path)

    def test_status_gate_and_validation_are_shared(self, tmp_path: Path) -> None:
        _project(tmp_path, "sqlite")
        update_source_status(tmp_path, "SKIP", "GAME", 0x1000, force=True)
        update_source_status(tmp_path, "EXACT", "GAME", 0x1000)
        assert get_entry(tmp_path, 0x1000, "GAME")["status"] == "SKIP"
        with pytest.raises(ValueError):
            update_field(tmp_path, 0x1000, "STATUS", "EXACT", "GAME")
        assert get_entry(tmp_path, 0x1000, "GAME")["status"] == "SKIP"

    def test_multi_store_transaction_rolls_back_and_missing_database_stays_missing(
        self, tmp_path: Path
    ) -> None:
        _project(tmp_path, "sqlite")
        with (
            pytest.raises(RuntimeError, match="abort"),
            metadata_write_lock(tmp_path, "rebrew-functions.toml"),
        ):
            update_field(tmp_path, 0x1000, "SIZE", 4, "GAME")
            set_data_field(tmp_path, 0x4000, "size", 8, "GAME")
            raise RuntimeError("abort")
        assert not (tmp_path / DATABASE_FILENAME).exists()
        assert load_metadata(tmp_path) == {} and load_data_metadata(tmp_path) == {}
        update_field(tmp_path, 0x1000, "SIZE", 4, "GAME")
        before = metadata_store(tmp_path / "rebrew-functions.toml").snapshot()
        with pytest.raises(RuntimeError), metadata_write_lock(tmp_path, "rebrew-functions.toml"):
            update_field(tmp_path, 0x1000, "SIZE", 16, "GAME")
            raise RuntimeError("abort")
        assert metadata_store(tmp_path / "rebrew-functions.toml").snapshot() == before

    def test_thread_and_process_writers_do_not_drop_updates(self, tmp_path: Path) -> None:
        _project(tmp_path, "sqlite")
        with ThreadPoolExecutor(max_workers=2) as executor:
            list(executor.map(lambda _: _increment(str(tmp_path), 5), range(2)))
        assert get_entry(tmp_path, 0x1000, "GAME")["size"] == 10
        context = multiprocessing.get_context("spawn")
        started = context.Event()
        process = context.Process(target=_increment, args=(str(tmp_path), 20, started))
        process.start()
        assert started.wait(30)
        _increment(str(tmp_path), 20)
        process.join(30)
        assert process.exitcode == 0
        assert get_entry(tmp_path, 0x1000, "GAME")["size"] == 50

    def test_cache_and_review_digest_notice_database_writes(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import patch_data_fields_batch

        _project(tmp_path, "sqlite")
        set_data_field(tmp_path, 0x4000, "size", 4, "GAME")
        updates = [{"module": "GAME", "va": 0x4000, "fields": {"name": "g"}}]
        preview = patch_data_fields_batch(tmp_path, updates, dry_run=True)
        assert load_data_metadata(tmp_path)[("GAME", 0x4000)]["size"] == 4
        set_data_field(tmp_path, 0x4000, "size", 8, "GAME")
        assert load_data_metadata(tmp_path)[("GAME", 0x4000)]["size"] == 8
        with pytest.raises(ValueError, match="changed since preview"):
            patch_data_fields_batch(tmp_path, updates, expected_digest=preview["input_digest"])


class TestMetadataDirProbe:
    def test_an_unchanged_database_is_not_opened_and_every_commit_is_seen(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``ProjectConfig.metadata_dir`` opened the database on every access."""
        _project(tmp_path, "sqlite")
        update_field(tmp_path, 0x1000, "SIZE", 4, "GAME")
        cfg = load_config(tmp_path)
        assert cfg.metadata_dir == tmp_path

        opened: list[str] = []
        connect = sqlite3.connect

        def counted(*args: Any, **kwargs: Any) -> sqlite3.Connection:
            opened.append(str(args[0]))
            connection: sqlite3.Connection = connect(*args, **kwargs)
            return connection

        with monkeypatch.context() as patch:
            patch.setattr(sqlite3, "connect", counted)
            for _ in range(3):
                assert cfg.metadata_dir == tmp_path
        assert opened == []

        path = tmp_path / DATABASE_FILENAME
        path.chmod(0o644)
        for old, new, expected in (
            ("rebrew-functions.toml", "src/rebrew-functions.toml", cfg.reversed_dir),
            ("src/rebrew-functions.toml", "rebrew-functions.toml", tmp_path),
        ):
            with closing(sqlite3.connect(path)) as connection, connection:
                connection.execute(
                    "UPDATE metadata_documents SET path = ? WHERE path = ?", (new, old)
                )
            assert cfg.metadata_dir == expected


class TestReadingSession:
    @staticmethod
    def _connects(monkeypatch: pytest.MonkeyPatch) -> list[str]:
        opened: list[str] = []
        connect = sqlite3.connect

        def counted(*args: Any, **kwargs: Any) -> sqlite3.Connection:
            opened.append(str(args[0]))
            connection: sqlite3.Connection = connect(*args, **kwargs)
            return connection

        monkeypatch.setattr(sqlite3, "connect", counted)
        return opened

    def test_one_reader_serves_every_read_and_sees_the_blocks_own_writes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _project(tmp_path, "sqlite")
        update_field(tmp_path, 0x1000, "SIZE", 4, "GAME")
        opened = self._connects(monkeypatch)
        with reading():
            for _ in range(5):
                assert get_entry(tmp_path, 0x1000, "GAME")["size"] == 4
            readers = [uri for uri in opened if uri.endswith("?mode=ro")]
            assert len(readers) == 1
            update_field(tmp_path, 0x1000, "SIZE", 8, "GAME")
            assert get_entry(tmp_path, 0x1000, "GAME")["size"] == 8
            assert [uri for uri in opened if uri.endswith("?mode=ro")] == readers
        assert get_entry(tmp_path, 0x1000, "GAME")["size"] == 8

    def test_the_reader_holds_no_lock_between_reads(self, tmp_path: Path) -> None:
        _project(tmp_path, "sqlite")
        update_field(tmp_path, 0x1000, "SIZE", 4, "GAME")
        store = metadata_store(tmp_path / "rebrew-functions.toml")
        with reading():
            assert store.exists() and store.provisioned() and store.read("test")
            assert store.fingerprint() and store.documents()
            # An exclusive lock with no wait is refused while any reader holds a shared one.
            with closing(sqlite3.connect(tmp_path / DATABASE_FILENAME, timeout=0)) as other:
                other.execute("BEGIN EXCLUSIVE")
                other.rollback()

    def test_a_commit_between_probe_and_content_read_does_not_poison_the_parse_cache(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.sqlite import SqliteStore

        _project(tmp_path, "sqlite")
        path = tmp_path / "rebrew-functions.toml"

        def recreate(name: str) -> None:
            from thread_util import join_all

            def run() -> None:
                writer = SqliteStore(path, tmp_path)
                writer.remove()
                writer.write({"format": 3, "who": name}, "test")

            worker = threading.Thread(target=run)
            worker.start()
            join_all([worker])

        store = SqliteStore(path, tmp_path)
        store.write({"format": 3, "who": "A"}, "test")
        open_reader = SqliteStore._open_reader
        raced: list[str] = []

        def traced(self: SqliteStore) -> sqlite3.Connection:
            connection = open_reader(self)
            assert connection is not None

            def trace(sql: str) -> None:
                # Another writer deletes and recreates the row after the
                # revision/digest probe and before the content read.
                if not raced and sql.startswith("SELECT content, revision FROM"):
                    raced.append(sql)
                    recreate("B")

            connection.set_trace_callback(trace)
            return connection

        monkeypatch.setattr(SqliteStore, "_open_reader", traced)
        with reading():
            assert store.read("test")["who"] == "B"
            assert raced
            # Back at revision 1 holding A: the key the probe saw.
            recreate("A")
            assert store.read("test")["who"] == "A"

    def test_named_document_token_reuses_the_scan_until_a_commit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.functions import LIBRARY_METADATA_FILE
        from rebrew.metadata.sqlite import SqliteStore
        from rebrew.metadata.storage import named_documents_token

        _project(tmp_path, "sqlite")
        store = metadata_store(tmp_path / LIBRARY_METADATA_FILE)
        assert isinstance(store, SqliteStore)
        assert named_documents_token(tmp_path, LIBRARY_METADATA_FILE) is None
        store.write({"cflags": "/O1"}, "test")
        scans: list[str] = []
        open_reader = SqliteStore._open_reader

        def traced(self: SqliteStore) -> sqlite3.Connection:
            connection = open_reader(self)
            assert connection is not None

            def trace(sql: str) -> None:
                if sql.startswith("SELECT path, content_sha256 FROM metadata_documents"):
                    scans.append(sql)

            connection.set_trace_callback(trace)
            return connection

        monkeypatch.setattr(SqliteStore, "_open_reader", traced)
        with reading():
            before = named_documents_token(tmp_path, LIBRARY_METADATA_FILE)
            assert before is not None
            stat = Path.stat
            checks = 0

            def counted(path: Path, **kwargs: Any) -> Any:
                nonlocal checks
                if path == store.location:
                    checks += 1
                return stat(path, **kwargs)

            with monkeypatch.context() as cached:
                cached.setattr(Path, "stat", counted)
                assert named_documents_token(tmp_path, LIBRARY_METADATA_FILE) == before
                assert checks == 1
            assert len(scans) == 1

            with pytest.raises(RuntimeError, match="rollback"), store.transaction():
                store.write({"cflags": "/O2"}, "test")
                uncommitted = named_documents_token(tmp_path, LIBRARY_METADATA_FILE)
                assert uncommitted != before
                store.write({"cflags": "/Od"}, "test")
                assert named_documents_token(tmp_path, LIBRARY_METADATA_FILE) != uncommitted
                raise RuntimeError("rollback")
            assert named_documents_token(tmp_path, LIBRARY_METADATA_FILE) == before

            # A rollback failure must not mask the caller's error: closing the
            # transaction connection makes rollback raise, and the storage
            # error chains that cause instead of replacing it.
            from rebrew.metadata.sqlite import _connections

            with (
                pytest.raises(MetadataStorageError, match="rollback failed") as raised,
                store.transaction(),
            ):
                _connections()[store.location].close()
                raise RuntimeError("original failure")
            assert isinstance(raised.value.__cause__, sqlite3.Error)

            store.write({"cflags": "/O2"}, "test")
            assert named_documents_token(tmp_path, LIBRARY_METADATA_FILE) == uncommitted
            store.remove()
            assert named_documents_token(tmp_path, LIBRARY_METADATA_FILE) is None

    def test_named_document_token_sees_wal_commits_without_a_database_stat_change(
        self, tmp_path: Path
    ) -> None:
        from rebrew.metadata.functions import LIBRARY_METADATA_FILE
        from rebrew.metadata.storage import named_documents_token

        _project(tmp_path, "sqlite")
        store = metadata_store(tmp_path / LIBRARY_METADATA_FILE)
        store.write({"cflags": "/O1"}, "test")
        store.location.chmod(0o644)
        with closing(sqlite3.connect(store.location)) as writer, reading():
            assert writer.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
            before = named_documents_token(tmp_path, LIBRARY_METADATA_FILE)
            assert before is not None
            stat = store.location.stat()
            writer.execute(
                "UPDATE metadata_documents SET content = ? WHERE path = ?",
                ('cflags = "/O2"\n', LIBRARY_METADATA_FILE),
            )
            writer.commit()
            after = store.location.stat()
            assert (after.st_mtime_ns, after.st_ctime_ns, after.st_size) == (
                stat.st_mtime_ns,
                stat.st_ctime_ns,
                stat.st_size,
            )
            assert named_documents_token(tmp_path, LIBRARY_METADATA_FILE) != before

    def test_the_reader_closes_at_the_end_and_on_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _project(tmp_path, "sqlite")
        update_field(tmp_path, 0x1000, "SIZE", 4, "GAME")
        kept: list[sqlite3.Connection] = []
        connect = sqlite3.connect

        def keep(*args: Any, **kwargs: Any) -> sqlite3.Connection:
            connection: sqlite3.Connection = connect(*args, **kwargs)
            kept.append(connection)
            return connection

        monkeypatch.setattr(sqlite3, "connect", keep)
        with pytest.raises(RuntimeError, match="abort"), reading():
            get_entry(tmp_path, 0x1000, "GAME")
            raise RuntimeError("abort")
        # The read must open the store exactly once; a short-circuiting
        # get_entry would leave `kept` empty (vacuous loop below), and a
        # second open would strand a connection the reader never closes.
        assert len(kept) == 1
        for connection in kept:
            with pytest.raises(sqlite3.ProgrammingError, match="closed"):
                connection.execute("SELECT 1")

    def test_a_replaced_database_is_opened_and_checked_again(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _project(tmp_path, "sqlite")
        update_field(tmp_path, 0x1000, "SIZE", 4, "GAME")
        database = tmp_path / DATABASE_FILENAME
        replacement = tmp_path / "replacement.sqlite3"
        with reading():
            assert get_entry(tmp_path, 0x1000, "GAME")["size"] == 4
            replacement.write_bytes(database.read_bytes())
            with closing(sqlite3.connect(replacement)) as connection, connection:
                connection.execute("PRAGMA user_version = 999")
            replacement.replace(database)
            with pytest.raises(MetadataStorageError, match="unsupported metadata schema"):
                get_entry(tmp_path, 0x1000, "GAME")
            database.unlink()
            assert get_entry(tmp_path, 0x1000, "GAME") == {}


class TestMetadataTransfer:
    def test_source_cache_keeps_the_backend_used_for_its_fingerprint(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.files import TomlStore

        _project(tmp_path)
        set_source_file(tmp_path, "src/helper.c", "GAME", "toml purpose")
        path = tmp_path / "rebrew-functions.toml"
        doc = metadata_store(path).read("test")
        doc["source"]["files"]["src/helper.c"]["GAME"]["purpose"] = "sqlite purpose"
        metadata_store(path, backend="sqlite").write(doc, "test")
        config = tmp_path / "rebrew-project.toml"
        original = config.read_text()
        fingerprint = TomlStore.fingerprint

        def switch_after_fingerprint(self: TomlStore) -> Any:
            result = fingerprint(self)
            if self.path == path:
                config.write_text(original.replace('backend = "toml"', 'backend = "sqlite"'))
            return result

        with monkeypatch.context() as patch:
            patch.setattr(TomlStore, "fingerprint", switch_after_fingerprint)
            assert load_source_files(tmp_path)[0].purpose == "toml purpose"
        config.write_text(original)
        assert load_source_files(tmp_path)[0].purpose == "toml purpose"

    def test_waiting_writer_reselects_backend_after_migration(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.metadata.storage as storage

        cfg = _project(tmp_path)
        update_field(tmp_path, 0x1000, "NOTE", "before", "GAME")
        path = tmp_path / "rebrew-functions.toml"
        original = path.read_bytes()
        resolved = threading.Event()
        real_store = storage.metadata_store

        def observe(*args: Any, **kwargs: Any) -> Any:
            store = real_store(*args, **kwargs)
            if threading.current_thread().name.startswith("writer"):
                resolved.set()
            return store

        monkeypatch.setattr(storage, "metadata_store", observe)
        with ThreadPoolExecutor(max_workers=1, thread_name_prefix="writer") as executor:
            with project_toml_lock(tmp_path):
                pending = executor.submit(update_field, tmp_path, 0x1000, "NOTE", "after", "GAME")
                assert resolved.wait(5)
                migrate_metadata(cfg, "sqlite")
            pending.result(timeout=10)
        assert get_entry(tmp_path, 0x1000, "GAME")["note"] == "after"
        assert path.read_bytes() == original

    def test_round_trip_preserves_dropins_and_source_bytes(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        record_function_identity(
            tmp_path, module="GAME", va=0x1000, file="src/a.c", name="f", kind="FUNCTION", size=4
        )
        update_source_status(tmp_path, "EXACT", "GAME", 0x1000, force=True)
        main = tmp_path / "rebrew-functions.toml"
        directory = main.with_suffix(".d")
        directory.mkdir()
        shard = directory / "game.toml"
        main.rename(shard)
        before = shard.read_bytes()
        purpose = "support"
        set_source_file(tmp_path, "src/helper.c", "GAME", purpose)
        preview = migrate_metadata(cfg, "sqlite", dry_run=True)
        assert not (tmp_path / DATABASE_FILENAME).exists()
        result = migrate_metadata(cfg, "sqlite", expected_digest=preview["input_digest"])
        assert result["changed"]
        assert shard.read_bytes() == before
        assert get_entry(tmp_path, 0x1000, "GAME")["status"] == "EXACT"
        update_field(tmp_path, 0x1000, "NOTE", "sqlite edit", "GAME")
        assert shard.read_bytes() == before
        assert load_source_files(tmp_path)[0].purpose == purpose
        migrate_metadata(load_config(tmp_path), "toml")
        assert load_config(tmp_path).metadata_backend == "toml"
        assert get_entry(tmp_path, 0x1000, "GAME")["note"] == "sqlite edit"
        assert main.exists()  # The new source-purpose record owns the main document.
        assert (tmp_path / DATABASE_FILENAME).exists()

    def test_stale_preview_and_invalid_source_never_select_destination(
        self, tmp_path: Path
    ) -> None:
        cfg = _project(tmp_path)
        update_field(tmp_path, 0x1000, "SIZE", 4, "GAME")
        preview = migrate_metadata(cfg, "sqlite", dry_run=True)
        update_field(tmp_path, 0x1000, "SIZE", 8, "GAME")
        with pytest.raises(ValueError, match="changed since preview"):
            migrate_metadata(cfg, "sqlite", expected_digest=preview["input_digest"])
        assert load_config(tmp_path).metadata_backend == "toml"
        assert not (tmp_path / DATABASE_FILENAME).exists()
        source = tmp_path / "rebrew-source.toml"
        source.write_text("format = 1\n")
        with pytest.raises(ValueError, match="retired"):
            migrate_metadata(cfg, "sqlite")
        assert not (tmp_path / DATABASE_FILENAME).exists()

    def test_cli_preview_and_apply(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.metadata_cli import app

        _project(tmp_path)
        monkeypatch.chdir(tmp_path)
        runner = CliRunner()
        result = runner.invoke(app, ["migrate", "sqlite", "--dry-run", "--json"])
        assert result.exit_code == 0, result.output
        assert not (tmp_path / DATABASE_FILENAME).exists()
        assert runner.invoke(app, ["migrate", "sqlite", "--json"]).exit_code == 0
        assert load_config(tmp_path).metadata_backend == "sqlite"


class TestStorageBoundary:
    def test_domain_consumers_do_not_import_the_file_backend(self) -> None:
        from stmt_walk import iter_statements

        root = Path(__file__).resolve().parents[1] / "src/rebrew"
        backends = {
            "metadata/files.py",
            "metadata/storage.py",
            "metadata/replication.py",
        }
        violations = []
        scanned = 0
        for path in package_py_files(root):
            scanned += 1
            if path.relative_to(root).as_posix() in backends:
                continue
            source = package_py_text(path)
            if "rebrew.metadata.files" not in source:
                continue  # cannot import it; parsing every file dominated the cost
            # Statements only: every import is one, and ``ast.walk`` also
            # visits each expression the gate never reads.
            for node in iter_statements(ast.parse(source)):
                if isinstance(node, ast.ImportFrom) and node.module == "rebrew.metadata.files":
                    violations.append(str(path.relative_to(root)))
        assert scanned > 100, f"scanned only {scanned} modules — the walk is broken"
        assert violations == []


class TestBackendIntegration:
    @pytest.mark.parametrize("dry_run", [False, True])
    def test_data_move_refuses_a_case_variant_of_the_live_anchor(
        self, tmp_path: Path, dry_run: bool
    ) -> None:
        from rebrew.metadata.data import move_data_entry, set_data_fields_batch

        _project(tmp_path, "sqlite")
        source = tmp_path / "src" / "a.c"
        source.write_text("/* ADDRESS: game 0x4000 */\nint g_count = 1;\n")
        set_data_fields_batch(
            tmp_path,
            [{"module": "GAME", "va": 0x4000, "fields": {"file": "src/a.c", "name": "g_count"}}],
        )
        database = tmp_path / DATABASE_FILENAME
        old = database.read_bytes()
        with pytest.raises(ValueError, match="still binds"):
            move_data_entry(tmp_path, "GAME", 0x4000, 0x5000, dry_run=dry_run)
        assert database.read_bytes() == old

    def test_data_move_replay_converges_without_rewriting(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import move_data_entry, set_data_fields_batch

        _project(tmp_path, "sqlite")
        set_data_fields_batch(
            tmp_path,
            [
                {
                    "module": "GAME",
                    "va": 0x4000,
                    "fields": {"name": "g_count", "size": 4, "section": ".data"},
                }
            ],
        )
        first = move_data_entry(tmp_path, "GAME", 0x4000, 0x5000)
        assert first["to"] == "0x5000"
        database = tmp_path / DATABASE_FILENAME
        before = database.read_bytes()
        # The failed reply's retry: the row records moved_from=0x4000, so the
        # replay converges on the landed move instead of failing on the
        # vanished source — and writes nothing.
        replay = move_data_entry(tmp_path, "GAME", 0x4000, 0x5000)
        assert replay["to"] == "0x5000"
        assert replay["name"] == "g_count"
        assert database.read_bytes() == before
        assert get_data_entry(tmp_path, 0x5000, "GAME")["name"] == "g_count"
        assert get_data_entry(tmp_path, 0x5000, "GAME")["moved_from"] == "0x4000"
        # A different old VA is a mistype, not a replay: still refused.
        with pytest.raises(ValueError, match="no data row"):
            move_data_entry(tmp_path, "GAME", 0x4000, 0x6000)
        with pytest.raises(ValueError, match="no data row"):
            move_data_entry(tmp_path, "GAME", 0x3000, 0x5000)

    def test_data_move_replay_refuses_an_unstamped_occupant(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import move_data_entry, set_data_fields_batch

        _project(tmp_path, "sqlite")
        set_data_fields_batch(
            tmp_path,
            [
                {
                    "module": "GAME",
                    "va": 0x4000,
                    "fields": {"name": "g_count", "size": 4, "section": ".data"},
                },
                {
                    "module": "GAME",
                    "va": 0x5000,
                    "fields": {"name": "g_other", "size": 4, "section": ".data"},
                },
            ],
        )
        # No row records a move from 0x4000: the mistype guard still refuses,
        # and neither row moves.
        with pytest.raises(ValueError, match="already holds"):
            move_data_entry(tmp_path, "GAME", 0x4000, 0x5000)
        with pytest.raises(ValueError, match="no data row"):
            move_data_entry(tmp_path, "GAME", 0x3000, 0x5000)
        assert get_data_entry(tmp_path, 0x4000, "GAME")["name"] == "g_count"
        assert get_data_entry(tmp_path, 0x5000, "GAME")["name"] == "g_other"

    def test_sqlite_previews_do_not_create_or_touch_storage(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.library.cli import app
        from rebrew.metadata.data import move_data_entry
        from rebrew.metadata.source_provenance import rename_source_provenance

        _project(tmp_path, "sqlite")
        monkeypatch.chdir(tmp_path)
        before = set(tmp_path.rglob("*"))
        preview = CliRunner().invoke(app, ["set", "--library", "custom", "--dry-run"])
        assert preview.exit_code == 0, preview.output
        with pytest.raises(ValueError, match="no data row"):
            move_data_entry(tmp_path, "GAME", 0x1000, 0x2000, dry_run=True)
        assert set(tmp_path.rglob("*")) == before
        file = tmp_path / "src/a.c"
        old, new = "int f(void) { return 0; }", "int g(void) { return 0; }"
        file.write_text(old)
        document_assembly(tmp_path, file, "f", "GAME", "reviewed")
        set_data_field(tmp_path, 0x4000, "size", 4, "GAME")
        database = tmp_path / DATABASE_FILENAME
        original = database.read_bytes(), database.stat()
        rename_source_provenance(
            tmp_path, {file: (old, new)}, symbol_rename=("f", "g"), dry_run=True
        )
        move_data_entry(tmp_path, "GAME", 0x4000, 0x5000, dry_run=True)
        assert database.read_bytes() == original[0]
        assert database.stat().st_mtime_ns == original[1].st_mtime_ns
        assert database.stat().st_ctime_ns == original[1].st_ctime_ns

    def test_switching_back_does_not_resurrect_removed_library_settings(
        self, tmp_path: Path
    ) -> None:
        cfg = _project(tmp_path)
        library = tmp_path / "src/rebrew-libraries.toml"
        metadata_store(library).write({"cflags": "/Od"}, "test")
        migrate_metadata(cfg, "sqlite")
        metadata_store(library).remove()
        assert library.exists()  # Inactive TOML is retained until a reviewed export.
        preview = migrate_metadata(load_config(tmp_path), "toml", dry_run=True)
        assert preview["removed_destination_stores"] == ["src/rebrew-libraries.toml"]
        migrate_metadata(load_config(tmp_path), "toml", expected_digest=preview["input_digest"])
        assert not library.exists()
        migrate_metadata(load_config(tmp_path), "sqlite")
        assert not metadata_store(library).exists()

    def test_destination_changes_invalidate_transfer_preview(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        update_field(tmp_path, 0x1000, "SIZE", 4, "GAME")
        preview = migrate_metadata(cfg, "sqlite", dry_run=True)
        inactive = metadata_store(tmp_path / "rebrew-data.toml", backend="sqlite", root=tmp_path)
        inactive.write({"format": 2}, "test")
        with pytest.raises(ValueError, match="changed since preview"):
            migrate_metadata(cfg, "sqlite", expected_digest=preview["input_digest"])
        assert load_config(tmp_path).metadata_backend == "toml"

    def test_failed_transfer_does_not_select_partially_written_database(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.sqlite import SqliteStore

        cfg = _project(tmp_path)
        update_field(tmp_path, 0x1000, "SIZE", 4, "GAME")
        set_data_field(tmp_path, 0x4000, "size", 8, "GAME")
        before = {path: path.read_bytes() for path in tmp_path.glob("rebrew-*.toml")}
        real = SqliteStore.write

        def fail(self: SqliteStore, doc: dict[str, Any], description: str) -> None:
            if self.path.name == "rebrew-functions.toml":
                raise OSError("disk full")
            real(self, doc, description)

        monkeypatch.setattr(SqliteStore, "write", fail)
        with pytest.raises(OSError, match="disk full"):
            migrate_metadata(cfg, "sqlite")
        assert {path: path.read_bytes() for path in tmp_path.glob("rebrew-*.toml")} == before
        assert not (tmp_path / DATABASE_FILENAME).exists()

    @pytest.mark.parametrize("backend", ["toml", "sqlite"])
    def test_live_coverage_and_cmake_use_selected_storage(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, backend: str
    ) -> None:
        from bin_util import make_pe

        from rebrew.buildsys.cmake_sources import app
        from rebrew.coverage.project import load_project_coverage

        _project(tmp_path, backend)
        (tmp_path / "game.exe").write_bytes(make_pe(b"\xc3"))
        (tmp_path / "src/a.c").write_text("int f(void) { return 0; }\n")
        record_function_identity(
            tmp_path, module="GAME", va=0x401000, file="src/a.c", name="f", kind="FUNCTION", size=1
        )
        update_source_status(tmp_path, "EXACT", "GAME", 0x401000, force=True)
        first = load_project_coverage(tmp_path, refresh=True)
        assert not first.failures
        assert first.snapshots["game"].functions[0].status == "EXACT"
        update_source_status(tmp_path, "NEAR_MATCHING", "GAME", 0x401000)
        second = load_project_coverage(tmp_path, refresh=True)
        assert second.versions != first.versions
        assert second.snapshots["game"].functions[0].status == "NEAR_MATCHING"
        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(app, ["--dry-run"])
        assert result.exit_code == 0, result.output
        assert "src/a.c" in result.output
        if backend == "sqlite":
            assert DATABASE_FILENAME in result.output
            assert "_rebrew_metadata_dropins" not in result.output
        else:
            assert "_rebrew_metadata_dropins" in result.output

    def test_lint_diagnostics_read_sqlite_documents(self, tmp_path: Path) -> None:
        from rebrew.lint.metadata_rules import check_W031_metadata_store, check_W034_identity_paths

        cfg = _project(tmp_path, "sqlite")
        metadata_store(tmp_path / "rebrew-functions.toml").write(
            {"format": 2, "GAME.0x1000": {"file": "../outside.c", "typo": "bad"}}, "test"
        )
        # Exact diagnostics: truthiness alone passes a check that reports
        # the wrong problem (e.g. W031 citing the outside path, or W034
        # citing the unknown field) over the sqlite backend.
        w031 = check_W031_metadata_store(cfg)
        assert [(line, code, msg) for r in w031 for line, code, msg in r.warnings] == [
            (1, "W031", "format = 2, this rebrew reads 3"),
            (1, "W031", "GAME.0x1000: unknown field 'typo' (every reader ignores it)"),
        ]
        assert all(not r.errors for r in w031)
        w034 = check_W034_identity_paths(cfg)
        assert [(line, code, msg) for r in w034 for line, code, msg in r.warnings] == [
            (1, "W034", "GAME.0x1000: file '../outside.c' must not escape the project with '..'"),
        ]
        assert all(not r.errors for r in w034)

    def test_stray_store_lint_discovers_only_the_active_backend(self, tmp_path: Path) -> None:
        from rebrew.lint.metadata_rules import check_W036_stray_metadata_store

        cfg = _project(tmp_path, "sqlite")
        inactive = tmp_path / "old/rebrew-data.toml"
        metadata_store(inactive, backend="toml").write({"format": 2}, "test")
        stray = tmp_path / "other/rebrew-data.toml"
        metadata_store(stray).write({"format": 2}, "test")
        results = check_W036_stray_metadata_store(cfg)
        assert [result.filepath for result in results] == [stray]


def test_store_resolution_caches_the_project_walk_and_instance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A whole-tree scan resolves the same store once per directory.

    Every cached metadata read asks for the store; the ancestor walk and the
    object construction are process-constant for one project.
    """
    import rebrew.metadata.storage as storage

    _project(tmp_path)
    path = tmp_path / "rebrew-functions.toml"
    storage.metadata_store(path)  # prime the process caches
    calls = {"n": 0}
    real = walk_up_to_root

    def counting(start: Path) -> Path | None:
        calls["n"] += 1
        return real(start)

    monkeypatch.setattr(storage, "walk_up_to_root", counting)
    first = storage.metadata_store(path)
    second = storage.metadata_store(path)
    assert calls["n"] == 0
    assert first is second


def test_hot_load_does_not_resolve_an_already_resolved_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The cached read path is one fingerprint plus one cache lookup.

    The document cache is keyed on the resolved store path; resolving it again
    per read walked every component of a path the caller already resolved.
    """
    from rebrew.metadata.functions import clear_metadata_cache

    _project(tmp_path)
    record_function_identity(
        tmp_path, module="GAME", va=0x1000, file="src/f.c", name="f", kind="FUNCTION"
    )
    clear_metadata_cache()
    assert load_metadata(tmp_path)
    calls = {"n": 0}
    real = Path.resolve

    def counting(self: Path, *args: Any, **kwargs: Any) -> Path:
        calls["n"] += 1
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", counting)
    # The factory cache was primed above; repeated reads must not resolve the
    # already-resolved store path again.
    assert load_metadata(tmp_path)
    assert load_metadata(tmp_path)
    assert calls["n"] == 0


def test_project_root_cache_survives_scan_and_rechecks_backend(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import rebrew.metadata.storage as storage

    config = tmp_path / "rebrew-project.toml"
    paths = [tmp_path / f"dir{i}" / "rebrew-functions.toml" for i in range(96)]
    for path in paths:
        path.parent.mkdir()
    assert storage.metadata_store(paths[0]).name == "toml"
    config.write_text('[metadata]\nbackend = "sqlite"\n')
    assert all(storage.metadata_store(path).name == "sqlite" for path in paths)
    calls = 0

    def counting(start: Path) -> Path | None:
        nonlocal calls
        calls += 1
        return walk_up_to_root(start)

    monkeypatch.setattr(storage, "walk_up_to_root", counting)
    with monkeypatch.context() as cached:

        def unexpected_rebuild(directory: str, project: str) -> None:
            pytest.fail(f"rebuilding marker paths for a cached directory: {directory}")

        cached.setattr(storage, "_nearer_markers", unexpected_rebuild)
        assert all(storage.metadata_store(path).name == "sqlite" for path in paths)
    assert calls == 0

    nested = paths[0].parent / "rebrew-project.toml"
    nested.write_text('[metadata]\nbackend = "toml"\n')
    assert storage.metadata_store(paths[0]).root == paths[0].parent
    assert storage.metadata_store(paths[0]).name == "toml"
    assert storage.metadata_store(paths[1]).name == "sqlite"
    nested.unlink()
    assert storage.metadata_store(paths[0]).name == "sqlite"

    config.write_text('[metadata]\nbackend = "toml"\n')
    assert all(storage.metadata_store(path).name == "toml" for path in paths)
    config.unlink()
    assert all(storage.metadata_store(path).name == "toml" for path in paths)
    config.write_text('[metadata]\nbackend = "sqlite"\n')
    assert all(storage.metadata_store(path).name == "sqlite" for path in paths)


def test_routed_store_handles_are_single_instance_under_concurrency(
    tmp_path: Path,
) -> None:
    """Concurrent ``store()`` calls must not mint duplicate handles."""
    import time

    from rebrew.metadata.files import TomlStore
    from rebrew.metadata.replication import RoutedStore

    original_init = TomlStore.__init__
    constructions = 0
    constructions_lock = threading.Lock()

    def counting_init(self: TomlStore, *args: Any, **kwargs: Any) -> None:
        nonlocal constructions
        with constructions_lock:
            constructions += 1
        time.sleep(0.02)
        original_init(self, *args, **kwargs)

    try:
        TomlStore.__init__ = counting_init  # type: ignore[method-assign]
        path = tmp_path / "rebrew-functions.toml"
        routed = RoutedStore(path, tmp_path, ("toml",), ("toml",), {"toml": TomlStore})
        barrier = threading.Barrier(16, timeout=30)

        def resolve(_index: int) -> Any:
            barrier.wait()
            return routed.store("toml", routed.key)

        with ThreadPoolExecutor(max_workers=16) as pool:
            handles = list(pool.map(resolve, range(64)))
    finally:
        TomlStore.__init__ = original_init  # type: ignore[method-assign]
    assert len({id(handle) for handle in handles}) == 1
    # One handle from RoutedStore.__init__ plus the single-flighted store() above.
    assert constructions == 1


def test_metadata_store_selection_is_single_instance_under_concurrency(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Concurrent ``metadata_store()`` for one routed path returns one store."""
    import time

    import rebrew.metadata.storage as storage

    (tmp_path / "rebrew-project.toml").write_text(
        '[metadata]\nread_backends = ["sqlite", "toml"]\nwrite_backends = ["sqlite", "toml"]\n'
    )
    original_routed = storage.RoutedStore
    constructions = 0
    constructions_lock = threading.Lock()

    class SlowRouted(original_routed):  # type: ignore[valid-type, misc]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            nonlocal constructions
            with constructions_lock:
                constructions += 1
            time.sleep(0.02)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(storage, "RoutedStore", SlowRouted)
    # ``_SELECTED_STORES`` is process-global: clearing it without restoring
    # evicted other tests' cached stores and leaked this test's entry
    # (rooted at a deleted tmp_path) into later tests.
    saved_selected = list(storage._SELECTED_STORES.items())
    storage._SELECTED_STORES.clear()
    path = tmp_path / "rebrew-functions.toml"
    barrier = threading.Barrier(8, timeout=30)

    def resolve(_index: int) -> Any:
        barrier.wait()
        return storage.metadata_store(path)

    try:
        with ThreadPoolExecutor(max_workers=8) as pool:
            stores = list(pool.map(resolve, range(32)))
        assert len({id(store) for store in stores}) == 1
        assert isinstance(stores[0], original_routed)
        # The returned instance is the cached one: construction runs outside the
        # selected-stores lock, so discarded duplicates may exist, but no thread
        # gets its own. Each of the 8 workers can miss at most once before the
        # winner publishes, so constructions are bounded by the worker count;
        # ``>= 1`` alone also passed a regression constructing per call (32).
        # A fresh lookup returns the published store verbatim.
        assert 1 <= constructions <= 8, constructions
        assert storage.metadata_store(path) is stores[0]
        assert constructions <= 8, constructions
    finally:
        storage._SELECTED_STORES.clear()
        storage._SELECTED_STORES.update(saved_selected)


def test_project_root_cache_evicts_only_least_recently_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:

    import rebrew.metadata.storage as storage

    (tmp_path / "rebrew-project.toml").write_text("[metadata]\n")
    from cachetools import LRUCache

    monkeypatch.setattr(storage, "_PROJECT_ROOTS", LRUCache(maxsize=storage._PROJECT_ROOTS_MAX))
    monkeypatch.setattr(storage, "walk_up_to_root", lambda _: tmp_path)
    dirs = [tmp_path / str(i) for i in range(storage._PROJECT_ROOTS_MAX + 1)]
    for directory in dirs[:-1]:
        storage._project_root(directory)
    storage._project_root(dirs[0])
    storage._project_root(dirs[-1])
    assert len(storage._PROJECT_ROOTS) == storage._PROJECT_ROOTS_MAX
    assert str(dirs[0]) in storage._PROJECT_ROOTS
    assert str(dirs[1]) not in storage._PROJECT_ROOTS


class TestScopeMetadataToModule:
    def test_keeps_the_module_records_exactly_and_drops_the_others(self, tmp_path: Path) -> None:
        import tomllib

        from rebrew.metadata.data import set_data_field
        from rebrew.metadata_transfer import scope_metadata_to_module

        cfg = _project(tmp_path)
        update_source_status(tmp_path, "EXACT", "GAME", 0x1000, force=True)
        update_field(tmp_path, 0x1000, "NOTE", "kept", "GAME")
        update_field(tmp_path, 0x2000, "NOTE", "dropped", "OTHER")
        update_field(tmp_path, 0x3000, "NOTE", "dropped too", "OTHER")
        set_data_field(tmp_path, 0x4000, "size", 4, "OTHER")
        functions = tmp_path / "rebrew-functions.toml"
        before = tomllib.loads(functions.read_text())
        assert scope_metadata_to_module(cfg, "GAME") == 3
        after = tomllib.loads(functions.read_text())
        assert after == {
            key: value for key, value in before.items() if not key.startswith("OTHER.")
        }
        assert get_entry(tmp_path, 0x1000, "GAME")["status"] == "EXACT"
        assert "OTHER." not in (tmp_path / "rebrew-data.toml").read_text()
        assert scope_metadata_to_module(load_config(tmp_path), "GAME") == 0


class TestMigrateReadsOnce:
    def test_a_migration_reads_each_source_store_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Every format-preserving read of a store costs a full parse, so a migration that writes
        reads its sources once, under the locks it writes them with; a preview reads them once too."""
        import rebrew.metadata.files as files
        from rebrew.utils import load_toml_for_write_strict

        cfg = _project(tmp_path)
        update_source_status(tmp_path, "EXACT", "GAME", 0x1000, force=True)
        reads: list[str] = []
        load_single = files._load_roundtrip

        def counted(path: Path, description: str) -> Any:
            reads.append(Path(path).name)
            return load_toml_for_write_strict(path, description)

        def counted_single(path: Path, description: str, validate: Any) -> Any:
            reads.append(Path(path).name)
            return load_single(path, description, validate)

        # Fragmented stores load each member strictly; a single-file store goes
        # through the lazy round-trip loader.
        monkeypatch.setattr(files, "load_toml_for_write_strict", counted)
        monkeypatch.setattr(files, "_load_roundtrip", counted_single)
        preview = migrate_metadata(cfg, "sqlite", dry_run=True)
        assert reads.count("rebrew-functions.toml") == 1
        reads.clear()
        migrate_metadata(cfg, "sqlite", expected_digest=preview["input_digest"])
        assert reads.count("rebrew-functions.toml") == 1

    def test_the_input_digest_without_a_preview_is_the_preview_digest(self, tmp_path: Path) -> None:
        from rebrew.metadata_transfer import migration_input_digest

        cfg = _project(tmp_path)
        update_source_status(tmp_path, "EXACT", "GAME", 0x1000, force=True)
        pinned = migration_input_digest(cfg, "sqlite")
        assert pinned == migrate_metadata(cfg, "sqlite", dry_run=True)["input_digest"]
        update_field(tmp_path, 0x1000, "NOTE", "changed", "GAME")
        with pytest.raises(ValueError, match="changed since preview"):
            migrate_metadata(cfg, "sqlite", expected_digest=pinned)


class TestReadingClosesAllReaders:
    def test_one_failed_close_does_not_strand_the_rest(self, tmp_path: Path) -> None:
        from rebrew.metadata import sqlite as sqlite_module

        closed: list[str] = []

        class _Conn:
            def __init__(self, name: str, fail: bool = False) -> None:
                self.name = name
                self.fail = fail

            def close(self) -> None:
                closed.append(self.name)
                if self.fail:
                    raise OSError("close failed")

        with reading():
            readers = sqlite_module._CONNECTIONS.readers
            assert readers is not None
            readers[tmp_path / "a.db"] = (_Conn("a", fail=True), (0, 0), {})  # type: ignore[assignment]
            readers[tmp_path / "b.db"] = (_Conn("b"), (0, 0), {})  # type: ignore[assignment]
        assert closed == ["a", "b"]
