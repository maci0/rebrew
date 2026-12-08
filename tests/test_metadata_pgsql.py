"""PostgreSQL metadata contract; integration cases use REBREW_TEST_PGSQL_DSN."""

import contextlib
import os
from concurrent.futures import ProcessPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4
lazy from collections.abc import Generator

import pytest
import tomlkit

from rebrew.config import load_config
from rebrew.metadata.functions import get_entry, update_field
from rebrew.metadata.pgsql import PgsqlStore
from rebrew.metadata.sqlite import MetadataStorageError
from rebrew.metadata.storage import backend_routes, metadata_store, metadata_write_lock
from rebrew.metadata_transfer import migrate_metadata

_DSN = os.environ.get("REBREW_TEST_PGSQL_DSN")


def _project(
    root: Path, *, project: str | None = None, backend: str = "pgsql", dsn: str | None = None
) -> Any:
    root.mkdir(parents=True, exist_ok=True)
    (root / "src").mkdir(exist_ok=True)
    doc = {
        "project": {"default_target": "game", "shared_dir": ""},
        "targets": {"game": {"binary": "game.exe", "reversed_dir": "src", "module": "GAME"}},
        "metadata": {
            "backend": backend,
            "pgsql": {"dsn": dsn or _DSN, "project": project or uuid4().hex},
        },
    }
    (root / "rebrew-project.toml").write_text(tomlkit.dumps(doc))
    return load_config(root)


def _replicated_project(root: Path, project: str) -> Any:
    _project(root, project=project)
    path = root / "rebrew-project.toml"
    doc = tomlkit.parse(path.read_text())
    del doc["metadata"]["backend"]
    doc["metadata"]["read_backends"] = ["pgsql", "sqlite", "toml"]
    doc["metadata"]["write_backends"] = ["pgsql", "sqlite", "toml"]
    path.write_text(tomlkit.dumps(doc))
    return load_config(root)


def _store(root: Path, name: str = "rebrew-functions.toml") -> Any:
    return metadata_store(root / name)


def _increment(root: str, count: int) -> None:
    for _ in range(count):
        with metadata_write_lock(Path(root), "rebrew-functions.toml"):
            value = get_entry(Path(root), 0x1000, "GAME").get("size", 0)
            update_field(Path(root), 0x1000, "SIZE", value + 1, "GAME")


class TestPgsqlConfig:
    @pytest.mark.parametrize(
        "settings",
        [
            None,
            {},
            {"dsn": "service=test"},
            {"dsn": "", "project": "game"},
            {"dsn": "service=test", "project": ""},
            {"dsn": "service=test", "project": "game", "typo": True},
        ],
    )
    def test_invalid_settings(self, settings: dict[str, str | bool] | None) -> None:
        with pytest.raises(ValueError, match="metadata.pgsql"):
            backend_routes({"backend": "pgsql", "pgsql": settings})

    def test_connection_can_be_configured_before_migration(self) -> None:
        assert backend_routes(
            {"backend": "toml", "pgsql": {"dsn": "service=rebrew", "project": "game"}}
        ) == (("toml",), ("toml",))

    def test_driver_is_optional_and_error_has_install_hint(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import sys

        from rebrew.metadata import pgsql

        monkeypatch.setitem(sys.modules, "psycopg", None)
        with pytest.raises(MetadataStorageError, match=r"rebrew\[pgsql\]"):
            pgsql._driver()

    def test_schema_absence_is_not_cached(self) -> None:
        # A catalog read that fails is reported as unavailable by the caller;
        # remembering it as "no table" would make the next call on this
        # connection skip validation.
        from rebrew.metadata import pgsql

        class _Empty:
            def fetchone(self) -> Any:
                return (None,)

        class _Flaky:
            def __init__(self) -> None:
                self.calls = 0

            def execute(self, sql: str, params: Any = None) -> Any:
                self.calls += 1
                if sql.startswith("SELECT to_regclass"):
                    return _Empty()
                raise AssertionError(sql)

        store = pgsql.PgsqlStore.__new__(pgsql.PgsqlStore)
        flaky = _Flaky()
        assert store._present(flaky) is False
        assert store._present(flaky) is False
        assert flaky.calls == 2

    def test_fresh_transaction_creates_root_index(self, tmp_path: Path) -> None:
        # A first-use transaction (no table yet) must create every index
        # ``_ensure_prefix_index`` maintains (prefix, root-partial and the
        # three path-tail expression indexes).  Creating only the prefix
        # index left the root-level listing scanning until a later
        # present-branch transaction repaired it.
        import contextlib

        from rebrew.metadata import pgsql

        store = PgsqlStore.__new__(PgsqlStore)
        store.path = tmp_path / "rebrew-functions.toml"
        store.root = tmp_path
        store.project = "proj"
        store.dsn = "x"
        store.identity = ("x", "proj")
        seen: list[str] = []

        class _Transaction:
            def __enter__(self) -> Any:
                return None

            def __exit__(self, *args: object) -> None:
                return None

        class _Connection:
            def execute(self, sql: str, params: Any = None) -> Any:
                seen.append(sql)
                return None

            def transaction(self) -> Any:
                return _Transaction()

        connection = _Connection()

        @contextlib.contextmanager
        def _fake_connection() -> Any:
            yield connection

        store._connection = _fake_connection  # type: ignore[method-assign]
        store._present = lambda _connection: False  # type: ignore[method-assign]
        with store.transaction():
            pass
        creates = [sql for sql in seen if sql.startswith("CREATE INDEX")]
        assert len(creates) == 2 + len(pgsql._TAIL_INDEX_DDLS)
        assert any(pgsql._INDEX_NAME in sql for sql in creates)
        assert any(pgsql._ROOT_INDEX_NAME in sql for sql in creates)
        for name, _expr in pgsql._TAIL_INDEXES:
            assert any(name in sql for sql in creates)
        assert any(sql.startswith("CREATE TABLE") for sql in seen)

    def test_documents_filters_in_sql(self, tmp_path: Path) -> None:
        # ``documents`` must push the parent filter into SQL (PK prefix
        # project=) instead of fetching every project row; the fake
        # connection records the query and returns the filtered rows.
        import contextlib

        (tmp_path / "my_dir").mkdir()
        store = PgsqlStore.__new__(PgsqlStore)
        store.path = tmp_path / "my_dir" / "rebrew-functions.toml"
        store.root = tmp_path
        store.project = "proj"
        store.dsn = "x"
        store.identity = ("x", "proj")
        seen: list[tuple[str, Any]] = []

        class _Cursor:
            def fetchall(self) -> Any:
                return [("my_dir/rebrew-functions.toml",)]

        class _Connection:
            def execute(self, sql: str, params: Any = None) -> Any:
                seen.append((sql, params))
                return _Cursor()

        @contextlib.contextmanager
        def _fake_connection() -> Any:
            yield _Connection()

        store._connection = _fake_connection  # type: ignore[method-assign]
        store._present = lambda _connection: True  # type: ignore[method-assign]
        assert store.documents() == (store.path,)
        assert store.documents(recursive=True) == (store.path,)
        # Half-open key ranges, SQLite-branch parity: no LIKE (its escaping
        # and collation-dependent index use).  The range bounds are byte
        # neighbours (``/`` then ``0``) only under C collation — under a
        # linguistic collation sibling paths (``my_dir0…``, ``my_dir-…``)
        # enter the range — so every comparison and ORDER BY spells
        # ``COLLATE "C"`` (the pattern-ops index serves C-order ranges,
        # not the column-collation PK).
        assert "project = %s" in seen[0][0] and "LIKE" not in seen[0][0]
        assert seen[0][0].count('COLLATE "C"') >= 3
        assert 'ORDER BY path COLLATE "C"' in seen[0][0]
        assert seen[0][1] == ("proj", "my_dir/", "my_dir0", "my_dir")
        # The flat listing looks for a further '/' after ``<prefix>/``: PostgreSQL's substr is
        # 1-based, so that rest starts at length(prefix) + 2; + 1 starts at the slash and drops
        # every child (D-engines12-002; the fake cannot run the SQL, no server here).
        assert "position('/' in substr(path, length(%s) + 2)) = 0" in seen[0][0]
        assert seen[1][1] == ("proj", "my_dir/", "my_dir0", "my_dir")

    def test_provisioned_documents_named_filters_in_sql(self, tmp_path: Path) -> None:
        # SQLite parity: named-document token must work for PostgreSQL too,
        # filtering on path tail in SQL; missing table reads as None.
        import contextlib
        import hashlib

        store = PgsqlStore.__new__(PgsqlStore)
        store.path = tmp_path / "rebrew-functions.toml"
        store.root = tmp_path
        store.project = "proj"
        store.key = "rebrew-functions.toml"
        store.identity = ("x", "proj")
        bodies = [("a/rebrew-libraries.toml", "x=1"), ("rebrew-libraries.toml", "y=2")]
        # The server hashes: the fake returns digests, never bodies.
        rows = [(path, hashlib.sha256(text.encode()).hexdigest()) for path, text in bodies]
        seen: list[tuple[str, Any]] = []

        class _Cursor:
            def __init__(self, result: Any = None) -> None:
                self.result = rows if result is None else result

            def fetchall(self) -> Any:
                return self.result

            def fetchone(self) -> Any:
                return (1,) if self.result else None

        class _Connection:
            def execute(self, sql: str, params: Any = None) -> Any:
                seen.append((sql, params))
                # The provisioned gate is a non-internal-row existence check.
                if "LIMIT 1" in sql:
                    return _Cursor([(1,)])
                return _Cursor()

        @contextlib.contextmanager
        def _fake_connection() -> Any:
            yield _Connection()

        store._connection = _fake_connection  # type: ignore[method-assign]
        store._present = lambda _connection: True  # type: ignore[method-assign]
        documents = store.provisioned_documents_named("rebrew-libraries.toml")
        assert documents == tuple(rows)
        named = [entry for entry in seen if "right(path," in entry[0]]
        assert "right(path, 22)" in named[0][0] and "project = %s" in named[0][0]
        # Server-side digest only: no document body crosses the wire.
        assert "sha256(convert_to(content, 'UTF8'))" in named[0][0]
        assert "SELECT path, content" not in named[0][0]
        assert named[0][1] == ("proj", "rebrew-libraries.toml", "/rebrew-libraries.toml")
        store.provisioned_documents_named("weird_name.toml")
        gated = [entry for entry in seen if "right(path, length(%s) + 1)" in entry[0]]
        assert gated and "sha256(convert_to(content, 'UTF8'))" in gated[0][0]
        assert gated[0][1] == ("proj", "weird_name.toml", "weird_name.toml", "/weird_name.toml")
        store._present = lambda _connection: False  # type: ignore[method-assign]
        assert store.provisioned_documents_named("rebrew-libraries.toml") is None
        assert store.provisioned() is False

    def test_provisioned_gate_ignores_only_internal_rebrew_rows(self, tmp_path: Path) -> None:
        # SQLite parity: a table holding only internal ``.rebrew/`` state
        # for this project is unprovisioned (None/False), never an empty
        # authoritative token; a non-internal row provisions it.  The gate
        # is the C-order complement of the ``.rebrew/`` prefix, so a
        # case-variant ``.REBREW/`` row counts, as on SQLite.
        import contextlib

        store = PgsqlStore.__new__(PgsqlStore)
        store.path = tmp_path / "rebrew-functions.toml"
        store.root = tmp_path
        store.project = "proj"
        store.key = "rebrew-functions.toml"
        store.identity = ("x", "proj")
        state = {"provisioned_rows": False}
        seen: list[tuple[str, Any]] = []

        class _Cursor:
            def fetchall(self) -> Any:
                return []

            def fetchone(self) -> Any:
                return (1,) if state["provisioned_rows"] else None

        class _Connection:
            def execute(self, sql: str, params: Any = None) -> Any:
                seen.append((sql, params))
                return _Cursor()

        @contextlib.contextmanager
        def _fake_connection() -> Any:
            yield _Connection()

        store._connection = _fake_connection  # type: ignore[method-assign]
        store._present = lambda _connection: True  # type: ignore[method-assign]
        assert store.provisioned_documents_named("rebrew-libraries.toml") is None
        assert store.provisioned() is False
        gate_sql, gate_params = seen[0]
        assert 'path COLLATE "C" < %s' in gate_sql and 'path COLLATE "C" >= %s' in gate_sql
        assert gate_params == ("proj", ".rebrew/", ".rebrew0")
        assert "LIMIT 1" in gate_sql
        state["provisioned_rows"] = True
        assert store.provisioned() is True
        assert store.provisioned_documents_named("rebrew-libraries.toml") == ()

    def test_fingerprint_tells_a_recreated_document_apart(self, tmp_path: Path) -> None:
        # A removed document written again starts over at revision 1, so the revision alone
        # repeats; the content digest the server computes does not (D-engines10-1807; the fake
        # cannot run the SQL, no server here).
        import contextlib
        import hashlib

        store = PgsqlStore.__new__(PgsqlStore)
        store.path = tmp_path / "rebrew-functions.toml"
        store.root = tmp_path
        store.project = "proj"
        store.key = "rebrew-functions.toml"
        store.identity = ("x", "proj")
        content = {"text": "before"}
        seen: list[str] = []

        class _Cursor:
            def __init__(self, row: tuple[Any, ...]) -> None:
                self._row = row

            def fetchone(self) -> tuple[Any, ...]:
                return self._row

        class _Connection:
            def execute(self, sql: str, params: Any = None) -> _Cursor:
                seen.append(sql)
                digest = hashlib.sha256(content["text"].encode()).hexdigest()
                return _Cursor((1, 1, digest) if "sha256(" in sql else (1, 1))

        @contextlib.contextmanager
        def _fake_connection() -> Any:
            yield _Connection()

        store._connection = _fake_connection  # type: ignore[method-assign]
        store._present = lambda _connection: True  # type: ignore[method-assign]
        before = store.fingerprint()
        content["text"] = "after"
        assert store.fingerprint() != before
        assert "encode(sha256(convert_to(content, 'UTF8')), 'hex')" in seen[0]

    @pytest.mark.parametrize("command", ["backup", "restore"])
    def test_file_backup_commands_reject_postgresql(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
    ) -> None:
        from types import SimpleNamespace

        from typer.testing import CliRunner

        import rebrew.metadata_cli as cli

        monkeypatch.setattr(
            cli,
            "require_config",
            lambda **kwargs: SimpleNamespace(root=tmp_path, metadata_backend="pgsql"),
        )
        option = "--dir" if command == "backup" else "--file"
        result = CliRunner().invoke(cli.app, [command, option, str(tmp_path / "backup"), "--json"])
        assert result.exit_code == 2
        assert "pg_dump" in result.output if command == "backup" else "pg_restore" in result.output
        assert list(tmp_path.iterdir()) == []

    def test_read_hands_out_a_copy_not_the_cached_parse(self) -> None:
        """A caller mutating its read must not corrupt the parsed-doc cache.

        Regression for the concurrency race: two readers shared one cached
        dict, so one reader's edit was visible to the next reader's
        validation.  The SQLite backend already clones; pgsql must too.
        """
        from rebrew.metadata import pgsql

        store = pgsql.PgsqlStore.__new__(pgsql.PgsqlStore)
        store.key = "rebrew-functions.toml"
        store.identity = ("dsn-stub", "project-stub")
        store._revision = lambda: (1, "sha1")  # type: ignore[method-assign]
        store._row = lambda: (  # type: ignore[method-assign]
            '[functions."M!0x401000"]\nstatus = "STUB"\n',
            1,
        )
        with pgsql._PGSQL_PARSED_LOCK:
            pgsql._PGSQL_PARSED_DOCS.clear()
        first = store.read("test", clone=False)
        second = store.read("test", clone=False)
        assert first is not second
        second["functions"]["M!0x401000"]["status"] = "CORRUPT"
        assert store.read("test", clone=False)["functions"]["M!0x401000"]["status"] == "STUB"


@pytest.mark.skipif(not _DSN, reason="set REBREW_TEST_PGSQL_DSN for PostgreSQL integration")
class TestPgsqlStore:
    def test_contract_and_project_isolation(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        assert cfg.metadata_backend == "pgsql"
        store = _store(tmp_path)
        assert isinstance(store, PgsqlStore)
        assert store.read("test") == {}
        assert store.snapshot() is None and store.digest() is None
        assert store.fingerprint() == () and not store.exists()
        assert store.documents() == ()
        doc = tomlkit.parse("# context\nformat = 3\n")
        doc["stamp"] = datetime(2026, 1, 2, tzinfo=UTC)
        doc["note"] = "café"
        store.write(doc, "test")
        assert store.read("test") == dict(doc)
        assert b"# context" in (store.snapshot() or b"")
        fp = store.fingerprint()
        store.write(doc, "test")
        assert store.fingerprint() == fp
        other_root = tmp_path / "other"
        _project(other_root)
        assert not _store(other_root).exists()
        doc["note"] = "changed"
        store.write(doc, "test")
        assert store.fingerprint() != fp
        assert store.documents() == (store.path,)
        store.remove()
        assert not store.exists()

    def test_shared_checkout_reads_remote_changes(self, tmp_path: Path) -> None:
        project = uuid4().hex
        first, second = tmp_path / "one", tmp_path / "two"
        _project(first, project=project)
        _project(second, project=project)
        update_field(first, 0x1000, "NOTE", "before", "GAME")
        assert get_entry(second, 0x1000, "GAME")["note"] == "before"
        update_field(first, 0x1000, "NOTE", "after", "GAME")
        assert get_entry(second, 0x1000, "GAME")["note"] == "after"

    def test_shared_checkout_reads_a_recreated_document(self, tmp_path: Path) -> None:
        """Remove and write again starts over at revision 1 (D-engines10-1807)."""
        project = uuid4().hex
        first, second = tmp_path / "one", tmp_path / "two"
        _project(first, project=project)
        _project(second, project=project)
        update_field(first, 0x1000, "NOTE", "before", "GAME")
        assert get_entry(second, 0x1000, "GAME")["note"] == "before"
        _store(first).remove()
        update_field(first, 0x1000, "NOTE", "after", "GAME")
        assert get_entry(second, 0x1000, "GAME")["note"] == "after"

    def test_transaction_rolls_back_all_documents(self, tmp_path: Path) -> None:
        _project(tmp_path)
        functions, data = _store(tmp_path), _store(tmp_path, "rebrew-data.toml")
        functions.write({"format": 3}, "test")
        with pytest.raises(RuntimeError, match="abort"), functions.transaction():
            functions.write({"format": 3, "note": "temporary"}, "test")
            data.write({"format": 2}, "test")
            raise RuntimeError("abort")
        assert functions.read("test") == {"format": 3}
        assert not data.exists()

    def test_migration_roundtrip_preserves_destination(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path, backend="toml")
        update_field(tmp_path, 0x1000, "NOTE", "original", "GAME")
        migrate_metadata(cfg, "pgsql")
        assert get_entry(tmp_path, 0x1000, "GAME")["note"] == "original"
        update_field(tmp_path, 0x1000, "NOTE", "remote", "GAME")
        migrate_metadata(load_config(tmp_path), "toml")
        assert get_entry(tmp_path, 0x1000, "GAME")["note"] == "remote"
        update_field(tmp_path, 0x1000, "NOTE", "local", "GAME")
        migrate_metadata(load_config(tmp_path), "pgsql")
        snapshot = tmp_path / ".rebrew/pgsql-before-transfer/rebrew-functions.toml"
        assert b"remote" in snapshot.read_bytes()
        assert get_entry(tmp_path, 0x1000, "GAME")["note"] == "local"

    def test_concurrent_checkouts_do_not_lose_updates(self, tmp_path: Path) -> None:
        project = uuid4().hex
        roots = [tmp_path / str(i) for i in range(2)]
        for root in roots:
            _project(root, project=project)
        with ProcessPoolExecutor(2) as pool:
            futures = [pool.submit(_increment, str(root), 5) for root in roots]
            for future in futures:
                future.result(timeout=30)
        assert get_entry(roots[0], 0x1000, "GAME")["size"] == 10

    def test_live_coverage_fingerprint_detects_remote_updates(self, tmp_path: Path) -> None:
        from rebrew.coverage.project import coverage_inputs

        project = uuid4().hex
        first, second = tmp_path / "one", tmp_path / "two"
        cfg = _project(first, project=project)
        _project(second, project=project)
        update_field(first, 0x1000, "NOTE", "before", "GAME")
        before = coverage_inputs(cfg)
        update_field(second, 0x1000, "NOTE", "after", "GAME")
        assert coverage_inputs(cfg) != before

    def test_coordinated_edit_rolls_back_source_and_metadata(self, tmp_path: Path) -> None:
        from rebrew.metadata.coordinated import coordinated_inputs, coordinated_transaction

        _project(tmp_path)
        source = tmp_path / "src/a.c"
        source.write_text("int f(void) { return 1; }\n")
        update_field(tmp_path, 0x1000, "NOTE", "before", "GAME")
        inputs = coordinated_inputs(tmp_path, [source])
        with (
            pytest.raises(RuntimeError, match="abort"),
            coordinated_transaction(tmp_path, [source], expected_inputs=inputs) as staged,
        ):
            staged.publish(source, b"replacement")
            update_field(tmp_path, 0x1000, "NOTE", "temporary", "GAME")
            raise RuntimeError("abort")
        assert source.read_text() == "int f(void) { return 1; }\n"
        assert get_entry(tmp_path, 0x1000, "GAME")["note"] == "before"

    def test_failed_migration_keeps_source_and_destination(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.data import set_data_field

        cfg = _project(tmp_path, backend="toml")
        update_field(tmp_path, 0x1000, "NOTE", "source", "GAME")
        set_data_field(tmp_path, 0x4000, "size", 8, "GAME")
        destination = metadata_store(tmp_path / "rebrew-functions.toml", backend="pgsql")
        destination.write({"format": 3}, "test")
        original = PgsqlStore.write

        def fail(self: PgsqlStore, doc: dict[str, Any], description: str) -> None:
            if self.path.name == "rebrew-functions.toml":
                raise RuntimeError("injected failure")
            original(self, doc, description)

        monkeypatch.setattr(PgsqlStore, "write", fail)
        with pytest.raises(RuntimeError, match="injected failure"):
            migrate_metadata(cfg, "pgsql")
        assert load_config(tmp_path).metadata_backend == "toml"
        assert destination.read("test") == {"format": 3}
        data = metadata_store(tmp_path / "rebrew-data.toml", backend="pgsql")
        assert not data.exists()
        assert get_entry(tmp_path, 0x1000, "GAME")["note"] == "source"

    def test_backend_errors_do_not_expose_connection_credentials(self, tmp_path: Path) -> None:
        _project(tmp_path)
        store = _store(tmp_path)
        store.dsn = "host=127.0.0.1 port=1 password=private-connection-secret"
        with pytest.raises(MetadataStorageError) as caught:
            store.read("test")
        assert "private-connection-secret" not in str(caught.value)
        assert caught.value.__suppress_context__

    def test_all_three_backends_recover_after_postgresql_publication_failure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata_transfer import reconcile_metadata

        cfg = _replicated_project(tmp_path, uuid4().hex)
        update_field(tmp_path, 0x1000, "NOTE", "before", "GAME")
        original = PgsqlStore.write_text

        def fail(self: PgsqlStore, content: str) -> None:
            if self.path.name == "rebrew-functions.toml":
                raise OSError("connection lost during publication")
            original(self, content)

        with monkeypatch.context() as patch:
            patch.setattr(PgsqlStore, "write_text", fail)
            update_field(tmp_path, 0x1000, "NOTE", "queued", "GAME")
        path = tmp_path / "rebrew-functions.toml"
        assert (
            metadata_store(path, backend="pgsql").read("test")["GAME.0x00001000"]["note"]
            == "before"
        )
        assert get_entry(tmp_path, 0x1000, "GAME")["note"] == "queued"
        assert not any(item["pending"] for item in reconcile_metadata(cfg)["items"])
        documents = [
            metadata_store(path, backend=backend).read("test")
            for backend in ("pgsql", "sqlite", "toml")
        ]
        assert documents[0] == documents[1] == documents[2]

    def test_independent_checkouts_conflict_even_when_one_clock_is_ahead(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import time

        from rebrew.metadata import replication
        from rebrew.metadata.sqlite import MetadataUnavailableError
        from rebrew.metadata_transfer import reconcile_metadata

        project = uuid4().hex
        first, second = tmp_path / "one", tmp_path / "two"
        cfg = _replicated_project(first, project)
        _replicated_project(second, project)
        update_field(first, 0x1000, "NOTE", "base", "GAME")
        # Seed the second checkout with the same known causal version.
        reconcile_metadata(load_config(second))

        def unavailable(*args: Any, **kwargs: Any) -> Any:
            raise MetadataUnavailableError("offline")

        with monkeypatch.context() as patch:
            patch.setattr(PgsqlStore, "transaction", unavailable)
            patch.setattr(PgsqlStore, "read", unavailable)
            patch.setattr(time, "time_ns", lambda: 8_000_000_000_000_000_000)
            update_field(first, 0x1000, "NOTE", "offline first", "GAME")
        update_field(second, 0x1000, "NOTE", "online second", "GAME")
        with pytest.raises(replication.MetadataConflictError):
            reconcile_metadata(cfg)
        remote = metadata_store(second / "rebrew-functions.toml", backend="pgsql")
        assert remote.read("test")["GAME.0x00001000"]["note"] == "online second"
        local = metadata_store(first / "rebrew-functions.toml", backend="toml")
        assert local.read("test")["GAME.0x00001000"]["note"] == "offline first"

    def test_invalid_remote_path_is_refused_by_the_table(self, tmp_path: Path) -> None:
        import psycopg

        _project(tmp_path)
        store = _store(tmp_path)
        store.write({"format": 3}, "test")
        for key in ("../escape.toml", "/abs.toml", "a//b.toml", "a/.", "a/..", ""):
            with (
                psycopg.connect(_DSN or "") as connection,
                pytest.raises(psycopg.errors.CheckViolation),
            ):
                connection.execute(
                    "INSERT INTO public.rebrew_metadata_documents(project, path, content) "
                    "VALUES (%s, %s, %s)",
                    (store.project, key, "format = 3"),
                )
        assert store.documents(recursive=True) == (store.path,)


@contextlib.contextmanager
def _fresh_database() -> Generator[str]:
    """A new empty database on the test server, dropped afterwards."""
    import psycopg
    from psycopg.conninfo import make_conninfo

    name = f"rebrew_test_{uuid4().hex}"
    with psycopg.connect(_DSN or "", autocommit=True) as admin:
        admin.execute(f'CREATE DATABASE "{name}"')
    try:
        yield make_conninfo(_DSN or "", dbname=name)
    finally:
        with psycopg.connect(_DSN or "", autocommit=True) as admin:
            admin.execute(f'DROP DATABASE "{name}" WITH (FORCE)')


def _sql(dsn: str, *statements: str) -> None:
    import psycopg

    with psycopg.connect(dsn) as connection:
        for statement in statements:
            connection.execute(statement)


def _index_oids(dsn: str) -> dict[str, int]:
    import psycopg

    with psycopg.connect(dsn) as connection:
        rows = connection.execute(
            "SELECT c.relname, c.oid FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
            "WHERE i.indrelid = to_regclass('public.rebrew_metadata_documents')"
        ).fetchall()
    return {str(name): int(oid) for name, oid in rows}


def _global_ddl_lock_holders(dsn: str) -> int:
    import psycopg

    from rebrew.metadata import pgsql

    with psycopg.connect(dsn) as connection:
        row = connection.execute(
            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' "
            "AND classid = %s AND objid = %s AND granted",
            (pgsql._DDL_LOCK >> 32, pgsql._DDL_LOCK & 0xFFFFFFFF),
        ).fetchone()
    return int(row[0]) if row else 0


#: The table as releases up to 6.116.0 created it: unnamed column CHECKs
#: (PostgreSQL names them ``<table>_<column>_check``) and the v4 path CHECK.
_V4_TABLE_DDL = (
    "CREATE TABLE public.rebrew_metadata_documents ("
    "project TEXT NOT NULL, "
    "path TEXT NOT NULL CHECK ({v4}), "
    "content TEXT NOT NULL, "
    "revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0), "
    "schema_version INTEGER NOT NULL DEFAULT 1 CHECK (schema_version = 1), "
    "PRIMARY KEY (project, path))"
)


@pytest.mark.skipif(not _DSN, reason="set REBREW_TEST_PGSQL_DSN for PostgreSQL integration")
class TestPgsqlSchemaOnServer:
    def test_create_reopen_upgrade_then_steady_transactions(self, tmp_path: Path) -> None:
        import psycopg

        from rebrew.metadata import pgsql

        index_names = {name for name, _ddl in pgsql._INDEXES}
        with _fresh_database() as dsn:
            _project(tmp_path, dsn=dsn, project="game")
            store = _store(tmp_path)
            assert store.read("test") == {}
            store.write({"format": 3, "note": "created"}, "test")
            assert index_names <= set(_index_oids(dsn))
            # A new store and connection read the created table back.
            assert _store(tmp_path).read("test") == {"format": 3, "note": "created"}

            # Replace it with the table and indexes an older release left:
            # the v4 path CHECK, no default on revision, a tail index over
            # the wrong key, and a root index without its predicate.
            _sql(
                dsn,
                "DROP TABLE public.rebrew_metadata_documents",
                _V4_TABLE_DDL.format(v4=pgsql._V4_PATH_CHECK),
                "ALTER TABLE public.rebrew_metadata_documents ALTER COLUMN revision DROP DEFAULT",
                "INSERT INTO public.rebrew_metadata_documents "
                "(project, path, content, revision) "
                "VALUES ('game', 'rebrew-functions.toml', 'format = 3', 4)",
                "CREATE INDEX rebrew_metadata_documents_path_tail17 "
                "ON public.rebrew_metadata_documents (path)",
                "CREATE INDEX rebrew_metadata_documents_path_root "
                "ON public.rebrew_metadata_documents (project, path text_pattern_ops)",
            )
            with pytest.raises(MetadataStorageError, match="unsupported"):
                _store(tmp_path).read("test")
            _store(tmp_path).write({"format": 3, "note": "upgraded"}, "test")
            assert _store(tmp_path).read("test") == {"format": 3, "note": "upgraded"}
            assert _store(tmp_path).fingerprint()[0][1] == 5
            with pytest.raises(psycopg.errors.CheckViolation, match="path_check"):
                _sql(
                    dsn,
                    "INSERT INTO public.rebrew_metadata_documents (project, path, content) "
                    "VALUES ('game', 'a/..', '')",
                )

            # Two more transactions: neither rebuilds an index nor takes the
            # lock every project in the database shares.
            before = _index_oids(dsn)
            assert index_names <= set(before)
            for note in ("second", "third"):
                with store.transaction():
                    assert _global_ddl_lock_holders(dsn) == 0
                    store.write({"format": 3, "note": note}, "test")
                assert _index_oids(dsn) == before
            assert _store(tmp_path).read("test") == {"format": 3, "note": "third"}

    @pytest.mark.parametrize(
        "drift",
        [
            # A CHECK under the store's name with another definition.
            (
                "ALTER TABLE public.rebrew_metadata_documents "
                "DROP CONSTRAINT rebrew_metadata_documents_revision_check",
                "ALTER TABLE public.rebrew_metadata_documents "
                "ADD CONSTRAINT rebrew_metadata_documents_revision_check CHECK (revision >= 0)",
            ),
            # An extra CHECK.
            (
                "ALTER TABLE public.rebrew_metadata_documents "
                "ADD CONSTRAINT extra CHECK (content <> '')",
            ),
            # The primary key in the order ON CONFLICT (project, path) cannot infer.
            (
                "ALTER TABLE public.rebrew_metadata_documents "
                "DROP CONSTRAINT rebrew_metadata_documents_pkey",
                "ALTER TABLE public.rebrew_metadata_documents ADD PRIMARY KEY (path, project)",
            ),
            # A column the store does not write.
            ("ALTER TABLE public.rebrew_metadata_documents ADD COLUMN extra TEXT",),
        ],
        ids=["changed-check", "extra-check", "primary-key-order", "extra-column"],
    )
    def test_drifted_table_is_refused_and_left_alone(
        self, tmp_path: Path, drift: tuple[str, ...]
    ) -> None:
        with _fresh_database() as dsn:
            _project(tmp_path, dsn=dsn, project="game")
            _store(tmp_path).write({"format": 3}, "test")
            _sql(dsn, *drift)
            before = _index_oids(dsn)
            with pytest.raises(MetadataStorageError, match="unsupported"):
                _store(tmp_path).read("test")
            with pytest.raises(MetadataStorageError, match="unsupported"):
                _store(tmp_path).write({"format": 3, "note": "x"}, "test")
            assert _index_oids(dsn) == before

    def test_unvalidated_check_is_validated_by_the_next_writer(self, tmp_path: Path) -> None:
        with _fresh_database() as dsn:
            _project(tmp_path, dsn=dsn, project="game")
            _store(tmp_path).write({"format": 3}, "test")
            _sql(
                dsn,
                "ALTER TABLE public.rebrew_metadata_documents "
                "DROP CONSTRAINT rebrew_metadata_documents_revision_check",
                "ALTER TABLE public.rebrew_metadata_documents "
                "ADD CONSTRAINT rebrew_metadata_documents_revision_check "
                "CHECK (revision > 0) NOT VALID",
            )
            with pytest.raises(MetadataStorageError, match="unsupported"):
                _store(tmp_path).read("test")
            _store(tmp_path).write({"format": 3, "note": "x"}, "test")
            assert _store(tmp_path).read("test") == {"format": 3, "note": "x"}

    def test_wrong_index_is_rebuilt_and_correct_ones_kept(self, tmp_path: Path) -> None:
        with _fresh_database() as dsn:
            _project(tmp_path, dsn=dsn, project="game")
            _store(tmp_path).write({"format": 3}, "test")
            # Same name, default operator class: LIKE prefix ranges cannot use it.
            _sql(
                dsn,
                "DROP INDEX public.rebrew_metadata_documents_path_prefix",
                "CREATE INDEX rebrew_metadata_documents_path_prefix "
                "ON public.rebrew_metadata_documents (project, path)",
            )
            before = _index_oids(dsn)
            _store(tmp_path).write({"format": 3, "note": "x"}, "test")
            after = _index_oids(dsn)
            assert after.keys() == before.keys()
            changed = {name for name in before if after[name] != before[name]}
            assert changed == {"rebrew_metadata_documents_path_prefix"}
            before = after
            _store(tmp_path).write({"format": 3, "note": "y"}, "test")
            assert _index_oids(dsn) == before
