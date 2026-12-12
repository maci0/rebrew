"""PostgreSQL metadata contract; integration cases use REBREW_TEST_PGSQL_DSN."""

import contextlib
import copy
import os
from concurrent.futures import ProcessPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4
lazy from collections.abc import Generator

import pytest
import tomlkit

from rebrew.config import load_config
from rebrew.metadata.functions import get_entry, update_field
from rebrew.metadata.pgsql import _CONTENT_CHECK_NAME, PgsqlStore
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
    def test_read_verifies_cached_parse_against_fetched_content(self, tmp_path: Path) -> None:
        # A hand UPDATE pairing new content with the old generated digest
        # (probe) must not keep serving the cached parse: read re-fetches
        # the body and re-hashes it before trusting the cache key.
        import contextlib
        import hashlib

        from rebrew.metadata import pgsql

        pgsql._PGSQL_PARSED_DOCS.clear()
        store = PgsqlStore.__new__(PgsqlStore)
        store.path = tmp_path / "rebrew-functions.toml"
        store.root = tmp_path
        store.project = "proj"
        store.dsn = "x"
        store.key = "rebrew-functions.toml"
        store.identity = ("x", "proj")
        old_sha = hashlib.sha256(b"x = 1\n").hexdigest()
        cache_key = (pgsql._dsn_digest("x"), "rebrew-functions.toml", 1, old_sha)
        with pgsql._PGSQL_PARSED_LOCK:
            pgsql._PGSQL_PARSED_DOCS[cache_key] = {"x": 1}

        class _Cursor:
            def __init__(self, row: Any) -> None:
                self.row = row

            def fetchone(self) -> Any:
                return self.row

        class _Connection:
            def execute(self, sql: str, params: Any = None) -> Any:
                if "content_sha256" in sql and "content," in sql:
                    return _Cursor(("x = 2\n", 1, 1))
                if "content_sha256" in sql:
                    return _Cursor((1, 1, old_sha))
                return _Cursor(("x = 2\n", 1, 1))

        @contextlib.contextmanager
        def _fake() -> Any:
            yield _Connection()

        store._connection = _fake  # type: ignore[method-assign]
        store._present = lambda _c: True  # type: ignore[method-assign]
        assert store.read("test") == {"x": 2}

    @pytest.mark.parametrize(
        "settings",
        [
            None,
            {},
            {"dsn": "service=test"},
            {"dsn": "", "project": "game"},
            {"dsn": "service=test", "project": ""},
            {"dsn": "service=test", "project": "game", "typo": True},
            # Non-loopback without a forcing sslmode (libpq default is prefer).
            {"dsn": "host=db.example.com dbname=rebrew", "project": "game"},
            {"dsn": "postgres://u:p@db.example.com/rebrew", "project": "game"},
            # service= hides the host; sslmode must appear in the DSN string.
            {"dsn": "service=rebrew", "project": "game"},
        ],
    )
    def test_invalid_settings(self, settings: dict[str, str | bool] | None) -> None:
        with pytest.raises(ValueError, match="metadata.pgsql"):
            backend_routes({"backend": "pgsql", "pgsql": settings})

    def test_connection_can_be_configured_before_migration(self) -> None:
        assert backend_routes(
            {
                "backend": "toml",
                "pgsql": {"dsn": "service=rebrew sslmode=require", "project": "game"},
            }
        ) == (("toml",), ("toml",))

    @pytest.mark.parametrize(
        "dsn",
        [
            "host=127.0.0.1 dbname=rebrew",
            "postgresql://127.0.0.1/rebrew",
            "host=/var/run/postgresql dbname=rebrew",
            "host=db.example.com sslmode=require dbname=rebrew",
            "postgres://u:p@db.example.com/rebrew?sslmode=verify-full",
            "service=rebrew sslmode=require",
        ],
    )
    def test_tls_gate_admits_loopback_unix_and_forced_ssl(self, dsn: str) -> None:
        assert backend_routes({"backend": "toml", "pgsql": {"dsn": dsn, "project": "game"}}) == (
            ("toml",),
            ("toml",),
        )

    def test_driver_is_optional_and_error_has_install_hint(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import sys

        from rebrew.metadata import pgsql

        monkeypatch.setitem(sys.modules, "psycopg", None)
        with pytest.raises(MetadataStorageError, match=r"rebrew\[pgsql\]"):
            pgsql._driver()

    def test_schema_absence_is_not_cached(self) -> None:
        # The caller reports a failed catalog read as unavailable; caching it
        # as "no table" would skip validation on this connection's next call.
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
        # ``_ensure_prefix_index`` maintains (prefix, root-partial, three
        # path-tail expression indexes). Prefix-only left root listings
        # scanning until a later present-branch transaction repaired it.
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
        creates = [sql for sql in seen if sql.startswith("CREATE ")]
        creates = [sql for sql in creates if " INDEX " in sql]
        assert len(creates) == 2 + len(pgsql._TAIL_INDEX_DDLS)
        assert any(pgsql._INDEX_NAME in sql for sql in creates)
        assert any(pgsql._ROOT_INDEX_NAME in sql for sql in creates)
        for name, expr in pgsql._TAIL_INDEXES:
            # Covering tail index: ``path`` rides along as a trailing key and
            # ``content_sha256`` (stored generated digest) is INCLUDEd, so
            # ``provisioned_documents_named`` reads its ``(path, digest)``
            # rows from the index (SQLite v11 parity), not a heap fetch each.
            # Plain, not UNIQUE (SQLite parity): the (project, path) primary
            # key already decides path uniqueness, so a unique tail key
            # could never fire beyond it and only taxed every write.
            assert any(
                f"({expr}), path)" in sql
                and name in sql
                and "UNIQUE" not in sql
                and "INCLUDE (content_sha256)" in sql
                for sql in creates
            )
        assert any(sql.startswith("CREATE TABLE") for sql in seen)

    def test_documents_filters_in_sql(self, tmp_path: Path) -> None:
        # ``documents`` pushes the parent filter into SQL (PK prefix
        # project=), not fetching every project row; the fake connection
        # records the query and returns filtered rows.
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
        # neighbours (``/`` then ``0``) only under C collation (under a
        # linguistic collation sibling paths ``my_dir0…``, ``my_dir-…``
        # enter the range), so every comparison and ORDER BY spells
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
        # Recursive: the exact row and the half-open range as separate
        # UNION ALL arms (``prefix`` sorts before ``prefix/``), each an
        # in-order ``text_pattern_ops`` scan; an ``OR`` would force a sort.
        assert "UNION ALL" in seen[1][0] and " OR " not in seen[1][0]
        assert seen[1][1] == ("proj", "my_dir", "proj", "my_dir/", "my_dir0")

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
        # The stored generated column carries digests: the fake returns
        # digests (never bodies), as the INCLUDEd tail index serves them.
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
        # Stored generated digest only: no document body crosses the wire.
        assert "SELECT path, content_sha256" in named[0][0]
        assert "sha256(convert_to(content" not in named[0][0]
        assert "SELECT path, content " not in named[0][0]
        assert named[0][1] == ("proj", "rebrew-libraries.toml", "proj", "/rebrew-libraries.toml")
        store.provisioned_documents_named("weird_name.toml")
        gated = [entry for entry in seen if "right(path, length(%s) + 1)" in entry[0]]
        assert gated and "SELECT path, content_sha256" in gated[0][0]
        assert gated[0][1] == (
            "proj",
            "weird_name.toml",
            "proj",
            "weird_name.toml",
            "/weird_name.toml",
        )
        store._present = lambda _connection: False  # type: ignore[method-assign]
        assert store.provisioned_documents_named("rebrew-libraries.toml") is None
        assert store.provisioned() is False

    def test_provisioned_gate_ignores_only_internal_rebrew_rows(self, tmp_path: Path) -> None:
        # SQLite parity: a table with only internal ``.rebrew/`` state for
        # this project is unprovisioned (None/False), never an empty
        # authoritative token; a non-internal row provisions it. The gate is
        # the C-order complement of ``.rebrew/``, so ``.REBREW/`` counts.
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
        assert "UNION ALL" in gate_sql and " OR " not in gate_sql
        assert gate_params == ("proj", ".rebrew/", "proj", ".rebrew0")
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
                return _Cursor((1, 1, digest) if "content_sha256" in sql else (1, 1))

        @contextlib.contextmanager
        def _fake_connection() -> Any:
            yield _Connection()

        store._connection = _fake_connection  # type: ignore[method-assign]
        store._present = lambda _connection: True  # type: ignore[method-assign]
        before = store.fingerprint()
        content["text"] = "after"
        assert store.fingerprint() != before
        assert "content_sha256" in seen[0] and "sha256(convert_to(content" not in seen[0]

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


def test_dead_pooled_connection_is_dropped_and_reconnected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pooled reader whose server side died must not wedge the block.

    ``reading()`` reuses one connection per identity; without eviction a
    server restart/failover (``closed``) or a mid-transaction error
    (``INERROR``) fails every later read in the block forever. The dead
    handle is closed and replaced once; a live handle is reused as before.
    """
    from typing import override

    from rebrew.metadata import pgsql

    class _TransactionStatus:
        def __init__(self, name: str) -> None:
            self.name = name

        @override
        def __str__(self) -> str:
            return f"TransactionStatus.{self.name}"

    class _FakeConnection:
        def __init__(self, label: str, *, closed: bool = False, status: str = "IDLE") -> None:
            self.label = label
            self.closed = closed
            self.status = _TransactionStatus(status)
            self.executed: list[str] = []
            self.close_calls = 0

        def execute(self, sql: str, params: Any = None) -> Any:
            self.executed.append(sql)
            return SimpleNamespace(fetchone=lambda: None, fetchall=list)

        def close(self) -> None:
            self.close_calls += 1
            self.closed = True

    class _FakeDriver:
        class OperationalError(Exception):
            pass

        class Error(Exception):
            pass

        def __init__(self) -> None:
            self.made: list[str] = []

        def connect(self, dsn: str, *, connect_timeout: int, autocommit: bool) -> Any:
            label = f"conn-{len(self.made)}"
            self.made.append(label)
            return _FakeConnection(label)

    driver = _FakeDriver()
    monkeypatch.setattr(pgsql, "_driver", lambda: driver)
    store = PgsqlStore.__new__(PgsqlStore)
    store.path = tmp_path / "rebrew-functions.toml"
    store.root = tmp_path
    store.project = "proj"
    store.key = "rebrew-functions.toml"
    store.dsn = "fake-dsn"
    store.identity = ("fake-dsn", "proj")
    # ``reading()`` pools one connection per identity for the block's
    # lifetime and closes it at the outermost exit, so a server-side death
    # only wedges reads *inside* a block: the dead handle must be dropped
    # and replaced once, while a live handle is reused untouched.
    with pgsql.reading():
        with store._connection() as live:
            assert live.executed == [
                "SET statement_timeout = '30s'",
                "SET idle_in_transaction_session_timeout = '30s'",
            ]
        with store._connection() as pooled:
            assert pooled is live
            pooled.closed = True
        with store._connection() as conn:
            assert conn is not pooled
        assert pooled.close_calls == 1
        # The replacement is live: reused, not reconnected again.
        with store._connection() as again:
            assert again is conn
        # INERROR (mid-transaction server error) is likewise dead.
        again.status = _TransactionStatus("INERROR")
        with store._connection() as conn2:
            assert conn2 is not again
        assert again.close_calls == 1
    assert driver.made == ["conn-0", "conn-1", "conn-2"]


_TABLE_NAME = "public.rebrew_metadata_documents"
_REVISION_CHECK = "rebrew_metadata_documents_revision_check"


def _deparse(expression: str) -> str:
    """The fake server's CHECK deparse: not the source text, as on PostgreSQL."""
    return "(" + expression.replace(" AND ", ") AND (") + ")"


class _Rows:
    def __init__(self, rows: list[tuple[Any, ...]]) -> None:
        self._rows = rows

    def fetchone(self) -> tuple[Any, ...] | None:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list[tuple[Any, ...]]:
        return self._rows


class _FakeCatalog:
    """A connection whose catalog holds the tables the store's own DDL built.

    Runs ``CREATE TABLE``/``CREATE INDEX``, the ``ALTER TABLE`` CHECK and
    default changes and the ``DROP`` statements on per-table state and
    answers the schema check's catalog reads from it. ``calls`` records each
    statement with its parameters.
    """

    def __init__(self) -> None:
        self.tables: dict[str, dict[str, Any]] = {}
        self.calls: list[tuple[str, Any]] = []
        self.info = SimpleNamespace(server_version=180000)

    @contextlib.contextmanager
    def transaction(self) -> Generator[None]:
        yield

    def public(self) -> dict[str, Any]:
        return self.tables[_TABLE_NAME]

    def execute(self, sql: str, params: Any = None) -> _Rows:
        from rebrew.metadata import pgsql

        self.calls.append((sql, params))
        words = sql.split()
        if sql == "SELECT to_regclass(%s)":
            return _Rows([(params[0] if params[0] in self.tables else None,)])
        if sql.startswith(("SET LOCAL ", "SELECT pg_advisory_xact_lock(")):
            return _Rows([])
        if sql.startswith("CREATE TABLE IF NOT EXISTS "):
            self.tables.setdefault(
                words[5],
                {
                    "columns": [
                        ("project", "text", True, ""),
                        ("path", "text", True, ""),
                        ("content", "text", True, ""),
                        ("revision", "bigint", True, ""),
                        ("schema_version", "integer", True, ""),
                        ("content_sha256", "text", False, "s"),
                    ],
                    "defaults": {"revision": "1", "schema_version": "1"},
                    "pk": ["project", "path"],
                    "pk_valid": True,
                    "checks": {
                        name: [source.removeprefix("CHECK (").removesuffix(")"), True]
                        for name, source in pgsql._CHECKS.items()
                    },
                    "indexes": {},
                },
            )
            return _Rows([])
        if sql.startswith(("CREATE INDEX IF NOT EXISTS ", "CREATE UNIQUE INDEX IF NOT EXISTS ")):
            unique = words[1] == "UNIQUE"
            offset = 8 if unique else 7
            table = self.tables[words[offset]]
            index_name = words[offset - 2]
            table["indexes"].setdefault(index_name, (unique, sql.split(words[offset], 1)[1]))
            return _Rows([])
        if sql.startswith("DROP INDEX IF EXISTS public."):
            self.public()["indexes"].pop(words[4].removeprefix("public."), None)
            return _Rows([])
        if sql.startswith("DROP TABLE "):
            del self.tables[words[2]]
            return _Rows([])
        if sql.startswith("ALTER TABLE "):
            table = self.tables[words[2]]
            if words[3:5] == ["ALTER", "COLUMN"] and words[6:8] == ["SET", "DEFAULT"]:
                table["defaults"][words[5]] = words[8]
            elif words[3:5] == ["ADD", "CONSTRAINT"]:
                expression = sql.split(" CHECK (", 1)[1]
                valid = not expression.endswith(" NOT VALID")
                expression = expression.removesuffix(" NOT VALID").removesuffix(")")
                table["checks"][words[5]] = [expression, valid]
            elif words[3:5] == ["DROP", "CONSTRAINT"]:
                del table["checks"][words[5]]
            elif words[3:5] == ["VALIDATE", "CONSTRAINT"]:
                table["checks"][words[5]][1] = True
            elif words[3:5] == ["DROP", "COLUMN"]:
                table["columns"] = [c for c in table["columns"] if c[0] != words[5]]
                if sql.endswith("CASCADE"):
                    for index in [n for n, s in table["indexes"].items() if words[5] in s[1]]:
                        del table["indexes"][index]
            elif words[3:6] == ["ADD", "COLUMN", "IF"]:
                # ADD COLUMN IF NOT EXISTS <name> ...: a no-op when present.
                # The only column this store adds is the generated digest.
                if all(c[0] != words[8] for c in table["columns"]):
                    table["columns"].append((words[8], "text", False, "s"))
            else:
                raise AssertionError(sql)
            return _Rows([])
        table = self.tables[params[0]]
        if sql == pgsql._COLUMNS_SQL:
            return _Rows(list(table["columns"]))
        if sql == pgsql._DEFAULTS_SQL:
            return _Rows([(c, table["defaults"].get(c)) for c in ("revision", "schema_version")])
        if sql == pgsql._PRIMARY_KEY_SQL:
            return _Rows([(c,) for c in table["pk"]] if table["pk_valid"] else [])
        if sql == pgsql._VALID_CHECKS_SQL:
            return _Rows(
                sorted((f"CHECK {_deparse(e)}",) for e, ok in table["checks"].values() if ok)
            )
        if sql == pgsql._NAMED_CHECKS_SQL:
            return _Rows([(name, _deparse(e)) for name, (e, _valid) in table["checks"].items()])
        if sql == pgsql._INDEX_SHAPES_SQL:
            return _Rows([(name, *shape) for name, shape in table["indexes"].items()])
        raise AssertionError(sql)


def _current_catalog() -> _FakeCatalog:
    """A catalog holding the table and indexes a first-use transaction creates."""
    from rebrew.metadata import pgsql

    catalog = _FakeCatalog()
    catalog.execute(pgsql._DDL)
    for _name, ddl in pgsql._INDEXES:
        catalog.execute(ddl)
    catalog.calls.clear()
    return catalog


def _catalog_store(tmp_path: Path, catalog: _FakeCatalog) -> PgsqlStore:
    store = PgsqlStore.__new__(PgsqlStore)
    store.path = tmp_path / "rebrew-functions.toml"
    store.root = tmp_path
    store.project = "game"
    store.dsn = "fake"
    store.identity = ("fake", "game")

    @contextlib.contextmanager
    def _connection() -> Generator[Any]:
        yield catalog

    store._connection = _connection  # type: ignore[method-assign]
    return store


def _public_ddl(catalog: _FakeCatalog) -> list[tuple[str, Any]]:
    from rebrew.metadata import pgsql

    return [
        (sql, params)
        for sql, params in catalog.calls
        if sql.startswith(("ALTER TABLE public.", "DROP INDEX"))
        or (sql.startswith("CREATE ") and " INDEX " in sql and f"ON {_TABLE_NAME} " in sql)
        or params == (pgsql._DDL_LOCK,)
    ]


#: Drift on a current table, and whether a writer's upgrade repairs it.
_DRIFTS = [
    pytest.param(
        lambda t: t["checks"].update({_REVISION_CHECK: ["revision >= 0", True]}),
        False,
        id="changed-check",
    ),
    pytest.param(
        lambda t: t["checks"].update(extra=["content <> 'x'", True]), False, id="extra-check"
    ),
    pytest.param(
        lambda t: t["checks"].update(extra=["schema_version > 0", True]),
        False,
        id="extra-schema-version-check",
    ),
    # A table from before the empty-content CHECK: absent under its name is
    # the writer's to add (SQLite v14 parity); the ``typeof``-only prior
    # form is replaced in place, like the prior path CHECKs.
    pytest.param(
        lambda t, name=_CONTENT_CHECK_NAME: t["checks"].pop(name), True, id="missing-content-check"
    ),
    pytest.param(
        lambda t, name=_CONTENT_CHECK_NAME: t["checks"].update(
            {name: ["typeof(content) = 'text'", True]}
        ),
        True,
        id="prior-content-check",
    ),
    pytest.param(
        lambda t: t["checks"].update({_REVISION_CHECK: ["revision > 0", False]}),
        True,
        id="unvalidated-check",
    ),
    # Pre-cap tables: the writer replaces the old revision CHECK in place
    # (SQLite v15 parity), NOT VALID so an at-cap row fails validation.
    pytest.param(
        lambda t: t["checks"].update({_REVISION_CHECK: ["revision > 0", True]}),
        True,
        id="pre-cap-revision-check",
    ),
    pytest.param(lambda t: t.update(pk=["path", "project"]), False, id="primary-key-order"),
    pytest.param(lambda t: t.update(pk_valid=False), False, id="invalid-primary-key"),
    pytest.param(lambda t: t["defaults"].pop("revision"), True, id="missing-revision-default"),
    pytest.param(
        lambda t: t["columns"].append(("extra", "text", False, "")), False, id="extra-column"
    ),
    # A table predating the stored generated digest column: readers refuse
    # it (exact-shape parity), a writer adds it in place.
    pytest.param(
        lambda t: t["columns"].pop(t["columns"].index(("content_sha256", "text", False, "s"))),
        True,
        id="missing-digest-column",
    ),
    # A hand-made plain digest column: same name/type/notnull as the
    # generated one, so only ``attgenerated`` distinguishes it. Readers
    # refuse it; a writer replaces it generated (values recomputed
    # from ``content``; the CASCADE rebuilds the tail indexes).
    pytest.param(
        lambda t: t["columns"].__setitem__(
            t["columns"].index(("content_sha256", "text", False, "s")),
            ("content_sha256", "text", False, ""),
        ),
        True,
        id="plain-digest-column",
    ),
]


class TestPgsqlSchemaCatalog:
    """The schema check, upgrade and index repair against a fake catalog, no server.

    ``TestPgsqlSchemaOnServer`` runs the same paths on PostgreSQL when
    ``REBREW_TEST_PGSQL_DSN`` is set; these run everywhere.
    """

    @pytest.fixture(autouse=True)
    def _fresh_references(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.metadata import pgsql

        monkeypatch.setattr(pgsql, "_REFERENCES", {})

    def test_current_table_passes_though_checks_deparse_unlike_their_source(
        self, tmp_path: Path
    ) -> None:
        from rebrew.metadata import pgsql

        catalog = _current_catalog()
        deparsed = catalog.execute(pgsql._VALID_CHECKS_SQL, (_TABLE_NAME,)).fetchall()
        assert ("CHECK (revision > 0) AND (revision < 9223372036854775807)",) in deparsed
        assert _catalog_store(tmp_path, catalog)._present(catalog) is True

    @pytest.mark.parametrize(("drift", "repaired"), _DRIFTS)
    def test_reader_refuses_drift(self, tmp_path: Path, drift: Any, repaired: bool) -> None:
        catalog = _current_catalog()
        drift(catalog.public())
        with pytest.raises(MetadataStorageError, match="unsupported PostgreSQL metadata schema"):
            _catalog_store(tmp_path, catalog)._present(catalog)

    @pytest.mark.parametrize(("drift", "repaired"), _DRIFTS)
    def test_writer_repairs_its_own_drift_and_refuses_the_rest(
        self, tmp_path: Path, drift: Any, repaired: bool
    ) -> None:
        catalog = _current_catalog()
        drift(catalog.public())
        before = copy.deepcopy(catalog.public())
        store = _catalog_store(tmp_path, catalog)
        if repaired:
            with store.transaction():
                pass
            assert catalog.public() == _current_catalog().public()
        else:
            with pytest.raises(MetadataStorageError, match="unsupported"), store.transaction():
                pass
            assert catalog.public() == before
            assert not [sql for sql, _ in _public_ddl(catalog) if "ADD CONSTRAINT" in sql]

    def test_writer_upgrades_a_v4_table_in_place(self, tmp_path: Path) -> None:
        # The table older releases left: the v4 path CHECK, no revision or
        # schema_version CHECK, no revision default, a tail index over the
        # wrong key, a pre-covering tail index, and a root index without its
        # predicate.
        from rebrew.metadata import pgsql

        catalog = _current_catalog()
        table = catalog.public()
        table["checks"] = {pgsql._PATH_CHECK_NAME: [pgsql._V4_PATH_CHECK, True]}
        del table["defaults"]["revision"]
        table["indexes"]["rebrew_metadata_documents_path_tail17"] = (True, " (path)")
        table["indexes"]["rebrew_metadata_documents_path_tail18"] = (
            True,
            " (project, (right(path, 18)))",
        )
        table["indexes"][pgsql._ROOT_INDEX_NAME] = (True, " (project, path text_pattern_ops)")
        store = _catalog_store(tmp_path, catalog)
        with pytest.raises(MetadataStorageError, match="unsupported"):
            store._present(catalog)
        with store.transaction():
            pass
        assert catalog.public() == _current_catalog().public()
        statements = [sql for sql, _params in _public_ddl(catalog)]
        assert [sql for sql in statements if "DROP CONSTRAINT" in sql] == [
            f"ALTER TABLE {_TABLE_NAME} DROP CONSTRAINT {pgsql._PATH_CHECK_NAME}",
        ]
        adds = [sql for sql in statements if "ADD CONSTRAINT" in sql]
        assert len(adds) == len(pgsql._CHECKS)
        assert all(sql.endswith(" NOT VALID") for sql in adds)
        assert sorted(sql.split()[-1] for sql in statements if sql.startswith("DROP INDEX")) == [
            f"public.{pgsql._ROOT_INDEX_NAME}",
            "public.rebrew_metadata_documents_path_tail17",
            "public.rebrew_metadata_documents_path_tail18",
        ]
        assert _catalog_store(tmp_path, catalog)._present(catalog) is True

    def test_writer_does_not_revalidate_an_already_validated_check(self, tmp_path: Path) -> None:
        # ``_upgrade_schema`` runs under the DDL lock on a writer whose
        # ``_present`` rejected the table for another drift (here: no
        # revision default). CHECKs already validated need no re-scan;
        # only a present-but-unvalidated one (crashed ``NOT VALID`` add:
        # ``unvalidated-check`` drift above) is validated.

        catalog = _current_catalog()
        catalog.public()["defaults"].pop("revision")
        store = _catalog_store(tmp_path, catalog)
        with store.transaction():
            pass
        assert catalog.public() == _current_catalog().public()
        statements = [sql for sql, _params in _public_ddl(catalog)]
        assert not [sql for sql in statements if "VALIDATE CONSTRAINT" in sql]
        assert [sql for sql in statements if "SET DEFAULT" in sql] == [
            f"ALTER TABLE {_TABLE_NAME} ALTER COLUMN revision SET DEFAULT 1",
            f"ALTER TABLE {_TABLE_NAME} ALTER COLUMN schema_version SET DEFAULT 1",
        ]

    def test_writer_upgrades_pre_nul_path_and_missing_project_check(self, tmp_path: Path) -> None:
        # Trailing-segment path CHECK without the NUL guard, and no project
        # CHECK: SQLite parity (instr/char(0)) plus validate_pgsql_settings.
        from rebrew.metadata import pgsql

        catalog = _current_catalog()
        table = catalog.public()
        table["checks"] = {
            name: expr
            for name, expr in table["checks"].items()
            if name != pgsql._PROJECT_CHECK_NAME
        }
        table["checks"][pgsql._PATH_CHECK_NAME] = [pgsql._PRE_NUL_PATH_CHECK, True]
        store = _catalog_store(tmp_path, catalog)
        with pytest.raises(MetadataStorageError, match="unsupported"):
            store._present(catalog)
        with store.transaction():
            pass
        assert catalog.public() == _current_catalog().public()
        statements = [sql for sql, _params in _public_ddl(catalog)]
        assert [sql for sql in statements if "DROP CONSTRAINT" in sql] == [
            f"ALTER TABLE {_TABLE_NAME} DROP CONSTRAINT {pgsql._PATH_CHECK_NAME}",
        ]
        adds = [sql for sql in statements if "ADD CONSTRAINT" in sql]
        assert {sql.split()[5] for sql in adds} == {
            pgsql._PATH_CHECK_NAME,
            pgsql._PROJECT_CHECK_NAME,
        }
        assert all(sql.endswith(" NOT VALID") for sql in adds)
        assert _catalog_store(tmp_path, catalog)._present(catalog) is True

    def test_steady_writers_take_no_ddl_lock_and_rebuild_only_a_wrong_index(
        self, tmp_path: Path
    ) -> None:
        from rebrew.metadata import pgsql

        catalog = _current_catalog()
        store = _catalog_store(tmp_path, catalog)
        for _ in range(2):
            with store.transaction():
                pass
        assert _public_ddl(catalog) == []

        # Same name, built but invalid: IF NOT EXISTS alone would keep it.
        catalog.public()["indexes"][pgsql._INDEX_NAME] = (False, " (project, path)")
        with store.transaction():
            pass
        assert _public_ddl(catalog) == [
            ("SELECT pg_advisory_xact_lock(%s)", (pgsql._DDL_LOCK,)),
            (f"DROP INDEX IF EXISTS public.{pgsql._INDEX_NAME}", None),
            (pgsql._INDEX, None),
        ]
        assert catalog.public() == _current_catalog().public()

    def test_writer_adds_missing_empty_content_check(self, tmp_path: Path) -> None:
        # SQLite v14 parity: a table predating the content CHECK is refused
        # by readers and upgraded in place by a writer (NOT VALID + VALIDATE,
        # so a pre-existing empty row would fail validation and roll back).
        from rebrew.metadata import pgsql

        catalog = _current_catalog()
        table = catalog.public()
        del table["checks"][pgsql._CONTENT_CHECK_NAME]
        store = _catalog_store(tmp_path, catalog)
        with pytest.raises(MetadataStorageError, match="unsupported"):
            store._present(catalog)
        with store.transaction():
            pass
        assert catalog.public() == _current_catalog().public()
        adds = [sql for sql, _params in _public_ddl(catalog) if "ADD CONSTRAINT" in sql]
        assert adds == [
            f"ALTER TABLE {_TABLE_NAME} ADD CONSTRAINT {pgsql._CONTENT_CHECK_NAME} "
            "CHECK (content <> '') NOT VALID"
        ]

    def test_concurrent_reference_builds_share_one_cached_shape(self) -> None:
        """Workers racing ``_reference`` must not double-build or corrupt the map."""
        from concurrent.futures import ThreadPoolExecutor

        from rebrew.metadata import pgsql

        catalog = _current_catalog()

        def _build() -> object:
            return pgsql._reference(catalog, "dsn://concurrent")

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: _build(), range(32)))
        assert len({id(item) for item in results}) == 1
        creates = [
            sql for sql, _ in catalog.calls if sql.startswith("CREATE TABLE IF NOT EXISTS pg_temp.")
        ]
        assert len(creates) == 1

    def test_reference_keys_digest_the_dsn_and_stay_bounded(self) -> None:
        """No password lingers in a cache key, and the map cannot grow past its cap."""
        from rebrew.metadata import pgsql

        catalog = _current_catalog()
        dsn = "host=db.local user=rebrew password=s3cr3t dbname=rebrew"
        pgsql._reference(catalog, dsn)
        keys = list(pgsql._REFERENCES)
        assert keys and all("s3cr3t" not in str(key) and dsn not in str(key) for key in keys)
        assert pgsql._dsn_digest(dsn) in {key[0] for key in keys}
        for index in range(pgsql._REFERENCES_MAX + 4):
            pgsql._reference(catalog, f"host=db.local password=pw{index}")
        assert len(pgsql._REFERENCES) <= pgsql._REFERENCES_MAX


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
        # Empty content is refused too (SQLite v14 parity): writers store
        # rendered TOML or "\\n", never ''.
        with (
            psycopg.connect(_DSN or "") as connection,
            pytest.raises(psycopg.errors.CheckViolation, match="content_check"),
        ):
            connection.execute(
                "INSERT INTO public.rebrew_metadata_documents(project, path, content) "
                "VALUES (%s, %s, %s)",
                (store.project, "rebrew-data.toml", ""),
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


def _sql_one(dsn: str, statement: str) -> Any:
    import psycopg

    with psycopg.connect(dsn) as connection:
        row = connection.execute(statement).fetchone()
    return row[0] if row else None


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
    "revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0 AND revision < 9223372036854775807), "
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
            # the wrong key, a pre-covering tail index (no trailing ``path``
            # key), and a root index without its predicate.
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
                "CREATE INDEX rebrew_metadata_documents_path_tail18 "
                "ON public.rebrew_metadata_documents (project, (right(path, 18)))",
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

            # The upgrade also added the empty-content CHECK (SQLite v14
            # parity): pre-upgrade tables carried no content constraint.
            with pytest.raises(psycopg.errors.CheckViolation, match="content_check"):
                _sql(
                    dsn,
                    "INSERT INTO public.rebrew_metadata_documents (project, path, content) "
                    "VALUES ('game', 'empty.toml', '')",
                )
            # The upgrade added the stored generated digest column: the
            # server computed it for the pre-upgrade row and keeps it in
            # step with content writes; a forged value is refused (any
            # attempt to supply a generated column errors).
            assert _sql_one(
                dsn,
                "SELECT content_sha256 = encode(sha256(convert_to(content, 'UTF8')), 'hex') "
                "FROM public.rebrew_metadata_documents "
                "WHERE project = 'game' AND path = 'rebrew-functions.toml'",
            )
            with pytest.raises(psycopg.errors.Error, match="content_sha256"):
                _sql(
                    dsn,
                    "INSERT INTO public.rebrew_metadata_documents "
                    "(project, path, content, content_sha256) "
                    "VALUES ('game', 'forged.toml', 'format = 3', 'deadbeef')",
                )
            # Steady state: neither rebuilds an index nor takes the
            # shared-DDL lock on the next two transactions.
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
                "ADD CONSTRAINT extra CHECK (content <> 'x')",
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
                "CHECK (revision > 0 AND revision < 9223372036854775807) NOT VALID",
            )
            with pytest.raises(MetadataStorageError, match="unsupported"):
                _store(tmp_path).read("test")
            _store(tmp_path).write({"format": 3, "note": "x"}, "test")
            assert _store(tmp_path).read("test") == {"format": 3, "note": "x"}

    @pytest.mark.parametrize(
        "prior_expr", [None, "typeof(content) = 'text'"], ids=["absent", "prior-typeof"]
    )
    def test_empty_content_check_upgrade(self, tmp_path: Path, prior_expr: str | None) -> None:
        # Pre-upgrade tables carried no content CHECK (or, hypothetically,
        # the SQLite ``typeof``-only form under the same name): a writer
        # adds/replaces it; reads refuse the drifted form first.
        with _fresh_database() as dsn:
            _project(tmp_path, dsn=dsn, project="game")
            _store(tmp_path).write({"format": 3}, "test")
            drop = (
                "ALTER TABLE public.rebrew_metadata_documents "
                "DROP CONSTRAINT rebrew_metadata_documents_content_check"
            )
            statements = [drop]
            if prior_expr is not None:
                statements.append(
                    "ALTER TABLE public.rebrew_metadata_documents "
                    f"ADD CONSTRAINT rebrew_metadata_documents_content_check CHECK ({prior_expr})"
                )
            _sql(dsn, *statements)
            import psycopg

            with pytest.raises(MetadataStorageError, match="unsupported"):
                _store(tmp_path).read("test")
            _store(tmp_path).write({"format": 3, "note": "x"}, "test")
            assert _store(tmp_path).read("test") == {"format": 3, "note": "x"}
            with pytest.raises(psycopg.errors.CheckViolation, match="content_check"):
                _sql(
                    dsn,
                    "INSERT INTO public.rebrew_metadata_documents (project, path, content) "
                    "VALUES ('game', 'empty.toml', '')",
                )

    def test_empty_content_row_blocks_upgrade_without_dropping(self, tmp_path: Path) -> None:
        # Validation scans existing rows: an empty body left by a pre-check
        # writer fails the upgrade and stays (reject, never drop rows).
        import psycopg

        with _fresh_database() as dsn:
            _project(tmp_path, dsn=dsn, project="game")
            _store(tmp_path).write({"format": 3}, "test")
            _sql(
                dsn,
                "ALTER TABLE public.rebrew_metadata_documents "
                "DROP CONSTRAINT rebrew_metadata_documents_content_check",
                "INSERT INTO public.rebrew_metadata_documents (project, path, content) "
                "VALUES ('game', 'empty.toml', '')",
            )
            with pytest.raises(MetadataStorageError, match="unsupported"):
                _store(tmp_path).write({"format": 3, "note": "x"}, "test")
            with psycopg.connect(dsn) as connection:
                rows = connection.execute(
                    "SELECT content FROM public.rebrew_metadata_documents WHERE path = 'empty.toml'"
                ).fetchall()
            assert rows == [("",)]

    def test_wrong_index_is_rebuilt_and_correct_ones_kept(self, tmp_path: Path) -> None:
        with _fresh_database() as dsn:
            _project(tmp_path, dsn=dsn, project="game")
            _store(tmp_path).write({"format": 3}, "test")
            # Default operator class: LIKE prefix ranges cannot use it.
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
