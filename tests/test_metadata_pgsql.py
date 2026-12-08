"""PostgreSQL metadata contract; integration cases use REBREW_TEST_PGSQL_DSN."""

import os
from concurrent.futures import ProcessPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
import tomlkit

from rebrew.config import load_config
from rebrew.metadata.functions import get_entry, update_field
from rebrew.metadata.pgsql import PgsqlStore
from rebrew.metadata.sqlite import MetadataStorageError
from rebrew.metadata.storage import backend_routes, metadata_store, metadata_write_lock
from rebrew.metadata_transfer import migrate_metadata

_DSN = os.environ.get("REBREW_TEST_PGSQL_DSN")


def _project(root: Path, *, project: str | None = None, backend: str = "pgsql") -> Any:
    root.mkdir(parents=True, exist_ok=True)
    (root / "src").mkdir(exist_ok=True)
    doc = {
        "project": {"default_target": "game", "shared_dir": ""},
        "targets": {"game": {"binary": "game.exe", "reversed_dir": "src", "module": "GAME"}},
        "metadata": {"backend": backend, "pgsql": {"dsn": _DSN, "project": project or uuid4().hex}},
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

    def test_schema_check_rejects_table_without_constraints(self) -> None:
        from rebrew.metadata import pgsql

        columns = [
            ("project", "text", True),
            ("path", "text", True),
            ("content", "text", True),
            ("revision", "bigint", True),
            ("schema_version", "integer", True),
        ]

        def make_connection(pk_columns: Any, check_defs: Any, defaults: Any = None) -> Any:
            if defaults is None:
                defaults = [("revision", "1"), ("schema_version", "1")]

            class _Cursor:
                def __init__(self, rows: Any) -> None:
                    self._rows = rows

                def fetchone(self) -> Any:
                    r = self._rows
                    return r[0]

                def fetchall(self) -> Any:
                    return self._rows

            class _Connection:
                def execute(self, sql: str, params: Any = None) -> Any:
                    if sql.startswith("SELECT to_regclass"):
                        return _Cursor([("public.rebrew_metadata_documents",)])
                    if "unnest(i.indkey)" in sql:
                        return _Cursor([(name,) for name in pk_columns])
                    if "pg_attrdef" in sql:
                        return _Cursor(defaults)
                    if "pg_attribute" in sql:
                        return _Cursor(columns)
                    if "pg_constraint" in sql:
                        return _Cursor([(defn,) for defn in check_defs])
                    raise AssertionError(sql)

            return _Connection()

        store = pgsql.PgsqlStore.__new__(pgsql.PgsqlStore)
        ok_pk = ["project", "path"]
        ok_checks = [
            "CHECK ((revision > 0))",
            "CHECK ((schema_version = 1))",
            f"CHECK ({pgsql._PATH_CHECK})",
        ]
        connection = make_connection(ok_pk, ok_checks)
        assert store._present(connection) is True

        # A validated schema is remembered on the connection; asking again
        # must not re-run the catalog queries.
        def _not_called(sql: str, params: Any = None) -> Any:
            raise AssertionError(sql)

        connection.execute = _not_called
        assert store._present(connection) is True
        for pk_columns, check_defs in (
            ([], ok_checks),
            (["content"], ok_checks),
            # Rebrew requires the primary-key index columns in project, path order.
            (["path", "project"], ok_checks),
            (ok_pk, []),
            (ok_pk, ["CHECK ((revision < 0))"]),
            (ok_pk, ["CHECK ((schema_version = 1))"]),
            (ok_pk, ok_checks + ["CHECK ((content > ''))"]),
        ):
            with pytest.raises(
                MetadataStorageError, match="unsupported PostgreSQL metadata schema"
            ):
                store._present(make_connection(pk_columns, check_defs))
        # ``write_text`` omits ``revision`` and relies on ``DEFAULT 1``; a
        # table without it (or with a different default) must be rejected
        # here rather than failing the first write.
        for defaults in (
            [("revision", None), ("schema_version", "1")],
            [("revision", "2"), ("schema_version", "1")],
            [("revision", "1"), ("schema_version", None)],
        ):
            with pytest.raises(
                MetadataStorageError, match="unsupported PostgreSQL metadata schema"
            ):
                store._present(make_connection(ok_pk, ok_checks, defaults))

        # Absence is not cached.  A catalog read that fails is reported as
        # unavailable by the caller; remembering it as "no table" would make
        # the next call on this connection skip validation.
        class _Flaky:
            def __init__(self) -> None:
                self.calls = 0

            def execute(self, sql: str, params: Any = None) -> Any:
                self.calls += 1
                if sql.startswith("SELECT to_regclass"):

                    class _Empty:
                        def fetchone(self) -> Any:
                            return (None,)

                    return _Empty()
                raise AssertionError(sql)

        flaky = _Flaky()
        assert store._present(flaky) is False
        assert store._present(flaky) is False
        assert flaky.calls == 2

    def test_schema_check_rejects_unvalidated_checks_and_invalid_pk(self) -> None:
        # A CHECK added NOT VALID has the required definition text but was
        # never validated against existing rows; a primary-key index left
        # invalid by a failed build has the right columns but enforces no
        # uniqueness.  Both must be rejected, so the store filters on
        # convalidated / indisvalid and the empty result fails the match.
        from rebrew.metadata import pgsql

        columns = [
            ("project", "text", True),
            ("path", "text", True),
            ("content", "text", True),
            ("revision", "bigint", True),
            ("schema_version", "integer", True),
        ]
        ok_checks = [
            "CHECK ((revision > 0))",
            "CHECK ((schema_version = 1))",
            f"CHECK ({pgsql._PATH_CHECK})",
        ]

        class _Cursor:
            def __init__(self, rows: Any) -> None:
                self._rows = rows

            def fetchone(self) -> Any:
                return self._rows[0]

            def fetchall(self) -> Any:
                return self._rows

        class _Connection:
            def __init__(self, *, pk_rows: Any, check_rows: Any) -> None:
                self._pk_rows = pk_rows
                self._check_rows = check_rows

            def execute(self, sql: str, params: Any = None) -> Any:
                if sql.startswith("SELECT to_regclass"):
                    return _Cursor([("public.rebrew_metadata_documents",)])
                if "unnest(i.indkey)" in sql:
                    # An invalid PK index contributes no rows once filtered.
                    rows = self._pk_rows if "indisvalid" in sql else []
                    return _Cursor([(name,) for name in rows])
                if "pg_attrdef" in sql:
                    return _Cursor([("revision", "1"), ("schema_version", "1")])
                if "pg_attribute" in sql:
                    return _Cursor(columns)
                if "pg_constraint" in sql:
                    # A NOT VALID check is excluded by the convalidated filter.
                    rows = self._check_rows if "convalidated" in sql else ok_checks
                    return _Cursor([(defn,) for defn in rows])
                raise AssertionError(sql)

        store = pgsql.PgsqlStore.__new__(pgsql.PgsqlStore)
        with pytest.raises(MetadataStorageError, match="unsupported PostgreSQL metadata schema"):
            # Invalid PK index: the indisvalid-filtered query returns no rows.
            store._present_uncached(_Connection(pk_rows=[], check_rows=ok_checks))  # type: ignore[arg-type]
        with pytest.raises(MetadataStorageError, match="unsupported PostgreSQL metadata schema"):
            # NOT VALID checks: the convalidated-filtered query returns none.
            store._present_uncached(_Connection(pk_rows=["project", "path"], check_rows=[]))  # type: ignore[arg-type]

    def test_upgrade_schema_replaces_v4_path_check(self) -> None:
        # A table carrying the v4 canonical-key CHECK (no trailing-segment
        # tests) is rejected by ``_present`` and upgraded in place: the old
        # constraint is dropped and the strengthened one added ``NOT VALID``
        # under the same name, then validated — so no ``_v4``/``_v5`` pair
        # competes, and a violating row makes validation fail and rolls the
        # swap back.  The fake records the DDL; no server here.
        from rebrew.metadata import pgsql

        v4_checks = [
            "CHECK ((revision > 0))",
            "CHECK ((schema_version = 1))",
            f"CHECK ({pgsql._V4_PATH_CHECK})",
        ]

        class _Cursor:
            def __init__(self, rows: Any) -> None:
                self._rows = rows

            def fetchall(self) -> Any:
                return self._rows

            def fetchone(self) -> Any:
                # No prefix-index catalog row: ``_ensure_prefix_index``
                # creates it, which these CHECK-focused tests ignore.
                return self._rows[0] if self._rows else None

        seen: list[str] = []

        class _Connection:
            def execute(self, sql: str, params: Any = None) -> Any:
                seen.append(sql)
                if "pg_constraint" in sql:
                    return _Cursor([(defn,) for defn in v4_checks])
                return _Cursor([])

        store = pgsql.PgsqlStore.__new__(pgsql.PgsqlStore)
        store._upgrade_schema(_Connection())  # type: ignore[arg-type]
        drop = [sql for sql in seen if "DROP CONSTRAINT" in sql]
        add = [sql for sql in seen if "ADD CONSTRAINT" in sql]
        assert len(drop) == 1 and pgsql._PATH_CHECK_NAME in drop[0]
        assert len(add) == 1 and "NOT VALID" in add[0] and pgsql._PATH_CHECK in add[0]
        assert any("VALIDATE CONSTRAINT" in sql for sql in seen)

    def test_upgrade_schema_keeps_current_path_check(self) -> None:
        # A table already carrying the current CHECK needs no swap: only
        # validation runs (no-op), so a re-run of the upgrade is a no-op.
        from rebrew.metadata import pgsql

        current_checks = [
            "CHECK ((revision > 0))",
            "CHECK ((schema_version = 1))",
            f"CHECK ({pgsql._PATH_CHECK})",
        ]

        class _Cursor:
            def __init__(self, rows: Any) -> None:
                self._rows = rows

            def fetchall(self) -> Any:
                return self._rows

            def fetchone(self) -> Any:
                # No prefix-index catalog row: ``_ensure_prefix_index``
                # creates it, which these CHECK-focused tests ignore.
                return self._rows[0] if self._rows else None

        seen: list[str] = []

        class _Connection:
            def execute(self, sql: str, params: Any = None) -> Any:
                seen.append(sql)
                if "pg_constraint" in sql:
                    return _Cursor([(defn,) for defn in current_checks])
                return _Cursor([])

        store = pgsql.PgsqlStore.__new__(pgsql.PgsqlStore)
        store._upgrade_schema(_Connection())  # type: ignore[arg-type]
        assert not [sql for sql in seen if "DROP CONSTRAINT" in sql or "ADD CONSTRAINT" in sql]
        assert any("VALIDATE CONSTRAINT" in sql for sql in seen)

    def test_upgrade_schema_adds_missing_revision_and_schema_checks(self) -> None:
        # A pre-CHECK table (no revision/schema_version CHECKs) previously
        # passed VALIDATE yet kept failing ``_present`` on the missing
        # validated checks, so every transaction rolled back and no writer
        # could repair it.  The upgrade must ADD both, NOT VALID then
        # VALIDATE, alongside the path CHECK.
        from rebrew.metadata import pgsql

        present_checks = [f"CHECK ({pgsql._PATH_CHECK})"]

        class _Cursor:
            def __init__(self, rows: Any) -> None:
                self._rows = rows

            def fetchall(self) -> Any:
                return self._rows

            def fetchone(self) -> Any:
                # No prefix-index catalog row: ``_ensure_prefix_index``
                # creates it, which these CHECK-focused tests ignore.
                return self._rows[0] if self._rows else None

        seen: list[str] = []

        class _Connection:
            def execute(self, sql: str, params: Any = None) -> Any:
                seen.append(sql)
                if "pg_constraint" in sql:
                    return _Cursor([(defn,) for defn in present_checks])
                return _Cursor([])

        store = pgsql.PgsqlStore.__new__(pgsql.PgsqlStore)
        store._upgrade_schema(_Connection())  # type: ignore[arg-type]
        adds = [sql for sql in seen if "ADD CONSTRAINT" in sql]
        validates = [sql for sql in seen if "VALIDATE CONSTRAINT" in sql]
        assert len(adds) == 2
        assert all("NOT VALID" in sql for sql in adds)
        assert any("revision > 0" in sql for sql in adds)
        assert any("schema_version = 1" in sql for sql in adds)
        assert len(validates) == 3
        # ``_present`` also requires DEFAULT 1 on both columns; without
        # SET DEFAULT a default-less table stays rejected after upgrade.
        defaults = [sql for sql in seen if "SET DEFAULT" in sql]
        assert len(defaults) == 2
        assert any("revision SET DEFAULT 1" in sql for sql in defaults)
        assert any("schema_version SET DEFAULT 1" in sql for sql in defaults)

    def test_ensure_prefix_index_rebuilds_invalid_and_skips_valid(self) -> None:
        # ``CREATE INDEX IF NOT EXISTS`` no-ops on an invalid same-name
        # index (a failed build), leaving ``documents()`` scanning, and on
        # a same-name index over the wrong columns/opclasses.  The repair
        # must drop and recreate those, create a missing one, and leave a
        # valid (project, path) text_pattern_ops index untouched.  The fake
        # returns the catalog row ``_ensure_prefix_index`` keys on.
        from rebrew.metadata import pgsql

        tail_def = "CREATE INDEX x ON t (project, (right(path, %d)))"
        valid = (True, "project,path", "text_ops,text_pattern_ops", None, "")
        valid_root = (
            True,
            "project,path",
            "text_ops,text_pattern_ops",
            "position('/'::text IN path) = 0",
            "",
        )
        bad = (False, "project,path", "text_ops,text_pattern_ops", None, "")
        cases = (
            # (prefix row, root row, tail_ok, drops, creates)
            (valid, valid_root, True, 0, 0),
            (bad, valid_root, True, 1, 1),
            ((True, "path,project", "text_pattern_ops,text_ops", None, ""), valid_root, True, 1, 1),
            ((True, "project,path", "text_ops,text_ops", None, ""), valid_root, True, 1, 1),
            (None, valid_root, True, 0, 1),
            # Root partial index: wrong predicate or a plain (unfiltered)
            # index must be dropped and rebuilt with the predicate.
            (valid, (True, "project,path", "text_ops,text_pattern_ops", None, ""), True, 1, 1),
            (valid, None, True, 0, 1),
            # Tail indexes: a definition without ``right(path, N)`` is rebuilt.
            (valid, valid_root, False, 3, 3),
        )
        for prefix_row, root_row, tail_ok, drops, creates in cases:

            class _Cursor:
                def __init__(self, value: Any) -> None:
                    self._value = value

                def fetchone(self) -> Any:
                    return self._value

            seen: list[str] = []

            class _Connection:
                def execute(
                    self,
                    sql: str,
                    params: Any = None,
                    _seen: Any = seen,
                    _prefix_row: Any = prefix_row,
                    _root_row: Any = root_row,
                    _tail_ok: Any = tail_ok,
                ) -> Any:
                    _seen.append(sql)
                    if "pg_index" in sql:
                        qualified = str(params[1]) if params else ""
                        if "path_root" in qualified:
                            return _Cursor(_root_row)
                        if "path_tail" in qualified:
                            definition = (
                                tail_def % int(qualified.rsplit("tail", 1)[1])
                                if _tail_ok
                                else "CREATE INDEX x ON t (project, path)"
                            )
                            return _Cursor((True, "project,", "text_ops,", None, definition))
                        return _Cursor(_prefix_row)
                    return _Cursor(None)

            pgsql._ensure_prefix_index(_Connection())  # type: ignore[arg-type]
            assert len([sql for sql in seen if "DROP INDEX" in sql]) == drops, (
                prefix_row,
                root_row,
            )
            assert len([sql for sql in seen if sql.startswith("CREATE INDEX")]) == creates, (
                prefix_row,
                root_row,
            )

    def test_ensure_prefix_index_rebuilds_wrong_shape_tail_indexes(self) -> None:
        # A same-name tail index that merely mentions ``right(path, N)``
        # -- on ``path`` instead of ``project``, with the wrong opclass,
        # or as the only key -- cannot serve the ``project = %s AND
        # right(path, N) = %s`` lookup, so it must be rebuilt like the
        # invalid and wrong-column plain indexes above.
        from rebrew.metadata import pgsql

        valid = (True, "project,path", "text_ops,text_pattern_ops", None, "")
        valid_root = (
            True,
            "project,path",
            "text_ops,text_pattern_ops",
            "position('/'::text IN path) = 0",
            "",
        )
        modes = (
            # (columns, opclasses, definition template, drops, creates)
            ("project,", "text_ops,", "CREATE INDEX x ON t (project, (right(path, %d)))", 0, 0),
            ("path,", "text_ops,", "CREATE INDEX x ON t (path, (right(path, %d)))", 3, 3),
            (
                "project,",
                "text_pattern_ops,",
                "CREATE INDEX x ON t (project, (right(path, %d)))",
                3,
                3,
            ),
            (",", ",", "CREATE INDEX x ON t ((right(path, %d)))", 3, 3),
        )
        for columns, opclasses, template, drops, creates in modes:
            seen: list[str] = []

            class _Cursor:
                def __init__(self, value: Any) -> None:
                    self._value = value

                def fetchone(self) -> Any:
                    return self._value

            class _Connection:
                def execute(
                    self,
                    sql: str,
                    params: Any = None,
                    _seen: Any = seen,
                    _columns: str = columns,
                    _opclasses: str = opclasses,
                    _template: str = template,
                ) -> Any:
                    _seen.append(sql)
                    if "pg_index" in sql:
                        qualified = str(params[1]) if params else ""
                        if "path_root" in qualified:
                            return _Cursor(valid_root)
                        if "path_tail" in qualified:
                            length = int(qualified.rsplit("tail", 1)[1])
                            return _Cursor((True, _columns, _opclasses, None, _template % length))
                        return _Cursor(valid)
                    return _Cursor(None)

            pgsql._ensure_prefix_index(_Connection())  # type: ignore[arg-type]
            assert len([sql for sql in seen if "DROP INDEX" in sql]) == drops, template
            assert len([sql for sql in seen if sql.startswith("CREATE INDEX")]) == creates, template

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
        original = PgsqlStore.write

        def fail(self: PgsqlStore, doc: dict[str, Any], description: str) -> None:
            if self.path.name == "rebrew-functions.toml":
                raise OSError("connection lost during publication")
            original(self, doc, description)

        with monkeypatch.context() as patch:
            patch.setattr(PgsqlStore, "write", fail)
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

    def test_invalid_remote_path_is_rejected(self, tmp_path: Path) -> None:
        import psycopg

        _project(tmp_path)
        store = _store(tmp_path)
        store.write({"format": 3}, "test")
        with psycopg.connect(_DSN or "") as connection:
            connection.execute(
                "INSERT INTO public.rebrew_metadata_documents(project, path, content) "
                "VALUES (%s, %s, %s)",
                (store.project, "../escape.toml", "format = 3"),
            )
        with pytest.raises(MetadataStorageError, match="invalid.*path"):
            store.documents(recursive=True)
