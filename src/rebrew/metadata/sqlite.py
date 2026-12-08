"""Experimental transactional SQLite persistence for managed metadata documents."""

import contextlib
import logging
import threading
from collections import OrderedDict
lazy import hashlib
lazy import os
lazy import sqlite3
lazy import time
lazy import tomllib
lazy import types
lazy import unicodedata
lazy from collections.abc import Callable, Generator
lazy from pathlib import Path
lazy from typing import Any, cast

lazy from tomlkit.exceptions import ParseError

from rebrew.errors import RebrewError
lazy from rebrew.metadata import lazydoc, rendered_toml
lazy from rebrew.metadata.lazydoc import parse_roundtrip, render
lazy from rebrew.metadata.locking import file_transaction, project_transaction
lazy from rebrew.utils import clone_plain, resolved_path

_SQLITE_PARSED_DOCS: OrderedDict[tuple[str, str, int, str], dict[str, Any]] = OrderedDict()
_SQLITE_PARSED_DOCS_MAX = 8
_SQLITE_PARSED_LOCK = threading.Lock()

__all__ = [
    "BACKUP_RECEIPT_CLOCK_SKEW_TOLERANCE_S",
    "BACKUP_RECEIPT_REL",
    "BACKUP_RECEIPT_STALE_SECONDS",
    "DATABASE_FILENAME",
    "METADATA_TOML_BACKUP_DIRNAME",
    "TOML_BACKUP_DIRNAME",
    "MetadataStorageError",
    "MetadataUnavailableError",
    "SqliteStore",
    "backup_metadata_database",
    "backup_metadata_toml",
    "backup_receipt_age",
    "binsync_state_relpaths",
    "extra_durable_sources",
    "metadata_database_documents",
    "metadata_paths",
    "preserve_displaced",
    "preserve_prune_snapshot",
    "preserve_sqlite_before_prune",
    "prune_backup_generations",
    "read_metadata_database_documents",
    "reading",
    "restore_metadata_database",
    "restore_metadata_toml",
    "rotate_preserved_copy",
    "snapshot_metadata_database",
    "target_binary_relpaths",
    "toml_store_trees",
    "uncarried_backup_references",
    "verify_backup_bundle",
    "verify_backup_manifest",
]

logger = logging.getLogger(__name__)

DATABASE_FILENAME = "rebrew-metadata.sqlite3"
_SCHEMA_VERSION = 8
#: Canonical-key CHECK on ``path``: exactly the shape the writer emits
#: (``Path.relative_to(root).as_posix()``) and the isolated-database reader
#: already enforces — nonempty, relative, no empty/``.``/``..`` segment.
#: Without it a hand-inserted ``''`` row passed every schema check and
#: surfaced through ``documents()`` as the project root itself.  SQLite has
#: no ``split``; the conjuncts are the equivalent substring tests (``LIKE``
#: here is ASCII case-insensitive but the literals are case-free).
#: ``_V4_PATH_CHECK`` is the v4 form; v5 adds the trailing-segment tests
#: (``substr(path, -2)``/``(-3)``), which the v4 ``%/``-anchored conjuncts
#: missed: ``a/.`` and ``a/..`` passed v4 yet ``documents()`` rejects those
#: segments, so a hand-inserted row poisoned every listing of its parent.
_V4_PATH_CHECK = (
    "path <> '' AND path NOT LIKE '/%' AND path NOT LIKE '%/' "
    "AND instr(path, '//') = 0 AND path NOT LIKE '%/./%' "
    "AND path NOT LIKE '%/../%' AND path <> '.' AND path <> '..' "
    "AND substr(path, 1, 2) <> './' AND substr(path, 1, 3) <> '../'"
)
_PATH_CHECK = _V4_PATH_CHECK + " AND substr(path, -2) <> '/.' AND substr(path, -3) <> '/..'"
#: Type guards for schema v6.  SQLite type affinity alone does not store
#: what the columns declare: a BLOB binds into ``content``/``path``
#: unchanged, ``'abc'``/``1.5`` into ``revision``, and ``42`` into
#: ``content`` coerces to text — so ``_row`` stringified a BLOB body into
#: ``b'...'`` (a bogus parse error), a TEXT revision escaped as a bare
#: ``ValueError`` from ``int()``, and a BLOB path crashed ``documents()``
#: with ``TypeError``.  ``typeof(...) = '...'`` CHECKs reject those rows
#: at write time (a rebuild's copy INSERT enforces them too: a legacy
#: row that violates them aborts the upgrade and rolls back, never a
#: silent drop).  STRICT tables are not used: they would still coerce
#: ``42`` into a TEXT column.  ``instr(path, char(0))`` rejects embedded
#: NULs, which ``Path.as_posix()`` can never emit and which truncate in
#: C-facing consumers.  ``1.0`` still binds as integer ``1`` (affinity
#: runs before CHECK), and every writer binds ``str``/``int`` already,
#: so no legitimate row changes meaning.
_PATH_TYPE_CHECK = f"typeof(path) = 'text' AND instr(path, char(0)) = 0 AND ({_PATH_CHECK})"
_REVISION_TYPE_CHECK = "typeof(revision) = 'integer' AND revision > 0"
_CONTENT_TYPE_CHECK = "typeof(content) = 'text'"
_SHA256_TYPE_CHECK = (
    "content_sha256 IS NULL OR (typeof(content_sha256) = 'text' AND length(content_sha256) = 64)"
)
#: The one DDL this store creates (schema v8).  ``content_sha256`` sits BEFORE
#: ``content`` so SQLite stores the 64-byte hash inline in the B-tree leaf page
#: instead of walking overflow pages of multi-megabyte TOML payloads during
#: ``digest()``, ``_read_named_digests()``, and no-op ``write_text()`` checks.
_EXPECTED_DDL = (
    "CREATE TABLE metadata_documents(id INTEGER NOT NULL PRIMARY KEY, "
    f"path TEXT NOT NULL UNIQUE CHECK ({_PATH_TYPE_CHECK}), "
    f"revision INTEGER NOT NULL CHECK ({_REVISION_TYPE_CHECK}), "
    f"content_sha256 TEXT DEFAULT NULL CHECK ({_SHA256_TYPE_CHECK}), "
    f"content TEXT NOT NULL CHECK ({_CONTENT_TYPE_CHECK}))"
)
#: DDL of schema v6/v7 (before inline ``content_sha256``).
_V6_DDL = (
    "CREATE TABLE metadata_documents(id INTEGER NOT NULL PRIMARY KEY, "
    f"path TEXT NOT NULL UNIQUE CHECK ({_PATH_TYPE_CHECK}), "
    f"revision INTEGER NOT NULL CHECK ({_REVISION_TYPE_CHECK}), "
    f"content TEXT NOT NULL CHECK ({_CONTENT_TYPE_CHECK}))"
)
#: Invalidate cached ``content_sha256`` when external SQL updates ``content``
#: without updating ``content_sha256``.
_SHA256_TRIGGER_NAME = "metadata_documents_invalidate_sha256"
_SHA256_TRIGGER_DDL = (
    "CREATE TRIGGER metadata_documents_invalidate_sha256 "
    "AFTER UPDATE OF content ON metadata_documents "
    "WHEN NEW.content_sha256 IS OLD.content_sha256 "
    "BEGIN UPDATE metadata_documents SET content_sha256 = NULL WHERE id = NEW.id; END"
)
#: DDL of schema v5 (the canonical-key CHECK without the type guards).  A
#: v5 database whose rows all carry the declared types — every row this
#: store's writer can have produced — is rebuilt under the v6 DDL in
#: place (see ``_upgrade_v5_schema``); a mistyped row makes the rebuild's
#: INSERT fail and the transaction roll back, leaving the v5 database
#: untouched (reject, never silently drop) like any other drift.
_V5_DDL = (
    "CREATE TABLE metadata_documents(id INTEGER NOT NULL PRIMARY KEY, "
    f"path TEXT NOT NULL UNIQUE CHECK ({_PATH_CHECK}), "
    "revision INTEGER NOT NULL CHECK (revision > 0), "
    "content TEXT NOT NULL)"
)
#: DDL of schema v4 (the canonical-key CHECK without the trailing-segment
#: tests).  A v4 database whose rows all satisfy the v5 CHECK — every row
#: this store's writer can have produced — is rebuilt under the v5 DDL in
#: place (see ``_upgrade_v4_schema``); a row that violates it makes the
#: rebuild's INSERT fail and the transaction roll back, leaving the v4
#: database untouched (reject, never silently drop) like any other drift.
_V4_DDL = (
    "CREATE TABLE metadata_documents(id INTEGER NOT NULL PRIMARY KEY, "
    f"path TEXT NOT NULL UNIQUE CHECK ({_V4_PATH_CHECK}), "
    "revision INTEGER NOT NULL CHECK (revision > 0), "
    "content TEXT NOT NULL)"
)
#: DDL of schema v3/v2 (the same table without the canonical-key CHECK).
#: A v3 database whose rows all satisfy the current CHECK is rebuilt under
#: the current DDL in place (see ``_upgrade_v3_schema``); a row that
#: violates it makes the rebuild's INSERT fail and the transaction roll
#: back, leaving the v3 database untouched (reject, never silently drop)
#: like any other drift.
_V3_DDL = (
    "CREATE TABLE metadata_documents(id INTEGER NOT NULL PRIMARY KEY, "
    "path TEXT NOT NULL UNIQUE, revision INTEGER NOT NULL CHECK (revision > 0), "
    "content TEXT NOT NULL)"
)
#: Expression indexes on the last ``len(name) + 1`` characters of ``path``
#: for each managed document name (``_TAIL_LENGTHS``).  An equality on that
#: tail (plus ``path = name`` for the root case) replaces the unindexable
#: ``path LIKE '%/' || name`` scan in ``_read_named_digests`` and, unlike
#: ``LIKE``, is case-sensitive, so a decoy ``Rebrew-Libraries.toml`` document
#: no longer leaks into the digest token.  SQLite matches an expression index
#: only for the identical expression, so each distinct tail length needs its
#: own index; the lengths are ``len(name) + 1`` for the four names in
#: ``rebrew.metadata.files.METADATA_FILENAMES`` (pinned by test, since this
#: module cannot import that module without a cycle).  Schema v3 adds only
#: these indexes over v2, so that upgrade is ``CREATE INDEX`` inside the
#: writer transaction, chaining into the v4 rebuild (see
#: ``_upgrade_v2_schema``/``_upgrade_v3_schema``); a database without them
#: is rejected by ``_check_schema`` like any other drift.
_TAIL_LENGTHS = (17, 18, 22)
_INDEX_DDLS = tuple(
    f"CREATE INDEX metadata_documents_path_tail{length} "
    f"ON metadata_documents(substr(path, -{length}))"
    for length in _TAIL_LENGTHS
)
_INDEX_NAMES = tuple(f"metadata_documents_path_tail{length}" for length in _TAIL_LENGTHS)
#: Partial index for the root-level listing (``documents()`` with
#: ``prefix == '.'`` and ``recursive=False``): ``instr(path, '/') = 0``
#: cannot use the ``path`` UNIQUE index as a range, so the listing scanned
#: every row through a covering index (2 ms at 50k nested rows).
#: Schema v7 adds only this index over v6 (table DDL unchanged), so a v6
#: database upgrades by ``CREATE INDEX`` in the writer transaction, and
#: the v5-or-earlier rebuild chain stamps v6 then chains into the same
#: index-only step (see ``_upgrade_v6_schema``).
_ROOT_INDEX_DDL = (
    "CREATE INDEX metadata_documents_path_root "
    "ON metadata_documents(path) WHERE instr(path, '/') = 0"
)
_ROOT_INDEX_NAME = "metadata_documents_path_root"
_NAMED_DIGESTS_SQL = {
    17: (
        "SELECT path, content_sha256 FROM metadata_documents "
        "WHERE path = ? OR substr(path, -17) = ? ORDER BY path"
    ),
    18: (
        "SELECT path, content_sha256 FROM metadata_documents "
        "WHERE path = ? OR substr(path, -18) = ? ORDER BY path"
    ),
    22: (
        "SELECT path, content_sha256 FROM metadata_documents "
        "WHERE path = ? OR substr(path, -22) = ? ORDER BY path"
    ),
}
#: DDL of the 6.24.0 store (``path`` was the primary key, no surrogate ``id``).
#: Databases with this exact DDL are upgraded in place on first open: the
#: table is rebuilt under the new DDL, preserving every (path, revision,
#: content) row, so an upgrade is not a data loss and needs no manual
#: ``rebrew metadata migrate``.  Any other DDL is still rejected.
_LEGACY_DDL = (
    "CREATE TABLE metadata_documents(path TEXT NOT NULL PRIMARY KEY, "
    "revision INTEGER NOT NULL CHECK (revision > 0), content TEXT NOT NULL)"
)
_CONNECTIONS = threading.local()


_BACKUP_TABLES = frozenset(
    {
        "metadata_documents_v3",
        "metadata_documents_v4",
        "metadata_documents_v5",
        "metadata_documents_v7",
    }
)


def _allowed_schema_objects() -> set[tuple[str, str]]:
    return {
        ("table", "metadata_documents"),
        *zip(("index",) * len(_INDEX_NAMES), _INDEX_NAMES, strict=True),
        ("index", _ROOT_INDEX_NAME),
        ("index", "sqlite_autoindex_metadata_documents_1"),
        ("trigger", _SHA256_TRIGGER_NAME),
    }


def _reject_extra_schema_objects(
    connection: sqlite3.Connection, location: Path, version: int
) -> None:
    # ``NOT LIKE 'sqlite_%'`` would filter out decoys such as ``sqliteXevil``
    # (``_`` is a wildcard), letting a hand-added object pass this check;
    # compare the prefix literally instead.
    objects = connection.execute(
        "SELECT type, name FROM sqlite_master WHERE substr(name, 1, 7) != 'sqlite_'"
    ).fetchall()
    if [obj for obj in objects if obj not in _allowed_schema_objects()]:
        raise MetadataStorageError(f"{location}: unsupported metadata schema {version}")


def _check_database_schema(
    connection: sqlite3.Connection, location: Path, *, allow_unprovisioned: bool = False
) -> bool:
    """Validate the Rebrew schema, or return False for an allowed empty database."""
    version = connection.execute("PRAGMA user_version").fetchone()[0]
    if allow_unprovisioned and version == 0:
        # A first writer can commit between statements. Read both values from
        # the same snapshot before deciding whether this file is unprovisioned.
        version, has_schema = connection.execute(
            "SELECT user_version, EXISTS(SELECT 1 FROM sqlite_master) FROM pragma_user_version"
        ).fetchone()
        if version == 0:
            if has_schema:
                raise MetadataStorageError(f"{location}: not a Rebrew metadata database")
            return False
    if version != _SCHEMA_VERSION:
        raise MetadataStorageError(f"{location}: unsupported metadata schema {version}")
    row = connection.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='metadata_documents'"
    ).fetchone()
    if row is None or " ".join(str(row[0]).split()) != _EXPECTED_DDL:
        raise MetadataStorageError(f"{location}: unsupported metadata schema {version}")
    _reject_extra_schema_objects(connection, location, version)
    indexes = {
        str(name): " ".join(str(sql).split())
        for name, sql in connection.execute(
            "SELECT name, sql FROM sqlite_master WHERE type='index'"
        ).fetchall()
    }
    expected = dict(zip(_INDEX_NAMES, _INDEX_DDLS, strict=True))
    expected[_ROOT_INDEX_NAME] = _ROOT_INDEX_DDL
    if any(indexes.get(name) != ddl for name, ddl in expected.items()):
        raise MetadataStorageError(f"{location}: unsupported metadata schema {version}")
    trigger = connection.execute(
        "SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?",
        (_SHA256_TRIGGER_NAME,),
    ).fetchone()
    if trigger is None or " ".join(str(trigger[0]).split()) != _SHA256_TRIGGER_DDL:
        raise MetadataStorageError(f"{location}: unsupported metadata schema {version}")
    return True


def _backfill_content_sha256(connection: sqlite3.Connection) -> None:
    """Populate inline ``content_sha256`` for rows migrated from older schemas."""
    updates = [
        (hashlib.sha256(str(content).encode("utf-8")).hexdigest(), int(row_id))
        for row_id, content in connection.execute(
            "SELECT id, content FROM metadata_documents WHERE content_sha256 IS NULL"
        ).fetchall()
    ]
    if updates:
        connection.executemany(
            "UPDATE metadata_documents SET content_sha256 = ? WHERE id = ?",
            updates,
        )


def _migrate_legacy_schema(connection: sqlite3.Connection, location: Path) -> None:
    """Rebuild a 6.24.0-era database under the current DDL, preserving rows.

    Runs inside the caller's ``BEGIN IMMEDIATE`` transaction, so a failure
    rolls back and leaves the original table untouched.  The legacy table has
    ``(path, revision, content)``; the new table adds a surrogate ``id`` (rowid
    alias) and keeps ``path`` UNIQUE.  Rows are copied in ``path`` order so
    ``id`` is deterministic.
    """
    tables = connection.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    others = {name for (name,) in tables if name != "metadata_documents"}
    if others:
        raise MetadataStorageError(f"{location}: unsupported metadata schema 1")
    connection.execute("ALTER TABLE metadata_documents RENAME TO metadata_documents_legacy")
    connection.execute(_EXPECTED_DDL)
    connection.execute(
        "INSERT INTO metadata_documents(path, revision, content) "
        "SELECT path, revision, content FROM metadata_documents_legacy ORDER BY path"
    )
    # The INSERT is the only copy of these rows, and the source table is about
    # to be dropped.  Compare the logical rows, not just the count: a row
    # whose path or revision did not survive must roll the rename back.
    drifted = connection.execute(
        "SELECT path FROM metadata_documents_legacy AS source "
        "WHERE NOT EXISTS ("
        "SELECT 1 FROM metadata_documents AS copied "
        "WHERE copied.path = source.path AND copied.revision = source.revision "
        "AND copied.content = source.content)"
    ).fetchone()
    if drifted is not None:
        raise MetadataStorageError(f"{location}: legacy metadata migration dropped {drifted[0]!r}")
    connection.execute("DROP TABLE metadata_documents_legacy")
    _backfill_content_sha256(connection)
    for ddl in _INDEX_DDLS:
        connection.execute(ddl)
    connection.execute(_ROOT_INDEX_DDL)
    connection.execute(_SHA256_TRIGGER_DDL)
    connection.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")
    # A legacy database may carry stray indexes from the old UNIQUE/PK; the
    # rebuild above drops them with the old table, so only the new
    # autoindex and the path-tail index remain.  Verify no extra survives.
    _reject_extra_schema_objects(connection, location, 1)


def _upgrade_v2_schema(connection: sqlite3.Connection, location: Path) -> None:
    """Add the path-tail indexes to a schema-v2 database, then rebuild as v6.

    Runs inside the caller's ``BEGIN IMMEDIATE`` transaction, so a failure
    rolls back and leaves the v2 database untouched.  Only a database with
    the exact v2 table DDL (unchanged in v3) and no other objects is
    eligible; anything else (including a v2 database already carrying the
    indexes under a wrong definition) is rejected rather than trusted.
    After adding the indexes it chains into ``_upgrade_v3_schema`` in the
    same transaction, so a v2 database lands directly on the v6 DDL.
    """
    row = connection.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='metadata_documents'"
    ).fetchone()
    if row is None or " ".join(str(row[0]).split()) != _V3_DDL:
        raise MetadataStorageError(f"{location}: unsupported metadata schema 2")
    extra = connection.execute(
        "SELECT type, name FROM sqlite_master "
        "WHERE substr(name, 1, 7) != 'sqlite_' AND NOT (type='table' AND name='metadata_documents') "
        "AND NOT (type='index' AND name='sqlite_autoindex_metadata_documents_1')"
    ).fetchall()
    if extra:
        raise MetadataStorageError(f"{location}: unsupported metadata schema 2")
    for ddl in _INDEX_DDLS:
        connection.execute(ddl)
    # Chain on to the current DDL in the same transaction: the v2 table
    # DDL is the v3 DDL, so only the version stamp distinguishes the stop.
    # The v3 rebuild re-checks eligibility against the now-present
    # indexes and rebuilds under the next DDL, whose own rebuild chains
    # onward the same way to the current v6 DDL.
    connection.execute("PRAGMA user_version = 3")
    _upgrade_v3_schema(connection, location)


def _rebuild_metadata_schema(
    connection: sqlite3.Connection,
    location: Path,
    *,
    from_version: int,
    from_ddl: str,
    to_ddl: str,
    backup_table: str,
    stamp_version_first: bool = False,
) -> None:
    """Rebuild one schema step, preserving every row or raising for rollback.

    Only a database with the exact *from_ddl* table DDL, the three
    path-tail indexes and no other objects is eligible.  The copy
    ``INSERT`` itself enforces the target CHECK guards, so a row the
    target DDL forbids aborts the rebuild instead of being dropped or
    trusted.  Runs inside the caller's ``BEGIN IMMEDIATE`` transaction:
    a failure rolls back and leaves the source database untouched.
    """
    # ``backup_table`` is interpolated into SQL below; only the three
    # known backup names may reach it.  A real check, not ``assert``: an
    # optimized interpreter strips assertions and the interpolation
    # would run unchecked.
    if backup_table not in _BACKUP_TABLES:
        raise MetadataStorageError(f"{location}: unknown metadata backup table {backup_table!r}")
    row = connection.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='metadata_documents'"
    ).fetchone()
    if row is None or " ".join(str(row[0]).split()) != from_ddl:
        raise MetadataStorageError(f"{location}: unsupported metadata schema {from_version}")
    _reject_extra_schema_objects(connection, location, from_version)
    connection.execute(f"ALTER TABLE metadata_documents RENAME TO {backup_table}")
    connection.execute(to_ddl)
    connection.execute(
        "INSERT INTO metadata_documents(id, path, revision, content) "  # noqa: S608
        f"SELECT id, path, revision, content FROM {backup_table} ORDER BY id"
    )
    drifted = connection.execute(
        f"SELECT path FROM {backup_table} AS source "  # noqa: S608
        "WHERE NOT EXISTS ("
        "SELECT 1 FROM metadata_documents AS copied "
        "WHERE copied.id = source.id AND copied.path = source.path "
        "AND copied.revision = source.revision AND copied.content = source.content)"
    ).fetchone()
    if drifted is not None:
        raise MetadataStorageError(
            f"{location}: v{from_version} metadata migration dropped {drifted[0]!r}"
        )
    connection.execute(f"DROP TABLE {backup_table}")
    for ddl in _INDEX_DDLS:
        connection.execute(ddl)
    to_version = from_version + 1
    if stamp_version_first:
        connection.execute(f"PRAGMA user_version = {to_version}")
        _reject_extra_schema_objects(connection, location, from_version)
    else:
        _reject_extra_schema_objects(connection, location, from_version)
        connection.execute(f"PRAGMA user_version = {to_version}")


def _upgrade_v3_schema(connection: sqlite3.Connection, location: Path) -> None:
    """Rebuild a schema-v3 database under the v4 DDL, preserving every row.

    The copy ``INSERT`` itself enforces the path CHECK, so a v3 row with a
    non-canonical key aborts the upgrade instead of being dropped or
    trusted.  The v4 rebuild then chains onward to the current DDL in the
    same transaction, so a v3 database lands directly on v6.
    """
    _rebuild_metadata_schema(
        connection,
        location,
        from_version=3,
        from_ddl=_V3_DDL,
        to_ddl=_V4_DDL,
        backup_table="metadata_documents_v3",
    )
    _upgrade_v4_schema(connection, location)


def _upgrade_v4_schema(connection: sqlite3.Connection, location: Path) -> None:
    """Rebuild a schema-v4 database under the v5 DDL, preserving every row.

    The copy ``INSERT`` itself enforces the strengthened path CHECK, so a
    v4 row with a trailing ``/.``/``/..`` segment aborts the upgrade
    instead of being dropped or trusted.  The v5 rebuild then chains
    onward to the current DDL in the same transaction, so a v4 database
    lands directly on v6.
    """
    _rebuild_metadata_schema(
        connection,
        location,
        from_version=4,
        from_ddl=_V4_DDL,
        to_ddl=_V5_DDL,
        backup_table="metadata_documents_v4",
    )
    _upgrade_v5_schema(connection, location)


def _upgrade_v5_schema(connection: sqlite3.Connection, location: Path) -> None:
    """Rebuild a schema-v5 database under the v6 DDL, preserving every row.

    The copy ``INSERT`` itself enforces the type guards, so a v5 row whose
    ``path``/``content`` is a BLOB or whose ``revision`` is TEXT/REAL
    aborts the upgrade instead of being dropped or trusted.
    """
    _rebuild_metadata_schema(
        connection,
        location,
        from_version=5,
        from_ddl=_V5_DDL,
        to_ddl=_V6_DDL,
        backup_table="metadata_documents_v5",
        stamp_version_first=True,
    )
    _upgrade_v6_schema(connection, location)


def _upgrade_v6_schema(connection: sqlite3.Connection, location: Path) -> None:
    """Add the root-level partial index to a schema-v6 database, then upgrade to v8."""
    row = connection.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='metadata_documents'"
    ).fetchone()
    if row is None or " ".join(str(row[0]).split()) != _V6_DDL:
        raise MetadataStorageError(f"{location}: unsupported metadata schema 6")
    objects = connection.execute(
        "SELECT type, name FROM sqlite_master WHERE substr(name, 1, 7) != 'sqlite_'"
    ).fetchall()
    allowed_v6 = {
        ("table", "metadata_documents"),
        *zip(("index",) * len(_INDEX_NAMES), _INDEX_NAMES, strict=True),
        ("index", "sqlite_autoindex_metadata_documents_1"),
    }
    if [obj for obj in objects if obj not in allowed_v6]:
        raise MetadataStorageError(f"{location}: unsupported metadata schema 6")
    indexes = {
        str(name): " ".join(str(sql).split())
        for name, sql in connection.execute(
            "SELECT name, sql FROM sqlite_master WHERE type='index'"
        ).fetchall()
    }
    expected = dict(zip(_INDEX_NAMES, _INDEX_DDLS, strict=True))
    if any(indexes.get(name) != ddl for name, ddl in expected.items()):
        raise MetadataStorageError(f"{location}: unsupported metadata schema 6")
    connection.execute(_ROOT_INDEX_DDL)
    connection.execute("PRAGMA user_version = 7")
    _upgrade_v7_schema(connection, location)


def _upgrade_v7_schema(connection: sqlite3.Connection, location: Path) -> None:
    """Rebuild a schema-v7 database under schema v8 with inline ``content_sha256``."""
    row = connection.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='metadata_documents'"
    ).fetchone()
    if row is None or " ".join(str(row[0]).split()) != _V6_DDL:
        raise MetadataStorageError(f"{location}: unsupported metadata schema 7")
    objects = connection.execute(
        "SELECT type, name FROM sqlite_master WHERE substr(name, 1, 7) != 'sqlite_'"
    ).fetchall()
    allowed_v7 = {
        ("table", "metadata_documents"),
        *zip(("index",) * len(_INDEX_NAMES), _INDEX_NAMES, strict=True),
        ("index", _ROOT_INDEX_NAME),
        ("index", "sqlite_autoindex_metadata_documents_1"),
    }
    if [obj for obj in objects if obj not in allowed_v7]:
        raise MetadataStorageError(f"{location}: unsupported metadata schema 7")
    indexes = {
        str(name): " ".join(str(sql).split())
        for name, sql in connection.execute(
            "SELECT name, sql FROM sqlite_master WHERE type='index'"
        ).fetchall()
    }
    expected = dict(zip(_INDEX_NAMES, _INDEX_DDLS, strict=True))
    expected[_ROOT_INDEX_NAME] = _ROOT_INDEX_DDL
    if any(indexes.get(name) != ddl for name, ddl in expected.items()):
        raise MetadataStorageError(f"{location}: unsupported metadata schema 7")
    _rebuild_metadata_schema(
        connection,
        location,
        from_version=7,
        from_ddl=_V6_DDL,
        to_ddl=_EXPECTED_DDL,
        backup_table="metadata_documents_v7",
    )
    _backfill_content_sha256(connection)
    connection.execute(_ROOT_INDEX_DDL)
    connection.execute(_SHA256_TRIGGER_DDL)
    connection.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")
    _reject_extra_schema_objects(connection, location, 7)


def _has_upgradable_schema(location: Path, version: int, ddl: str) -> bool:
    try:
        with contextlib.closing(
            sqlite3.connect(location.as_uri() + "?mode=ro", uri=True, timeout=30)
        ) as connection:
            if connection.execute("PRAGMA user_version").fetchone()[0] != version:
                return False
            row = connection.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='metadata_documents'"
            ).fetchone()
            if row is None or " ".join(str(row[0]).split()) != ddl:
                return False
            objects = connection.execute(
                "SELECT type, name FROM sqlite_master WHERE substr(name, 1, 7) != 'sqlite_'"
            ).fetchall()
            return not [obj for obj in objects if obj not in _allowed_schema_objects()]
    except sqlite3.Error as exc:
        # A present-but-unreadable database is not "no upgrade path": the
        # caller re-raises its schema error, so name the probe failure here
        # instead of letting it read as a plain schema mismatch.
        logger.warning("metadata schema probe failed for %s (v%s): %s", location, version, exc)
        return False


def _is_upgradable_v5(location: Path) -> bool:
    """Whether *location* is a schema-v5 database eligible for the v6 rebuild."""
    return _has_upgradable_schema(location, 5, _V5_DDL)


def _is_upgradable_v6(location: Path) -> bool:
    """Whether *location* is a schema-v6 database eligible for the v7->v8 upgrade."""
    try:
        with contextlib.closing(
            sqlite3.connect(location.as_uri() + "?mode=ro", uri=True, timeout=30)
        ) as connection:
            if connection.execute("PRAGMA user_version").fetchone()[0] != 6:
                return False
            row = connection.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='metadata_documents'"
            ).fetchone()
            if row is None or " ".join(str(row[0]).split()) != _V6_DDL:
                return False
            objects = connection.execute(
                "SELECT type, name FROM sqlite_master WHERE substr(name, 1, 7) != 'sqlite_'"
            ).fetchall()
            allowed_v6 = {
                ("table", "metadata_documents"),
                *zip(("index",) * len(_INDEX_NAMES), _INDEX_NAMES, strict=True),
                ("index", "sqlite_autoindex_metadata_documents_1"),
            }
            if [obj for obj in objects if obj not in allowed_v6]:
                return False
            indexes = {
                str(name): " ".join(str(sql).split())
                for name, sql in connection.execute(
                    "SELECT name, sql FROM sqlite_master WHERE type='index'"
                ).fetchall()
            }
            expected = dict(zip(_INDEX_NAMES, _INDEX_DDLS, strict=True))
            return all(indexes.get(name) == ddl for name, ddl in expected.items())
    except sqlite3.Error as exc:
        logger.warning("metadata schema probe failed for %s (v6): %s", location, exc)
        return False


def _is_upgradable_v7(location: Path) -> bool:
    """Whether *location* is a schema-v7 database eligible for the v8 rebuild."""
    try:
        with contextlib.closing(
            sqlite3.connect(location.as_uri() + "?mode=ro", uri=True, timeout=30)
        ) as connection:
            if connection.execute("PRAGMA user_version").fetchone()[0] != 7:
                return False
            row = connection.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='metadata_documents'"
            ).fetchone()
            if row is None or " ".join(str(row[0]).split()) != _V6_DDL:
                return False
            objects = connection.execute(
                "SELECT type, name FROM sqlite_master WHERE substr(name, 1, 7) != 'sqlite_'"
            ).fetchall()
            allowed_v7 = {
                ("table", "metadata_documents"),
                *zip(("index",) * len(_INDEX_NAMES), _INDEX_NAMES, strict=True),
                ("index", _ROOT_INDEX_NAME),
                ("index", "sqlite_autoindex_metadata_documents_1"),
            }
            if [obj for obj in objects if obj not in allowed_v7]:
                return False
            indexes = {
                str(name): " ".join(str(sql).split())
                for name, sql in connection.execute(
                    "SELECT name, sql FROM sqlite_master WHERE type='index'"
                ).fetchall()
            }
            expected = dict(zip(_INDEX_NAMES, _INDEX_DDLS, strict=True))
            expected[_ROOT_INDEX_NAME] = _ROOT_INDEX_DDL
            return all(indexes.get(name) == ddl for name, ddl in expected.items())
    except sqlite3.Error as exc:
        logger.warning("metadata schema probe failed for %s (v7): %s", location, exc)
        return False


def _is_upgradable_v4(location: Path) -> bool:
    """Whether *location* is a schema-v4 database eligible for the v5 rebuild."""
    return _has_upgradable_schema(location, 4, _V4_DDL)


def _is_upgradable_v3(location: Path) -> bool:
    """Whether *location* is a schema-v3 database eligible for the current rebuild."""
    return _has_upgradable_schema(location, 3, _V3_DDL)


def _is_migratable_legacy(location: Path) -> bool:
    """Whether *location* is a 6.24.0 database eligible for in-place upgrade."""
    try:
        with contextlib.closing(
            sqlite3.connect(location.as_uri() + "?mode=ro", uri=True, timeout=30)
        ) as connection:
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version != 1:
                return False
            row = connection.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='metadata_documents'"
            ).fetchone()
            return row is not None and " ".join(str(row[0]).split()) == _LEGACY_DDL
    except sqlite3.Error as exc:
        logger.warning("metadata schema probe failed for %s (legacy): %s", location, exc)
        return False


def _is_upgradable_v2(location: Path) -> bool:
    """Whether *location* is a schema-v2 database eligible for the index upgrade."""
    try:
        with contextlib.closing(
            sqlite3.connect(location.as_uri() + "?mode=ro", uri=True, timeout=30)
        ) as connection:
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version != 2:
                return False
            row = connection.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='metadata_documents'"
            ).fetchone()
            if row is None or " ".join(str(row[0]).split()) != _V3_DDL:
                return False
            extra = connection.execute(
                "SELECT type, name FROM sqlite_master "
                "WHERE substr(name, 1, 7) != 'sqlite_' AND NOT (type='table' AND name='metadata_documents') "
                "AND NOT (type='index' AND name='sqlite_autoindex_metadata_documents_1')"
            ).fetchall()
            return not extra
    except sqlite3.Error as exc:
        logger.warning("metadata schema probe failed for %s (v2): %s", location, exc)
        return False


class MetadataStorageError(RebrewError, ValueError):
    """A metadata database is corrupt, incompatible, inaccessible or busy."""


class MetadataUnavailableError(MetadataStorageError):
    """A backend cannot currently be reached; another configured reader may be used."""


def _connections() -> dict[Path, sqlite3.Connection]:
    connections: dict[Path, sqlite3.Connection] | None = getattr(_CONNECTIONS, "active", None)
    if connections is None:
        connections = {}
        _CONNECTIONS.active = connections
    return connections


_NamedDocuments = tuple[tuple[str, str], ...]
_DatabaseVersion = tuple[int, int, int, int]
_NamedCache = dict[str, tuple[_DatabaseVersion, _NamedDocuments | None]]
#: The connection, the ``(st_dev, st_ino)`` it opened, and its named-document digests.
_Reader = tuple[
    sqlite3.Connection,
    tuple[int, int],
    _NamedCache,
]


@contextlib.contextmanager
def reading() -> Generator[None]:
    """Keep one read-only connection per database for the reads of this thread inside.

    Without it every read opens a connection and checks the schema again. A
    connection is opened and checked at its first read, opened again when the
    database file is replaced, and closed when the outermost block exits, also on
    error. Between statements it holds no lock (autocommit), so a write in the
    block commits without waiting on it, and the next read sees that write.
    """
    if getattr(_CONNECTIONS, "readers", None) is not None:
        yield
        return
    readers: dict[Path, _Reader] = {}
    _CONNECTIONS.readers = readers
    try:
        yield
    finally:
        _CONNECTIONS.readers = None
        for connection, _identity, _documents in readers.values():
            # One failed close must not strand the remaining connections:
            # in a long-lived worker each stranded reader pins its fd and
            # shm/wal pair for the process lifetime.
            with contextlib.suppress(OSError):
                connection.close()


class SqliteStore:
    """One logical metadata document inside a project SQLite database.

    Document encoding remains TOML to preserve the full existing value domain,
    including dates, without lossy JSON conversions or executable deserialization.
    """

    name = "sqlite"

    def __init__(self, path: Path, root: Path) -> None:
        self.path = path
        self.root = root
        self.location = root / DATABASE_FILENAME
        self.key = path.relative_to(root).as_posix()
        if ".." in Path(self.key).parts:
            raise MetadataStorageError(f"{path}: metadata path must stay inside {root}")

    def _check_schema(self, connection: sqlite3.Connection) -> None:
        _check_database_schema(connection, self.location)

    @contextlib.contextmanager
    def _reader(
        self,
    ) -> Generator[tuple[sqlite3.Connection | None, os.stat_result | None, _NamedCache | None]]:
        active = _connections().get(self.location)
        if active is not None:
            try:
                yield active, None, None
            except sqlite3.OperationalError as exc:
                raise MetadataUnavailableError(f"{self.location}: {exc}") from exc
            except sqlite3.Error as exc:
                raise MetadataStorageError(f"{self.location}: {exc}") from exc
            return
        readers: dict[Path, _Reader] | None = getattr(_CONNECTIONS, "readers", None)
        try:
            stat = self.location.stat()
        except FileNotFoundError:
            if readers is not None and (kept := readers.pop(self.location, None)) is not None:
                kept[0].close()
            yield None, None, None
            return
        identity = (stat.st_dev, stat.st_ino)
        try:
            if readers is None:
                connection = self._open_reader()
                with (
                    contextlib.closing(connection)
                    if connection is not None
                    else contextlib.nullcontext()
                ):
                    yield connection, None, None
                return
            kept = readers.get(self.location)
            if kept is not None and kept[1] != identity:
                # The file was replaced (a restore renames over it): check the new one.
                del readers[self.location]
                kept[0].close()
                kept = None
            if kept is None:
                connection = self._open_reader()
                if connection is None:
                    yield None, None, None
                    return
                kept = (connection, identity, {})
                readers[self.location] = kept
            yield kept[0], stat, kept[2]
        except sqlite3.OperationalError as exc:
            raise MetadataUnavailableError(f"{self.location}: {exc}") from exc
        except sqlite3.Error as exc:
            raise MetadataStorageError(f"{self.location}: {exc}") from exc

    def _open_reader(self) -> sqlite3.Connection | None:
        """Open a checked read-only connection, or return None before the first commit."""
        connection = sqlite3.connect(self.location.as_uri() + "?mode=ro", uri=True, timeout=30)
        try:
            try:
                connection.execute("PRAGMA busy_timeout = 30000")
                connection.execute("PRAGMA cache_size = -65536")
                connection.execute("PRAGMA temp_store = MEMORY")
                connection.execute("PRAGMA mmap_size = 268435456")
            except sqlite3.OperationalError as exc:
                # A hot journal surfaces on the first cache_size PRAGMA too
                # (it forces header recovery), before the schema check below
                # can rescue it; roll back through the write path here too.
                if exc.sqlite_errorcode != sqlite3.SQLITE_READONLY_ROLLBACK:
                    raise
                with self.transaction():
                    pass
                connection.execute("PRAGMA busy_timeout = 30000")
                connection.execute("PRAGMA cache_size = -65536")
                connection.execute("PRAGMA temp_store = MEMORY")
                connection.execute("PRAGMA mmap_size = 268435456")
            try:
                if not _check_database_schema(connection, self.location, allow_unprovisioned=True):
                    connection.close()
                    return None
            except sqlite3.OperationalError as exc:
                # A writer killed mid-transaction left a hot journal, which only
                # a read-write connection can roll back.
                if exc.sqlite_errorcode != sqlite3.SQLITE_READONLY_ROLLBACK:
                    raise
                with self.transaction():
                    pass
                self._check_schema(connection)
            except MetadataStorageError:
                # A 6.24.0 database (user_version 1, legacy DDL), a v2 database
                # (no path-tail index), a v3 database (no canonical-key CHECK),
                # a v4 database (CHECK without trailing-segment tests) or a v5
                # database (no column-type guards) is upgraded in place on
                # first access, even for a read: the read-only check above
                # rejects it, so upgrade through the write path and retry the
                # read on the migrated database.
                if not (
                    _is_migratable_legacy(self.location)
                    or _is_upgradable_v2(self.location)
                    or _is_upgradable_v3(self.location)
                    or _is_upgradable_v4(self.location)
                    or _is_upgradable_v5(self.location)
                    or _is_upgradable_v6(self.location)
                    or _is_upgradable_v7(self.location)
                ):
                    raise
                with self.transaction():
                    pass
                connection.execute("PRAGMA busy_timeout = 30000")
                self._check_schema(connection)
        except BaseException:
            connection.close()
            raise
        return connection

    def _row(self) -> tuple[str, int] | None:
        with self._reader() as (connection, _, _):
            if connection is None:
                return None
            row = connection.execute(
                "SELECT content, revision FROM metadata_documents WHERE path = ?", (self.key,)
            ).fetchone()
            if row is None:
                return None
            # The v6 CHECK guarantees these types; a mistyped row can only
            # arrive from a hand-edited file whose DDL was also rewritten.
            # Reject it as a schema error instead of stringifying a BLOB
            # body or leaking int()'s bare ValueError for a TEXT revision.
            if not isinstance(row[0], str) or not isinstance(row[1], int):
                raise MetadataStorageError(f"{self.location}: unsupported metadata schema")
            return row[0], row[1]

    def read(
        self,
        description: str,
        *,
        validate: Callable[[Any], Any] | None = None,
        roundtrip: bool = False,
        clone: bool = True,  # noqa: ARG002 - protocol parity; cache hits always clone
    ) -> dict[str, Any]:
        """Read a committed document without creating a missing database."""
        if not roundtrip:
            cache_key: tuple[str, str, int, str] | None = None
            with self._reader() as (connection, _stat, reader_cache):
                if connection is None:
                    return {}
                if reader_cache is not None:
                    try:
                        meta = connection.execute(
                            "SELECT revision, content_sha256 FROM metadata_documents WHERE path = ?",
                            (self.key,),
                        ).fetchone()
                    except sqlite3.OperationalError:
                        meta = None
                    else:
                        if meta is None:
                            return {}
                        rev, sha = meta
                        if isinstance(rev, int) and isinstance(sha, str) and sha:
                            cache_key = (str(self.location), self.key, rev, sha)
                            with _SQLITE_PARSED_LOCK:
                                hit = _SQLITE_PARSED_DOCS.get(cache_key)
                                if hit is not None:
                                    _SQLITE_PARSED_DOCS.move_to_end(cache_key)
                            if hit is not None:
                                # Never hand out the cached parse: a
                                # concurrent reader mutating its copy must
                                # not corrupt the entry others validate.
                                doc = cast("dict[str, Any]", clone_plain(hit))
                                if validate is not None:
                                    validate(doc)
                                return doc
                row = connection.execute(
                    "SELECT content, revision FROM metadata_documents WHERE path = ?",
                    (self.key,),
                ).fetchone()
                if row is None:
                    return {}
                if not isinstance(row[0], str) or not isinstance(row[1], int):
                    raise MetadataStorageError(f"{self.location}: unsupported metadata schema")
                content = row[0]
            try:
                parsed = lazydoc.loads(content)
            except (tomllib.TOMLDecodeError, ParseError) as exc:
                raise MetadataStorageError(
                    f"{self.location}: invalid {description} for {self.key}: {exc}"
                ) from exc
            if cache_key is not None:
                retained = parsed
                with _SQLITE_PARSED_LOCK:
                    existing = _SQLITE_PARSED_DOCS.get(cache_key)
                    if existing is None:
                        _SQLITE_PARSED_DOCS[cache_key] = parsed
                    else:
                        retained = existing
                    _SQLITE_PARSED_DOCS.move_to_end(cache_key)
                    while len(_SQLITE_PARSED_DOCS) > _SQLITE_PARSED_DOCS_MAX:
                        _SQLITE_PARSED_DOCS.popitem(last=False)
                # Hand out a copy of the retained parse; ``parsed`` itself
                # stays cache-owned when it won the race to be stored.
                doc = cast("dict[str, Any]", clone_plain(retained))
            else:
                doc = parsed
            if validate is not None:
                validate(doc)
            return doc
        row = self._row()
        if row is None:
            return {}
        try:
            return parse_roundtrip(row[0], validate)
        except (tomllib.TOMLDecodeError, ParseError) as exc:
            raise MetadataStorageError(
                f"{self.location}: invalid {description} for {self.key}: {exc}"
            ) from exc

    def write(self, doc: dict[str, Any], _description: str) -> None:
        """Replace a document atomically, advancing its revision only on change."""
        self.write_text(render(doc) or "\n")

    def provisioned(self) -> bool:
        """Whether the database holds any metadata document besides internal ``.rebrew/`` state.

        A clone carries the TOML replica but not this file, and a write transaction
        creates the file before its first document lands; neither is a populated store.
        """
        with self._reader() as (connection, _, _):
            return connection is not None and self._provisioned(connection)

    @staticmethod
    def _provisioned(connection: sqlite3.Connection) -> bool:
        # ``substr(path, 1, 8) != '.rebrew/'`` cannot use the ``path`` UNIQUE
        # index and scans every row when only internal documents exist.
        # ``path < '.rebrew/'`` catches shorter/less paths (including a path
        # that is a prefix of the literal); ``path >= '.rebrew0'`` catches
        # paths diverging above '/' (0x2F) at the prefix position. Together
        # they are the exact complement of ``substr(path, 1, 8) = '.rebrew/'``
        # under BINARY collation (the column default), case-sensitively:
        # ``.REBREW/…`` sorts below ``.rebrew/`` and counts as provisioned,
        # as before. Both arms are index range searches on the autoindex.
        row = connection.execute(
            "SELECT 1 FROM metadata_documents WHERE path < '.rebrew/' OR path >= '.rebrew0' LIMIT 1"
        ).fetchone()
        return row is not None

    def provisioned_documents_named(self, name: str) -> _NamedDocuments | None:
        """Hash every document named *name*, or return None for an unprovisioned database.

        A kept reader reuses these exact digests until another connection commits
        or the file changes. Active transactions read their own pending writes.
        """
        with self._reader() as (connection, stat, cache):
            if connection is None:
                return None
            if cache is None or stat is None:
                return self._read_provisioned_named_digests(connection, name)
            version = (
                int(connection.execute("PRAGMA data_version").fetchone()[0]),
                stat.st_mtime_ns,
                stat.st_ctime_ns,
                stat.st_size,
            )
            cached = cache.get(name)
            if cached is not None and cached[0] == version:
                return cached[1]
            documents = self._read_provisioned_named_digests(connection, name)
            cache[name] = (version, documents)
            return documents

    def _read_provisioned_named_digests(
        self, connection: sqlite3.Connection, name: str
    ) -> _NamedDocuments | None:
        return self._read_named_digests(connection, name) if self._provisioned(connection) else None

    @staticmethod
    def _read_named_digests(connection: sqlite3.Connection, name: str) -> _NamedDocuments:
        # ``substr(path, -(len(name)+1)) = '/' || name`` is the indexable form
        # of ``path LIKE '%/' || name``: it matches exactly the documents whose
        # path ends in ``/name`` (plus the root-level ``path = name``), is
        # case-sensitive, and searches the path-tail index instead of scanning
        # the whole table.  A name containing ``%``/``_`` or differing only in
        # case no longer over-matches.  Only the four managed names (see
        # ``_TAIL_LENGTHS``) have an index; any other name keeps the old scan
        # form with bound parameters and no formatted SQL.
        # Digest-less rows (migrated/corrupt) hash their content. One
        # batched IN lookup replaces the former per-row query (N+1); the
        # common all-digested case adds no second query.
        if len(name) + 1 in _TAIL_LENGTHS:
            rows = connection.execute(
                _NAMED_DIGESTS_SQL[len(name) + 1], (name, "/" + name)
            ).fetchall()
        else:
            rows = connection.execute(
                "SELECT path, content_sha256 FROM metadata_documents "
                "WHERE path = ? OR substr(path, -(length(?)+1)) = ? ORDER BY path",
                (name, name, "/" + name),
            ).fetchall()
        result: list[tuple[str, str]] = []
        missing: list[str] = []
        missing_at: list[int] = []
        for path, sha in rows:
            path_str = str(path)
            if isinstance(sha, str) and len(sha) == 64:
                result.append((path_str, sha))
            else:
                missing_at.append(len(result))
                missing.append(path_str)
                result.append((path_str, ""))
        if missing:
            # Chunk under SQLite's bound-parameter limit (999 on older builds).
            by_path: dict[str, object] = {}
            for start in range(0, len(missing), 900):
                chunk = missing[start : start + 900]
                placeholders = ",".join("?" for _ in chunk)
                by_path.update(
                    {
                        str(p): c
                        for p, c in connection.execute(
                            "SELECT path, content FROM metadata_documents "  # noqa: S608
                            f"WHERE path IN ({placeholders})",
                            chunk,
                        )
                    }
                )
            kept: list[tuple[str, str]] = []
            miss_iter = iter(zip(missing_at, missing, strict=True))
            next_miss = next(miss_iter, None)
            for index, (path_str, digest) in enumerate(result):
                if next_miss is not None and index == next_miss[0]:
                    content = by_path.get(path_str)
                    if content is not None:
                        kept.append(
                            (path_str, hashlib.sha256(str(content).encode("utf-8")).hexdigest())
                        )
                    next_miss = next(miss_iter, None)
                else:
                    kept.append((path_str, digest))
            result = kept
        return tuple(result)

    def text(self) -> str | None:
        """The stored document text; None when absent."""
        row = self._row()
        return row[0] if row else None

    def write_text(self, content: str) -> None:
        """Replace a document with rendered text, advancing its revision only on change."""
        sha = hashlib.sha256(content.encode("utf-8")).hexdigest()
        with self.transaction():
            connection = _connections()[self.location]
            existing = connection.execute(
                "SELECT content_sha256 FROM metadata_documents WHERE path = ?",
                (self.key,),
            ).fetchone()
            if existing is not None and existing[0] == sha:
                return
            connection.execute(
                "INSERT INTO metadata_documents(path, revision, content_sha256, content) "
                "VALUES (?, 1, ?, ?) "
                "ON CONFLICT(path) DO UPDATE SET "
                "content_sha256=excluded.content_sha256, "
                "content=excluded.content, "
                "revision=CASE WHEN metadata_documents.content != excluded.content "
                "THEN revision+1 ELSE revision END",
                (self.key, sha, content),
            )

    def exists(self) -> bool:
        """Whether this logical document exists, independently of other stores."""
        with self._reader() as (connection, _, _):
            return (
                connection is not None
                and connection.execute(
                    "SELECT 1 FROM metadata_documents WHERE path = ?", (self.key,)
                ).fetchone()
                is not None
            )

    def inputs(self) -> tuple[Path, ...]:
        """The canonical database and its rollback journal, including missing inputs."""
        return self.location, self.location.with_name(self.location.name + "-journal")

    def fingerprint(self) -> tuple[tuple[str, int, int, int, int], ...]:
        """Fingerprint the committed document and its physical database."""
        # Stat the rollback journal before opening.  A hot journal (a crash
        # that has not been recovered yet) makes a mode=ro open try to write
        # the database.  Callers fingerprint to decide whether a cached parse
        # is stale, so it does not open: the journal stat itself is the
        # change, and the document revision stays unknown until a new reader
        # connection rolls the journal back (``_open_reader``).
        journal = self.location.with_name(self.location.name + "-journal")
        try:
            journal_stat = journal.stat()
        except FileNotFoundError:
            journal_stat = None
        if journal_stat is not None and journal_stat.st_size:
            # Non-empty: a write in progress or a crash; the journal stat
            # retires a cached parse and the revision stays 0.
            row = (0,)
        else:
            with self._reader() as (connection, _, _):
                if connection is None:
                    return ()
                row = connection.execute(
                    "SELECT revision FROM metadata_documents WHERE path = ?", (self.key,)
                ).fetchone()
            if row is None:
                return ()
        # journal_mode=DELETE leaves the rollback journal beside the database.
        # A crash recovers through that file while the database inode is
        # unchanged, so a fingerprint of the database alone replays a stale
        # parsed document.  A missing journal is part of the fingerprint too:
        # its disappearance is the commit.
        stat = self.location.stat()
        # A zero-byte journal is the committed state (SQLite truncates it on
        # commit and may leave the inode).  Only a journal with bytes is a
        # pending rollback, so an empty one fingerprints like a missing one
        # and a commit does not change identity.
        if journal_stat is None or journal_stat.st_size == 0:
            journal_part = (str(journal), 0, 0, 0, 0)
        else:
            journal_part = (
                str(journal),
                journal_stat.st_mtime_ns,
                journal_stat.st_ctime_ns,
                journal_stat.st_size,
                journal_stat.st_ino,
            )
        return (
            (str(self.location), stat.st_mtime_ns, stat.st_ctime_ns, stat.st_size, stat.st_ino),
            journal_part,
            (self.key, int(row[0]), 0, 0, _SCHEMA_VERSION),
        )

    def snapshot(self) -> bytes | None:
        """Return a stable logical snapshot, independent of database page layout."""
        row = self._row()
        return row[0].encode("utf-8") if row else None

    def _read_digest_from(self, connection: sqlite3.Connection) -> str | None:
        row = connection.execute(
            "SELECT content_sha256 FROM metadata_documents WHERE path = ?", (self.key,)
        ).fetchone()
        if row is None:
            return None
        if isinstance(row[0], str) and len(row[0]) == 64:
            return row[0]
        content_row = connection.execute(
            "SELECT content FROM metadata_documents WHERE path = ?", (self.key,)
        ).fetchone()
        if content_row is None:
            return None
        if not isinstance(content_row[0], str):
            raise MetadataStorageError(f"{self.location}: unsupported metadata schema")
        return hashlib.sha256(content_row[0].encode("utf-8")).hexdigest()

    def digest(self) -> str | None:
        """Hash the logical document used by reviewed edits."""
        with self._reader() as (connection, stat, cache):
            if connection is None:
                return None
            if cache is not None and stat is not None:
                version = (
                    int(connection.execute("PRAGMA data_version").fetchone()[0]),
                    stat.st_mtime_ns,
                    stat.st_ctime_ns,
                    stat.st_size,
                )
                cache_map = cast("dict[str, Any]", cache)
                cache_key = "\0digest:" + self.key
                cached = cache_map.get(cache_key)
                if cached is not None and cached[0] == version:
                    return cast("str | None", cached[1])
                result = self._read_digest_from(connection)
                cache_map[cache_key] = (version, result)
                return result
            return self._read_digest_from(connection)

    @contextlib.contextmanager
    def transaction(self) -> Generator[None]:
        """Use one reentrant BEGIN IMMEDIATE transaction for all stores in this database."""
        with (
            project_transaction(self.root, self.path.name),
            file_transaction(self.location.parent, self.location.name),
        ):
            connections = _connections()
            if self.location in connections:
                try:
                    yield
                except sqlite3.OperationalError as exc:
                    raise MetadataUnavailableError(f"{self.location}: {exc}") from exc
                except sqlite3.Error as exc:
                    raise MetadataStorageError(f"{self.location}: {exc}") from exc
                return
            self.location.parent.mkdir(parents=True, exist_ok=True)
            existed = self.location.exists()
            committed = False
            if existed:
                self.location.chmod(0o644)
            try:
                with contextlib.closing(
                    sqlite3.connect(self.location, timeout=30, isolation_level=None)
                ) as connection:
                    connection.execute("PRAGMA busy_timeout = 30000")
                    connection.execute("PRAGMA journal_mode = DELETE")
                    connection.execute("PRAGMA synchronous = FULL")
                    connection.execute("BEGIN IMMEDIATE")
                    version = connection.execute("PRAGMA user_version").fetchone()[0]
                    if version == 0:
                        tables = connection.execute(
                            "SELECT name FROM sqlite_master WHERE type='table'"
                        ).fetchall()
                        if tables:
                            raise MetadataStorageError(
                                f"{self.location}: not a Rebrew metadata database"
                            )
                        connection.execute(_EXPECTED_DDL)
                        for ddl in _INDEX_DDLS:
                            connection.execute(ddl)
                        connection.execute(_ROOT_INDEX_DDL)
                        connection.execute(_SHA256_TRIGGER_DDL)
                        connection.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")
                    elif version == 1:
                        row = connection.execute(
                            "SELECT sql FROM sqlite_master WHERE type='table' "
                            "AND name='metadata_documents'"
                        ).fetchone()
                        if row is None or " ".join(str(row[0]).split()) != _LEGACY_DDL:
                            raise MetadataStorageError(
                                f"{self.location}: unsupported metadata schema {version}"
                            )
                        _migrate_legacy_schema(connection, self.location)
                    elif version == 2:
                        _upgrade_v2_schema(connection, self.location)
                    elif version == 3:
                        _upgrade_v3_schema(connection, self.location)
                    elif version == 4:
                        _upgrade_v4_schema(connection, self.location)
                    elif version == 5:
                        _upgrade_v5_schema(connection, self.location)
                    elif version == 6:
                        _upgrade_v6_schema(connection, self.location)
                    elif version == 7:
                        _upgrade_v7_schema(connection, self.location)
                    self._check_schema(connection)
                    connections[self.location] = connection
                    try:
                        yield
                        connection.commit()
                        committed = True
                    except BaseException:
                        # Rollback failure must not mask the caller's error:
                        # closing the connection below drops the uncommitted
                        # transaction anyway.  Chain it so the cause survives.
                        try:
                            connection.rollback()
                        except BaseException as rollback_exc:
                            raise MetadataStorageError(
                                f"{self.location}: rollback failed: {rollback_exc}"
                            ) from rollback_exc
                        raise
                    finally:
                        connections.pop(self.location, None)
            except sqlite3.OperationalError as exc:
                raise MetadataUnavailableError(f"{self.location}: {exc}") from exc
            except sqlite3.Error as exc:
                raise MetadataStorageError(f"{self.location}: {exc}") from exc
            finally:
                if not existed and not committed:
                    self.location.unlink(missing_ok=True)
                elif self.location.exists():
                    os.chmod(self.location, 0o444)

    def remove(self) -> None:
        """Remove this logical store without affecting other documents."""
        with self.transaction():
            _connections()[self.location].execute(
                "DELETE FROM metadata_documents WHERE path = ?", (self.key,)
            )

    def documents(self, *, recursive: bool = False) -> tuple[Path, ...]:
        """List logical metadata paths persisted in this database."""
        with self._reader() as (connection, _, _):
            if connection is None:
                return ()
            prefix = self.path.parent.relative_to(self.root).as_posix()
            # Paths under ``<prefix>/`` are exactly those in [``<prefix>/``, ``<prefix>0``) by
            # the column's binary collation ("0" follows "/"): case-sensitive, no wildcards,
            # and the primary key serves it.  ``LIKE`` folds ASCII case.
            under = (prefix + "/", prefix + "0")
            query: str
            params: tuple[str, ...]
            if prefix == ".":
                query = (
                    "SELECT path FROM metadata_documents ORDER BY path"
                    if recursive
                    else "SELECT path FROM metadata_documents WHERE instr(path, '/') = 0 "
                    "ORDER BY path"
                )
                params = ()
            elif recursive:
                # ``prefix`` sorts strictly before ``prefix + "/"`` under BINARY
                # collation, so UNION ALL preserves ORDER BY path without a
                # MULTI-INDEX OR temp B-tree.
                query = (
                    "SELECT path FROM metadata_documents WHERE path = ? "
                    "UNION ALL "
                    "SELECT path FROM (SELECT path FROM metadata_documents "
                    "WHERE path >= ? AND path < ? ORDER BY path)"
                )
                params = (prefix, *under)
            else:
                query = (
                    "SELECT path FROM metadata_documents WHERE path >= ? AND path < ? "
                    "AND instr(substr(path, ?), '/') = 0 ORDER BY path"
                )
                params = (*under, str(len(prefix) + 2))
            result = []
            resolved_root = self.root.resolve()
            for (key,) in connection.execute(query, params):
                if key == ".rebrew/metadata-replication.toml":
                    continue
                # Canonical keys are str (v6 CHECK); a mistyped legacy row
                # reaching here would crash ``root / key`` with TypeError
                # before the isinstance test below can reject it.
                if not isinstance(key, str):
                    raise MetadataStorageError(f"{self.location}: invalid metadata path {key!r}")
                path = self.root / key
                # Writer keys are canonical ``relative_to(root).as_posix()``:
                # nonempty, no empty/``.``/``..`` segment.  ``""`` and ``"."``
                # resolve to the root itself and ``a//b`` aliases ``a/b``, so
                # the resolve check alone lets a hand-inserted row surface as
                # a bogus document (mirrors the strict isolated-DB reader).
                if (
                    not isinstance(key, str)
                    or not key
                    or any(part in ("", ".", "..") for part in key.split("/"))
                    or Path(key).is_absolute()
                    or not resolved_path(path).is_relative_to(resolved_root)
                ):
                    raise MetadataStorageError(f"{self.location}: invalid metadata path {key!r}")
                result.append(path)
            return tuple(result)


METADATA_BACKUP_FILENAME = "rebrew-metadata.backup.sqlite3"
METADATA_TOML_BACKUP_DIRNAME = "rebrew-metadata.backup.toml"

#: The four managed TOML collections, mirrored from
#: :data:`rebrew.metadata.files.METADATA_FILENAMES` without importing it
#: (that module imports the locking helper this module uses).
_TOML_STORE_NAMES = (
    "rebrew-functions.toml",
    "rebrew-data.toml",
    "rebrew-types.toml",
    "rebrew-libraries.toml",
)

#: Destination name for a TOML backup bundle: one directory holding the
#: trees as they were on disk, so a restore is a copy back, not a merge.
TOML_BACKUP_DIRNAME = METADATA_TOML_BACKUP_DIRNAME

#: Project config holding every target's paths and metadata backend choice.
#: Without it a restore has no root to install into and a re-pointed
#: ``metadata_dir`` would strand the restored stores.
_PROJECT_CONFIG_NAME = "rebrew-project.toml"

#: Manifest written into every backup bundle: the source-relative path of
#: every file backed up with its byte count and sha256, so a later reader
#: can verify the bundle before restoring it. Restore requires this manifest.
BACKUP_MANIFEST_FILENAME = "rebrew-backup.manifest.json"
BACKUP_MANIFEST_VERSION = 1

#: In-tree receipt a successful ``rebrew metadata backup`` leaves at
#: ``<root>/.rebrew/backup-receipt.json`` so ``rebrew doctor`` can tell a
#: project that has actually been backed up from one that merely could
#: be. Without it the Backup readiness check reported ``pass`` forever,
#: including after the stores changed and no backup was ever taken —
#: a backup job that stops running fails silently. The receipt records
#: only the publish instant and file count (no paths, no secrets); it
#: is derived state, never project input, and never rides in a bundle
#: (``extra_durable_sources`` does not list it), so a restored tree
#: inherits no stale receipt. Doctor's freshness test is receipt age
#: alone, never store mtimes (a checkout touches every mtime).
BACKUP_RECEIPT_REL = Path(".rebrew") / "backup-receipt.json"

#: Age past which the last recorded backup is stale for doctor purposes.
#: One week: the operator owns the cadence (docs/METADATA.md), so this is
#: a nudge, not a promised RPO — beyond it ``rebrew doctor`` warns that
#: the RPO is now bounded by the receipt age, not by intent.
BACKUP_RECEIPT_STALE_SECONDS = 7 * 24 * 60 * 60


def _now_ns() -> int:
    """The shared pinned clock (``replication.now_ns``), imported lazily;
    see :func:`rebrew.config.pinned_now_ns`.

    Writer-only: :func:`backup_receipt_age` stays on the real wall clock,
    so a pinned-epoch receipt reads as old rather than fresh.
    """
    from rebrew.metadata.replication import now_ns as _shared_now_ns

    return _shared_now_ns()


def _record_backup_receipt(root: Path, *, backend: str, files: int) -> None:
    """Leave the in-tree backup receipt after a bundle publishes.

    Best-effort by design: the off-tree bundle is already published and
    verified at this point, so a receipt failure (read-only tree, disk
    full) must not fail the backup — doctor then simply reports no
    recorded backup, which is the honest state. The receipt is written
    through the shared atomic/fsynced replace, never a bare write.
    ``SOURCE_DATE_EPOCH`` pins ``recorded_at_ns`` (via :func:`_now_ns`), so
    a seeded replay writes byte-identical receipt bytes.
    """
    import json as _json

    from rebrew.utils import atomic_write_bytes

    receipt = root / BACKUP_RECEIPT_REL
    payload = _json.dumps(
        {"backend": backend, "files": files, "recorded_at_ns": _now_ns()},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    try:
        atomic_write_bytes(receipt, payload, mode=0o644)
    except OSError:
        logger.warning("could not record backup receipt at %s", receipt, exc_info=True)


#: A receipt stamped this far ahead of the wall clock reads as zero age:
#: ordinary NTP/manual step-back between the backup and the doctor run
#: must not make a fresh backup look future-dated.  Beyond it the stamp
#: is not credible evidence of a recent backup, so the age counts the
#: overshoot instead of clamping to zero — clamping would report a
#: receipt dated a month ahead as age 0 forever, and doctor's stale
#: check (age past ``BACKUP_RECEIPT_STALE_SECONDS``) could never fire.
BACKUP_RECEIPT_CLOCK_SKEW_TOLERANCE_S = 24 * 60 * 60


def backup_receipt_age(root: Path) -> tuple[float, str] | None:
    """Age and backend of the last recorded backup at *root*, or ``None``.

    ``None`` means no parseable receipt: doctor reports that as "no
    backup recorded" rather than passing a project nobody may have
    backed up. A receipt stamped within
    ``BACKUP_RECEIPT_CLOCK_SKEW_TOLERANCE_S`` ahead of now (a clock
    step-back after the backup) reads as zero age; further ahead it
    counts the overshoot past the tolerance, so a far-future stamp
    ages instead of reading fresh forever.
    A present-but-unreadable receipt logs a warning (it may be corrupt
    or a transient read failure) but still reads as ``None``: doctor
    must not crash on it, and "no backup" is the honest verdict.
    """
    import json as _json

    receipt = root / BACKUP_RECEIPT_REL
    try:
        parsed = _json.loads(receipt.read_bytes())
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        logger.warning("backup receipt at %s unreadable, treating as no backup: %s", receipt, exc)
        return None
    if not isinstance(parsed, dict):
        logger.warning("backup receipt at %s is not an object, treating as no backup", receipt)
        return None
    recorded = parsed.get("recorded_at_ns")
    backend = parsed.get("backend")
    # ``type(...) is not int``, not isinstance: JSON ``true`` parses to
    # ``True``, an ``int`` subclass, and a boolean stamp is not an instant.
    if type(recorded) is not int or not isinstance(backend, str):
        return None
    try:
        age = (time.time_ns() - recorded) / 1_000_000_000
    except OverflowError:
        # A hand-crafted ns stamp past float range is not an instant a
        # float age can name; read it as no receipt, like the bool stamp
        # above, instead of crashing doctor.
        return None
    if age < 0.0:
        age = max(0.0, -age - BACKUP_RECEIPT_CLOCK_SKEW_TOLERANCE_S)
    return age, backend


#: Back up nonregenerable, gitignored ``.rebrew/`` state in one off-tree metadata bundle: GA win
#: fingerprints, BinSync three-way reconciliation sidecars, and decomp.me upload claim tokens.
#: The GA log also supports ``rebrew match solutions --backup``. Losing tokens re-uploads
#: already claimed scratches within the 90-day dedup window.
#:
#: The credential-bearing upload ledger is one JSON object, never JSONL. Preserve its owner-only
#: 0600 mode from ``rebrew.decompme.record_upload``: a 0444 backup exposes tokens and blocks the
#: next in-place update.
_GA_RUNS_REL = Path(".rebrew") / "ga_runs.jsonl"
#: Operator-chosen ``--collect-pairs`` corpora under ``.rebrew/``: append-only
#: source/binary training pairs, fsynced per record because recollecting them
#: costs the compile-and-compare run. A path outside ``.rebrew/`` (or outside
#: the tree) is not discoverable here and rides nowhere; doctor cannot name
#: it because it lives only in a CLI argument, so the backup docs say to keep
#: the corpus at ``.rebrew/<name>.jsonl``. Discovery matches the suffix
#: case-insensitively (``.JSONL`` rides too): the validators already fold
#: case, so a case-sensitive glob would silently drop a corpus the rest
#: of the backup path accepts.
_COLLECT_PAIRS_GLOB = "*.jsonl"
_SYNC_DIR_REL = Path(".rebrew") / "sync"
_UPLOADS_REL = Path(".rebrew") / "decompme-uploads.json"
_VERIFY_CACHE_REL = Path(".rebrew") / "verify_cache.toml"
_VERIFY_BASELINE_REL = Path(".rebrew") / "verify_baseline.toml"
_VERIFY_TARGETS_REL = Path(".rebrew") / "targets"
_GHIDRA_SYNC_STATE_REL = Path(".rebrew") / "ghidra_sync_state.json"
# Derived JSON parse sidecar for verify_cache.toml. It is regenerable and
# never authoritative; a restore removes stale copies.
_VERIFY_JSON_REL = Path(".rebrew") / "verify_cache.json"
_NAME_COVER_REL = Path(".rebrew") / "name-map-cover.json"
#: Validated include closures reused across status runs
#: (:func:`rebrew.compiler.cache.include_closure_cache`). The writer is
#: ``status``, not data scan, so it is not discovered beside
#: ``metadata_dir`` like the scan caches; carry it at the project root.
_INCLUDE_CLOSURES_REL = Path(".rebrew") / "include-closures.json"
_DATA_SCAN_ROLES_REL = Path(".rebrew") / "data-scan-roles.json"
_EXTERN_NAMES_REL = Path(".rebrew") / "extern-names.json"
_NAME_TO_VA_CACHE_REL = Path(".rebrew") / "name_to_va_cache.json"
_PGSQL_SNAPSHOT_DIR_REL = Path(".rebrew") / "pgsql-before-transfer"
#: ``sqlite3`` backup-API snapshots of the inactive destination a backend
#: transfer displaced (``metadata_transfer._snapshot_destination``): the
#: snapshot beside the live database and its rotated ``.1``, ``.2`` siblings.
#: Like the PostgreSQL snapshots they ride in every bundle, or a lost tree
#: loses the only copy of what the transfer replaced.
_BEFORE_TRANSFER_GLOB = DATABASE_FILENAME + ".before-transfer*"
#: Pre-prune SQLite snapshots (``orphans prune`` / ``verify --prune-orphans``):
#: beside the live database like the transfer snapshots, rotated on re-run.
_BEFORE_PRUNE_GLOB = DATABASE_FILENAME + ".before-prune*"
#: Restore-displaced database copies (``<db>.before-restore`` plus rotated
#: ``.1``, ``.2`` siblings): the only copy of what a restore replaced.
#: They ride in every bundle like the transfer/prune snapshots, or a lost
#: tree loses the bytes the restore existed to preserve.
_BEFORE_RESTORE_GLOB = DATABASE_FILENAME + ".before-restore*"
#: Non-SQLite pre-prune snapshots (``orphans.snapshot_prune_targets`` /
#: ``intake._snapshot_functions_store``): a logical-store document has no
#: database file to snapshot beside, so its pre-delete bytes ride under
#: ``.rebrew/prune-snapshots/<store path>.before-prune``, rotated on a
#: differing re-run.  They ride in every bundle like the transfer/prune
#: SQLite snapshots, or a lost tree loses the only copy of the rows a
#: prune deleted on the backends with no git history to fall back on.
_PRUNE_SNAPSHOT_DIR_REL = Path(".rebrew") / "prune-snapshots"
_PRUNE_SNAPSHOT_SUFFIX = ".before-prune"
_SNAPSHOTS_DIR_REL = Path("snapshots")
#: GA search resume state: per-run ``<output>/ga_runs/<symbol>/checkpoints/*.json``
#: plus the champion sources beside them (``best.c``, ``<symbol>.best.c``).
#: ``output_dir`` is configurable, so discovery reads ``rebrew-project.toml``
#: rather than assuming ``output/``; see :func:`_ga_output_dirs`.
_GA_RUNS_DIR_REL = Path("ga_runs")
_SOURCE_BACKUP_DIR_REL = Path(".rebrew") / "source-backups"
#: FLIRT signature install record (``flirt_sigs/.rebrew-installed.json``):
#: sha256 per stock copy, so withdrawal handling can tell a stock copy
#: from a local edit; without the ledger a restored tree cannot tell a
#: stock copy from a hand edit and would preserve a withdrawn record.
_FLIRT_LEDGER_REL = Path("flirt_sigs") / ".rebrew-installed.json"
_FLIRT_DIR_REL = Path("flirt_sigs")

#: Mode the uploads ledger must keep in backups and on restore: it holds
#: decomp.me claim tokens, so no group/other access, matching
#: ``rebrew.decompme._UPLOADS_FILE_MODE``.
_UPLOADS_MODE = 0o600

#: Mode for the include-closure sidecar in backups and on restore: its
#: writer (:func:`rebrew.compiler.cache.include_closure_cache`) writes
#: it 0600, and a 0444 restore would leave the next status run unable to
#: refresh it. No secrets ride in it, but the mode matches the writer.
_INCLUDE_CLOSURES_MODE = 0o600

#: Mode for a BinSync state-dir copy in a bundle: a git repo, so keep it
#: writable for the next in-place git operation.
_BINSYNC_MODE = 0o644

#: Mode for an append-only JSONL corpus copy: the writer keeps appending to
#: the restored file in place, so a 0444 restore would make the next run
#: fail its appends with PermissionError.
_COLLECT_PAIRS_MODE = 0o644

#: Mode for the GA run log copy: its append path
#: (:func:`rebrew.matcher.solutions._append_durable`) keeps appending in
#: place, so a 0444 restore makes the next recorded run fail with
#: PermissionError — the restored tree can read its wins but cannot record
#: new ones. 0644 matches the standalone GA-log backup/restore writes.
_GA_RUNS_MODE = 0o644


def _load_json_object(source: Path) -> dict[str, Any]:
    import json as _json

    try:
        parsed = _json.loads(source.read_bytes())
    except (ValueError, OSError) as exc:
        raise MetadataStorageError(f"{source}: corrupt backup: {exc}") from exc
    if not isinstance(parsed, dict):
        raise MetadataStorageError(f"{source}: corrupt backup: not a JSON object")
    return parsed


def _validate_uploads_ledger(source: Path) -> None:
    """Validate the uploads ledger as one JSON object, or raise.

    The ledger is a single JSON document (``json.dumps`` of a dict in
    ``rebrew.decompme.record_upload``), not JSONL: validating it line by
    line as the GA log is would reject every real ledger, so a backup
    holding one could never be restored.  Only parseability as a JSON
    object is required here; entry shape stays ``read_uploads``' job,
    which filters fields and token format on each read.
    """
    parsed = _load_json_object(source)
    for digest, entry in parsed.items():
        if not isinstance(entry, dict) or not all(
            isinstance(entry.get(k), str) for k in ("slug", "claim_token", "api", "at")
        ):
            raise MetadataStorageError(f"{source}: corrupt backup: entry {digest!r} is incomplete")


def _validate_extra(source: Path) -> None:
    """Validate one ``.rebrew/`` extra durable file before it is installed."""
    if source.name.casefold().endswith(".jsonl") and source.name != _GA_RUNS_REL.name:
        # A ``--collect-pairs`` corpus: its own reader skips unparseable and
        # torn-tail lines (``matching.ga._scan_pair_keys``), and a crash can
        # leave one, so the bundle carries the bytes opaque instead of
        # refusing a backup over the tail the reader already tolerates.
        # The GA log's reader tolerates the same way (the branch below).
        try:
            source.read_bytes()
        except OSError as exc:
            raise MetadataStorageError(f"{source}: corrupt backup: {exc}") from exc
        return
    if source == _GA_RUNS_REL or source.name == _GA_RUNS_REL.name:
        # The GA log is JSONL, append-only under a lock with one fsynced
        # write per record — so a power loss can tear only the tail, and
        # the next append seals the fragment as a permanent bad line.
        # The log's own reader (``matcher.solutions._iter_run_records``)
        # skips malformed lines with a warning, and pruning keeps them
        # byte-for-byte, so the bundle carries the bytes the same way
        # instead of refusing the backup — a refusal here would block
        # every later backup until hand surgery, leaving the stores the
        # log rides beside unprotected after exactly the crash that
        # tore it.  Unreadable still raises; malformed lines warn.
        import json as _json

        try:
            raw = source.read_bytes()
        except OSError as exc:
            raise MetadataStorageError(f"{source}: corrupt backup: {exc}") from exc
        bad_lines = 0
        for line in raw.decode("utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                parsed = _json.loads(line)
            except _json.JSONDecodeError:
                bad_lines += 1
                continue
            if not isinstance(parsed, dict):
                bad_lines += 1
        if bad_lines:
            logger.warning(
                "%s: %d malformed GA log line(s) carried as-is; the GA reader skips them",
                source,
                bad_lines,
            )
    elif (
        source.suffix.casefold() == ".orig"
        or source.suffix.casefold() in (".sig", ".pat")
        or source.name.casefold() == "best.c"
        or source.name.casefold().endswith(".best.c")
        or ".corrupt" in source.name
        or source.name.startswith(DATABASE_FILENAME + ".before-transfer")
        or source.name.startswith(DATABASE_FILENAME + ".before-prune")
        or source.name.startswith(DATABASE_FILENAME + ".before-restore")
        or _PRUNE_SNAPSHOT_SUFFIX in source.name
    ):
        # A kept source pre-image, a FLIRT signature, a GA champion source
        # and a ``.corrupt`` salvage copy are opaque bytes (any encoding the source used; a
        # salvage copy is by definition unparseable, so parsing it here
        # would refuse the very file it exists to save).  A transfer/prune
        # snapshot is a SQLite database; check its schema and integrity
        # like a database backup so a corrupt snapshot cannot be installed
        # as the preserved destination copy.  Nothing else to parse for
        # the opaque forms; an unreadable copy is still corrupt.
        try:
            raw = source.read_bytes()
        except OSError as exc:
            raise MetadataStorageError(f"{source}: corrupt backup: {exc}") from exc
        if (
            source.suffix.casefold() in (".orig", ".sig", ".pat")
            or source.name.casefold() == "best.c"
            or source.name.casefold().endswith(".best.c")
            or ".corrupt" in source.name
            or (
                # A TOML/PGSQL prune snapshot is a logical document riding
                # under ``.rebrew/prune-snapshots/``; a SQLite prune
                # snapshot is a database file and falls through to the
                # schema/integrity check below like a transfer snapshot.
                _PRUNE_SNAPSHOT_SUFFIX in source.name
                and not source.name.startswith(DATABASE_FILENAME)
            )
        ):
            return
        check = sqlite3.connect(source.as_uri() + "?mode=ro", uri=True, timeout=30)
        try:
            _check_database_schema(check, source)
            if check.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise MetadataStorageError(f"{source}: corrupt backup: integrity check failed")
        except sqlite3.Error as exc:
            raise MetadataStorageError(f"{source}: corrupt backup: {exc}") from exc
        finally:
            check.close()
        return
    elif source.suffix.casefold() == ".json" or source.name.casefold().endswith(".toml.json"):
        # All JSON extras must parse as JSON objects. The uploads ledger
        # reader validates claim-token entries when it reads the ledger.
        # `.toml.json` (`verify_baseline.toml.json`) is JSON despite the
        # TOML infix, so it validates here, not as TOML below.
        if source.name == "decompme-uploads.json":
            _validate_uploads_ledger(source)
        elif source.name == ".rebrew-installed.json":
            # The FLIRT install record maps each stock signature key to
            # its recorded sha256 (:func:`rebrew.library.flirt._installed_copies`
            # reads it that way); a bundle carrying any other shape would
            # install a ledger signature init then refuses to read.
            parsed = _load_json_object(source)
            if any(
                not isinstance(entry, dict) or not isinstance(entry.get("sha256"), str)
                for entry in parsed.values()
            ):
                raise MetadataStorageError(
                    f"{source}: corrupt backup: install record entry is invalid"
                )
        elif source.name == "include-closures.json":
            # ``stamp\nchecksum\nbody`` sidecar, not a bare object: the
            # writer self-verifies and treats any mismatch as a miss, so
            # a bundle copy is valid iff its body hashes to line two and
            # parses as a JSON object.
            try:
                raw = source.read_bytes()
            except OSError as exc:
                raise MetadataStorageError(f"{source}: corrupt backup: {exc}") from exc
            lines = raw.split(b"\n", 2)
            if len(lines) != 3:
                raise MetadataStorageError(
                    f"{source}: corrupt backup: not an include-closures sidecar"
                )
            _stamp, checksum, body = lines
            if hashlib.sha256(body).hexdigest().encode() != checksum:
                raise MetadataStorageError(f"{source}: corrupt backup: checksum mismatch")
            import json as _json2

            try:
                decoded = _json2.loads(body)
            except (ValueError, OSError) as exc:
                raise MetadataStorageError(f"{source}: corrupt backup: {exc}") from exc
            if not isinstance(decoded, dict):
                raise MetadataStorageError(f"{source}: corrupt backup: not a JSON object")
        else:
            _load_json_object(source)
    elif ".toml" in source.suffixes:
        from rebrew.utils import load_tomllib as _lt

        try:
            _lt(source)
        except (ValueError, OSError) as exc:
            raise MetadataStorageError(f"{source}: corrupt backup: {exc}") from exc
    else:
        raise MetadataStorageError(f"{source}: unrecognized durable file in backup")


def _extra_mode(source: Path) -> int:
    """Write mode for one ``.rebrew/`` extra, owner-only for the ledger."""
    if source.name == "decompme-uploads.json":
        return _UPLOADS_MODE
    if source.name == "include-closures.json":
        return _INCLUDE_CLOSURES_MODE
    if source.name == _GA_RUNS_REL.name:
        return _GA_RUNS_MODE
    if source.name.casefold().endswith(".jsonl"):
        return _COLLECT_PAIRS_MODE
    return 0o444


def preserve_displaced(dest: Path, current: bytes, mode: int) -> None:
    """Record *current*, the bytes *dest* is about to lose, beside it.

    The sidecar is ``<name>.before-restore``.  A re-run that displaces the
    same bytes finds them already recorded and writes nothing.  A later run
    that displaces different bytes rotates the sidecar aside first
    (:func:`rotate_preserved_copy`), so every displaced copy survives and an
    oscillation between two states reuses the two copies instead of growing
    a new file each time.

    The check-rotate-write sequence runs under the per-file transaction lock
    for the sidecar itself: unlocked, two concurrent restores of different
    backups both read the old sidecar, one rotates it away, and the loser
    crashes on the vanished file or overwrites the winner's copy, losing the
    bytes this sidecar exists to keep.  Keying on the sidecar (not ``dest``)
    keeps a caller that already holds ``dest``'s own lock — the GA log
    append lock flocks ``<dest>.lock`` — from deadlocking on a second fd to
    the same lock file.
    """
    preserved = dest.with_name(dest.name + ".before-restore")
    # file_transaction resolves the path and keys its thread lock by
    # filename; the directory/name split keeps the lock file beside dest.
    with file_transaction(dest.parent, preserved.name):
        if preserved.is_file():
            kept = preserved.read_bytes()
            if kept == current:
                return
            rotate_preserved_copy(preserved, kept)
        from rebrew.utils import atomic_write_bytes

        atomic_write_bytes(preserved, current, mode=mode)


def preserve_prune_snapshot(root: Path, logical: Path, current: bytes) -> Path:
    """Record *current*, a logical store's pre-delete bytes, for recovery.

    The copy rides under ``.rebrew/prune-snapshots/<store path>
    .before-prune`` (rotated on a differing re-run, like every other
    preserved copy), so it survives the tree in every backup bundle.
    A ``<store>.before-restore`` sidecar beside the store would not ride:
    ``_kept`` excludes restore-displaced copies, and on a backend whose
    ``location`` is not the store file itself the sidecar would also
    overwrite the live file's own restore copy.  Returns the snapshot
    path.  Raises on a failed copy so the caller aborts before deleting.
    """
    from rebrew.utils import atomic_write_bytes, file_bytes_equal

    try:
        rel = logical.relative_to(root)
    except ValueError:
        rel = logical.resolve().relative_to(Path(root).resolve())
    target = (root / _PRUNE_SNAPSHOT_DIR_REL / rel.as_posix()).with_name(
        logical.name + _PRUNE_SNAPSHOT_SUFFIX
    )
    target.parent.mkdir(parents=True, exist_ok=True)
    with file_transaction(target.parent, target.name):
        if target.is_file():
            held = target.read_bytes()
            if held == current:
                return target
            rotate_preserved_copy(target, held)
        atomic_write_bytes(target, current, mode=0o444)
        if not file_bytes_equal(target, current):
            raise MetadataStorageError(f"{target}: prune snapshot verification failed")
    return target


def preserve_sqlite_before_prune(location: Path) -> Path:
    """Snapshot the SQLite store at *location* beside it, rotated on a differing re-run.

    ``<db>.before-prune`` beside the live database, so a mistaken prune is
    recoverable and the copy rides in backup bundles.
    """
    from rebrew.utils import atomic_write_bytes

    dest = location.with_name(location.name + _PRUNE_SNAPSHOT_SUFFIX)
    # Hold the sidecar transaction across read-snapshot-rotate-write, like
    # preserve_displaced/preserve_prune_snapshot: snapshot_metadata_database
    # writes *dest* itself, so two concurrent prunes otherwise snapshot
    # onto the same 0444 destination (readonly-database failures) and
    # rotate/write interleaved, losing or duplicating generations.
    with file_transaction(dest.parent, dest.name):
        previous = dest.read_bytes() if dest.is_file() else None
        fresh_bytes = snapshot_metadata_database(location.parent, dest).read_bytes()
        if previous is not None and previous != fresh_bytes:
            rotate_preserved_copy(dest, previous)
            atomic_write_bytes(dest, fresh_bytes, mode=0o444)
    return dest


def rotate_preserved_copy(target: Path, held: bytes) -> None:
    """Move *target* aside so a newer preserved copy can take its name.

    A restore or transfer keeps the bytes it is about to replace under
    ``<name>.before-restore`` / ``<name>.before-transfer``.  Re-running the
    same operation finds those bytes already recorded and does nothing.
    Numbered siblings (``<name>.1``, ``<name>.2``, …) hold earlier copies. An
    identical sibling is reused, so oscillating between two states does not
    grow the set without bound.

    The copy lands before *target* is removed: a crash between the two
    leaves both, and the next rotation reuses the sibling instead of
    losing the bytes.

    Runs under the sidecar's file transaction (reentrant for callers that
    already hold it, e.g. :func:`preserve_displaced`): two processes
    rotating the same sidecar otherwise pick the same ``.1`` name and
    overwrite each other's copy before either unlinks the original.
    """
    with file_transaction(target.parent, target.name):
        # Bounded: one sibling per prior rotation of this sidecar; past the
        # bound the directory holds copies no restore path will reach.
        from rebrew.utils import file_bytes_equal

        for index in range(1, 1025):
            sibling = target.with_name(f"{target.name}.{index}")
            if not sibling.exists():
                break
            if sibling.is_file() and file_bytes_equal(sibling, held):
                from rebrew.utils import unlink_readonly

                unlink_readonly(target)
                return
        else:
            raise OSError(f"preserved copy slot limit exceeded for {target}")
        from rebrew.utils import atomic_write_bytes, unlink_readonly

        atomic_write_bytes(sibling, held, mode=target.stat().st_mode & 0o777)
        if not file_bytes_equal(sibling, held):
            raise OSError(f"preserved copy verification failed for {sibling}")
        unlink_readonly(target)


def _is_in_binsync_state(root: Path, source: Path) -> bool:
    """Whether *source* sits under a configured BinSync state dir at *root*."""
    rel = source.relative_to(root)
    return any(rel == b or b in rel.parents for b in binsync_state_relpaths(root))


def _write_backup_manifest(bundle: Path, files: list[tuple[str, bytes]]) -> None:
    """Write the bundle manifest: relative path, size and sha256 per file.

    The manifest lists every file the backup wrote (never the manifest
    itself) so a later reader can confirm the bundle is complete before
    restoring.  ``files`` is ``(relative_path, payload)`` in write order.
    """
    import json as _json

    entries = [
        {
            "path": rel,
            "size": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
        }
        for rel, payload in files
    ]
    document = {"version": BACKUP_MANIFEST_VERSION, "files": entries}
    from rebrew.utils import atomic_write_bytes

    atomic_write_bytes(
        bundle / BACKUP_MANIFEST_FILENAME,
        (_json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        mode=0o444,
    )


def verify_backup_manifest(bundle: Path) -> list[str]:
    """Confirm every file the bundle manifest lists is present and intact.

    Returns the manifest's relative paths on success.  A bundle with no
    manifest (an older backup), a corrupt manifest, a missing file or a
    size/sha256 mismatch raises ``MetadataStorageError`` — restore must
    not trust a bundle it has not re-opened.  Extra files the manifest
    does not list are allowed (the database backup carries the manifest
    beside the ``.sqlite3`` file).
    """
    import json as _json

    manifest = bundle / BACKUP_MANIFEST_FILENAME
    if not manifest.is_file():
        raise MetadataStorageError(
            f"{manifest}: backup has no manifest; refusing unverified restore"
        )
    try:
        document = _json.loads(manifest.read_bytes())
    except (ValueError, OSError) as exc:
        raise MetadataStorageError(f"{manifest}: corrupt backup manifest: {exc}") from exc
    if not isinstance(document, dict) or document.get("version") != BACKUP_MANIFEST_VERSION:
        raise MetadataStorageError(f"{manifest}: unsupported backup manifest version")
    entries = document.get("files")
    if not isinstance(entries, list):
        raise MetadataStorageError(f"{manifest}: corrupt backup manifest: files is not a list")
    checked: list[str] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise MetadataStorageError(
                f"{manifest}: corrupt backup manifest: entry is not an object"
            )
        rel = entry.get("path")
        size = entry.get("size")
        digest = entry.get("sha256")
        if not isinstance(rel, str) or not isinstance(size, int) or not isinstance(digest, str):
            raise MetadataStorageError(f"{manifest}: corrupt backup manifest: entry is incomplete")
        if Path(rel).is_absolute() or ".." in Path(rel).parts:
            raise MetadataStorageError(f"{manifest}: corrupt backup manifest: unsafe path {rel!r}")
        target = bundle / rel
        if not target.is_file():
            raise MetadataStorageError(f"{target}: backup manifest lists a missing file")
        payload = target.read_bytes()
        if len(payload) != size or hashlib.sha256(payload).hexdigest() != digest:
            raise MetadataStorageError(f"{target}: backup manifest verification failed")
        checked.append(rel)
    if not checked:
        raise MetadataStorageError(f"{manifest}: backup manifest lists no files")
    return checked


def verify_backup_bundle(bundle: Path) -> dict[str, Any]:
    """Prove a backup bundle restorable without installing it anywhere.

    The restore drill operators can run on a schedule: verify the
    manifest, then re-run every check restore runs before its first
    write — TOML parse of the config and stores (and a store must be
    present), schema/integrity of the SQLite database and its
    transfer/prune snapshots, durable-extra validation — against the
    bundle itself.  Nothing is written.

    *bundle* is a TOML bundle directory or a SQLite backup file (its
    parent holds the manifest).  Returns a JSON-ready report: backend,
    file count, store/database identity and the relative paths checked.
    """
    from rebrew.utils import load_tomllib as _lt

    if bundle.is_dir():
        root_dir = bundle
        database_rel = Path(METADATA_BACKUP_FILENAME)
        is_sqlite = (root_dir / database_rel).is_file()
    elif bundle.is_file():
        root_dir = bundle.parent
        database_rel = Path(bundle.name)
        is_sqlite = True
    else:
        raise FileNotFoundError(f"no metadata backup bundle at {bundle}")
    verified = {Path(name) for name in verify_backup_manifest(root_dir)}
    if is_sqlite:
        if database_rel not in verified:
            raise MetadataStorageError(
                f"{root_dir / database_rel}: database is absent from the backup manifest"
            )
        database = root_dir / database_rel
        check = sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=30)
        try:
            _check_database_schema(check, database)
            if check.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise MetadataStorageError(f"{database}: corrupt backup: integrity check failed")
            documents = check.execute("SELECT COUNT(*) FROM metadata_documents").fetchone()[0]
        except sqlite3.Error as exc:
            raise MetadataStorageError(f"{database}: corrupt backup: {exc}") from exc
        finally:
            check.close()
        result: dict[str, Any] = {
            "backend": "sqlite",
            "database": database.name,
            "documents": documents,
            "files": len(verified),
        }
    else:
        stores = 0
        for _directory, tree in toml_store_trees(root_dir):
            for source in tree:
                if source.relative_to(root_dir) not in verified:
                    continue
                try:
                    _lt(source)
                except (ValueError, OSError) as exc:
                    raise MetadataStorageError(f"{source}: corrupt backup: {exc}") from exc
                stores += 1
        if not stores:
            raise FileNotFoundError(f"no metadata stores in backup bundle at {root_dir}")
        result = {"backend": "toml", "stores": stores, "files": len(verified)}
    config = root_dir / _PROJECT_CONFIG_NAME
    if config.is_file() and Path(_PROJECT_CONFIG_NAME) in verified:
        try:
            _lt(config)
        except (ValueError, OSError) as exc:
            raise MetadataStorageError(f"{config}: corrupt backup: {exc}") from exc
        # A bundle whose config selects PostgreSQL can never restore
        # the documents (they live in the database, not in these
        # files): fail the drill here instead of reporting it green.
        _refuse_pgsql_config(root_dir)
        # The drill promises "restorable", not merely "what is here
        # parses": a configured project-relative target binary absent
        # from the manifest (a backup taken while it was missing from
        # disk, or a hand-assembled bundle) restores to a tree that
        # cannot verify.  Fail the drill naming it; the operator backs
        # the binary up separately, exactly as for an absolute path.
        missing = _missing_configured_binaries(root_dir, verified)
        if missing:
            raise MetadataStorageError(
                f"{root_dir}: configured target binary not in backup bundle: "
                + ", ".join(str(rel) for rel in missing)
            )
    for source in extra_durable_sources(root_dir):
        if source.relative_to(root_dir) in verified:
            _validate_extra(source)
    result["checked"] = sorted(str(rel) for rel in verified)
    # A passed drill writes no receipt.  The receipt records a backup
    # publish instant for doctor's RPO freshness test; a read-only drill
    # copies nothing off-tree, so crediting the live tree would forge
    # backup evidence for a store that may have changed since the
    # bundle was taken (and doctor would then pass it as fresh).
    # Restore evidence stays in the drill's exit code and output.
    return result


def _kept(path: Path) -> bool:
    """A durable file, excluding a restore's own preserved copies.

    ``<name>.before-restore`` and the numbered copies a later restore
    rotated aside record what a restore displaced.  They are not project
    state, and backing them up would reinstall them on the next restore.
    Two exceptions keep the only copy of destroyed rows off-tree: a
    pre-prune snapshot under ``.rebrew/prune-snapshots/`` (the
    ``.before-prune`` suffix there), and the SQLite database's own
    ``<db>.before-restore`` copies beside the live database — a restore that
    displaced the live database has no other copy of those rows, so
    excluding them would lose exactly the bytes the restore preserved.
    """
    if not path.is_file():
        return False
    if ".before-restore" not in path.name:
        return True
    if _PRUNE_SNAPSHOT_SUFFIX in path.name and any(
        parent.name == _PRUNE_SNAPSHOT_DIR_REL.name and parent.parent.name == ".rebrew"
        for parent in path.parents
    ):
        return True
    return path.name.startswith(DATABASE_FILENAME + ".before-restore")


def extra_durable_sources(root: Path) -> list[Path]:
    """List project state and caches shared by backup and restore.

    - The GA run log preserves winning fingerprints and attempt history.
    - ``--collect-pairs`` corpora (``.rebrew/*.jsonl`` other than the GA
      log) preserve the source/binary pairs a training run collected,
      fsynced per record because recollecting them costs the run. The
      ``.lock`` sidecar the append path holds is not state and never
      rides; ``ga_runs.jsonl`` itself matches the glob but is listed
      once, above.
    - BinSync baselines and Ghidra sync state preserve reconciliation and
      deduplication history. Transient peer worktrees are excluded.
    - The decomp.me ledger preserves existing uploads and their claim tokens.
    - The journal and replication sidecar preserve pending metadata writes.
    - Verify caches and comparison baselines avoid a full re-verification
      when their source, compiler and binary identities still match.
    - Root scan, extern-name, name-to-VA, include-closure and
      parsed-document caches avoid expensive rescans. Readers recheck
      the relevant fingerprints.
    - PostgreSQL transfer snapshots preserve displaced TOML documents,
      including numbered older copies and nested metadata paths.
    - SQLite transfer snapshots (``.rebrew/rebrew-metadata.sqlite3
      .before-transfer`` and its rotated siblings) preserve the inactive
      database a transfer displaced; the only copy of those bytes.
    - SQLite prune snapshots (``.rebrew/rebrew-metadata.sqlite3
      .before-prune`` and its rotated siblings) preserve rows an
      ``orphans prune``/``drop`` deleted; the only copy of those bytes.
    - Non-SQLite prune snapshots (``.rebrew/prune-snapshots/``) preserve
      the pre-delete logical documents for the same deletions; the only
      copy of those rows on backends with no git history to fall back on.
    - Retained coverage snapshots can supply original status transitions to
      ``rebrew coverage import-history``.
    - ``.corrupt`` salvage copies beside a managed store (``preserve_corrupt``
      moved an unparseable store aside before a write rebuilt it) are the
      only copy of the bytes that write discarded; they ride as opaque
      bytes, never parsed.
    - Kept source backups preserve pre-edit bytes missing from the live tree.
    - The FLIRT install record (``flirt_sigs/.rebrew-installed.json``)
      preserves which signature copies are stock, so withdrawal handling
      on a restored tree still distinguishes them from local edits, and
      the ``.sig``/``.pat`` bytes under ``flirt_sigs/`` ride with it:
      that directory is gitignored in scaffolded projects, so the bundle
      is the only off-tree copy; a restored ledger without its signatures
      would claim stock copies that no longer exist.
    - GA resume state under ``<output_dir>/ga_runs/``: per-symbol
      checkpoints (``checkpoints/*.json``) and champion sources
      (``best.c``, ``<symbol>.best.c``). Losing them restarts a hours-long
      search from scratch on the restored tree.
    """
    sources = []
    ga_runs = root / _GA_RUNS_REL
    if _kept(ga_runs):
        sources.append(ga_runs)
    rebrew_dir_root = root / ".rebrew"
    if rebrew_dir_root.is_dir():
        # ``--collect-pairs`` corpora sit directly under ``.rebrew/`` by
        # convention (the operator passes ``--collect-pairs <.rebrew/x.jsonl>``);
        # ``ga_runs.jsonl`` already rides above, the append lock sidecar
        # (``<name>.jsonl.lock``) is not state, and ``_kept`` drops the
        # ``.before-restore`` copies a restore preserved.
        sources.extend(
            sorted(
                p
                for p in rebrew_dir_root.iterdir()
                if p.is_file() and p.suffix.casefold() == ".jsonl" and _kept(p) and p not in sources
            )
        )
    uploads = root / _UPLOADS_REL
    if _kept(uploads):
        sources.append(uploads)
    for name in ("metadata-journal.toml", "metadata-replication.toml"):
        state = root / ".rebrew" / name
        if _kept(state):
            sources.append(state)
    for rel in (_VERIFY_CACHE_REL, _VERIFY_BASELINE_REL):
        candidate = root / rel
        if _kept(candidate):
            sources.append(candidate)
    targets_dir = root / _VERIFY_TARGETS_REL
    if targets_dir.is_dir():
        sources.extend(sorted(p for p in targets_dir.rglob("verify_cache.toml") if _kept(p)))
        sources.extend(sorted(p for p in targets_dir.rglob("verify_baseline.toml") if _kept(p)))
        # The per-target JSON sidecar of a carried verify cache rides with
        # it, exactly as the root sidecar does below; leaving it behind
        # costs a re-parse, never a wrong verdict.  The baseline has no
        # JSON writer today, but restore clears a baseline sidecar the
        # same way (below), so a stray beside a carried baseline rides
        # too — a cleared-but-never-restored sidecar would silently
        # lose bytes a manual copy kept.
        sources.extend(sorted(p for p in targets_dir.rglob("verify_cache.json") if _kept(p)))
        sources.extend(
            sorted(p for p in targets_dir.rglob("verify_baseline.toml.json") if _kept(p))
        )
    ghidra_state = root / _GHIDRA_SYNC_STATE_REL
    if _kept(ghidra_state):
        sources.append(ghidra_state)
    for rel in (_EXTERN_NAMES_REL, _NAME_TO_VA_CACHE_REL, _INCLUDE_CLOSURES_REL):
        candidate = root / rel
        if _kept(candidate):
            sources.append(candidate)
    # Scan/document caches live beside the stores (metadata_dir), which
    # may nest below root; collect them at root and every dir holding one.
    # Walk-based (not toml_store_trees) so SQLite bundles, which carry no
    # TOML trees, discover the same dirs on backup and restore.
    cache_dirs = {root}
    for directory, folders, _files in os.walk(root):
        parent = Path(directory)
        if parent != root and _PROJECT_CONFIG_NAME in _files:
            folders[:] = []
            continue
        if (
            any(_kept(parent / rel) for rel in (_NAME_COVER_REL, _DATA_SCAN_ROLES_REL))
            or (parent / ".rebrew" / "metadata-doc").is_dir()
        ):
            cache_dirs.add(parent)
        folders[:] = [
            folder
            for folder in folders
            if not folder.startswith(".")
            and folder not in {"node_modules", "__pycache__", TOML_BACKUP_DIRNAME}
            and not folder.startswith(TOML_BACKUP_DIRNAME + "-")
        ]
    for cache_dir in sorted(cache_dirs):
        for rel in (_NAME_COVER_REL, _DATA_SCAN_ROLES_REL):
            candidate = cache_dir / rel
            if _kept(candidate):
                sources.append(candidate)
        doc_cache_dir = cache_dir / ".rebrew" / "metadata-doc"
        if doc_cache_dir.is_dir():
            # Parsed-document caches carry input fingerprints; a
            # stale copy degrades to a re-parse, never a wrong verdict.
            sources.extend(sorted(p for p in doc_cache_dir.iterdir() if _kept(p)))
    sync_dir = root / _SYNC_DIR_REL
    if sync_dir.is_dir():
        sources.extend(
            sorted(p for p in sync_dir.iterdir() if p.suffix.casefold() == ".toml" and _kept(p))
        )
    pgsql_snapshots = root / _PGSQL_SNAPSHOT_DIR_REL
    if pgsql_snapshots.is_dir():
        # ``*.toml`` is the latest snapshot; ``*.toml.<n>`` are the copies a
        # later transfer rotated aside so they were not overwritten.
        sources.extend(
            sorted(p for p in pgsql_snapshots.rglob("*") if _kept(p) and ".toml" in p.suffixes)
        )
    prune_snapshots = root / _PRUNE_SNAPSHOT_DIR_REL
    if prune_snapshots.is_dir():
        # ``*.before-prune`` is the latest snapshot; ``*.before-prune.<n>``
        # are the copies a later prune rotated aside. ``_kept`` admits them
        # (see its docstring): they are the only copy of deleted rows.
        sources.extend(
            sorted(
                p
                for p in prune_snapshots.rglob("*")
                if p.is_file() and _kept(p) and _PRUNE_SNAPSHOT_SUFFIX in p.name
            )
        )
    rebrew_dir = root / ".rebrew"
    # Database snapshots ride in two places: transfer snapshots under
    # ``.rebrew/`` and prune/restore copies beside the live database at
    # the project root (``<db>.before-prune`` / ``<db>.before-restore``).
    # Collect from both, or the root copies — the only copy of pruned or
    # restore-displaced rows — are silently dropped.
    for snapshot_dir in (rebrew_dir, root):
        if snapshot_dir.is_dir():
            sources.extend(
                sorted(
                    p
                    for pattern in (_BEFORE_TRANSFER_GLOB, _BEFORE_PRUNE_GLOB, _BEFORE_RESTORE_GLOB)
                    for p in snapshot_dir.glob(pattern)
                    if p.is_file() and _kept(p) and p not in sources
                )
            )
    if rebrew_dir.is_dir():
        # ``preserve_corrupt`` salvage of the metadata database itself
        # (``<db>.corrupt`` / ``<db>.<ns>.corrupt`` under ``.rebrew/``):
        # opaque bytes like the TOML-store salvage beside each store.
        sources.extend(
            sorted(
                p
                for pattern in (
                    DATABASE_FILENAME + ".corrupt",
                    DATABASE_FILENAME + ".*.corrupt",
                )
                for p in rebrew_dir.glob(pattern)
                if p.is_file() and _kept(p) and p not in sources
            )
        )
    source_backups = root / _SOURCE_BACKUP_DIR_REL
    if source_backups.is_dir():
        # Kept pre-images of hand-edited sources a destructive command
        # rewrote or deleted (shared import, skeleton --force).  An
        # in-flight climb/qualifier copy is removed on a clean finish, so
        # what remains is the only copy of bytes the live tree no longer
        # holds.  ``*.before-restore`` is what the last restore displaced
        # and is not a second source of truth.
        sources.extend(
            sorted(
                p
                for p in source_backups.iterdir()
                if p.is_file()
                and p.suffix.casefold() == ".orig"
                and not p.name.casefold().endswith(".before-restore")
            )
        )
    snapshots = root / _SNAPSHOTS_DIR_REL
    if snapshots.is_dir():
        sources.extend(
            sorted(
                p
                for p in snapshots.iterdir()
                if p.is_file()
                and p.name.casefold().startswith("coverage-")
                and p.suffix.casefold() == ".toml"
                and _kept(p)
            )
        )
    # Coverage exports land in any `--output` dir the operator chose; the
    # documented default is snapshots/ (above) and the legacy db/ dir still
    # holds the only copy of history import-history has not yet imported.
    # Sweep in-tree coverage-*.toml (skipping nested projects, hidden dirs
    # and backup bundles) so an export to db/ or another in-tree dir is not
    # silently dropped from the bundle. An absolute --output stays outside
    # the tree and is the operator's separate copy.
    for directory, folders, files in os.walk(root):
        parent = Path(directory)
        if parent != root and _PROJECT_CONFIG_NAME in files:
            folders[:] = []
            continue
        if parent != snapshots:
            sources.extend(
                sorted(
                    p
                    for p in parent.iterdir()
                    if p.is_file()
                    and p.name.casefold().startswith("coverage-")
                    and p.suffix.casefold() == ".toml"
                    and _kept(p)
                    and p not in sources
                )
            )
        folders[:] = [
            folder
            for folder in folders
            if not folder.startswith(".")
            and folder not in {"node_modules", "__pycache__", TOML_BACKUP_DIRNAME}
            and not folder.startswith(TOML_BACKUP_DIRNAME + "-")
        ]
    # `.rebrew/` is hidden, so the walk above never descends into it, but
    # it is a legitimate `--output` choice (`coverage export --output
    # .rebrew`): the exports there carry status history import-history
    # may not have merged yet.  Sweep its top level explicitly instead
    # of walking the whole run-state tree (compile cache included).
    # The `coverage-<target>.toml.lock` write-lock sidecars beside them
    # are flock files, not snapshots: the `.toml` suffix test keeps them
    # out (their name ends `.lock`), as `_kept` does for other sidecars.
    rebrew_dir = root / ".rebrew"
    if rebrew_dir.is_dir():
        sources.extend(
            sorted(
                p
                for p in rebrew_dir.iterdir()
                if p.is_file()
                and p.name.casefold().startswith("coverage-")
                and p.suffix.casefold() == ".toml"
                and _kept(p)
                and p not in sources
            )
        )
    # TOML-backend transfer snapshots sit beside each store
    # (`<store>.toml.before-transfer` plus rotated `.1`, `.2` siblings,
    # written by metadata_transfer._snapshot_destination): the only copy
    # of what a backend migrate replaced. The SQLite-backend copy lives
    # under .rebrew/ and is carried above.
    for _directory, tree in toml_store_trees(root):
        for store_file in tree:
            for sibling in sorted(store_file.parent.glob(store_file.name + ".before-transfer*")):
                if sibling.is_file() and _kept(sibling) and sibling not in sources:
                    sources.append(sibling)
            # ``preserve_corrupt`` salvage beside a store: ``<store>.corrupt``
            # plus the timestamped ``<store>.<ns>.corrupt`` siblings a repeat
            # corruption mints.  A glob over the store name keeps an unrelated
            # ``<other>.corrupt`` out.
            for sibling in sorted(store_file.parent.glob(store_file.name + ".*.corrupt")):
                if sibling.is_file() and _kept(sibling) and sibling not in sources:
                    sources.append(sibling)
            corrupt = store_file.parent / (store_file.name + ".corrupt")
            if _kept(corrupt) and corrupt not in sources:
                sources.append(corrupt)
    verify_json = root / _VERIFY_JSON_REL
    if _kept(verify_json):
        sources.append(verify_json)
    # Root baseline sidecar: no current writer, but restore clears one
    # beside a restored baseline (below), so it must ride the bundle
    # to be restorable at all.
    baseline_json = root / Path(str(_VERIFY_BASELINE_REL) + ".json")
    if _kept(baseline_json):
        sources.append(baseline_json)
    flirt_ledger = root / _FLIRT_LEDGER_REL
    if _kept(flirt_ledger):
        sources.append(flirt_ledger)
    flirt_dir = root / _FLIRT_DIR_REL
    if flirt_dir.is_dir():
        sources.extend(
            sorted(
                p
                for p in flirt_dir.rglob("*")
                if (
                    p.is_file()
                    and p.suffix.casefold() in (".sig", ".pat")
                    and _kept(p)
                    and p not in sources
                )
            )
        )
    for rel in _ga_output_dirs(root):
        ga_root = root / rel
        sources.extend(
            sorted(
                p
                for p in ga_root.rglob("*")
                if _kept(p)
                and (
                    (p.name.casefold() == "best.c" or p.name.casefold().endswith(".best.c"))
                    or (
                        p.parent.name.casefold() == "checkpoints" and p.suffix.casefold() == ".json"
                    )
                )
            )
        )
    return sources


def toml_store_trees(root: Path) -> list[tuple[Path, list[Path]]]:
    """``(directory, tree)`` pairs for every managed store under *root*.

    Stores may sit in a nested ``metadata_dir`` (``cfg.metadata_dir``) rather
    than at the project root; the walk finds them anywhere below *root*.
    The walk skips nested projects (a directory holding its own
    ``rebrew-project.toml``) so an unrelated checkout is never swept in, and
    uses the same pruning rules as :class:`rebrew.metadata.files.TomlStore`.
    """
    found: dict[Path, list[Path]] = {}
    for directory, folders, files in os.walk(root):
        parent = Path(directory)
        if parent != root and _PROJECT_CONFIG_NAME in files:
            folders[:] = []
            continue
        for name in _TOML_STORE_NAMES:
            if name in files or Path(name).with_suffix(".d").name in folders:
                members = metadata_paths(parent / name)
                if members:
                    found.setdefault(parent, []).extend(members)
        folders[:] = [
            folder
            for folder in folders
            if not folder.startswith(".")
            and folder not in {"node_modules", "__pycache__", TOML_BACKUP_DIRNAME}
            and not folder.startswith(TOML_BACKUP_DIRNAME + "-")
            and Path(folder).with_suffix(".toml").name not in _TOML_STORE_NAMES
        ]
    return sorted(found.items())


def metadata_paths(path: Path) -> tuple[Path, ...]:
    """Main TOML plus its ``.d/*.toml`` drop-ins, when present.

    Uses the same collection membership as ``rebrew.metadata.files.metadata_paths``.
    """
    try:
        path.stat()
    except FileNotFoundError:
        paths: list[Path] = []
    else:
        paths = [path]
    try:
        members = list(path.with_suffix(".d").iterdir())
    except FileNotFoundError, NotADirectoryError:
        members = []
    paths.extend(sorted(p for p in members if p.suffix.casefold() == ".toml" and p.is_file()))
    return tuple(paths)


def _project_config(root: Path) -> Path | None:
    """The project config at *root*, when present."""
    candidate = root / _PROJECT_CONFIG_NAME
    return candidate if candidate.is_file() else None


def _read_project_config(config: Path) -> dict[str, Any]:
    """Parsed project config via the shared stat-fingerprint cache.

    Backup/doctor probes re-read rebrew-project.toml several times per
    run; routing through load_tomllib collapses them to one parse.
    """
    from rebrew.utils import load_tomllib

    return load_tomllib(config)


def _config_relpaths(root: Path, key: str, *, want_dir: bool, required: bool = False) -> list[Path]:
    """Project-relative paths named by *key* under ``[targets.*]`` at *root*.

    Only relative, in-tree entries that exist as the requested kind are
    returned (directory for BinSync state dirs, file for target binaries).
    A missing config yields no paths. An unparseable config yields no paths
    only for probe callers (doctor listing); a *required* caller (backup,
    restore) raises, because returning ``[]`` there would publish a bundle
    silently missing the target binary and BinSync state the manifest
    claims to carry.
    """
    config = root / _PROJECT_CONFIG_NAME
    if not config.is_file():
        return []
    try:
        raw = _read_project_config(config)
    except (ValueError, OSError) as exc:
        if required:
            raise MetadataStorageError(
                f"{config}: cannot read target paths for backup/restore: {exc}"
            ) from exc
        return []
    targets = raw.get("targets")
    if not isinstance(targets, dict):
        return []
    rels: list[Path] = []
    for table in targets.values():
        if not isinstance(table, dict):
            continue
        entry = table.get(key)
        if not isinstance(entry, str) or not entry.strip():
            continue
        rel = Path(entry.strip())
        if rel.is_absolute() or ".." in rel.parts:
            continue
        if want_dir:
            if not (root / rel).is_dir():
                continue
        elif not (root / rel).is_file():
            continue
        rels.append(rel)
    return sorted(set(rels))


def binsync_state_relpaths(root: Path, *, required: bool = False) -> list[Path]:
    """Project-relative BinSync state-dir paths named by the project config."""
    return _config_relpaths(root, "binsync_state_dir", want_dir=True, required=required)


def _configured_binary_relpaths(root: Path) -> list[Path]:
    """Project-relative target binaries the config names, present or not.

    Unlike :func:`target_binary_relpaths` (which unions in an existence
    test), these are the paths a backup bundle *should* carry: every
    ``[targets.*].binary`` entry that is project-relative and
    ``..``-free.  A backup taken while such a binary was missing from
    disk publishes without it, and a restore drill that only re-checks
    files the bundle happens to contain passes that bundle as
    restorable — the restored tree then cannot verify against the
    binary it has no copy of.  Absolute/parent-relative entries are
    excluded: the bundle never carries them and doctor names them as
    separately backed up instead.
    """
    config = root / _PROJECT_CONFIG_NAME
    if not config.is_file():
        return []
    try:
        raw = _read_project_config(config)
    except (ValueError, OSError) as exc:
        # Present-but-unreadable: the bundle cannot prove it carries the
        # configured binary. Log it, then raise (same doctrine as
        # ``_config_relpaths(required=True)``): returning ``[]`` would
        # read as "no binary configured" to probe callers (doctor, the
        # drill's missing-binary check) and pass an incomplete bundle.
        # ``_warn_uncarried_backup_references`` catches for its
        # never-fail warning path; backup already raised earlier via
        # ``_refuse_pgsql_config``/``required=True``.
        logger.warning(
            "%s: cannot read configured target binaries (completeness unknown): %s",
            config,
            exc,
        )
        raise MetadataStorageError(f"{config}: cannot read configured binaries: {exc}") from exc
    targets = raw.get("targets")
    if not isinstance(targets, dict):
        return []
    rels: list[Path] = []
    for table in targets.values():
        if not isinstance(table, dict):
            continue
        entry = table.get("binary")
        if not isinstance(entry, str) or not entry.strip():
            continue
        rel = Path(entry.strip())
        if not rel.is_absolute() and ".." not in rel.parts and rel not in rels:
            rels.append(rel)
    return sorted(rels)


def _missing_configured_binaries(root: Path, verified: set[Path]) -> list[Path]:
    """Configured binaries *root*'s bundle does not carry (see above)."""
    return [rel for rel in _configured_binary_relpaths(root) if rel not in verified]


def _ga_output_dirs(root: Path) -> tuple[Path, ...]:
    """Project-relative GA run dirs (``<output_dir>/ga_runs``) present at *root*.

    Mirrors ``rebrew.matching.ga.ga_runs_dir`` placement without importing
    the matching layer: ``[project].output_dir`` defaults to ``output``.
    An absolute or parent-relative ``output_dir`` cannot ride in a bundle
    (same rule as target binaries); ``rebrew doctor`` names it via
    :func:`uncarried_backup_references`.
    """
    config = root / _PROJECT_CONFIG_NAME
    raw: Any = {}
    if config.is_file():
        try:
            raw = _read_project_config(config)
        except (ValueError, OSError) as exc:
            # Config present but unreadable: GA dirs unknown, not absent.
            # Returning ``()`` silently drops checkpoints from the bundle
            # inventory. Log, then raise so the backup source walk fails
            # loudly instead of publishing without GA runs; doctor
            # catches the raise as a WARN.
            logger.warning(
                "%s: cannot read GA output_dir (checkpoints may be missed): %s", config, exc
            )
            raise MetadataStorageError(f"{config}: cannot read GA output dir: {exc}") from exc
    project = raw.get("project") if isinstance(raw, dict) else None
    entry = project.get("output_dir") if isinstance(project, dict) else None
    if not isinstance(entry, str) or not entry.strip():
        rel = Path("output") / _GA_RUNS_DIR_REL
    else:
        base = Path(entry.strip())
        if base.is_absolute() or ".." in base.parts:
            return ()
        rel = base / _GA_RUNS_DIR_REL
    return (rel,) if (root / rel).is_dir() else ()


def uncarried_backup_references(
    root: Path,
) -> tuple[tuple[Path, ...], tuple[Path, ...], tuple[Path, ...]]:
    """Configured reference paths a metadata backup bundle does not carry.

    Only project-relative, ``..``-free paths that exist are carried
    (:func:`_config_relpaths`); an absolute or parent-relative target
    binary or BinSync state dir is skipped silently. ``rebrew doctor``
    names those here so the gap is visible before the tree is lost.
    Returns ``(binaries, binsync_dirs, ga_output_dirs)`` as configured;
    an uncarried ``[project].output_dir`` (GA checkpoints under it) is
    the third tuple, kept distinct from BinSync dirs so doctor can
    label each gap accurately.
    """
    config = root / _PROJECT_CONFIG_NAME
    if not config.is_file():
        return (), (), ()
    try:
        raw = _read_project_config(config)
    except (ValueError, OSError) as exc:
        # A present-but-unreadable config cannot prove nothing is
        # uncarried: reporting "none" would tell doctor/backup callers
        # the bundle is complete when its binaries may be outside it.
        # Log, then raise; ``_warn_uncarried_backup_references`` catches
        # it to keep its never-fail warning contract.
        logger.warning(
            "%s: cannot read backup references (uncarried paths unknown): %s", config, exc
        )
        raise MetadataStorageError(f"{config}: cannot read backup references: {exc}") from exc
    # An absolute/parent-relative [project].output_dir puts GA checkpoints
    # outside the bundle; name it (third tuple) only when a ga_runs tree
    # actually exists there. Default ``output`` is carried.
    ga_skipped: list[Path] = []
    project_table = raw.get("project")
    output_entry = project_table.get("output_dir") if isinstance(project_table, dict) else None
    if isinstance(output_entry, str) and output_entry.strip():
        base = Path(output_entry.strip())
        if (base.is_absolute() or ".." in base.parts) and (base / _GA_RUNS_DIR_REL).is_dir():
            ga_skipped.append(Path(output_entry.strip()))
    targets = raw.get("targets")
    if not isinstance(targets, dict):
        return (), (), tuple(ga_skipped)
    carried_binary = set(_config_relpaths(root, "binary", want_dir=False))
    carried_sync = set(_config_relpaths(root, "binsync_state_dir", want_dir=True))
    binaries: list[Path] = []
    sync_dirs: list[Path] = []
    for table in targets.values():
        if not isinstance(table, dict):
            continue
        for key, carried, found in (
            ("binary", carried_binary, binaries),
            ("binsync_state_dir", carried_sync, sync_dirs),
        ):
            entry = table.get(key)
            if not isinstance(entry, str) or not entry.strip():
                continue
            rel = Path(entry.strip())
            if rel not in carried and (root / rel).exists() and rel not in found:
                found.append(rel)
    return tuple(binaries), tuple(sync_dirs), tuple(ga_skipped)


def _warn_uncarried_backup_references(root: Path) -> None:
    """Warn (never fail) for configured paths the bundle cannot carry.

    Absolute/parent-relative binary, BinSync dir, or GA output_dir
    paths are skipped by design (only project-relative paths ride a
    bundle). Publishing the stores is still worthwhile, but the
    receipt must not imply completeness silently — name each gap at
    backup time, as doctor does, so the operator sees it before the
    tree is lost.
    """
    try:
        binaries, sync_dirs, ga_dirs = uncarried_backup_references(root)
    except MetadataStorageError as exc:
        # Never fail (see docstring): the warning above already logged
        # the unreadable config; backup's required paths raise before
        # publishing, so this catch only keeps the warning path alive.
        logger.warning("%s: uncarried backup references unknown", exc)
        return
    for path in binaries:
        logger.warning(
            "%s: configured target binary is not carried by this backup bundle "
            "(absolute or parent-relative path) — back it up separately",
            path,
        )
    for path in sync_dirs:
        logger.warning(
            "%s: configured BinSync state dir is not carried by this backup bundle "
            "(absolute or parent-relative path) — back it up separately",
            path,
        )
    for path in ga_dirs:
        logger.warning(
            "%s: GA output_dir is not carried by this backup bundle "
            "(absolute or parent-relative output_dir) — its ga_runs checkpoints "
            "would be lost; back it up separately",
            path,
        )


def target_binary_relpaths(root: Path, *, required: bool = False) -> list[Path]:
    """Project-relative target binaries named by the project config."""
    return _config_relpaths(root, "binary", want_dir=False, required=required)


def _require_off_tree(root: Path, backup_dir: Path) -> Path:
    """Resolved backup directory, refusing one inside the project tree.

    A bundle inside the tree shares the tree's failure domain (one
    deletion of the checkout takes both) and a re-run can absorb the
    previous bundle into the next one.  The CLI's own contract is
    ``--dir <off-tree>``; enforce it here so every caller gets it.
    """
    resolved_root = root.resolve()
    resolved = backup_dir.resolve()
    if resolved == resolved_root or resolved.is_relative_to(resolved_root):
        raise ValueError(
            f"backup destination {resolved} is inside the project tree {resolved_root}; "
            "choose an off-tree --dir"
        )
    return resolved


def _bundle_matches(staged: Path, existing: Path) -> bool:
    """Whether *existing* (a canonical bundle or a nested generation) already
    holds exactly the staged bundle's bytes.

    Both sides are verified against their own manifest first, so a corrupt
    or manifest-less existing bundle never counts as a match and is left
    untouched beside the new generation.  Comparison is manifest-to-
    manifest (path/size/sha256 set), which covers every payload file plus
    the manifest itself by construction.
    """
    try:
        staged_files = verify_backup_manifest(staged)
        existing_files = verify_backup_manifest(existing)
    except MetadataStorageError, OSError:
        return False
    if set(staged_files) != set(existing_files):
        return False
    import json as _json

    def _entries(bundle: Path) -> Any:
        return _json.loads((bundle / BACKUP_MANIFEST_FILENAME).read_bytes()).get("files")

    if _entries(staged) != _entries(existing):
        return False
    # Manifests list payloads; the bundle must not differ by extra files
    # either (a lock or stray file in the existing generation would make
    # a "reuse" quietly bless a tree no fresh backup would publish).
    # For the nested (SQLite) destination the existing generation *is*
    # the destination directory, which also holds prior ``.rebrew-backup-*``
    # generations beside the current bundle files — prune those known
    # siblings from the existing side, or a second run can never match.

    def _tree(bundle: Path, *, is_existing: bool = False) -> set[Path]:
        result: set[Path] = set()
        for path in bundle.rglob("*"):
            if not path.is_file() or path.is_symlink():
                continue
            rel = path.relative_to(bundle)
            if is_existing and rel.parts and rel.parts[0].startswith(".rebrew-backup-"):
                continue
            result.add(rel)
        return result

    return _tree(staged) == _tree(existing, is_existing=True)


def _manifest_digests(
    bundle: Path,
) -> tuple[tuple[str, int, str], ...] | None:
    """Sorted ``(path, size, sha256)`` rows of *bundle*'s manifest, or None.

    None when the manifest is absent or malformed, so a rerun can never
    mistake a corrupt or foreign directory for the bundle it would reuse.
    """
    import json as _json

    try:
        document = _json.loads((bundle / BACKUP_MANIFEST_FILENAME).read_bytes())
    except FileNotFoundError:
        return None
    except (ValueError, OSError) as exc:
        logger.warning("backup manifest at %s unreadable, refusing reuse: %s", bundle, exc)
        return None
    if not isinstance(document, dict):
        return None
    entries = document.get("files")
    if not isinstance(entries, list):
        return None
    rows: list[tuple[str, int, str]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            return None
        rel, size, digest = entry.get("path"), entry.get("size"), entry.get("sha256")
        if not isinstance(rel, str) or not isinstance(size, int) or not isinstance(digest, str):
            return None
        rows.append((rel, size, digest))
    return tuple(sorted(rows))


def _file_digests(bundle: Path) -> tuple[tuple[str, int, str], ...] | None:
    """Sorted digests of every file under *bundle*, or None if unreadable.

    Used for nested generations, which hold no manifest of their own
    (the manifest lives at the destination root): their identity is the
    exact set of files they contain.
    """
    import hashlib

    rows: list[tuple[str, int, str]] = []
    try:
        paths = sorted(
            p for p in bundle.rglob("*") if p.is_file() and p.name != BACKUP_MANIFEST_FILENAME
        )
        for path in paths:
            payload = path.read_bytes()
            rows.append(
                (str(path.relative_to(bundle)), len(payload), hashlib.sha256(payload).hexdigest())
            )
    except OSError as exc:
        logger.warning("backup bundle at %s unreadable, refusing reuse: %s", bundle, exc)
        return None
    return tuple(sorted(rows))


def _nested_bundle_matches(existing: Path, staged: Path) -> bool:
    """Whether a manifest-less nested generation holds the staged bytes."""
    staged_rows = _manifest_digests(staged)
    if staged_rows is None:
        return False
    return _file_digests(existing) == staged_rows


def _existing_matches(destination: Path, staged: Path, *, nested: bool) -> Path | None:
    """First already-published generation byte-identical to *staged*, or None.

    Scans the canonical bundle first, then uuid siblings (nested
    generations inside a ``nested`` destination), reusing the first
    verified match; the staged copy is discarded by the caller.
    """
    candidates = [destination]
    if nested:
        with contextlib.suppress(OSError):
            candidates.extend(sorted(destination.iterdir()))
    else:
        with contextlib.suppress(OSError):
            candidates.extend(sorted(destination.parent.glob(f"{destination.name}-*")))
    for existing in candidates:
        if not existing.is_dir():
            continue
        if nested and existing != destination and not existing.name.startswith(".rebrew-backup-"):
            continue
        if _bundle_matches(staged, existing) or _nested_bundle_matches(existing, staged):
            return existing
    return None


class _StagedBackup:
    """Stage one backup bundle; publish it unless an identical one exists.

    A re-run whose staged bundle is byte-identical to the bundle already
    published at *destination* publishes nothing new: :attr:`published`
    resolves back to *destination* and the staged duplicate is discarded
    with the staging tree.  Scheduled/cron backups and retry-after-crash
    reruns therefore converge on one generation instead of accumulating a
    ``-<uuid>`` copy per run; the destination only grows a new generation
    when the sources changed.  A bundle whose bytes differ (or whose
    existing generation does not verify) still publishes beside it,
    exactly as before.  Callers read :attr:`published` after the ``with``
    block — a generator's yielded target cannot be revised on exit, which
    is why this is a class, not :func:`contextlib.contextmanager`.
    """

    def __init__(self, destination: Path, *, nested: bool = False) -> None:
        self._destination = destination.resolve()
        self._nested = nested
        self.published: Path | None = None
        self._stage: Path | None = None
        self._guard: Any = None
        self._temp: Any = None

    def __enter__(self) -> tuple[Path, _StagedBackup]:
        from tempfile import TemporaryDirectory
        from uuid import uuid4

        destination = self._destination
        self._guard = (
            contextlib.nullcontext()
            if self._nested and destination.is_dir()
            else file_transaction(destination.parent, f".{destination.name}.backup")
        )
        self._guard.__enter__()
        try:
            target = destination
            if destination.is_dir():
                target = (
                    destination / f".rebrew-backup-{uuid4().hex}"
                    if self._nested
                    else destination.with_name(f"{destination.name}-{uuid4().hex}")
                )
            self.published = target
            self._temp = TemporaryDirectory(prefix=".rebrew-backup-", dir=target.parent)
            temp = self._temp.__enter__()
            stage = Path(temp) / "bundle"
            stage.mkdir(mode=0o700)
            self._stage = stage
            return stage, self
        except BaseException:
            self._cleanup(suppress_error=True)
            raise

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: types.TracebackType | None,
    ) -> None:
        try:
            if exc_type is None:
                stage = self._stage
                published = self.published
                assert stage is not None and published is not None
                verify_backup_manifest(stage)

                # Fsync the bundle directories before publishing: the manifest
                # is written inside the caller body, and a rename that lands
                # before the directory entries are durable exits the
                # TemporaryDirectory cleanup with an empty/manifest-lacking
                # generation visible at *published* after a crash. The parent
                # fsync after the rename (below) only makes the rename itself
                # durable; it cannot retroactively persist the entries.
                # Deepest first: a subdirectory's entry in its parent is
                # durable only once the parent is fsynced, so syncing the
                # root alone leaves nested names (``.rebrew/…``) crash-lost.
                _dirs = [stage, *(p for p in stage.rglob("*") if p.is_dir())]
                for _dir in sorted(_dirs, key=lambda p: len(p.parts), reverse=True):
                    with contextlib.suppress(OSError):
                        fd = os.open(_dir, os.O_RDONLY)
                        try:
                            os.fsync(fd)
                        finally:
                            os.close(fd)
                # Identical rerun: converge on the generation already
                # published (the canonical bundle, or an earlier uuid
                # sibling); the staged duplicate dies with the staging tree.
                reused = (
                    _existing_matches(self._destination, stage, nested=self._nested)
                    if published != self._destination
                    else None
                )
                if reused is not None:
                    self.published = reused
                else:
                    stage.rename(published)
                    with contextlib.suppress(OSError):
                        fd = os.open(published.parent, os.O_RDONLY)
                        try:
                            os.fsync(fd)
                        finally:
                            os.close(fd)
        finally:
            self._cleanup(suppress_error=exc_type is not None)

    def _cleanup(self, *, suppress_error: bool = False) -> None:
        # A failed temp-tree removal (busy mount, read-only file) must not
        # strand the file-transaction guard: the lock stays held for the
        # rest of the process and every later backup/restore waits on it.
        # Release the guard first in effect — record the cleanup failure,
        # always exit the guard, then surface the failure. When another
        # exception is already propagating (*suppress_error*), log the
        # cleanup failure instead of masking that original error.
        cleanup_error: OSError | None = None
        if self._temp is not None:
            try:
                self._temp.cleanup()
            except OSError as exc:
                cleanup_error = exc
            finally:
                self._temp = None
        if self._guard is not None:
            try:
                self._guard.__exit__(None, None, None)
            finally:
                self._guard = None
        if cleanup_error is not None:
            if suppress_error:
                logger.warning(
                    "backup staging cleanup failed (%s: %s); staging tree stranded at %s",
                    type(cleanup_error).__name__,
                    cleanup_error,
                    self._destination,
                )
            else:
                raise cleanup_error


def _refuse_pgsql_config(root: Path) -> None:
    """Refuse a bundle for a project whose config selects PostgreSQL.

    A pgsql project's documents live in the database, not in the TOML
    files this command copies, so a bundle published for it would carry
    stale or inactive local files while claiming (manifest, receipt,
    doctor) that the stores are backed up — restore would install files
    the restored config never reads. The CLI refuses pgsql too; this
    guards the library path, which snapshot callers and tools use
    directly. Raises ``MetadataStorageError`` naming ``pg_dump``.
    A present-but-unreadable config fails closed with the same error:
    it cannot prove the project is not pgsql, and publishing files a
    pgsql restore never reads would claim ("backed up") what is lost.
    """
    config = root / _PROJECT_CONFIG_NAME
    if not config.is_file():
        return
    try:
        raw = _read_project_config(config)
    except (ValueError, OSError) as exc:
        raise MetadataStorageError(
            f"{config}: cannot read project config to rule out PostgreSQL "
            f"metadata (refusing backup/restore instead of guessing): {exc}"
        ) from exc
    metadata = raw.get("metadata") if isinstance(raw, dict) else None
    if not isinstance(metadata, dict):
        return
    names = (
        metadata.get("read_backends"),
        metadata.get("write_backends"),
        [metadata["backend"]] if isinstance(metadata.get("backend"), str) else None,
    )
    if any(isinstance(route, list) and "pgsql" in route for route in names):
        raise MetadataStorageError(
            f"{config}: PostgreSQL metadata is not backed up by this command "
            "(its documents live in the database, not these files); "
            "back up with pg_dump and copy the project files separately "
            "(see the rebrew repo's docs/METADATA.md#postgresql-backup-and-restore)"
        )


def backup_metadata_toml(root: Path, backup_dir: Path) -> Path:
    """Copy every present managed TOML store tree to *backup_dir*.

    Keep the relative layout of the main files and their ``.d/`` drop-ins.
    Include the project config when present, along with the bundle's selected
    durable inputs and integrity manifest. Verify copied bytes before
    publishing the bundle directory. Raise ``FileNotFoundError`` when the
    project has no TOML stores. Raise ``ValueError`` when *backup_dir* is
    inside *root*: an in-tree bundle shares the tree's failure domain.
    """
    from rebrew.utils import atomic_write_bytes, file_bytes_equal

    _refuse_pgsql_config(root)
    backup_dir = _require_off_tree(root, backup_dir)
    trees = toml_store_trees(root)
    config = _project_config(root)
    extras = extra_durable_sources(root)
    # A durable extra that no longer parses would restore-fail later; fail
    # the backup now, before anything is staged, naming the file.
    for extra in extras:
        _validate_extra(extra)
    if not trees:
        raise FileNotFoundError(f"no metadata stores at {root}")
    collections = {
        source if source.parent == directory else source.parent.with_suffix(".toml")
        for directory, tree in trees
        for source in tree
    }
    # Collection writes replace the main file and drop-ins sequentially.
    # Lock in restore order to copy whole collections.
    with contextlib.ExitStack() as locks:
        locks.enter_context(file_transaction(root, _PROJECT_CONFIG_NAME))
        for store in sorted(collections):
            locks.enter_context(file_transaction(store.parent, store.name))
        sources = [path for store in sorted(collections) for path in metadata_paths(store)]
        if config is not None:
            sources.append(config)
        for rel in _configured_binary_relpaths(root):
            if not (root / rel).is_file():
                # Publishing anyway: the stores are still worth backing
                # up, but the bundle/receipt must not claim completeness
                # silently — the drill (verify_backup_bundle) refuses
                # this bundle until the binary is backed up separately.
                logger.warning(
                    "%s: configured target binary missing; backup bundle will not carry it — "
                    "back it up separately and restore it alongside this bundle",
                    root / rel,
                )
        _warn_uncarried_backup_references(root)
        sources.extend(root / rel for rel in target_binary_relpaths(root, required=True))
        for rel in binsync_state_relpaths(root, required=True):
            sources.extend(sorted(p for p in (root / rel).rglob("*") if p.is_file()))
        sources.extend(extras)
        with _StagedBackup(backup_dir / TOML_BACKUP_DIRNAME) as (bundle, staged):
            written: list[tuple[str, bytes]] = []
            for source in sources:
                dest = bundle / source.relative_to(root)
                payload = source.read_bytes()
                mode = _BINSYNC_MODE if _is_in_binsync_state(root, source) else _extra_mode(source)
                atomic_write_bytes(dest, payload, mode=mode)
                if not file_bytes_equal(dest, payload):
                    raise MetadataStorageError(f"{dest}: backup verification failed")
                written.append((str(source.relative_to(root)), payload))
            _write_backup_manifest(bundle, written)
    published = staged.published
    assert published is not None
    _record_backup_receipt(root, backend="toml", files=len(written))
    return published


def restore_metadata_toml(bundle: Path, root: Path) -> tuple[Path, ...]:
    """Restore a verified TOML metadata bundle to *root* and return installed paths.

    Validate the manifest and the planned TOML inputs before installation.
    Install the project config first when present so nested ``metadata_dir``
    paths still resolve. Preserve bytes displaced or removed by the restore
    as ``<file>.before-restore``.
    """
    from rebrew.utils import atomic_write_bytes, file_bytes_equal, load_tomllib

    if not bundle.is_dir():
        raise FileNotFoundError(f"no metadata backup bundle at {bundle}")
    verified = {Path(name) for name in verify_backup_manifest(bundle)}
    planned: list[Path] = []
    collections: set[Path] = set()
    config = bundle / _PROJECT_CONFIG_NAME
    has_config = Path(_PROJECT_CONFIG_NAME) in verified
    trees = toml_store_trees(bundle)
    if has_config:
        try:
            load_tomllib(config)
        except (ValueError, OSError) as exc:
            raise MetadataStorageError(f"{config}: corrupt backup: {exc}") from exc
        planned.append(config.relative_to(bundle))
    for directory, tree in trees:
        for source in tree:
            relative = source.relative_to(bundle)
            if relative not in verified:
                continue
            try:
                load_tomllib(source)
            except (ValueError, OSError) as exc:
                raise MetadataStorageError(f"{source}: corrupt backup: {exc}") from exc
            planned.append(relative)
            collections.add(
                relative if source.parent == directory else relative.parent.with_suffix(".toml")
            )
    if has_config:
        # Name a configured binary the bundle lacks instead of silently
        # installing a tree that cannot verify; the stores still restore
        # (the binary may be backed up separately), and the drill
        # (verify_backup_bundle) is the strict gate that refuses this.
        for rel in _missing_configured_binaries(bundle, verified):
            logger.warning(
                "%s: configured target binary not in backup bundle; "
                "restore it separately or the tree cannot verify",
                bundle / rel,
            )
    for rel in target_binary_relpaths(bundle, required=True) if has_config else ():
        if rel in verified and rel not in planned:
            planned.append(rel)
    for rel in binsync_state_relpaths(bundle, required=True) if has_config else ():
        planned.extend(
            entry
            for entry in sorted(verified)
            if entry.is_relative_to(rel) and entry not in planned
        )
    extras = extra_durable_sources(bundle)
    for source in extras:
        rel = source.relative_to(bundle)
        if rel in verified and rel not in planned:
            _validate_extra(source)
            planned.append(rel)
    if not collections:
        raise FileNotFoundError(f"no metadata stores in backup bundle at {bundle}")
    with contextlib.ExitStack() as locks:
        locks.enter_context(file_transaction(root, _PROJECT_CONFIG_NAME))
        for store in sorted(collections):
            locks.enter_context(file_transaction(root / store.parent, store.name))
        active = {
            path.relative_to(root) for store in collections for path in metadata_paths(root / store)
        }
        removed = sorted(active.difference(planned))
        before = {
            dest: (dest.read_bytes(), dest.stat().st_mode & 0o777) if dest.is_file() else None
            for dest in (root / rel for rel in [*planned, *removed])
        }
        installed: list[Path] = []
        changed: list[Path] = []
        try:
            for rel in planned:
                raw = (bundle / rel).read_bytes()
                dest = root / rel
                original = before[dest]
                mode = _BINSYNC_MODE if _is_in_binsync_state(root, dest) else _extra_mode(dest)
                if original is not None and original[0] != raw:
                    preserve_displaced(dest, *original)
                changed.append(dest)
                atomic_write_bytes(dest, raw, mode=mode)
                if not file_bytes_equal(dest, raw):
                    raise MetadataStorageError(f"{dest}: restored copy verification failed")
                installed.append(dest)
            for rel in removed:
                dest = root / rel
                original = before[dest]
                if original is not None:
                    preserve_displaced(dest, *original)
                    changed.append(dest)
                    dest.unlink()
        except BaseException as original_error:
            # Restore every changed member even if one restore fails: a failed
            # restore must not mask the original error or leave later members
            # half-written.  Collect restore failures and chain them.
            restore_errors: list[BaseException] = []
            for dest in reversed(changed):
                original = before[dest]
                try:
                    if original is None:
                        dest.unlink(missing_ok=True)
                    else:
                        atomic_write_bytes(dest, original[0], mode=original[1])
                except BaseException as exc:
                    restore_errors.append(exc)
            if restore_errors:
                raise BaseExceptionGroup(
                    "metadata restore failed during rollback", [original_error, *restore_errors]
                ) from original_error
            raise
        # A restored TOML cache invalidates only a sidecar from the previous
        # live tree, exactly as on SQLite restore: the JSON parse cache
        # beside a ``verify_cache.toml`` that the bundle did not carry
        # describes the displaced document.  Removing it is best-effort
        # housekeeping after a successful install (the SQLite twin does
        # the same), never a reason to fail the restore.
        installed_set = set(installed)
        for path in installed:
            # `with_suffix` on `verify_baseline.toml` yields
            # `verify_baseline.json`, not the carried
            # `verify_baseline.toml.json`: clear both spellings so a
            # stale sidecar in either form cannot survive a restore
            # whose bundle carried neither.
            sidecars = (
                (path.with_suffix(".json"), Path(str(path) + ".json"))
                if path.name == "verify_baseline.toml"
                else (path.with_suffix(".json"),)
            )
            for sidecar in sidecars:
                if sidecar not in installed_set:
                    with contextlib.suppress(OSError):
                        sidecar.unlink(missing_ok=True)
        return tuple(installed)


def snapshot_metadata_database(root: Path, dest: Path) -> Path:
    """Create and verify a closed, single-file SQLite backup at *dest*."""

    from rebrew.metadata.locking import file_transaction

    location = root / DATABASE_FILENAME
    if not location.is_file():
        raise FileNotFoundError(f"no metadata database at {location}")
    if dest.resolve() == location.resolve():
        raise ValueError("database snapshot must not replace its source")
    dest.parent.mkdir(parents=True, exist_ok=True)
    # A previous backup left this destination read-only (0444, below); the
    # backup API opens its target for writing, so a re-run would fail with
    # "attempt to write a readonly database" unless the mode is relaxed
    # first (the copy is re-sealed 0444 after verification). A chmod that
    # does not land must fail here: the backup API's later error names the
    # database, not the permission that blocked the replacement.
    if dest.exists():
        try:
            dest.chmod(0o644)
        except OSError as exc:
            raise MetadataStorageError(
                f"{dest}: cannot make the previous backup writable for replacement: {exc}"
            ) from exc
    with file_transaction(location.parent, location.name):
        db_source = sqlite3.connect(location.as_uri() + "?mode=ro", uri=True, timeout=30)
        try:
            with contextlib.closing(sqlite3.connect(dest, timeout=30)) as target:
                db_source.backup(target)
        finally:
            db_source.close()
    # fsync the closed copy before verifying it: callers publish these
    # bytes as durable state (backup bundles, transfer snapshots, ops
    # captures), and an acked-but-not-durable snapshot loses exactly the
    # generation it claims to preserve on power loss.
    fd = os.open(dest, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    # A newly created *dest* also needs its directory entry fsynced, or
    # power loss drops the file although its bytes were durable.  Best
    # effort, as in _StagedBackup: mounts that refuse directory fsync
    # must not fail a verified snapshot.
    with contextlib.suppress(OSError):
        dir_fd = os.open(dest.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    os.chmod(dest, 0o444)
    check = sqlite3.connect(dest.as_uri() + "?mode=ro", uri=True, timeout=30)
    try:
        _check_database_schema(check, dest)
        if check.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise MetadataStorageError(f"{dest}: backup integrity check failed")
        count = check.execute("SELECT COUNT(*) FROM metadata_documents").fetchone()[0]
    except sqlite3.Error as exc:
        raise MetadataStorageError(f"{dest}: backup verification failed: {exc}") from exc
    finally:
        check.close()
    if count == 0:
        # An empty database is a valid state only if the source is empty;
        # re-check the source so a torn copy cannot pass silently.
        src = sqlite3.connect(location.as_uri() + "?mode=ro", uri=True, timeout=30)
        try:
            src_count = src.execute("SELECT COUNT(*) FROM metadata_documents").fetchone()[0]
        finally:
            src.close()
        if src_count:
            raise MetadataStorageError(f"{dest}: backup is empty but source holds {src_count} rows")
    return dest


def _read_metadata_database(database: Path, convert: Callable[[str], Any]) -> dict[str, Any]:
    """Validate an isolated database and convert each document in one query."""
    from rebrew.metadata.replication import STATE_PATH
    from rebrew.metadata.storage import managed_metadata_filenames
    from rebrew.utils import portable_path_parts

    if not database.is_file() or database.is_symlink():
        raise MetadataStorageError(f"{database}: missing isolated metadata database")
    for suffix in ("-journal", "-wal", "-shm"):
        if database.with_name(database.name + suffix).exists():
            raise MetadataStorageError(f"{database}: isolated metadata has a {suffix} sidecar")
    try:
        with contextlib.closing(
            sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=30)
        ) as connection:
            connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, database.stat().st_size)
            _check_database_schema(connection, database)
            if connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise MetadataStorageError(f"{database}: metadata integrity check failed")
            documents: dict[str, Any] = {}
            for path, content in connection.execute(
                "SELECT path, content FROM metadata_documents ORDER BY path"
            ):
                if (
                    not isinstance(path, str)
                    or not portable_path_parts(path)
                    or unicodedata.normalize("NFC", path) != path
                    or len(path.split("/")) > 32
                    or len(path.encode("utf-8")) > 1024
                    or (Path(path).name not in managed_metadata_filenames() and path != STATE_PATH)
                    or not isinstance(content, str)
                ):
                    raise MetadataStorageError(f"{database}: invalid isolated metadata document")
                documents[path] = convert(content)
            return documents
    except (sqlite3.Error, ValueError, UnicodeError, ParseError) as exc:
        raise MetadataStorageError(f"{database}: invalid isolated metadata: {exc}") from exc


def metadata_database_documents(database: Path) -> dict[str, str]:
    """Validate an isolated database and hash every persisted logical document."""

    def digest(content: str) -> str:
        rendered_toml.loads(content)
        return hashlib.sha256(content.encode("utf-8")).hexdigest()

    return cast("dict[str, str]", _read_metadata_database(database, digest))


def read_metadata_database_documents(database: Path) -> dict[str, dict[str, Any]]:
    """Validate an isolated database and parse every document in one query."""
    return cast("dict[str, dict[str, Any]]", _read_metadata_database(database, rendered_toml.loads))


def backup_metadata_database(root: Path, backup_dir: Path) -> Path:
    """Copy the SQLite database, project config and durable project files to *backup_dir*.

    Raise ``ValueError`` when *backup_dir* is inside *root*: an in-tree
    bundle shares the tree's failure domain.  Internal snapshot callers
    staging inside the tree use :func:`snapshot_metadata_database`.
    """
    from rebrew.utils import atomic_write_bytes, file_bytes_equal

    _refuse_pgsql_config(root)
    backup_dir = _require_off_tree(root, backup_dir)
    with _StagedBackup(backup_dir, nested=True) as (bundle, staged):
        dest = snapshot_metadata_database(root, bundle / METADATA_BACKUP_FILENAME)
        written: list[tuple[str, bytes]] = [(METADATA_BACKUP_FILENAME, dest.read_bytes())]
        for rel in _configured_binary_relpaths(root):
            if not (root / rel).is_file():
                # As in the TOML backup: publish the stores, name the gap.
                logger.warning(
                    "%s: configured target binary missing; backup bundle will not carry it — "
                    "back it up separately and restore it alongside this bundle",
                    root / rel,
                )
        _warn_uncarried_backup_references(root)
        for rel in target_binary_relpaths(root, required=True):
            payload = (root / rel).read_bytes()
            copied = bundle / rel
            atomic_write_bytes(copied, payload, mode=0o444)
            if not file_bytes_equal(copied, payload):
                raise MetadataStorageError(f"{copied}: backup verification failed")
            written.append((str(rel), payload))
        config = _project_config(root)
        extras = ([config] if config is not None else []) + extra_durable_sources(root)
        # As in the TOML backup: refuse to publish a bundle whose durable
        # extras no longer parse; restore would reject them later.
        for extra in extras:
            if extra != config:
                _validate_extra(extra)
        for extra in extras:
            payload = extra.read_bytes()
            copied_extra = bundle / extra.relative_to(root)
            mode = extra.stat().st_mode & 0o777 if extra == config else _extra_mode(extra)
            atomic_write_bytes(copied_extra, payload, mode=mode)
            if not file_bytes_equal(copied_extra, payload):
                raise MetadataStorageError(f"{copied_extra}: backup verification failed")
            written.append((str(extra.relative_to(root)), payload))
        for rel in binsync_state_relpaths(root, required=True):
            for source in sorted(p for p in (root / rel).rglob("*") if p.is_file()):
                payload = source.read_bytes()
                copied_file = bundle / source.relative_to(root)
                atomic_write_bytes(copied_file, payload, mode=_BINSYNC_MODE)
                if not file_bytes_equal(copied_file, payload):
                    raise MetadataStorageError(f"{copied_file}: backup verification failed")
                written.append((str(source.relative_to(root)), payload))
        _write_backup_manifest(bundle, written)
    published = staged.published
    assert published is not None
    _record_backup_receipt(root, backend="sqlite", files=len(written))
    return published / METADATA_BACKUP_FILENAME


def prune_backup_generations(
    dest_dir: Path, backend: str, keep: int, *, exclude: Path | None = None
) -> list[Path]:
    """Delete all but the newest *keep* backup generations in *dest_dir*.

    Generations accumulate one per changed backup (TOML:
    ``<TOML_BACKUP_DIRNAME>-<hex>`` siblings; SQLite: ``.rebrew-backup-<hex>``
    children) and nothing removed them, so a scheduled backup eventually
    fills its target disk and starts failing.  The canonical bundle is
    never a candidate.  *exclude* (the generation a just-published or
    byte-identical-reused backup resolved to) is never deleted and does
    not count toward *keep*.  A generation that cannot be removed is
    logged and left in place — pruning is housekeeping after a backup
    that already succeeded.  Returns the removed paths, oldest first.

    Retention floor: *keep* is clamped to at least 1 generation.  A
    ``keep=0`` call through this library API would otherwise delete
    every generation beside the canonical bundle, including the sole
    pre-corruption point-in-time copy the docs tell operators to rely
    on; the CLI already requires ``--keep >= 1``, this makes the
    library agree instead of silently ratcheting retention to zero.
    Kept generations are verified against their manifest before the
    prune returns: with ``--keep 1`` the survivor is the only
    fallback if the newest bundle proves corrupt, so a survivor that
    fails ``verify_backup_bundle`` is named in a warning rather than
    silently retained as if it were a usable restore point.
    """
    if keep < 0:
        raise ValueError(f"keep must be non-negative, got {keep}")
    keep = max(keep, 1)
    import shutil
    import stat

    dest_dir = dest_dir.resolve()
    if backend == "sqlite":
        prefix = ".rebrew-backup-"
    elif backend == "toml":
        prefix = TOML_BACKUP_DIRNAME + "-"
    else:
        raise ValueError(f"unknown backup backend {backend!r}")
    try:
        children = list(dest_dir.iterdir())
    except OSError:
        return []
    generations: list[Path] = [
        child
        for child in children
        if child.name.startswith(prefix)
        and child.is_dir()
        and not child.is_symlink()
        and exclude != child.resolve()
    ]

    def newest_first(path: Path) -> tuple[int, str]:
        try:
            mtime = path.stat().st_mtime_ns
        except OSError:
            mtime = 0
        return (mtime, path.name)

    generations.sort(key=newest_first, reverse=True)
    removed: list[Path] = []
    for stale in reversed(generations[keep:]):

        def _retry(func: Any, path: str, _exc: BaseException) -> None:
            with contextlib.suppress(OSError):
                Path(path).chmod(
                    stat.S_IREAD | stat.S_IWRITE | stat.S_IEXEC
                    if Path(path).is_dir()
                    else stat.S_IREAD | stat.S_IWRITE
                )
                func(path)

        try:
            shutil.rmtree(stale, onexc=_retry)
        except OSError as exc:
            logger.warning("could not prune backup generation %s: %s", stale, exc)
            continue
        removed.append(stale)
    # The kept fallback generation(s) are the only restore points left
    # if the newest bundle turns out corrupt; name any that cannot be
    # verified instead of letting the prune report success over them.
    for kept_gen in generations[:keep]:
        try:
            # SQLite generations are directories holding the DB file;
            # ``verify_backup_bundle`` accepts either form.
            verify_backup_bundle(kept_gen)
        except Exception as exc:  # kept-gen drill must never fail a completed backup
            logger.warning(
                "kept backup generation %s failed restore verification: %s", kept_gen, exc
            )
    return removed


def restore_metadata_database(backup: Path, root: Path) -> Path:
    """Install a backup made by :func:`backup_metadata_database` as the database."""
    from rebrew.metadata.locking import file_transaction

    if not backup.is_file():
        raise FileNotFoundError(f"no metadata database backup at {backup}")
    _backup_root = backup.parent
    verified = {Path(name) for name in verify_backup_manifest(_backup_root)}
    if Path(backup.name) not in verified:
        raise MetadataStorageError(f"{backup}: database is absent from the backup manifest")
    check = sqlite3.connect(backup.as_uri() + "?mode=ro", uri=True, timeout=30)
    try:
        _check_database_schema(check, backup)
        integrity = check.execute("PRAGMA integrity_check").fetchone()[0]
        try:
            count = check.execute("SELECT COUNT(*) FROM metadata_documents").fetchone()[0]
        except sqlite3.Error as exc:
            raise MetadataStorageError(f"{backup}: corrupt backup: {exc}") from exc
    except sqlite3.Error as exc:
        raise MetadataStorageError(f"{backup}: corrupt backup: {exc}") from exc
    finally:
        check.close()
    if integrity != "ok":
        raise MetadataStorageError(f"{backup}: integrity check failed: {integrity}")
    _siblings: list[tuple[Path, Path]] = []
    # Restore exactly what the backup carries: extra_durable_sources
    # walks the backup root the same way it walks a live project, so
    # the GA log, upload ledger, journal, replication sidecar, verify
    # cache/baseline (root and per-target), Ghidra sync state and
    # BinSync baselines all come back.  A hand-rolled sibling list
    # here once drifted from the backup list and silently dropped the
    # verify cache and Ghidra state on SQLite restore.
    config = _backup_root / _PROJECT_CONFIG_NAME if Path(_PROJECT_CONFIG_NAME) in verified else None
    if config is not None:
        # Validate the bundle config before interpreting it (as the
        # TOML restore and the drill do): a corrupt config must fail
        # as ``corrupt backup``, not as a missing-binary warning/raise.
        _validate_extra(config)
        # Same naming as the TOML restore: warn, do not silently install
        # a tree missing its configured binary (the drill refuses it).
        for rel in _missing_configured_binaries(_backup_root, verified):
            logger.warning(
                "%s: configured target binary not in backup bundle; "
                "restore it separately or the tree cannot verify",
                _backup_root / rel,
            )
    extras = ([config] if config is not None else []) + extra_durable_sources(_backup_root)
    for _src in extras:
        if _src.relative_to(_backup_root) not in verified:
            continue
        # _validate_extra dispatches on suffix: GA log as JSONL,
        # uploads ledger / Ghidra JSON as JSON objects, rest as TOML.
        _validate_extra(_src)
        _siblings.append((_src, root / _src.relative_to(_backup_root)))
    for rel in target_binary_relpaths(_backup_root, required=True) if config is not None else ():
        if rel in verified and (_backup_root / rel, root / rel) not in _siblings:
            _siblings.append((_backup_root / rel, root / rel))
    for rel in binsync_state_relpaths(_backup_root, required=True) if config is not None else ():
        for entry in sorted(verified):
            pair = (_backup_root / entry, root / entry)
            if entry.is_relative_to(rel) and pair not in _siblings:
                _siblings.append(pair)
    location = root / DATABASE_FILENAME
    location.parent.mkdir(parents=True, exist_ok=True)
    with (
        file_transaction(root, _PROJECT_CONFIG_NAME),
        file_transaction(location.parent, location.name),
    ):
        if location.is_file():
            preserved = location.with_name(location.name + ".before-restore")

            # Re-running a restore must not overwrite the preserved copy
            # with the live database's current (already-restored) bytes:
            # the sidecar is the only copy of what the first restore
            # displaced.  Compare logical snapshots so a re-run is a no-op
            # for the sidecar even if the physical file was rewritten.
            def _snapshot(db: Path, connection: sqlite3.Connection) -> tuple[str, ...] | None:
                # Hash each row while streaming it: comparing three full
                # ``fetchall()`` snapshots held every document's text in
                # memory at once; the digest tuple is the same equality
                # test with O(rows) small strings instead of O(bytes).
                try:
                    return tuple(
                        hashlib.sha256(f"{path}\0{content}".encode()).hexdigest()
                        for path, content in connection.execute(
                            "SELECT path, content FROM metadata_documents ORDER BY path"
                        )
                    )
                except sqlite3.Error as exc:
                    logger.warning("cannot snapshot metadata database %s for restore: %s", db, exc)
                    return None

            def _snapshot_file(db: Path) -> tuple[str, ...] | None:
                try:
                    conn = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=30)
                    try:
                        return _snapshot(db, conn)
                    finally:
                        conn.close()
                except sqlite3.Error as exc:
                    logger.warning("cannot snapshot metadata database %s for restore: %s", db, exc)
                    return None

            # A writer killed mid-transaction leaves a hot journal that only a
            # read-write connection rolls back, and the journal is deleted
            # below, so read the live rows through one.  What cannot be read
            # cannot be preserved: refuse rather than replace it.
            location.chmod(0o644)
            try:
                with contextlib.closing(sqlite3.connect(location, timeout=30)) as live:
                    if live.execute(
                        "SELECT 1 FROM sqlite_master WHERE name = 'metadata_documents'"
                    ).fetchone():
                        current_content = _snapshot(location, live)
                        if current_content is None:
                            raise MetadataStorageError(
                                f"{location}: cannot read the live database to preserve "
                                "it before restore"
                            )
                    else:
                        current_content = ()
            except sqlite3.Error as exc:
                raise MetadataStorageError(
                    f"{location}: cannot read the live database to preserve it before "
                    f"restore ({exc}); move it aside to restore over it"
                ) from exc
            finally:
                os.chmod(location, 0o444)
            preserved_content = _snapshot_file(preserved) if preserved.is_file() else None
            backup_content = _snapshot_file(backup)
            # A re-run of the same restore finds the live database already
            # carrying the backup's content; preserving again would replace
            # the sidecar with the restored bytes.  A later restore of a
            # different backup rotates the sidecar aside first, so the copy
            # of what the first restore displaced survives.
            if current_content not in (backup_content, preserved_content):
                # Stage the new sidecar before touching the old one.  A crash
                # mid-copy then leaves the previous displaced database intact,
                # and the next restore rotates it aside instead of finding a
                # half-written sidecar.
                staged = preserved.with_name(f"{preserved.name}.staging")
                # A killed restore leaves this behind; the backup API cannot
                # open an existing database as a fresh target.
                staged.unlink(missing_ok=True)
                # As in backup_metadata_database: a previous restore left the
                # preserved copy read-only (0444).  Rotating it aside writes a
                # sibling through atomic_write_bytes, which chmods the existing
                # file writable first.  Fail here when the mode cannot be
                # relaxed, so the operator sees this file and not a later
                # "readonly database" from that chmod.
                if preserved.exists():
                    try:
                        preserved.chmod(0o644)
                    except OSError as exc:
                        raise MetadataStorageError(
                            f"{preserved}: cannot make the preserved database writable "
                            f"for replacement: {exc}"
                        ) from exc
                source = sqlite3.connect(location.as_uri() + "?mode=ro", uri=True, timeout=30)
                try:
                    with contextlib.closing(sqlite3.connect(staged, timeout=30)) as target:
                        source.backup(target)
                finally:
                    source.close()
                os.chmod(staged, 0o444)
                if preserved.is_file() and preserved_content != current_content:
                    rotate_preserved_copy(preserved, preserved.read_bytes())
                staged.replace(preserved)
        import time

        from rebrew.utils import atomic_write_bytes as _awb
        from rebrew.utils import file_bytes_equal as _fbe

        # Snapshot the extras' current bytes first, so a failure while
        # staging the database rolls the extras back instead of leaving a
        # half-restored tree (database from before, extras from the backup).
        _before: dict[Path, tuple[bytes | None, int]] = {}
        for _src, _dest in _siblings:
            _before[_dest] = (
                (_dest.read_bytes(), _dest.stat().st_mode & 0o777) if _dest.is_file() else (None, 0)
            )
        _installed: list[Path] = []

        def rollback_siblings() -> list[BaseException]:
            errors: list[BaseException] = []
            for dest in reversed(_installed):
                original, mode = _before[dest]
                try:
                    if original is None:
                        dest.unlink(missing_ok=True)
                    else:
                        _awb(dest, original, mode=mode)
                except BaseException as exc:
                    errors.append(exc)
            return errors

        try:
            for _src, _dest in _siblings:
                _raw = _src.read_bytes()
                _current, original_mode = _before[_dest]
                if _current is not None and _current != _raw:
                    preserve_displaced(_dest, _current, original_mode)
                if _src == config:
                    mode = _src.stat().st_mode & 0o777
                elif config is not None and _is_in_binsync_state(_backup_root, _src):
                    mode = _BINSYNC_MODE
                else:
                    mode = _extra_mode(_dest)
                _installed.append(_dest)
                _awb(_dest, _raw, mode=mode)
                if not _fbe(_dest, _raw):
                    raise MetadataStorageError(f"{_dest}: restored copy verification failed")
        except BaseException as original_error:
            restore_errors = rollback_siblings()
            if restore_errors:
                raise BaseExceptionGroup(
                    "metadata restore failed during rollback", [original_error, *restore_errors]
                ) from original_error
            raise

        tmp = location.with_name(f"{location.name}.{os.getpid()}.{time.monotonic_ns()}.tmp")
        published = False
        try:
            db_source = sqlite3.connect(backup.as_uri() + "?mode=ro", uri=True, timeout=30)
            try:
                with contextlib.closing(sqlite3.connect(tmp, timeout=30)) as target:
                    db_source.backup(target)
            finally:
                db_source.close()
            # Verify the staged copy before it becomes the live database.
            check = sqlite3.connect(tmp.as_uri() + "?mode=ro", uri=True, timeout=30)
            try:
                _check_database_schema(check, tmp)
                staged_integrity = check.execute("PRAGMA integrity_check").fetchone()[0]
                staged_count = check.execute("SELECT COUNT(*) FROM metadata_documents").fetchone()[
                    0
                ]
            except MetadataStorageError as exc:
                raise MetadataStorageError(
                    f"{backup}: restored copy verification failed: {exc}"
                ) from exc
            except sqlite3.Error as exc:
                raise MetadataStorageError(
                    f"{backup}: restored copy verification failed: {exc}"
                ) from exc
            finally:
                check.close()
            if staged_integrity != "ok" or staged_count != count:
                raise MetadataStorageError(f"{backup}: restored copy verification failed")
            # fsync the staged file, publish atomically, fsync the directory.
            fd = os.open(tmp, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            os.chmod(tmp, 0o444)
            # A stale rollback journal (or WAL sidecar) from a killed
            # writer belongs to the pre-restore database; left beside the
            # restored file SQLite would replay/rollback against the new
            # page image.  Clear them before publishing, and refuse to
            # publish when one is still there: a swallowed unlink would
            # install the new pages under the old journal.
            for _suffix in ("-journal", "-wal", "-shm"):
                sidecar = location.with_name(location.name + _suffix)
                try:
                    sidecar.unlink(missing_ok=True)
                except OSError as exc:
                    if sidecar.exists():
                        raise MetadataStorageError(
                            f"{sidecar}: cannot remove stale SQLite sidecar before restore: {exc}"
                        ) from exc
            os.replace(tmp, location)
            published = True
            # Directory fsync is best-effort: Windows cannot open a
            # directory O_RDONLY, and the replace above already published.
            # An unguarded open here would fail a good restore and roll
            # back siblings for a durability nicety. Same discipline as
            # utils.fsync_path.
            with contextlib.suppress(OSError):
                dir_fd = os.open(location.parent, os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
        except BaseException as original_error:
            with contextlib.suppress(OSError):
                tmp.unlink()
            if not published:
                restore_errors = rollback_siblings()
                if restore_errors:
                    raise BaseExceptionGroup(
                        "metadata restore failed during rollback",
                        [original_error, *restore_errors],
                    ) from original_error
            raise
        # A restored TOML cache invalidates only a sidecar from the previous live tree.
        installed = set(_installed)
        for path in _installed:
            # `with_suffix` on `verify_baseline.toml` yields
            # `verify_baseline.json`, not the carried
            # `verify_baseline.toml.json`: clear both spellings.
            sidecars = (
                (path.with_suffix(".json"), Path(str(path) + ".json"))
                if path.name == "verify_baseline.toml"
                else (path.with_suffix(".json"),)
            )
            for sidecar in sidecars:
                if sidecar not in installed:
                    with contextlib.suppress(OSError):
                        sidecar.unlink(missing_ok=True)
    return location
