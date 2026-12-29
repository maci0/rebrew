"""Experimental transactional SQLite persistence for managed metadata documents."""

import contextlib
import logging
import threading
from collections import OrderedDict
lazy import atexit
lazy import hashlib
lazy import os
lazy import sqlite3
lazy import stat as stat_mod
lazy import time
lazy import tomllib
lazy import types
lazy import unicodedata
lazy from collections.abc import Callable, Generator
lazy from pathlib import Path
lazy from typing import Any, cast

lazy from tomlkit.exceptions import ParseError

from rebrew.metadata.records import (
    DATABASE_FILENAME as DATABASE_FILENAME,
)
from rebrew.metadata.records import (
    MetadataStorageError as MetadataStorageError,
)
from rebrew.metadata.records import (
    MetadataUnavailableError as MetadataUnavailableError,
)
from rebrew.metadata.records import (
    check_contained_leaf,
    resolve_contained_dir,
)
lazy from rebrew.metadata import lazydoc, rendered_toml
lazy from rebrew.metadata.lazydoc import parse_roundtrip, render
lazy from rebrew.metadata.locking import file_transaction, project_transaction
lazy from rebrew.utils import (
    clone_plain,
    counted,
    file_bytes_equal,
    fold_ident,
    fsync_path,
    load_tomllib,
    unlink_readonly,
)


def _suffix_folded(path: Path, *suffixes: str) -> bool:
    """True when *path*'s suffix NFC-folds (casefold) to one of *suffixes*."""
    return bool(path.suffix) and fold_ident(path.suffix) in suffixes


_SQLITE_PARSED_DOCS: OrderedDict[tuple[str, str, int, str], dict[str, Any]] = OrderedDict()
_SQLITE_PARSED_DOCS_MAX = 8
_SQLITE_PARSED_LOCK = threading.Lock()

__all__ = [
    "BACKUP_RECEIPT_CLOCK_SKEW_TOLERANCE_S",
    "BACKUP_RECEIPT_REL",
    "BACKUP_RECEIPT_STALE_SECONDS",
    "COVERAGE_EXPORTS_REL",
    "DATABASE_FILENAME",
    "METADATA_TOML_BACKUP_DIRNAME",
    "TOML_BACKUP_DIRNAME",
    "MetadataStorageError",
    "MetadataUnavailableError",
    "SqliteStore",
    "apply_connection_pragmas",
    "apply_statement_budget",
    "apply_writer_pragmas",
    "backup_metadata_database",
    "backup_metadata_toml",
    "backup_receipt_age",
    "backup_receipt_bundle",
    "binsync_state_relpaths",
    "close_all_connections",
    "database_token",
    "extra_durable_sources",
    "metadata_database_documents",
    "metadata_paths",
    "off_tree_coverage_exports",
    "preserve_displaced",
    "preserve_prune_snapshot",
    "preserve_sqlite_before_prune",
    "preserved_copies",
    "prune_backup_generations",
    "prune_snapshot_path",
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

#: Statement-budget guard for SQLite reads and writes (parity with the
#: PostgreSQL store's 30s ``statement_timeout``): a progress handler that
#: always returns 0 lets a query finish, but ``interrupt()`` at the deadline
#: plus a wall-clock check turns a runaway full scan or rebuild into a
#: bounded ``MetadataUnavailableError`` instead of an unbounded hang.
_STATEMENT_BUDGET_S = 30.0
_PROGRESS_TICK = 10_000


def apply_statement_budget(connection: sqlite3.Connection) -> None:
    """Bound each statement on *connection* to ``_STATEMENT_BUDGET_S`` seconds.

    The deadline resets at each statement start, mirroring PostgreSQL's
    ``statement_timeout``. A deadline fixed at connect time would expire
    30 seconds after a pooled ``reading()`` connection opened and
    interrupt every later read on it.
    """
    deadline = [time.monotonic() + _STATEMENT_BUDGET_S]

    def _guard() -> int:
        # Return nonzero only once the budget is spent; interrupt() then
        # aborts the running statement with SQLITE_INTERRUPT.
        if time.monotonic() >= deadline[0]:
            connection.interrupt()
            return 1
        return 0

    def _begin(_sql: str) -> None:
        deadline[0] = time.monotonic() + _STATEMENT_BUDGET_S

    connection.set_progress_handler(_guard, _PROGRESS_TICK)
    connection.set_trace_callback(_begin)


_READER_PRAGMAS = (
    "PRAGMA busy_timeout = 30000",
    "PRAGMA cache_size = -65536",
    "PRAGMA temp_store = MEMORY",
    "PRAGMA mmap_size = 268435456",
)


def apply_connection_pragmas(connection: sqlite3.Connection) -> None:
    """Apply busy/cache/temp/mmap pragmas and the 30s statement budget.

    Every connection this module opens goes through here, readers and
    writers alike: schema rebuilds and backup/restore copies sort and
    index the whole table, and at SQLite's default 2 MiB cache their
    sorter spills to a temp file (``unable to open database file`` where
    the spill path is unavailable) instead of completing in memory.
    """
    for pragma in _READER_PRAGMAS:
        connection.execute(pragma)
    apply_statement_budget(connection)


def apply_writer_pragmas(connection: sqlite3.Connection) -> None:
    """Pin durability for a writable connection: DELETE journal, FULL sync.

    The metadata database is the primary store; a committed write must
    survive power loss, not merely reach the page cache. FULL applies
    synchronous=FULL (fsync per commit); DELETE keeps rollback-journal
    recovery with an unchanged inode, which the fingerprint and backup
    paths rely on. Readers never call this: flipping ``journal_mode`` on
    a read-only connection reopens the same file and surprises WAL-mode
    test doubles that assert reader mode.
    """
    connection.execute("PRAGMA journal_mode = DELETE")
    connection.execute("PRAGMA synchronous = FULL")


#: Lowercase hex alphabet of ``hashlib.sha256(...).hexdigest()``. A stored
#: ``content_sha256`` of length 64 that is not hex is treated as missing so
#: readers re-hash ``content`` instead of trusting hand-inserted garbage.
_SHA256_HEX = frozenset("0123456789abcdef")


def _check_utf8(content: bytes) -> None:
    """Raise :class:`UnicodeDecodeError` as ``content.decode("utf-8")`` would.

    An ASCII byte is never part of a longer sequence, so the blocks between two
    newlines are valid on their own and only those with other bytes are decoded.
    """
    start = 0
    while start < len(content):
        end = content.find(b"\n", start + 4096) + 1 or len(content)
        block = content[start:end]
        if not block.isascii():
            try:
                block.decode("utf-8")
            except UnicodeDecodeError:
                content.decode("utf-8")
        start = end


def _is_stored_sha256(value: object) -> bool:
    """True when *value* is a 64-character lowercase hex SHA-256 digest."""
    return isinstance(value, str) and len(value) == 64 and _SHA256_HEX.issuperset(value)


def _sqlite_ro_uri(path: Path) -> str:
    """Build a read-only SQLite ``file:`` URI without importing ``urllib.request``."""
    if os.name == "nt":
        return path.as_uri() + "?mode=ro"
    raw = os.fspath(path)
    if not raw.startswith("/"):
        raise ValueError(f"relative path can't be expressed as a file URI: {path!r}")
    encoded = raw.replace("%", "%25").replace("?", "%3F").replace("#", "%23")
    return f"file://{encoded}?mode=ro"


_SCHEMA_VERSION = 15
#: Canonical-key CHECK on ``path``, the writer's
#: ``Path.relative_to(root).as_posix()`` shape that the isolated-database
#: reader enforces: nonempty, relative, no empty/``.``/``..`` segment.
#: Without it a hand-inserted ``''`` row surfaced through ``documents()`` as
#: the project root. SQLite has no ``split``, so the conjuncts are substring
#: tests (``LIKE`` is ASCII case-insensitive; the literals are case-free).
#: ``_V4_PATH_CHECK`` is the v4 form; v5 adds the trailing-segment tests
#: (``substr(path, -2)``/``(-3)``): ``a/.`` and ``a/..`` passed v4, and
#: since ``documents()`` rejects them, one such row poisoned its parent's
#: listings.
_V4_PATH_CHECK = (
    "path <> '' AND path NOT LIKE '/%' AND path NOT LIKE '%/' "
    "AND instr(path, '//') = 0 AND path NOT LIKE '%/./%' "
    "AND path NOT LIKE '%/../%' AND path <> '.' AND path <> '..' "
    "AND substr(path, 1, 2) <> './' AND substr(path, 1, 3) <> '../'"
)
_PATH_CHECK = _V4_PATH_CHECK + " AND substr(path, -2) <> '/.' AND substr(path, -3) <> '/..'"
#: Type guards for schema v6. Affinity alone admits a BLOB in
#: ``content``/``path``, ``'abc'``/``1.5`` in ``revision``, and coerces
#: ``42`` in ``content`` to text, so ``_row`` stringified BLOB bodies to
#: ``b'...'`` (bogus parse error), TEXT revisions raised bare ``ValueError``
#: from ``int()``, and BLOB paths crashed ``documents()`` with ``TypeError``.
#: ``typeof(...) = '...'`` CHECKs reject such rows at write time, including a
#: rebuild's copy INSERT (a violating legacy row aborts and rolls back the
#: upgrade, never a silent drop). Not STRICT: it still coerces ``42`` into
#: TEXT. ``instr(path, char(0))`` rejects embedded NULs, which
#: ``Path.as_posix()`` never emits and C-facing consumers truncate at. ``1.0``
#: still binds as ``1`` (affinity precedes CHECK) and writers bind
#: ``str``/``int``, so no legitimate row changes meaning. Schema v13 adds
#: ``instr(path, char(92)) = 0``: keys are ``as_posix()`` (forward slashes
#: only), so a backslash separator is foreign and split listings apart on
#: Windows-facing consumers. ``_V12_PATH_TYPE_CHECK`` is the v12 form, kept
#: for the v12→v13 rebuild probe (a violating row aborts and rolls back).
#: Schema v14 also rejects empty ``content``: every writer stores rendered
#: TOML or ``"\n"`` for an empty document, and an empty body parses as a
#: phantom empty store in recovery instead of a refused schema (the older
#: reader already rejects value-less rows; this stops them being created).
#: ``_V13_CONTENT_TYPE_CHECK`` is the v13 form, kept for the v13→v14 rebuild
#: probe (a violating row aborts and rolls back, never silently dropped).
_V12_PATH_TYPE_CHECK = f"typeof(path) = 'text' AND instr(path, char(0)) = 0 AND ({_PATH_CHECK})"
_PATH_TYPE_CHECK = (
    f"typeof(path) = 'text' AND instr(path, char(0)) = 0 AND instr(path, char(92)) = 0 "
    f"AND ({_PATH_CHECK})"
)
_REVISION_TYPE_CHECK = (
    "typeof(revision) = 'integer' AND revision > 0 AND revision < 9223372036854775807"
)
_V14_REVISION_TYPE_CHECK = "typeof(revision) = 'integer' AND revision > 0"
_V13_CONTENT_TYPE_CHECK = "typeof(content) = 'text'"
_CONTENT_TYPE_CHECK = "typeof(content) = 'text' AND content <> ''"
#: Schema v8 admitted any 64-character TEXT digest; readers treated non-hex
#: as missing and re-hashed. Schema v9 requires lowercase hex so the CHECK
#: matches :func:`_is_stored_sha256` and a hand-inserted decoy cannot sit in
#: the column. ``GLOB '*[^0-9a-f]*'`` is case-sensitive, so uppercase hex
#: fails the same way.
_SHA256_TYPE_CHECK = (
    "content_sha256 IS NULL OR (typeof(content_sha256) = 'text' AND "
    "length(content_sha256) = 64 AND content_sha256 NOT GLOB '*[^0-9a-f]*')"
)
#: Schema v8 CHECK: length 64 only (no hex alphabet). Kept for the v8→v9
#: rebuild eligibility probe.
_V8_SHA256_TYPE_CHECK = (
    "content_sha256 IS NULL OR (typeof(content_sha256) = 'text' AND length(content_sha256) = 64)"
)
#: The one DDL this store creates (schema v15, current table DDL).
#: ``content_sha256`` precedes ``content`` so the 64-byte hash sits in the B-tree leaf page and
#: ``digest()``, ``_read_named_digests()`` and no-op ``write_text()`` checks
#: skip overflow pages of multi-megabyte TOML.
_EXPECTED_DDL = (
    "CREATE TABLE metadata_documents(id INTEGER NOT NULL PRIMARY KEY, "
    f"path TEXT NOT NULL UNIQUE CHECK ({_PATH_TYPE_CHECK}), "
    f"revision INTEGER NOT NULL CHECK ({_REVISION_TYPE_CHECK}), "
    f"content_sha256 TEXT DEFAULT NULL CHECK ({_SHA256_TYPE_CHECK}), "
    f"content TEXT NOT NULL CHECK ({_CONTENT_TYPE_CHECK}))"
)
#: DDL of schema v14 (same columns as v15 without the revision cap).
_V14_DDL = (
    "CREATE TABLE metadata_documents(id INTEGER NOT NULL PRIMARY KEY, "
    f"path TEXT NOT NULL UNIQUE CHECK ({_PATH_TYPE_CHECK}), "
    f"revision INTEGER NOT NULL CHECK ({_V14_REVISION_TYPE_CHECK}), "
    f"content_sha256 TEXT DEFAULT NULL CHECK ({_SHA256_TYPE_CHECK}), "
    f"content TEXT NOT NULL CHECK ({_CONTENT_TYPE_CHECK}))"
)
#: DDL of schema v13 (same columns as v14 without the empty-content guard).
_V13_DDL = (
    "CREATE TABLE metadata_documents(id INTEGER NOT NULL PRIMARY KEY, "
    f"path TEXT NOT NULL UNIQUE CHECK ({_PATH_TYPE_CHECK}), "
    f"revision INTEGER NOT NULL CHECK ({_V14_REVISION_TYPE_CHECK}), "
    f"content_sha256 TEXT DEFAULT NULL CHECK ({_SHA256_TYPE_CHECK}), "
    f"content TEXT NOT NULL CHECK ({_V13_CONTENT_TYPE_CHECK}))"
)
#: DDL of schema v12 (same columns as v13 without the backslash path guard).
_V12_DDL = (
    "CREATE TABLE metadata_documents(id INTEGER NOT NULL PRIMARY KEY, "
    f"path TEXT NOT NULL UNIQUE CHECK ({_V12_PATH_TYPE_CHECK}), "
    f"revision INTEGER NOT NULL CHECK ({_V14_REVISION_TYPE_CHECK}), "
    f"content_sha256 TEXT DEFAULT NULL CHECK ({_SHA256_TYPE_CHECK}), "
    f"content TEXT NOT NULL CHECK ({_V13_CONTENT_TYPE_CHECK}))"
)
#: DDL of schema v8 (inline ``content_sha256`` without lowercase-hex CHECK).
_V8_DDL = (
    "CREATE TABLE metadata_documents(id INTEGER NOT NULL PRIMARY KEY, "
    f"path TEXT NOT NULL UNIQUE CHECK ({_V12_PATH_TYPE_CHECK}), "
    f"revision INTEGER NOT NULL CHECK ({_V14_REVISION_TYPE_CHECK}), "
    f"content_sha256 TEXT DEFAULT NULL CHECK ({_V8_SHA256_TYPE_CHECK}), "
    f"content TEXT NOT NULL CHECK ({_V13_CONTENT_TYPE_CHECK}))"
)
#: DDL of schema v6/v7 (before inline ``content_sha256``).
_V6_DDL = (
    "CREATE TABLE metadata_documents(id INTEGER NOT NULL PRIMARY KEY, "
    f"path TEXT NOT NULL UNIQUE CHECK ({_V12_PATH_TYPE_CHECK}), "
    f"revision INTEGER NOT NULL CHECK ({_V14_REVISION_TYPE_CHECK}), "
    f"content TEXT NOT NULL CHECK ({_V13_CONTENT_TYPE_CHECK}))"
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
#: DDL of schema v5 (canonical-key CHECK, no type guards). A v5 database
#: whose rows all carry the declared types (as any writer-produced row does)
#: is rebuilt in place under v6 (``_upgrade_v5_schema``); a mistyped row
#: fails the INSERT and rolls back, leaving v5 untouched (reject, never
#: silently drop), like other drift.
_V5_DDL = (
    "CREATE TABLE metadata_documents(id INTEGER NOT NULL PRIMARY KEY, "
    f"path TEXT NOT NULL UNIQUE CHECK ({_PATH_CHECK}), "
    "revision INTEGER NOT NULL CHECK (revision > 0), "
    "content TEXT NOT NULL)"
)
#: DDL of schema v4 (canonical-key CHECK without trailing-segment tests). A v4
#: database whose rows all satisfy the v5 CHECK (as any writer-produced row
#: does) is rebuilt in place under v5 (``_upgrade_v4_schema``); a violating
#: row fails the INSERT and rolls back, leaving v4 untouched (reject, never
#: silently drop), like other drift.
_V4_DDL = (
    "CREATE TABLE metadata_documents(id INTEGER NOT NULL PRIMARY KEY, "
    f"path TEXT NOT NULL UNIQUE CHECK ({_V4_PATH_CHECK}), "
    "revision INTEGER NOT NULL CHECK (revision > 0), "
    "content TEXT NOT NULL)"
)
#: DDL of schema v3/v2 (same table, no canonical-key CHECK). A v3 database
#: whose rows all satisfy the current CHECK is rebuilt in place under the
#: current DDL (``_upgrade_v3_schema``); a violating row fails the INSERT and
#: rolls back, leaving v3 untouched (reject, never silently drop), like other
#: drift.
_V3_DDL = (
    "CREATE TABLE metadata_documents(id INTEGER NOT NULL PRIMARY KEY, "
    "path TEXT NOT NULL UNIQUE, revision INTEGER NOT NULL CHECK (revision > 0), "
    "content TEXT NOT NULL)"
)
#: Expression indexes on the last ``len(name) + 1`` characters of ``path`` per
#: managed document name (``_TAIL_LENGTHS``). Tail equality (plus
#: ``path = name`` at root) replaces the unindexable ``path LIKE '%/' || name``
#: scan in ``_read_named_digests`` and is case-sensitive, so a decoy
#: ``Rebrew-Libraries.toml`` cannot leak into the digest token. SQLite matches
#: an expression index only for the identical expression, so each tail length
#: (``len(name) + 1`` for the four
#: ``rebrew.metadata.files.METADATA_FILENAMES``, test-pinned since importing
#: it would cycle) needs its own index. Schema v3 adds only these over v2, so
#: that upgrade is ``CREATE INDEX`` in the writer transaction, chaining into
#: the v4 rebuild (``_upgrade_v2_schema``/``_upgrade_v3_schema``);
#: ``_check_schema`` rejects a database without them like other drift.
_TAIL_LENGTHS = (17, 18, 22)
#: Pre-v11 tail indexes (expression only): ``_read_named_digests`` needs
#: ``path`` and ``content_sha256``, so the tail arm was non-covering and
#: visited the table per match. Kept to build v10 fixtures/probes.
_V10_TAIL_DDLS = tuple(
    f"CREATE INDEX metadata_documents_path_tail{length} "
    f"ON metadata_documents(substr(path, -{length}))"
    for length in _TAIL_LENGTHS
)
#: Schema v11 makes each tail index covering for ``_read_named_digests``:
#: ``(substr(path, -n), path, content_sha256)`` serves the tail arm without
#: table lookups (verified with ``EXPLAIN QUERY PLAN``). Same table DDL as
#: v10; v10 upgrades by dropping and recreating the three indexes in the
#: writer transaction (``_upgrade_v10_schema``).
_INDEX_DDLS = tuple(
    f"CREATE INDEX metadata_documents_path_tail{length} "
    f"ON metadata_documents(substr(path, -{length}), path, content_sha256)"
    for length in _TAIL_LENGTHS
)
_INDEX_NAMES = tuple(f"metadata_documents_path_tail{length}" for length in _TAIL_LENGTHS)
#: Partial index for the root listing (``documents()`` with ``prefix == '.'``,
#: ``recursive=False``): ``instr(path, '/') = 0`` is no range on the ``path``
#: UNIQUE index, so it scanned every row (2 ms at 50k nested rows). Schema v7
#: adds only this over v6 (same table DDL): v6 upgrades by ``CREATE INDEX``
#: in the writer transaction, and the v5-or-earlier chain stamps v6 then runs
#: the same step (``_upgrade_v6_schema``).
_ROOT_INDEX_DDL = (
    "CREATE INDEX metadata_documents_path_root "
    "ON metadata_documents(path) WHERE instr(path, '/') = 0"
)
_ROOT_INDEX_NAME = "metadata_documents_path_root"
#: Partial index for the digest backfill probe
#: (``_backfill_content_sha256``): ``content_sha256 IS NULL`` is no range on
#: any index, so every schema rebuild scanned every row and read each
#: ``content`` overflow page to find the few digest-less rows. Schema v10
#: adds only this over v9 (same table DDL): v9 upgrades by ``CREATE INDEX``
#: in the writer transaction (``_upgrade_v9_schema``), like the v6→v7 root
#: index. The index keys ``id`` (rowid) so the probe is covering for
#: ``SELECT id, content`` lookups of the matched rows only; the empty
#: steady state costs one tiny index over zero entries.
_NULL_SHA_INDEX_DDL = (
    "CREATE INDEX metadata_documents_sha256_null "
    "ON metadata_documents(id) WHERE content_sha256 IS NULL"
)
_NULL_SHA_INDEX_NAME = "metadata_documents_sha256_null"
#: Covering index for the whole-store snapshot compare
#: (``SELECT path, content_sha256 ... ORDER BY path`` in restore): the
#: ``path`` UNIQUE autoindex alone forced a table lookup per row, reading
#: each ``content`` overflow page only to fetch the 64-byte digest that
#: precedes it. Schema v12 adds only this over v11 (same table DDL): v11
#: upgrades by ``CREATE INDEX`` in the writer transaction
#: (``_upgrade_v11_schema``), like the v6→v7 root index.
_PATH_SHA_INDEX_DDL = (
    "CREATE INDEX metadata_documents_path_sha ON metadata_documents(path, content_sha256)"
)
_PATH_SHA_INDEX_NAME = "metadata_documents_path_sha"
# ``UNION ALL`` of the two arms (like ``documents()``'s recursive listing):
# the ``path = name`` arm and the ``substr(path, -(len(name)+1)) = '/'||name``
# arm are disjoint (the tail arm needs at least ``len(name)+1`` characters),
# so no dedup is needed, and the planner merges the two ordered arms instead
# of a MULTI-INDEX OR plus temp B-tree sort (verified with EXPLAIN QUERY PLAN).
_NAMED_DIGESTS_SQL = {
    17: (
        "SELECT path, content_sha256 FROM metadata_documents WHERE path = ? "
        "UNION ALL "
        "SELECT path, content_sha256 FROM metadata_documents "
        "WHERE substr(path, -17) = ? ORDER BY path"
    ),
    18: (
        "SELECT path, content_sha256 FROM metadata_documents WHERE path = ? "
        "UNION ALL "
        "SELECT path, content_sha256 FROM metadata_documents "
        "WHERE substr(path, -18) = ? ORDER BY path"
    ),
    22: (
        "SELECT path, content_sha256 FROM metadata_documents WHERE path = ? "
        "UNION ALL "
        "SELECT path, content_sha256 FROM metadata_documents "
        "WHERE substr(path, -22) = ? ORDER BY path"
    ),
}
#: DDL of the 6.24.0 store (``path`` primary key, no surrogate ``id``). This
#: exact DDL is rebuilt in place on first open, keeping every (path, revision,
#: content) row, with no manual ``rebrew metadata migrate``. Other DDL is
#: rejected.
_LEGACY_DDL = (
    "CREATE TABLE metadata_documents(path TEXT NOT NULL PRIMARY KEY, "
    "revision INTEGER NOT NULL CHECK (revision > 0), content TEXT NOT NULL)"
)
_CONNECTIONS = threading.local()
#: Every live writer/reader connection opened by this module, so
#: :func:`close_all_connections` can release them at process exit.  Keyed by
#: ``id(connection)``; entries drop in ``transaction``/``reading`` finally
#: blocks, so the registry holds only connections actually in use.  Without
#: it a long-lived worker's thread-local connections pin their fds for the
#: process lifetime (``reading()`` already closes its readers; the writer
#: connections in ``_connections()`` had no such bound).
_ALL_CONNECTIONS: dict[int, sqlite3.Connection] = {}
_ALL_CONNECTIONS_LOCK = threading.Lock()
_ALL_CONNECTIONS_ATEXIT_REGISTERED = False


def _track_connection(connection: sqlite3.Connection) -> None:
    global _ALL_CONNECTIONS_ATEXIT_REGISTERED
    with _ALL_CONNECTIONS_LOCK:
        _ALL_CONNECTIONS[id(connection)] = connection
        if not _ALL_CONNECTIONS_ATEXIT_REGISTERED:
            # Register before publishing further: a failed registration
            # (interpreter shutting down) must not strand later connections.
            try:
                atexit.register(close_all_connections)
            except BaseException:
                _ALL_CONNECTIONS.pop(id(connection), None)
                raise
            _ALL_CONNECTIONS_ATEXIT_REGISTERED = True


def _untrack_connection(connection: sqlite3.Connection) -> None:
    with _ALL_CONNECTIONS_LOCK:
        _ALL_CONNECTIONS.pop(id(connection), None)


def close_all_connections() -> None:
    """Close every tracked SQLite connection (atexit / worker shutdown).

    A connection still inside a transaction is rolled back by ``close``
    (CPython sqlite3: a pending transaction is not committed on close), so
    this is safe to call from atexit.  Threads other than the closer may
    still hold their (now closed) handle in a thread-local; sqlite3 raises
    ``ProgrammingError`` on reuse, so callers must not use this mid-flight
    outside shutdown.  Idempotent: the registry empties on the first call.
    """
    with _ALL_CONNECTIONS_LOCK:
        connections = list(_ALL_CONNECTIONS.values())
        _ALL_CONNECTIONS.clear()
    for connection in connections:
        try:
            connection.close()
        except Exception as exc:
            logger.warning("SQLite connection close failed during shutdown: %s", exc)


_BACKUP_TABLES = frozenset(
    {
        "metadata_documents_v3",
        "metadata_documents_v4",
        "metadata_documents_v5",
        "metadata_documents_v7",
        "metadata_documents_v8",
        "metadata_documents_v12",
        "metadata_documents_v13",
        "metadata_documents_v14",
    }
)


_ALLOWED_SCHEMA_OBJECTS: frozenset[tuple[str, str]] = frozenset(
    {
        ("table", "metadata_documents"),
        *zip(("index",) * len(_INDEX_NAMES), _INDEX_NAMES, strict=True),
        ("index", _ROOT_INDEX_NAME),
        ("index", _NULL_SHA_INDEX_NAME),
        ("index", _PATH_SHA_INDEX_NAME),
        ("index", "sqlite_autoindex_metadata_documents_1"),
        ("trigger", _SHA256_TRIGGER_NAME),
    }
)


def _allowed_schema_objects() -> set[tuple[str, str]]:
    return set(_ALLOWED_SCHEMA_OBJECTS)


def _table_ddl_matches(connection: sqlite3.Connection, expected_ddl: str) -> bool:
    row = connection.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='metadata_documents'"
    ).fetchone()
    if row is None:
        return False
    sql = row[0]
    return sql == expected_ddl or " ".join(str(sql).split()) == expected_ddl


def _schema_objects(connection: sqlite3.Connection) -> list[tuple[str, str]]:
    # ``substr`` compares the prefix literally; ``NOT LIKE 'sqlite_%'`` would
    # filter out decoys such as ``sqliteXevil`` (``_`` is a wildcard).
    return connection.execute(
        "SELECT type, name FROM sqlite_master WHERE substr(name, 1, 7) != 'sqlite_'"
    ).fetchall()


def _indexes_match(connection: sqlite3.Connection, expected: dict[str, str]) -> bool:
    indexes = {
        str(name): sql
        for name, sql in connection.execute(
            "SELECT name, sql FROM sqlite_master WHERE type='index'"
        ).fetchall()
    }
    return all(
        (raw := indexes.get(name)) == ddl or " ".join(str(raw).split()) == ddl
        for name, ddl in expected.items()
    )


def _expected_indexes(
    *,
    with_root: bool,
    with_null_sha: bool = False,
    with_covering: bool = True,
    with_path_sha: bool = False,
) -> dict[str, str]:
    tails = _INDEX_DDLS if with_covering else _V10_TAIL_DDLS
    expected = dict(zip(_INDEX_NAMES, tails, strict=True))
    if with_root:
        expected[_ROOT_INDEX_NAME] = _ROOT_INDEX_DDL
    if with_null_sha:
        expected[_NULL_SHA_INDEX_NAME] = _NULL_SHA_INDEX_DDL
    if with_path_sha:
        expected[_PATH_SHA_INDEX_NAME] = _PATH_SHA_INDEX_DDL
    return expected


_CURRENT_EXPECTED_INDEXES: dict[str, str] = _expected_indexes(
    with_root=True, with_null_sha=True, with_path_sha=True
)

#: Exact file + SQLite header identity for DELETE-journal databases at rest:
#: ``(st_dev, st_ino, st_size, st_mtime_ns, st_ctime_ns, change_counter,
#: schema_cookie, user_version)``.  SQLite increments ``header[24:28]`` on
#: every commit (even within one mtime tick) and ``header[40:44]`` on every
#: DDL; stat fields catch raw file overwrites and replacements.
type _SqliteFileToken = tuple[int, int, int, int, int, bytes, bytes, bytes]
#: Schema-only subset excluding ``st_ctime_ns`` (``chmod(0o644)`` updates ctime
#: without changing file contents or SQLite header cookies).
type _SqliteSchemaToken = tuple[int, int, int, int, bytes, bytes, bytes]


def _sqlite_file_token(location: Path) -> _SqliteFileToken | None:
    """Read stat + 64-byte SQLite header for a DELETE-mode DB with no hot journal."""
    try:
        fd = os.open(location, os.O_RDONLY)
        try:
            st = os.fstat(fd)
            header = os.read(fd, 64)
        finally:
            os.close(fd)
    except OSError:
        return None
    if len(header) != 64 or header[:16] != b"SQLite format 3\x00" or header[18:20] != b"\x01\x01":
        return None
    journal = location.with_name(location.name + "-journal")
    try:
        if journal.stat().st_size != 0:
            return None
    except FileNotFoundError:
        pass
    except OSError:
        return None
    return (
        st.st_dev,
        st.st_ino,
        st.st_size,
        st.st_mtime_ns,
        st.st_ctime_ns,
        header[24:28],
        header[40:44],
        header[60:64],
    )


def database_token(root: Path) -> tuple[Any, ...] | None:
    """A token that changes with every commit to the database in *root*, read without SQLite.

    ``None`` when only a connection can tell: no readable database, a rollback
    journal beside it, or a transaction open on this thread, whose writes the
    file does not hold yet.
    """
    if _connections():
        return None
    return _sqlite_file_token(root / DATABASE_FILENAME)


def _schema_token_from_file_token(token: _SqliteFileToken) -> _SqliteSchemaToken:
    return (token[0], token[1], token[2], token[3], token[5], token[6], token[7])


_VERIFIED_SCHEMAS: OrderedDict[str, _SqliteSchemaToken] = OrderedDict()
_VERIFIED_SCHEMAS_MAX = 16
_VERIFIED_SCHEMAS_LOCK = threading.Lock()


def _schema_token_is_verified(location_str: str, schema_token: _SqliteSchemaToken) -> bool:
    with _VERIFIED_SCHEMAS_LOCK:
        cached = _VERIFIED_SCHEMAS.get(location_str)
        if cached == schema_token:
            _VERIFIED_SCHEMAS.move_to_end(location_str)
            return True
    return False


def _record_verified_schema(location_str: str, schema_token: _SqliteSchemaToken) -> None:
    with _VERIFIED_SCHEMAS_LOCK:
        _VERIFIED_SCHEMAS[location_str] = schema_token
        _VERIFIED_SCHEMAS.move_to_end(location_str)
        while len(_VERIFIED_SCHEMAS) > _VERIFIED_SCHEMAS_MAX:
            _VERIFIED_SCHEMAS.popitem(last=False)


class _StatCacheEntry:
    __slots__ = ("digests", "doc_keys", "named", "token")

    def __init__(self, token: _SqliteFileToken) -> None:
        self.token = token
        self.digests: dict[str, str | None] = {}
        self.named: dict[str, Any] = {}
        self.doc_keys: dict[str, tuple[int, str] | None] = {}


_SQLITE_STAT_CACHE: OrderedDict[str, _StatCacheEntry] = OrderedDict()
_SQLITE_STAT_CACHE_MAX = 8
_SQLITE_STAT_CACHE_LOCK = threading.Lock()


def _get_stat_cache_entry(location_str: str, token: _SqliteFileToken) -> _StatCacheEntry | None:
    with _SQLITE_STAT_CACHE_LOCK:
        entry = _SQLITE_STAT_CACHE.get(location_str)
        if entry is not None and entry.token == token:
            _SQLITE_STAT_CACHE.move_to_end(location_str)
            return entry
    return None


def _ensure_stat_cache_entry(location_str: str, token: _SqliteFileToken) -> _StatCacheEntry:
    with _SQLITE_STAT_CACHE_LOCK:
        entry = _SQLITE_STAT_CACHE.get(location_str)
        if entry is None or entry.token != token:
            entry = _StatCacheEntry(token)
            _SQLITE_STAT_CACHE[location_str] = entry
        _SQLITE_STAT_CACHE.move_to_end(location_str)
        while len(_SQLITE_STAT_CACHE) > _SQLITE_STAT_CACHE_MAX:
            _SQLITE_STAT_CACHE.popitem(last=False)
        return entry


def _allowed_v6_objects() -> set[tuple[str, str]]:
    return {
        ("table", "metadata_documents"),
        *zip(("index",) * len(_INDEX_NAMES), _INDEX_NAMES, strict=True),
        ("index", "sqlite_autoindex_metadata_documents_1"),
    }


def _reject_extra_schema_objects(
    connection: sqlite3.Connection, location: Path, version: int
) -> None:
    # ``_schema_objects`` compares the prefix literally (see there).
    objects = _schema_objects(connection)
    if [obj for obj in objects if obj not in _ALLOWED_SCHEMA_OBJECTS]:
        raise MetadataStorageError(f"{location}: unsupported metadata schema {version}")


def _check_database_schema(
    connection: sqlite3.Connection,
    location: Path,
    *,
    allow_unprovisioned: bool = False,
    version: int | None = None,
) -> bool:
    """Validate the Rebrew schema, or return False for an allowed empty database."""
    if version is None:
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
    rows = connection.execute("SELECT type, name, sql FROM sqlite_master").fetchall()
    table_ddl: str | None = None
    trigger_ddl: str | None = None
    indexes: dict[str, str | None] = {}
    for obj_type, name, sql in rows:
        name_str = name if type(name) is str else str(name)
        if (
            not name_str.startswith("sqlite_")
            and (obj_type, name_str) not in _ALLOWED_SCHEMA_OBJECTS
        ):
            raise MetadataStorageError(f"{location}: unsupported metadata schema {version}")
        if obj_type == "table" and name_str == "metadata_documents":
            table_ddl = sql if sql == _EXPECTED_DDL else " ".join(str(sql).split())
        elif obj_type == "index":
            indexes[name_str] = sql
        elif obj_type == "trigger" and name_str == _SHA256_TRIGGER_NAME:
            trigger_ddl = sql if sql == _SHA256_TRIGGER_DDL else " ".join(str(sql).split())
    if table_ddl != _EXPECTED_DDL:
        raise MetadataStorageError(f"{location}: unsupported metadata schema {version}")
    for name, ddl in _CURRENT_EXPECTED_INDEXES.items():
        raw = indexes.get(name)
        if raw != ddl and " ".join(str(raw).split()) != ddl:
            raise MetadataStorageError(f"{location}: unsupported metadata schema {version}")
    if trigger_ddl != _SHA256_TRIGGER_DDL:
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
    # The INSERT holds the only copy before the source table drops. Compare
    # logical rows, not counts: a lost path or revision rolls the rename back.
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
    _finalize_schema(connection, include_indexes=True)
    # Stray legacy UNIQUE/PK indexes drop with the old table, leaving only the
    # new autoindex and path-tail index. Verify no extra survives.
    _reject_extra_schema_objects(connection, location, 1)


def _finalize_schema(
    connection: sqlite3.Connection,
    *,
    include_indexes: bool = False,
    version: int | None = None,
) -> None:
    # Rebuild landings finalize as v10 (pre-covering tails already created by
    # the rebuild) and chain into _upgrade_v10_schema; fresh databases use
    # the covering tails directly at the current version.
    if include_indexes:
        tails = _INDEX_DDLS if version is None else _V10_TAIL_DDLS
        for ddl in tails:
            connection.execute(ddl)
    connection.execute(_ROOT_INDEX_DDL)
    connection.execute(_NULL_SHA_INDEX_DDL)
    if version != 10:
        connection.execute(_PATH_SHA_INDEX_DDL)
    connection.execute(_SHA256_TRIGGER_DDL)
    connection.execute(f"PRAGMA user_version = {_SCHEMA_VERSION if version is None else version}")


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
    if not _table_ddl_matches(connection, _V3_DDL):
        raise MetadataStorageError(f"{location}: unsupported metadata schema 2")
    extra = connection.execute(
        "SELECT type, name FROM sqlite_master "
        "WHERE substr(name, 1, 7) != 'sqlite_' AND NOT (type='table' AND name='metadata_documents') "
        "AND NOT (type='index' AND name='sqlite_autoindex_metadata_documents_1')"
    ).fetchall()
    if extra:
        raise MetadataStorageError(f"{location}: unsupported metadata schema 2")
    for ddl in _V10_TAIL_DDLS:
        connection.execute(ddl)
    # Chain to the current DDL in the same transaction: v2 and v3 table DDL
    # match, so only the version stamp differs. The v3 rebuild re-checks
    # eligibility against the new indexes and each rebuild chains onward to
    # the current v6 DDL.
    connection.execute("PRAGMA user_version = 3")
    _upgrade_schema(connection, location, 3)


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
    # ``backup_table`` is interpolated into SQL; admit only the three known
    # names. A real check, not ``assert`` (stripped under -O).
    if backup_table not in _BACKUP_TABLES:
        raise MetadataStorageError(f"{location}: unknown metadata backup table {backup_table!r}")
    if not _table_ddl_matches(connection, from_ddl):
        raise MetadataStorageError(f"{location}: unsupported metadata schema {from_version}")
    _reject_extra_schema_objects(connection, location, from_version)
    connection.execute(f"ALTER TABLE metadata_documents RENAME TO {backup_table}")
    connection.execute(to_ddl)
    # When both DDLs carry ``content_sha256``, copy it so a non-hex v8 digest
    # fails the v9 CHECK and rolls back instead of being nulled and backfilled.
    copy_sha256 = "content_sha256" in from_ddl and "content_sha256" in to_ddl
    if copy_sha256:
        connection.execute(
            "INSERT INTO metadata_documents(id, path, revision, content_sha256, content) "  # ruff: ignore[suspicious-sql-string-construction] -- static SQL, no user input
            f"SELECT id, path, revision, content_sha256, content FROM {backup_table} "
            "ORDER BY id"
        )
        drifted = connection.execute(
            f"SELECT path FROM {backup_table} AS source "  # ruff: ignore[suspicious-sql-string-construction] -- table name from internal constant, not user input
            "WHERE NOT EXISTS ("
            "SELECT 1 FROM metadata_documents AS copied "
            "WHERE copied.id = source.id AND copied.path = source.path "
            "AND copied.revision = source.revision AND copied.content = source.content "
            "AND copied.content_sha256 IS source.content_sha256)"
        ).fetchone()
    else:
        connection.execute(
            "INSERT INTO metadata_documents(id, path, revision, content) "  # ruff: ignore[suspicious-sql-string-construction] -- static SQL, no user input
            f"SELECT id, path, revision, content FROM {backup_table} ORDER BY id"
        )
        drifted = connection.execute(
            f"SELECT path FROM {backup_table} AS source "  # ruff: ignore[suspicious-sql-string-construction] -- table name from internal constant, not user input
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
    for ddl in _V10_TAIL_DDLS:
        connection.execute(ddl)
    to_version = from_version + 1
    if stamp_version_first:
        connection.execute(f"PRAGMA user_version = {to_version}")
        _reject_extra_schema_objects(connection, location, from_version)
    else:
        _reject_extra_schema_objects(connection, location, from_version)
        connection.execute(f"PRAGMA user_version = {to_version}")


def _upgrade_v6_schema(connection: sqlite3.Connection, location: Path) -> None:
    """Add the root-level partial index to a schema-v6 database, then upgrade to the current schema."""
    if not _table_ddl_matches(connection, _V6_DDL):
        raise MetadataStorageError(f"{location}: unsupported metadata schema 6")
    allowed_v6 = _allowed_v6_objects()
    if [obj for obj in _schema_objects(connection) if obj not in allowed_v6]:
        raise MetadataStorageError(f"{location}: unsupported metadata schema 6")
    if not _indexes_match(connection, _expected_indexes(with_root=False, with_covering=False)):
        raise MetadataStorageError(f"{location}: unsupported metadata schema 6")
    connection.execute(_ROOT_INDEX_DDL)
    connection.execute("PRAGMA user_version = 7")
    _upgrade_v7_schema(connection, location)


def _upgrade_v7_schema(connection: sqlite3.Connection, location: Path) -> None:
    """Rebuild a schema-v7 database under the current DDL with lowercase-hex ``content_sha256``."""
    if not _table_ddl_matches(connection, _V6_DDL):
        raise MetadataStorageError(f"{location}: unsupported metadata schema 7")
    allowed_v7 = _allowed_v6_objects() | {("index", _ROOT_INDEX_NAME)}
    if [obj for obj in _schema_objects(connection) if obj not in allowed_v7]:
        raise MetadataStorageError(f"{location}: unsupported metadata schema 7")
    if not _indexes_match(connection, _expected_indexes(with_root=True, with_covering=False)):
        raise MetadataStorageError(f"{location}: unsupported metadata schema 7")
    _rebuild_metadata_schema(
        connection,
        location,
        from_version=7,
        from_ddl=_V6_DDL,
        to_ddl=_V12_DDL,
        backup_table="metadata_documents_v7",
    )
    # Indexes first so the backfill probe rides the partial NULL index
    # instead of scanning every row's ``content`` overflow pages.
    _finalize_schema(connection, version=10)
    _upgrade_v10_schema(connection, location)
    _reject_extra_schema_objects(connection, location, 7)
    _backfill_content_sha256(connection)


def _upgrade_v8_schema(connection: sqlite3.Connection, location: Path) -> None:
    """Rebuild a schema-v8 database under the current DDL with a lowercase-hex digest CHECK.

    Writer-produced digests already satisfy the new CHECK. A hand-inserted
    non-hex 64-character value fails the copy INSERT and rolls the upgrade
    back (reject, never drop), matching other CHECK upgrades.
    """
    if not _table_ddl_matches(connection, _V8_DDL):
        raise MetadataStorageError(f"{location}: unsupported metadata schema 8")
    if [obj for obj in _schema_objects(connection) if obj not in _allowed_v9_objects()]:
        raise MetadataStorageError(f"{location}: unsupported metadata schema 8")
    if not _indexes_match(connection, _expected_indexes(with_root=True, with_covering=False)):
        raise MetadataStorageError(f"{location}: unsupported metadata schema 8")
    _rebuild_metadata_schema(
        connection,
        location,
        from_version=8,
        from_ddl=_V8_DDL,
        to_ddl=_V12_DDL,
        backup_table="metadata_documents_v8",
    )
    _finalize_schema(connection, version=10)
    _upgrade_v10_schema(connection, location)
    _reject_extra_schema_objects(connection, location, 8)
    _backfill_content_sha256(connection)


def _allowed_v9_objects() -> set[tuple[str, str]]:
    """Schema objects of a v9 database (current set minus later indexes)."""
    return _allowed_schema_objects() - {
        ("index", _NULL_SHA_INDEX_NAME),
        ("index", _PATH_SHA_INDEX_NAME),
    }


def _allowed_v10_objects() -> set[tuple[str, str]]:
    """Schema objects of a v10 database (v11 names minus the v12 index)."""
    return _allowed_schema_objects() - {("index", _PATH_SHA_INDEX_NAME)}


def _allowed_v11_objects() -> set[tuple[str, str]]:
    """Schema objects of a v11 database (v10 names; tail DDLs checked separately)."""
    return _allowed_v10_objects()


def _expected_v10_indexes() -> dict[str, str]:
    """Index DDLs of a v10 database (pre-covering tail indexes)."""
    expected = dict(zip(_INDEX_NAMES, _V10_TAIL_DDLS, strict=True))
    expected[_ROOT_INDEX_NAME] = _ROOT_INDEX_DDL
    expected[_NULL_SHA_INDEX_NAME] = _NULL_SHA_INDEX_DDL
    return expected


def _upgrade_v10_schema(connection: sqlite3.Connection, location: Path) -> None:
    """Recreate the path-tail indexes as covering on a schema-v10 database.

    Same table DDL as v11; only the three tail indexes change definition.
    Runs inside the caller's ``BEGIN IMMEDIATE`` transaction, so a failure
    rolls back and leaves the v10 database untouched.
    """
    if not _table_ddl_matches(connection, _V12_DDL):
        raise MetadataStorageError(f"{location}: unsupported metadata schema 10")
    if [obj for obj in _schema_objects(connection) if obj not in _allowed_v10_objects()]:
        raise MetadataStorageError(f"{location}: unsupported metadata schema 10")
    if not _indexes_match(connection, _expected_v10_indexes()):
        raise MetadataStorageError(f"{location}: unsupported metadata schema 10")
    for name in _INDEX_NAMES:
        connection.execute(f"DROP INDEX {name}")
    for ddl in _INDEX_DDLS:
        connection.execute(ddl)
    connection.execute("PRAGMA user_version = 11")
    _upgrade_v11_schema(connection, location)


def _upgrade_v9_schema(connection: sqlite3.Connection, location: Path) -> None:
    """Add the NULL-``content_sha256`` partial index to a schema-v9 database.

    Same table DDL as v10; only the partial index served to
    ``_backfill_content_sha256`` is missing. Runs inside the caller's
    ``BEGIN IMMEDIATE`` transaction, like the v6→v7 root-index step.
    """
    if not _table_ddl_matches(connection, _V12_DDL):
        raise MetadataStorageError(f"{location}: unsupported metadata schema 9")
    if [obj for obj in _schema_objects(connection) if obj not in _allowed_v9_objects()]:
        raise MetadataStorageError(f"{location}: unsupported metadata schema 9")
    if not _indexes_match(connection, _expected_indexes(with_root=True, with_covering=False)):
        raise MetadataStorageError(f"{location}: unsupported metadata schema 9")
    connection.execute(_NULL_SHA_INDEX_DDL)
    connection.execute("PRAGMA user_version = 10")
    _upgrade_v10_schema(connection, location)


def _upgrade_v11_schema(connection: sqlite3.Connection, location: Path) -> None:
    """Add the covering ``(path, content_sha256)`` index to a schema-v11 database.

    Same table DDL as v12; only the snapshot-compare index is missing.
    Runs inside the caller's ``BEGIN IMMEDIATE`` transaction, so a failure
    rolls back and leaves the v11 database untouched.
    """
    if not _table_ddl_matches(connection, _V12_DDL):
        raise MetadataStorageError(f"{location}: unsupported metadata schema 11")
    if [obj for obj in _schema_objects(connection) if obj not in _allowed_v11_objects()]:
        raise MetadataStorageError(f"{location}: unsupported metadata schema 11")
    if not _indexes_match(
        connection,
        _expected_indexes(with_root=True, with_null_sha=True, with_covering=True),
    ):
        raise MetadataStorageError(f"{location}: unsupported metadata schema 11")
    connection.execute(_PATH_SHA_INDEX_DDL)
    connection.execute("PRAGMA user_version = 12")
    _upgrade_v12_schema(connection, location)


def _upgrade_v12_schema(connection: sqlite3.Connection, location: Path) -> None:
    """Rebuild a schema-v12 database under schema v13 (backslash path guard).

    Same columns and indexes as v13; only the ``path`` CHECK gains
    ``instr(path, char(92)) = 0``. The rebuild's copy ``INSERT`` enforces it,
    so a pre-existing backslash row aborts and rolls back rather than being
    dropped or trusted (writer-produced ``as_posix()`` keys never contain
    one). Runs inside the caller's ``BEGIN IMMEDIATE`` transaction.
    """
    if not _table_ddl_matches(connection, _V12_DDL):
        raise MetadataStorageError(f"{location}: unsupported metadata schema 12")
    if [obj for obj in _schema_objects(connection) if obj not in _allowed_schema_objects()]:
        raise MetadataStorageError(f"{location}: unsupported metadata schema 12")
    if not _indexes_match(
        connection,
        _expected_indexes(
            with_root=True, with_null_sha=True, with_covering=True, with_path_sha=True
        ),
    ):
        raise MetadataStorageError(f"{location}: unsupported metadata schema 12")
    _rebuild_metadata_schema(
        connection,
        location,
        from_version=12,
        from_ddl=_V12_DDL,
        to_ddl=_V13_DDL,
        backup_table="metadata_documents_v12",
    )
    # The rebuild recreates the pre-covering tail indexes; swap them for the
    # covering set, then chain into the v13→v14 step (root/NULL-sha/path-sha
    # indexes and the trigger are created by the rebuild landing on v13).
    for name in _INDEX_NAMES:
        connection.execute(f"DROP INDEX {name}")
    for ddl in _INDEX_DDLS:
        connection.execute(ddl)
    _finalize_schema(connection, version=13)
    _upgrade_v13_schema(connection, location)


def _upgrade_v13_schema(connection: sqlite3.Connection, location: Path) -> None:
    """Rebuild a schema-v13 database under schema v14 (empty-content guard).

    Same columns and indexes as v14; only the ``content`` CHECK gains
    ``content <> ''``. The rebuild's copy ``INSERT`` enforces it, so a
    pre-existing empty-content row aborts and rolls back rather than being
    dropped or trusted (every writer stores rendered TOML or ``"\\n"``).
    Runs inside the caller's ``BEGIN IMMEDIATE`` transaction.
    """
    if not _table_ddl_matches(connection, _V13_DDL):
        raise MetadataStorageError(f"{location}: unsupported metadata schema 13")
    if [obj for obj in _schema_objects(connection) if obj not in _allowed_schema_objects()]:
        raise MetadataStorageError(f"{location}: unsupported metadata schema 13")
    if not _indexes_match(
        connection,
        _expected_indexes(
            with_root=True, with_null_sha=True, with_covering=True, with_path_sha=True
        ),
    ):
        raise MetadataStorageError(f"{location}: unsupported metadata schema 13")
    _rebuild_metadata_schema(
        connection,
        location,
        from_version=13,
        from_ddl=_V13_DDL,
        to_ddl=_V14_DDL,
        backup_table="metadata_documents_v13",
    )
    for name in _INDEX_NAMES:
        connection.execute(f"DROP INDEX {name}")
    for ddl in _INDEX_DDLS:
        connection.execute(ddl)
    _finalize_schema(connection, version=14)
    _upgrade_v14_schema(connection, location)


def _upgrade_v14_schema(connection: sqlite3.Connection, location: Path) -> None:
    """Rebuild a schema-v14 database under schema v15 (revision cap).

    Same columns and indexes as v15; only the ``revision`` CHECK gains
    ``revision < 9223372036854775807``. The rebuild's copy ``INSERT``
    enforces it, so a pre-existing row at the signed-64 cap aborts and
    rolls back rather than being dropped or trusted (writers only ever
    increment a live revision, which the cap now refuses at write time).
    Runs inside the caller's ``BEGIN IMMEDIATE`` transaction.
    """
    if not _table_ddl_matches(connection, _V14_DDL):
        raise MetadataStorageError(f"{location}: unsupported metadata schema 14")
    if [obj for obj in _schema_objects(connection) if obj not in _allowed_schema_objects()]:
        raise MetadataStorageError(f"{location}: unsupported metadata schema 14")
    if not _indexes_match(
        connection,
        _expected_indexes(
            with_root=True, with_null_sha=True, with_covering=True, with_path_sha=True
        ),
    ):
        raise MetadataStorageError(f"{location}: unsupported metadata schema 14")
    _rebuild_metadata_schema(
        connection,
        location,
        from_version=14,
        from_ddl=_V14_DDL,
        to_ddl=_EXPECTED_DDL,
        backup_table="metadata_documents_v14",
    )
    for name in _INDEX_NAMES:
        connection.execute(f"DROP INDEX {name}")
    for ddl in _INDEX_DDLS:
        connection.execute(ddl)
    _finalize_schema(connection)


_REBUILD_CHAIN: tuple[tuple[int, str, str, bool], ...] = (
    (3, _V3_DDL, _V4_DDL, False),
    (4, _V4_DDL, _V5_DDL, False),
    (5, _V5_DDL, _V6_DDL, True),
)


def _upgrade_schema(connection: sqlite3.Connection, location: Path, version: int) -> None:
    """Upgrade a schema-v1..v14 database to the current schema; other versions are left as found."""
    if version == 1:
        if not _table_ddl_matches(connection, _LEGACY_DDL):
            raise MetadataStorageError(f"{location}: unsupported metadata schema {version}")
        _migrate_legacy_schema(connection, location)
    elif version == 2:
        _upgrade_v2_schema(connection, location)
    elif version in (3, 4, 5):
        for from_v, from_ddl, to_ddl, stamp_first in _REBUILD_CHAIN:
            if from_v >= version:
                _rebuild_metadata_schema(
                    connection,
                    location,
                    from_version=from_v,
                    from_ddl=from_ddl,
                    to_ddl=to_ddl,
                    backup_table=f"metadata_documents_v{from_v}",
                    stamp_version_first=stamp_first,
                )
        _upgrade_v6_schema(connection, location)
    elif version == 6:
        _upgrade_v6_schema(connection, location)
    elif version == 7:
        _upgrade_v7_schema(connection, location)
    elif version == 8:
        # _upgrade_v8_schema finalizes straight to the current schema
        # (NULL-sha index included); no separate v9 step remains.
        _upgrade_v8_schema(connection, location)
    elif version == 9:
        _upgrade_v9_schema(connection, location)
    elif version == 10:
        _upgrade_v10_schema(connection, location)
    elif version == 11:
        _upgrade_v11_schema(connection, location)
    elif version == 12:
        _upgrade_v12_schema(connection, location)
    elif version == 13:
        _upgrade_v13_schema(connection, location)
    elif version == 14:
        _upgrade_v14_schema(connection, location)


def _check_isolated_schema(connection: sqlite3.Connection, location: Path) -> None:
    """Validate a backup or snapshot database, accepting a schema an earlier release wrote.

    The file is not changed: an older schema is upgraded in an in-memory copy
    through the chain a live database runs on first open, and the result is
    validated as current.
    """
    try:
        _check_database_schema(connection, location)
    except MetadataStorageError:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if not 1 <= version < _SCHEMA_VERSION:
            raise
    else:
        return
    with contextlib.closing(sqlite3.connect(":memory:", isolation_level=None)) as copy:
        apply_connection_pragmas(copy)
        connection.backup(copy)
        _upgrade_schema(copy, location, version)
        _check_database_schema(copy, location)


def _has_upgradable_schema(
    location: Path,
    version: int,
    ddl: str,
    *,
    allowed: set[tuple[str, str]] | None = None,
    with_root: bool | None = None,
    expected_indexes: dict[str, str] | None = None,
) -> bool:
    try:
        with contextlib.closing(
            sqlite3.connect(_sqlite_ro_uri(location), uri=True, timeout=30)
        ) as connection:
            apply_connection_pragmas(connection)
            if connection.execute("PRAGMA user_version").fetchone()[0] != version:
                return False
            if not _table_ddl_matches(connection, ddl):
                return False
            allowed_objects = allowed if allowed is not None else _allowed_schema_objects()
            if [obj for obj in _schema_objects(connection) if obj not in allowed_objects]:
                return False
            if expected_indexes is not None:
                return _indexes_match(connection, expected_indexes)
            return with_root is None or _indexes_match(
                connection, _expected_indexes(with_root=with_root, with_covering=False)
            )
    except sqlite3.Error as exc:
        # An unreadable database is not "no upgrade path": name the probe
        # failure here, or the caller's schema error hides it.
        logger.warning("metadata schema probe failed for %s (v%s): %s", location, version, exc)
        return False


def _is_upgradable_v5(location: Path) -> bool:
    """Whether *location* is a schema-v5 database eligible for the v6 rebuild."""
    return _has_upgradable_schema(location, 5, _V5_DDL)


def _is_upgradable_v6(location: Path) -> bool:
    """Whether *location* is a schema-v6 database eligible for the v7->v9 upgrade."""
    return _has_upgradable_schema(
        location, 6, _V6_DDL, allowed=_allowed_v6_objects(), with_root=False
    )


def _is_upgradable_v7(location: Path) -> bool:
    """Whether *location* is a schema-v7 database eligible for the v9 rebuild."""
    return _has_upgradable_schema(
        location,
        7,
        _V6_DDL,
        allowed=_allowed_v6_objects() | {("index", _ROOT_INDEX_NAME)},
        with_root=True,
    )


def _is_upgradable_v8(location: Path) -> bool:
    """Whether *location* is a schema-v8 database eligible for the v9 rebuild."""
    return _has_upgradable_schema(
        location,
        8,
        _V8_DDL,
        allowed=_allowed_v9_objects(),
        with_root=True,
    )


def _is_upgradable_v9(location: Path) -> bool:
    """Whether *location* is a schema-v9 database eligible for the v10 index."""
    return _has_upgradable_schema(
        location,
        9,
        _V12_DDL,
        allowed=_allowed_v9_objects(),
        with_root=True,
    )


def _is_upgradable_v10(location: Path) -> bool:
    """Whether *location* is a schema-v10 database eligible for the v11 covering indexes."""
    return _has_upgradable_schema(
        location,
        10,
        _V12_DDL,
        allowed=_allowed_v10_objects(),
        expected_indexes=_expected_v10_indexes(),
    )


def _is_upgradable_v11(location: Path) -> bool:
    """Whether *location* is a schema-v11 database eligible for the v12 index."""
    return _has_upgradable_schema(
        location,
        11,
        _V12_DDL,
        allowed=_allowed_v11_objects(),
        expected_indexes=_expected_indexes(with_root=True, with_null_sha=True, with_covering=True),
    )


def _is_upgradable_v12(location: Path) -> bool:
    """Whether *location* is a schema-v12 database eligible for the v13 rebuild."""
    return _has_upgradable_schema(
        location,
        12,
        _V12_DDL,
        expected_indexes=_expected_indexes(
            with_root=True, with_null_sha=True, with_covering=True, with_path_sha=True
        ),
    )


def _is_upgradable_v14(location: Path) -> bool:
    """Whether *location* is a schema-v14 database eligible for the v15 rebuild."""
    return _has_upgradable_schema(
        location,
        14,
        _V14_DDL,
        expected_indexes=_expected_indexes(
            with_root=True, with_null_sha=True, with_covering=True, with_path_sha=True
        ),
    )


def _is_upgradable_v13(location: Path) -> bool:
    """Whether *location* is a schema-v13 database eligible for the v14 rebuild."""
    return _has_upgradable_schema(
        location,
        13,
        _V13_DDL,
        expected_indexes=_expected_indexes(
            with_root=True, with_null_sha=True, with_covering=True, with_path_sha=True
        ),
    )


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
            sqlite3.connect(_sqlite_ro_uri(location), uri=True, timeout=30)
        ) as connection:
            apply_connection_pragmas(connection)
            return connection.execute("PRAGMA user_version").fetchone()[0] == 1 and (
                _table_ddl_matches(connection, _LEGACY_DDL)
            )
    except sqlite3.Error as exc:
        logger.warning("metadata schema probe failed for %s (legacy): %s", location, exc)
        return False


def _is_upgradable_v2(location: Path) -> bool:
    """Whether *location* is a schema-v2 database eligible for the index upgrade."""
    return _has_upgradable_schema(
        location,
        2,
        _V3_DDL,
        allowed={
            ("table", "metadata_documents"),
            ("index", "sqlite_autoindex_metadata_documents_1"),
        },
    )


def _is_upgradable(location: Path) -> bool:
    """Whether *location* is any pre-current schema eligible for the in-place upgrade chain."""
    return _is_migratable_legacy(location) or any(
        probe(location)
        for probe in (
            _is_upgradable_v2,
            _is_upgradable_v3,
            _is_upgradable_v4,
            _is_upgradable_v5,
            _is_upgradable_v6,
            _is_upgradable_v7,
            _is_upgradable_v8,
            _is_upgradable_v9,
            _is_upgradable_v10,
            _is_upgradable_v11,
            _is_upgradable_v12,
            _is_upgradable_v13,
            _is_upgradable_v14,
        )
    )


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
            # One failed close must not strand the rest: in a long-lived
            # worker each pins its fd and shm/wal pair for the process lifetime.
            _untrack_connection(connection)
            try:
                connection.close()
            except OSError as exc:
                logger.debug(
                    "read-only connection close failed (%s); fd may leak until process exit", exc
                )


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
    def _sqlite_errors(self) -> Generator[None]:
        try:
            yield
        except sqlite3.OperationalError as exc:
            raise MetadataUnavailableError(f"{self.location}: {exc}") from exc
        except sqlite3.Error as exc:
            raise MetadataStorageError(f"{self.location}: {exc}") from exc

    @contextlib.contextmanager
    def _reader(
        self,
    ) -> Generator[tuple[sqlite3.Connection | None, os.stat_result | None, _NamedCache | None]]:
        active = _connections().get(self.location)
        if active is not None:
            with self._sqlite_errors():
                yield active, None, None
            return
        readers: dict[Path, _Reader] | None = getattr(_CONNECTIONS, "readers", None)
        try:
            stat = self.location.stat()
        except FileNotFoundError:
            if readers is not None and (kept := readers.pop(self.location, None)) is not None:
                _untrack_connection(kept[0])
                kept[0].close()
            yield None, None, None
            return
        identity = (stat.st_dev, stat.st_ino)
        with self._sqlite_errors():
            if readers is None:
                connection = self._open_reader()
                if connection is not None:
                    _track_connection(connection)
                try:
                    with (
                        contextlib.closing(connection)
                        if connection is not None
                        else contextlib.nullcontext()
                    ):
                        yield connection, None, None
                finally:
                    if connection is not None:
                        _untrack_connection(connection)
                return
            kept = readers.get(self.location)
            if kept is not None and kept[1] != identity:
                # The file was replaced (a restore renames over it): check the new one.
                del readers[self.location]
                _untrack_connection(kept[0])
                kept[0].close()
                kept = None
            if kept is None:
                connection = self._open_reader()
                if connection is None:
                    yield None, None, None
                    return
                empty_cache: _NamedCache = {}
                kept = (connection, identity, empty_cache)
                _track_connection(connection)
                readers[self.location] = kept
            yield kept[0], stat, kept[2]

    def _open_reader(self) -> sqlite3.Connection | None:
        """Open a checked read-only connection, or return None before the first commit."""
        location_str = str(self.location)
        pre_token = _sqlite_file_token(self.location)
        connection = sqlite3.connect(_sqlite_ro_uri(self.location), uri=True, timeout=30)
        try:
            try:
                apply_connection_pragmas(connection)
            except sqlite3.OperationalError as exc:
                # A hot journal also surfaces on the first cache_size PRAGMA
                # (forced header recovery), before the schema check; roll
                # back through the write path here too.
                if exc.sqlite_errorcode != sqlite3.SQLITE_READONLY_ROLLBACK:
                    raise
                with self.transaction():
                    pass
                apply_connection_pragmas(connection)
            schema_already_ok = False
            if pre_token is not None and _schema_token_is_verified(
                location_str, _schema_token_from_file_token(pre_token)
            ):
                try:
                    ver, sver = connection.execute(
                        "SELECT user_version, schema_version "
                        "FROM pragma_user_version, pragma_schema_version"
                    ).fetchone()
                    schema_already_ok = ver == _SCHEMA_VERSION and sver == int.from_bytes(
                        pre_token[6], "big"
                    )
                except sqlite3.OperationalError as exc:
                    if exc.sqlite_errorcode != sqlite3.SQLITE_READONLY_ROLLBACK:
                        raise
                    with self.transaction():
                        pass
                    self._check_schema(connection)
                    schema_already_ok = True
            if not schema_already_ok:
                try:
                    if not _check_database_schema(
                        connection, self.location, allow_unprovisioned=True
                    ):
                        connection.close()
                        return None
                    if pre_token is not None and (
                        int.from_bytes(pre_token[7], "big") == _SCHEMA_VERSION
                    ):
                        _record_verified_schema(
                            location_str, _schema_token_from_file_token(pre_token)
                        )
                except sqlite3.OperationalError as exc:
                    # A writer killed mid-transaction left a hot journal, which only
                    # a read-write connection can roll back.
                    if exc.sqlite_errorcode != sqlite3.SQLITE_READONLY_ROLLBACK:
                        raise
                    with self.transaction():
                        pass
                    self._check_schema(connection)
                except MetadataStorageError:
                    # 6.24.0 (user_version 1, legacy DDL), v2 (no path-tail
                    # index), v3 (no canonical-key CHECK), v4 (no trailing-segment
                    # tests) and v5 (no type guards) databases upgrade in place on
                    # first access, even reads: the read-only check rejects them,
                    # so upgrade via the write path and retry the read.
                    if not _is_upgradable(self.location):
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
            # The v6 CHECK guarantees these types; only a file with rewritten
            # DDL can hold a mistyped row. Reject it as a schema error rather
            # than stringify a BLOB or leak int()'s bare ValueError.
            if not isinstance(row[0], str) or not isinstance(row[1], int):
                raise MetadataStorageError(f"{self.location}: unsupported metadata schema")
            return row[0], row[1]

    def read(
        self,
        description: str,
        *,
        validate: Callable[[Any], Any] | None = None,
        roundtrip: bool = False,
        clone: bool = True,
    ) -> dict[str, Any]:
        """Read a committed document without creating a missing database."""
        if not roundtrip:
            location_str = str(self.location)
            in_reading = getattr(_CONNECTIONS, "readers", None) is not None
            in_tx = self.location in _connections()
            file_token: _SqliteFileToken | None = None
            if not in_reading and not in_tx:
                file_token = _sqlite_file_token(self.location)
                if file_token is not None:
                    stat_entry = _get_stat_cache_entry(location_str, file_token)
                    if stat_entry is not None and self.key in stat_entry.doc_keys:
                        rev_sha = stat_entry.doc_keys[self.key]
                        if rev_sha is None:
                            return {}
                        hit_key = (location_str, self.key, rev_sha[0], rev_sha[1])
                        with _SQLITE_PARSED_LOCK:
                            hit = _SQLITE_PARSED_DOCS.get(hit_key)
                            if hit is not None:
                                _SQLITE_PARSED_DOCS.move_to_end(hit_key)
                        if hit is not None:
                            doc = cast("dict[str, Any]", clone_plain(hit))
                            if validate is not None:
                                validate(doc)
                            return doc
            reader_version: _DatabaseVersion | None = None
            reader_cache_map: dict[str, Any] | None = None
            read_cache_key = "\0read:" + self.key
            with self._reader() as (connection, reader_stat, reader_cache):
                if connection is None:
                    return {}
                if reader_cache is not None and reader_stat is not None:
                    reader_version = (
                        int(connection.execute("PRAGMA data_version").fetchone()[0]),
                        reader_stat.st_mtime_ns,
                        reader_stat.st_ctime_ns,
                        reader_stat.st_size,
                    )
                    reader_cache_map = cast("dict[str, Any]", reader_cache)
                    cached_ref = reader_cache_map.get(read_cache_key)
                    if cached_ref is not None and cached_ref[0] == reader_version:
                        rev_sha = cached_ref[1]
                        if rev_sha is None:
                            return {}
                        hit_key = (location_str, self.key, rev_sha[0], rev_sha[1])
                        with _SQLITE_PARSED_LOCK:
                            hit = _SQLITE_PARSED_DOCS.get(hit_key)
                            if hit is not None:
                                _SQLITE_PARSED_DOCS.move_to_end(hit_key)
                        if hit is not None:
                            doc = cast("dict[str, Any]", clone_plain(hit))
                            if validate is not None:
                                validate(doc)
                            return doc
                row = connection.execute(
                    "SELECT content, revision FROM metadata_documents WHERE path = ?",
                    (self.key,),
                ).fetchone()
                if row is None:
                    if reader_cache_map is not None and reader_version is not None:
                        reader_cache_map[read_cache_key] = (reader_version, None)
                    elif file_token is not None:
                        _ensure_stat_cache_entry(location_str, file_token).doc_keys[self.key] = None
                    return {}
                if not isinstance(row[0], str) or not isinstance(row[1], int):
                    raise MetadataStorageError(f"{self.location}: unsupported metadata schema")
                content, rev = row[0], row[1]
            with _SQLITE_PARSED_LOCK:
                cache_populated = bool(_SQLITE_PARSED_DOCS)
            cache_key: tuple[str, str, int, str] | None = None
            actual_sha: str | None = None
            if cache_populated or clone:
                # Hash content directly rather than trusting a stored
                # content_sha256: a hand UPDATE can pair new content with an
                # old digest, and one SELECT avoids the extra probe query.
                actual_sha = hashlib.sha256(content.encode("utf-8")).hexdigest()
                cache_key = (location_str, self.key, rev, actual_sha)
                if reader_cache_map is not None and reader_version is not None:
                    reader_cache_map[read_cache_key] = (reader_version, (rev, actual_sha))
                elif file_token is not None:
                    _ensure_stat_cache_entry(location_str, file_token).doc_keys[self.key] = (
                        rev,
                        actual_sha,
                    )
                if cache_populated:
                    with _SQLITE_PARSED_LOCK:
                        hit = _SQLITE_PARSED_DOCS.get(cache_key)
                        if hit is not None:
                            _SQLITE_PARSED_DOCS.move_to_end(cache_key)
                    if hit is not None:
                        # Never hand out the cached parse: a reader mutating
                        # it would corrupt others' entry.
                        doc = cast("dict[str, Any]", clone_plain(hit))
                        if validate is not None:
                            validate(doc)
                        return doc
            try:
                parsed = lazydoc.loads(content)
            except (tomllib.TOMLDecodeError, ParseError) as exc:
                raise MetadataStorageError(
                    f"{self.location}: invalid {description} for {self.key}: {exc}"
                ) from exc
            if cache_key is not None and clone:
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
        # ``path < '.rebrew/'`` (lesser paths, including prefixes of the
        # literal) and ``path >= '.rebrew0'`` (paths above '/' (0x2F) there)
        # are its exact case-sensitive complement under the default BINARY
        # collation: ``.REBREW/…`` sorts below and counts as provisioned, as
        # before. ``UNION ALL`` arms, not ``OR`` (PostgreSQL parity): each
        # arm is a plain autoindex range search, whereas ``OR`` plans as a
        # MULTI-INDEX OR over both arms. ``LIMIT 1`` binds the compound and
        # stops at the first hit.
        row = connection.execute(
            "SELECT 1 FROM metadata_documents WHERE path < '.rebrew/' "
            "UNION ALL "
            "SELECT 1 FROM metadata_documents WHERE path >= '.rebrew0' LIMIT 1"
        ).fetchone()
        return row is not None

    def provisioned_documents_named(self, name: str) -> _NamedDocuments | None:
        """Hash every document named *name*, or return None for an unprovisioned database.

        A kept reader reuses these exact digests until another connection commits
        or the file changes. Active transactions read their own pending writes.
        """
        location_str = str(self.location)
        file_token: _SqliteFileToken | None = None
        if getattr(_CONNECTIONS, "readers", None) is None and self.location not in _connections():
            file_token = _sqlite_file_token(self.location)
            if file_token is not None:
                stat_entry = _get_stat_cache_entry(location_str, file_token)
                if stat_entry is not None and name in stat_entry.named:
                    return cast("_NamedDocuments | None", stat_entry.named[name])
        with self._reader() as (connection, stat, cache):
            if connection is None:
                return None
            if cache is None or stat is None:
                documents = self._read_provisioned_named_digests(connection, name)
                if file_token is not None and self.location not in _connections():
                    _ensure_stat_cache_entry(location_str, file_token).named[name] = documents
                return documents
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
        # ``substr(path, -(len(name)+1)) = '/' || name`` is the indexable,
        # case-sensitive form of ``path LIKE '%/' || name``: exactly paths
        # ending ``/name`` (plus root-level ``path = name``) via the path-tail
        # index, and names with ``%``/``_`` or case variants no longer
        # over-match. Only the four managed names (``_TAIL_LENGTHS``) have an
        # index; other names keep the scan with bound parameters, no formatted
        # SQL. The scan below is covering: the planner rides
        # ``metadata_documents_path_sha`` (``(path, content_sha256)``) instead
        # of visiting the table, so it reads no ``content`` overflow page.
        # Every matched row's content is hashed in one batched IN lookup
        # (not N+1) and the stored digest kept only when it equals that
        # hash: the v9 CHECK admits any lowercase hex, so a hand-written
        # UPDATE can pair content with the digest of other content, and
        # this token is a cache identity. Unreadable content fails like
        # ``_row`` rather than silently dropping the row.
        if len(name) + 1 in _TAIL_LENGTHS:
            rows = connection.execute(
                _NAMED_DIGESTS_SQL[len(name) + 1], (name, "/" + name)
            ).fetchall()
        else:
            rows = connection.execute(
                "SELECT path, content_sha256 FROM metadata_documents WHERE path = ? "
                "UNION ALL "
                "SELECT path, content_sha256 FROM metadata_documents "
                "WHERE substr(path, -(length(?)+1)) = ? ORDER BY path",
                (name, name, "/" + name),
            ).fetchall()
        result: list[tuple[str, str]] = []
        missing: list[str] = []
        for path, sha in rows:
            path_str = str(path)
            missing.append(path_str)
            result.append((path_str, str(sha) if _is_stored_sha256(sha) else ""))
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
                            "SELECT path, content FROM metadata_documents "  # ruff: ignore[suspicious-sql-string-construction] -- static SQL, no user input
                            f"WHERE path IN ({placeholders})",
                            chunk,
                        )
                    }
                )
            kept: list[tuple[str, str]] = []
            for path_str, digest in result:
                content = by_path.get(path_str)
                if not isinstance(content, str):
                    raise MetadataStorageError(f"{path_str}: unsupported metadata schema")
                content_digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
                kept.append((path_str, digest if digest == content_digest else content_digest))
            result = kept
        return tuple(result)

    def text(self) -> str | None:
        """The stored document text; None when absent."""
        row = self._row()
        return row[0] if row else None

    def write_text(self, content: str) -> None:
        """Replace a document with rendered text, advancing its revision only on change.

        ``content_sha256`` may be NULL after the invalidate trigger or a
        mid-migration row. ``NULL != excluded`` is unknown in SQL, so a bare
        sha inequality left ``revision`` stuck while content changed; equal
        hashes still short-circuit, equal content with a NULL sha only
        refills the hash, and a real content change bumps the revision.
        The revision tracks content equality only, never the stored digest:
        a hand-paired decoy digest equal to the new hash would otherwise
        keep the revision while content changed (PostgreSQL parity).
        """
        sha = hashlib.sha256(content.encode("utf-8")).hexdigest()
        with self.transaction():
            connection = _connections()[self.location]
            existing = connection.execute(
                "SELECT content_sha256, content FROM metadata_documents WHERE path = ?",
                (self.key,),
            ).fetchone()
            # A stored digest alone is not proof the content matches: a
            # hand-written UPDATE can pair new content with a digest of
            # other content. Short-circuit only on a verified match.
            if existing is not None and existing[0] == sha and existing[1] == content:
                return
            connection.execute(
                "INSERT INTO metadata_documents(path, revision, content_sha256, content) "
                "VALUES (?, 1, ?, ?) "
                "ON CONFLICT(path) DO UPDATE SET "
                "content_sha256=excluded.content_sha256, "
                "content=excluded.content, "
                "revision=CASE "
                "WHEN metadata_documents.content = excluded.content "
                "THEN revision "
                "ELSE revision+1 END",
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
        # Stat the rollback journal without opening: a hot (unrecovered)
        # journal makes a mode=ro open write the database. The journal stat
        # is the change; the revision stays unknown until a new reader
        # connection rolls it back (``_open_reader``).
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
        # journal_mode=DELETE keeps the rollback journal beside the database;
        # crash recovery leaves the database inode unchanged, so fingerprint
        # the journal too (its disappearance is the commit).
        stat = self.location.stat()
        # SQLite may truncate the journal on commit, leaving the inode: only a
        # nonempty journal is a pending rollback, so an empty one
        # fingerprints as missing.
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
        # One row read: a stored digest is trusted only when it matches the
        # content. A hand-written UPDATE/INSERT can pair content with the
        # digest of other content (the v9 CHECK admits any lowercase hex),
        # and ``digest()`` is the reviewed-edit guard identity, so a decoy
        # digest must never be reported as this content's digest.
        # The blob cast hands over the stored UTF-8 bytes, skipping a decode
        # and re-encode of the whole document.
        row = connection.execute(
            "SELECT typeof(content), CAST(content AS BLOB), encoding"
            " FROM metadata_documents, pragma_encoding WHERE path = ?",
            (self.key,),
        ).fetchone()
        if row is None:
            return None
        if row[0] != "text":
            raise MetadataStorageError(f"{self.location}: unsupported metadata schema")
        content: bytes = row[1]
        if row[2] != "UTF-8":
            content = content.decode(row[2]).encode("utf-8")
        else:
            _check_utf8(content)  # refuse bytes the document reader refuses
        return hashlib.sha256(content).hexdigest()

    def digest(self) -> str | None:
        """Hash the logical document used by reviewed edits."""
        location_str = str(self.location)
        file_token: _SqliteFileToken | None = None
        if getattr(_CONNECTIONS, "readers", None) is None and self.location not in _connections():
            file_token = _sqlite_file_token(self.location)
            if file_token is not None:
                stat_entry = _get_stat_cache_entry(location_str, file_token)
                if stat_entry is not None and self.key in stat_entry.digests:
                    return stat_entry.digests[self.key]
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
                # Each reading scope opens its own connection; the file token
                # carries the digest from one scope to the next.
                scope_token = _sqlite_file_token(self.location)
                if scope_token is not None and scope_token[:2] != (stat.st_dev, stat.st_ino):
                    # The file was replaced under the open connection.
                    scope_token = None
                entry = (
                    _get_stat_cache_entry(location_str, scope_token)
                    if scope_token is not None
                    else None
                )
                if entry is not None and self.key in entry.digests:
                    result = entry.digests[self.key]
                else:
                    result = self._read_digest_from(connection)
                    if scope_token is not None:
                        _ensure_stat_cache_entry(location_str, scope_token).digests[self.key] = (
                            result
                        )
                cache_map[cache_key] = (version, result)
                return result
            result = self._read_digest_from(connection)
            if file_token is not None and self.location not in _connections():
                _ensure_stat_cache_entry(location_str, file_token).digests[self.key] = result
            return result

    @contextlib.contextmanager
    def transaction(self) -> Generator[None]:
        """Use one reentrant BEGIN IMMEDIATE transaction for all stores in this database."""
        with (
            project_transaction(self.root, self.path.name),
            file_transaction(self.location.parent, self.location.name),
        ):
            connections = _connections()
            if self.location in connections:
                with self._sqlite_errors():
                    yield
                return
            location_str = str(self.location)
            pre_token: _SqliteFileToken | None = None
            try:
                st = self.location.stat()
                existed = True
            except FileNotFoundError:
                st = None
                existed = False
            committed = False
            schema_unchanged = False
            if existed and st is not None:
                pre_token = _sqlite_file_token(self.location)
                if (st.st_mode & 0o777) != 0o644:
                    self.location.chmod(0o644)
            else:
                self.location.parent.mkdir(parents=True, exist_ok=True)
            try:
                with (
                    self._sqlite_errors(),
                    contextlib.closing(
                        sqlite3.connect(self.location, timeout=30, isolation_level=None)
                    ) as connection,
                ):
                    apply_connection_pragmas(connection)
                    # Durability pin: DELETE journal + FULL synchronous, so a
                    # committed write survives power loss (see
                    # apply_writer_pragmas).
                    apply_writer_pragmas(connection)
                    connection.execute("BEGIN IMMEDIATE")
                    version, schema_ver = connection.execute(
                        "SELECT user_version, schema_version "
                        "FROM pragma_user_version, pragma_schema_version"
                    ).fetchone()
                    if version == 0:
                        tables = connection.execute(
                            "SELECT name FROM sqlite_master WHERE type='table'"
                        ).fetchall()
                        if tables:
                            raise MetadataStorageError(
                                f"{self.location}: not a Rebrew metadata database"
                            )
                        connection.execute(_EXPECTED_DDL)
                        _finalize_schema(connection, include_indexes=True)
                        _check_database_schema(connection, self.location, version=_SCHEMA_VERSION)
                        pre_schema_ver = connection.execute("PRAGMA schema_version").fetchone()[0]
                    elif (
                        version == _SCHEMA_VERSION
                        and pre_token is not None
                        and int.from_bytes(pre_token[6], "big") == schema_ver
                        and _schema_token_is_verified(
                            location_str, _schema_token_from_file_token(pre_token)
                        )
                    ):
                        pre_schema_ver = schema_ver
                    else:
                        _upgrade_schema(connection, self.location, version)
                        _check_database_schema(
                            connection,
                            self.location,
                            version=version if version == _SCHEMA_VERSION else None,
                        )
                        pre_schema_ver = connection.execute("PRAGMA schema_version").fetchone()[0]
                    _track_connection(connection)
                    connections[self.location] = connection
                    try:
                        yield
                        connection.commit()
                        committed = True
                        post_schema_ver = connection.execute("PRAGMA schema_version").fetchone()[0]
                        schema_unchanged = post_schema_ver == pre_schema_ver
                    except BaseException:
                        # A rollback failure must not mask the caller's error
                        # (closing drops the transaction anyway); chain it.
                        try:
                            connection.rollback()
                        except BaseException as rollback_exc:
                            raise MetadataStorageError(
                                f"{self.location}: rollback failed: {rollback_exc}"
                            ) from rollback_exc
                        raise
                    finally:
                        connections.pop(self.location, None)
                        _untrack_connection(connection)
            finally:
                # Cleanup must not mask the body's outcome: a chmod failure
                # here would replace the caller's error (or falsely fail a
                # committed write). Log it instead; the next transaction
                # re-chmods writable, and a still-writable DB stays usable.
                try:
                    if not existed and not committed:
                        self.location.unlink(missing_ok=True)
                    elif existed or committed:
                        self.location.chmod(0o444)
                        if committed and schema_unchanged:
                            post_token = _sqlite_file_token(self.location)
                            if post_token is not None:
                                _record_verified_schema(
                                    location_str, _schema_token_from_file_token(post_token)
                                )
                except OSError as exc:
                    logger.warning(
                        "%s: transaction cleanup failed (committed=%s): %s: %s",
                        self.location,
                        committed,
                        type(exc).__name__,
                        exc,
                    )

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
            # Paths under ``<prefix>/`` are exactly [``<prefix>/``, ``<prefix>0``) in binary
            # collation ("0" follows "/"): case-sensitive, wildcard-free, served by the
            # primary key. ``LIKE`` would fold ASCII case.
            under = (prefix + "/", prefix + "0")
            query: str
            params: tuple[str | int, ...]
            if prefix == ".":
                query = (
                    "SELECT path FROM metadata_documents ORDER BY path"
                    if recursive
                    else "SELECT path FROM metadata_documents WHERE instr(path, '/') = 0 "
                    "ORDER BY path"
                )
                params = ()
            elif recursive:
                # ``prefix`` sorts before ``prefix + "/"`` in BINARY, so UNION
                # ALL keeps ORDER BY path without a MULTI-INDEX OR temp B-tree.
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
                # Bind an integer start index: ``substr`` coerces a digit
                # string, but the range predicate is clearer with INTEGER.
                params = (*under, len(prefix) + 2)
            result = []
            resolved_root = self.root.resolve()
            dir_cache: dict[str, tuple[Path, bool]] = {"": (resolved_root, True)}
            is_nt = os.name == "nt"
            for (key,) in connection.execute(query, params):
                if key == ".rebrew/metadata-replication.toml":
                    continue
                # Keys are str (v6 CHECK); a mistyped legacy row would crash
                # ``root / key`` with TypeError before the isinstance test.
                if (
                    type(key) is not str
                    or not key
                    or key[0] == "/"
                    or key[-1] == "/"
                    or "//" in key
                    or (is_nt and Path(key).is_absolute())
                    or ("." in key and any(part in (".", "..") for part in key.split("/")))
                ):
                    raise MetadataStorageError(f"{self.location}: invalid metadata path {key!r}")
                parent_rel, sep, name = key.rpartition("/")
                parent, parent_exists = (
                    resolve_contained_dir(
                        resolved_root,
                        parent_rel,
                        dir_cache,
                        f"{self.location}: invalid metadata path {key!r}",
                    )
                    if sep
                    else (resolved_root, True)
                )
                if parent_exists:
                    check_contained_leaf(
                        resolved_root,
                        parent,
                        name,
                        f"{self.location}: invalid metadata path {key!r}",
                    )
                result.append(self.root / key)
            return tuple(result)


METADATA_BACKUP_FILENAME = "rebrew-metadata.backup.sqlite3"
METADATA_TOML_BACKUP_DIRNAME = "rebrew-metadata.backup.toml"

#: The four managed TOML collections, mirroring
#: :data:`rebrew.metadata.files.METADATA_FILENAMES` (not imported: that
#: module imports the locking helper used here).
_TOML_STORE_NAMES = (
    "rebrew-functions.toml",
    "rebrew-data.toml",
    "rebrew-types.toml",
    "rebrew-libraries.toml",
)

#: Destination name for a TOML backup bundle: one directory holding the
#: trees as they were on disk, so a restore is a copy back, not a merge.
TOML_BACKUP_DIRNAME = METADATA_TOML_BACKUP_DIRNAME

#: Project config with every target's paths and metadata backend; without it
#: a restore has no root and a re-pointed ``metadata_dir`` strands the stores.
_PROJECT_CONFIG_NAME = "rebrew-project.toml"

#: Manifest in every backup bundle: each file's source-relative path, byte
#: count and sha256, verified before restore. Restore requires it.
BACKUP_MANIFEST_FILENAME = "rebrew-backup.manifest.json"
BACKUP_MANIFEST_VERSION = 1

#: Receipt a successful ``rebrew metadata backup`` leaves at
#: ``<root>/.rebrew/backup-receipt.json`` so ``rebrew doctor`` can tell a
#: backed-up project from one that merely could be (else Backup readiness
#: passed forever and a stopped backup job failed silently). It records only
#: the publish instant and file count (no paths, no secrets); derived state,
#: never project input, never in a bundle (``extra_durable_sources`` omits
#: it), so a restored tree inherits no stale receipt; an in-place restore of
#: an existing tree invalidates the receipt it displaced (preserved beside
#: it), since the restored bytes carry no backup of their own. Doctor's
#: freshness test is receipt age (plus a manifest verification of the
#: bundle the receipt names), never store mtimes (a checkout touches
#: every mtime).
BACKUP_RECEIPT_REL = Path(".rebrew") / "backup-receipt.json"

#: Record of off-tree `coverage export --output` directories (the only copy of
#: exported coverage history; no config names them, so `rebrew doctor` could
#: not warn about them after the export-time warning scrolled past).
#: `rebrew.coverage.toml.write_coverage_toml` appends the resolved path here;
#: doctor names every recorded directory still present as uncarried. It rides
#: in every bundle (``extra_durable_sources``, like the GA log): otherwise a
#: restored or copied tree loses the only naming record and doctor stops
#: warning about the off-tree exports, whose history no bundle carries.
#: Reader tolerates absence/malformed content, and a stale record for a
#: deleted directory is ignored.
COVERAGE_EXPORTS_REL = Path(".rebrew") / "coverage-exports.json"


def off_tree_coverage_exports(root: Path) -> tuple[str, ...]:
    """Resolved off-tree coverage-export directories recorded in *root*.

    Only paths that still exist are returned; a malformed or unreadable
    record names nothing (doctor then falls back to no coverage note, as
    before the record existed)."""
    record = root / COVERAGE_EXPORTS_REL
    try:
        import json as _json

        data = _json.loads(record.read_text(encoding="utf-8"))
    except OSError, ValueError:
        return ()
    if not isinstance(data, dict) or not isinstance(data.get("dirs"), list):
        return ()
    out: list[str] = []
    for entry in data["dirs"]:
        if isinstance(entry, str) and entry and Path(entry).is_dir():
            out.append(entry)
    return tuple(out)


#: Age past which doctor calls the last backup stale. One week: the operator
#: owns the cadence (docs/METADATA.md), so this is a nudge, not a promised
#: RPO; beyond it ``rebrew doctor`` warns the RPO is bounded by receipt age.
BACKUP_RECEIPT_STALE_SECONDS = 7 * 24 * 60 * 60


def _record_backup_receipt(root: Path, *, backend: str, files: int, bundle: Path) -> None:
    """Leave the in-tree backup receipt after a bundle publishes.

    Best-effort by design: the off-tree bundle is already published and
    verified at this point, so a receipt failure (read-only tree, disk
    full) must not fail the backup — doctor then simply reports no
    recorded backup, which is the honest state. The receipt is written
    through the shared atomic/fsynced replace, never a bare write.
    ``recorded_at_ns`` is when the backup ran, never ``SOURCE_DATE_EPOCH``.
    A re-run publishing the identical bundle keeps the stamp already
    recorded, so the receipt is left byte-identical.
    """
    import json as _json

    from rebrew.utils import atomic_write_bytes

    receipt = root / BACKUP_RECEIPT_REL
    # An identical re-run (scheduled backup, retry after a crash past the
    # publish) converges on the receipt the first run left: same backend,
    # file count and bundle, so keep its stamp instead of rewriting the
    # receipt with a fresh one. The stamp still proves the bundle that
    # exists was published at that instant; refreshing it would only churn
    # the tree on every retry.
    try:
        held = _json.loads(receipt.read_bytes())
    except OSError, ValueError:
        held = None
    recorded_at_ns = time.time_ns()
    if (
        isinstance(held, dict)
        and held.get("backend") == backend
        and held.get("files") == files
        and held.get("bundle") == os.fspath(bundle)
        and type(held.get("recorded_at_ns")) is int
    ):
        recorded_at_ns = held["recorded_at_ns"]
    payload = _json.dumps(
        {
            "backend": backend,
            "bundle": os.fspath(bundle),
            "files": files,
            "recorded_at_ns": recorded_at_ns,
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    try:
        atomic_write_bytes(receipt, payload, mode=0o644)
    except OSError:
        logger.warning("could not record backup receipt at %s", receipt, exc_info=True)


#: A receipt up to this far ahead of the wall clock reads as zero age, so an
#: NTP/manual step-back does not make a fresh backup look future-dated.
#: Beyond it the stamp is not credible: age counts the overshoot instead of
#: clamping to zero, which would keep a month-ahead receipt at age 0 and
#: never fire doctor's stale check (``BACKUP_RECEIPT_STALE_SECONDS``).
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
    # Skew and whole seconds in exact integer nanoseconds first: doing
    # the tolerance subtraction after float division loses whole seconds
    # at large ages (``1e21 - 86400`` rounds back to ``1e21``). A stamp
    # past float range still reads as no receipt, as before.
    age_ns = time.time_ns() - recorded
    if age_ns < 0:
        age_ns = max(0, -age_ns - BACKUP_RECEIPT_CLOCK_SKEW_TOLERANCE_S * 1_000_000_000)
    seconds, remainder_ns = divmod(age_ns, 1_000_000_000)
    try:
        age = float(seconds) + remainder_ns / 1_000_000_000
    except OverflowError:
        return None
    return age, backend


def backup_receipt_bundle(root: Path) -> Path | None:
    """Published bundle path recorded by the last backup receipt, or ``None``.

    Receipts written before the bundle path was recorded return ``None``;
    a present-but-unreadable receipt logs a warning (as in
    :func:`backup_receipt_age`) and also returns ``None``: doctor then
    reports age only, as before.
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
    bundle = parsed.get("bundle")
    if not isinstance(bundle, str) or not bundle:
        return None
    return Path(bundle)


#: Back up nonregenerable, gitignored ``.rebrew/`` state in one off-tree metadata bundle: GA win
#: fingerprints, BinSync three-way reconciliation sidecars, and decomp.me upload claim tokens.
#: The GA log also supports ``rebrew match solutions --backup``. Losing tokens re-uploads
#: already claimed scratches within the 90-day dedup window.
#:
#: The credential-bearing upload ledger is one JSON object, never JSONL. Preserve its owner-only
#: 0600 mode from ``rebrew.decompme.record_upload``: a 0444 backup exposes tokens and blocks the
#: next in-place update.
_GA_RUNS_REL = Path(".rebrew") / "ga_runs.jsonl"
_GA_PRUNED_KEYS_REL = Path(".rebrew") / "ga_runs.pruned-keys"
_SYNC_DIR_REL = Path(".rebrew") / "sync"
_UPLOADS_REL = Path(".rebrew") / "decompme-uploads.json"
_VERIFY_CACHE_REL = Path(".rebrew") / "verify_cache.toml"
_VERIFY_BASELINE_REL = Path(".rebrew") / "verify_baseline.toml"
_VERIFY_TARGETS_REL = Path(".rebrew") / "targets"
_GHIDRA_SYNC_STATE_REL = Path(".rebrew") / "ghidra_sync_state.json"
# Derived JSON parse sidecar for verify_cache.toml. It is regenerable and
# never authoritative; a restore removes stale copies.
_VERIFY_JSON_REL = Path(".rebrew") / "verify_cache.json"
_VERIFY_JSON_STAMP = b"rebrew-verify-json "
_NAME_COVER_REL = Path(".rebrew") / "name-map-cover.json"
#: Validated include closures reused across status runs
#: (:func:`rebrew.compiler.cache.include_closure_cache`). Written by
#: ``status``, not data scan, so carry it at the project root rather than
#: discover it beside ``metadata_dir`` like the scan caches.
_INCLUDE_CLOSURES_REL = Path(".rebrew") / "include-closures.json"
#: Directory of per-target role caches (``rebrew.data.scan._role_cache_filename``).
_DATA_SCAN_ROLES_REL = Path(".rebrew") / "data-scan-roles"
_EXTERN_NAMES_REL = Path(".rebrew") / "extern-names.json"
_NAME_TO_VA_CACHE_REL = Path(".rebrew") / "name_to_va_cache.json"
_PGSQL_SNAPSHOT_DIR_REL = Path(".rebrew") / "pgsql-before-transfer"
#: ``sqlite3`` backup-API snapshots of the inactive destination a backend
#: transfer displaced (``metadata_transfer._snapshot_destination``), beside
#: the live database, plus rotated ``.1``, ``.2``. Like the PostgreSQL
#: snapshots they ride in every bundle: the only copy of what was replaced.
_BEFORE_TRANSFER_GLOB = DATABASE_FILENAME + ".before-transfer*"
#: Pre-prune SQLite snapshots (``orphans prune`` / ``verify --prune-orphans``):
#: beside the live database like the transfer snapshots, rotated on re-run.
_BEFORE_PRUNE_GLOB = DATABASE_FILENAME + ".before-prune*"
#: Restore-displaced database copies (``<db>.before-restore`` plus rotated
#: ``.1``, ``.2``): the only copy of what a restore replaced, so they ride in
#: every bundle like the transfer/prune snapshots.
_BEFORE_RESTORE_GLOB = DATABASE_FILENAME + ".before-restore*"
#: Non-SQLite pre-prune snapshots (``orphans.snapshot_prune_targets`` /
#: ``intake._snapshot_functions_store``): logical-store documents have no
#: database file, so pre-delete bytes go under
#: ``.rebrew/prune-snapshots/<store path>.before-prune``, rotated on a
#: differing re-run. They ride in every bundle like the SQLite snapshots:
#: the only copy of pruned rows on backends without git history.
_PRUNE_SNAPSHOT_DIR_REL = Path(".rebrew") / "prune-snapshots"
_PRUNE_SNAPSHOT_SUFFIX = ".before-prune"
#: Numbered siblings ``rotate_preserved_copy`` may create per preserved copy.
_PRESERVED_COPY_SLOTS = 1024
_SNAPSHOTS_DIR_REL = Path("snapshots")
#: GA search resume state: per-run ``<output>/ga_runs/<symbol>/checkpoints/*.json``
#: plus the champion sources beside them (``best.c``, ``<symbol>.best.c``).
#: ``output_dir`` is configurable, so discovery reads ``rebrew-project.toml``
#: rather than assuming ``output/``; see :func:`_ga_output_dirs`.
_GA_RUNS_DIR_REL = Path("ga_runs")
_SOURCE_BACKUP_DIR_REL = Path(".rebrew") / "source-backups"
#: FLIRT signature install record (``flirt_sigs/.rebrew-installed.json``):
#: sha256 per stock copy, so withdrawal handling tells stock copies from
#: local edits; without it a restored tree would preserve a withdrawn record.
_FLIRT_LEDGER_REL = Path("flirt_sigs") / ".rebrew-installed.json"
_FLIRT_DIR_REL = Path("flirt_sigs")

#: Uploads ledger mode in backups and on restore: it holds decomp.me claim
#: tokens, so no group/other access (``rebrew.decompme._UPLOADS_FILE_MODE``).
_UPLOADS_MODE = 0o600

#: Include-closure sidecar mode in backups and on restore: matches its writer
#: (:func:`rebrew.compiler.cache.include_closure_cache`, 0600); 0444 would
#: block the next status refresh. It holds no secrets.
_INCLUDE_CLOSURES_MODE = 0o600

#: Mode for a BinSync state-dir copy in a bundle: a git repo, so keep it
#: writable for the next in-place git operation.
_BINSYNC_MODE = 0o644

#: Append-only JSONL corpus copy mode: the writer appends in place, so 0444
#: would fail the next run's appends with PermissionError.
_COLLECT_PAIRS_MODE = 0o644

#: GA run log copy mode: :func:`rebrew.matcher.solutions._append_durable`
#: appends in place, so 0444 would fail the next recorded run with
#: PermissionError. 0644 matches the standalone GA-log backup/restore.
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
        # A ``--collect-pairs`` corpus: its reader skips unparseable and
        # torn-tail lines (``matching.ga._scan_pair_keys``) a crash can leave,
        # so carry the bytes opaque instead of refusing the backup. The GA
        # log's reader tolerates the same (branch below).
        try:
            source.read_bytes()
        except OSError as exc:
            raise MetadataStorageError(f"{source}: corrupt backup: {exc}") from exc
        return

    def _read_bytes() -> bytes:
        try:
            return source.read_bytes()
        except OSError as exc:
            raise MetadataStorageError(f"{source}: corrupt backup: {exc}") from exc

    if source == _GA_RUNS_REL or source.name == _GA_RUNS_REL.name:
        # The GA log is locked append-only JSONL, one fsynced write per
        # record: power loss tears only the tail, which the next append seals
        # as a permanent bad line. Its reader
        # (``matcher.solutions._iter_run_records``) warns and skips such
        # lines and pruning keeps them byte-for-byte, so carry the bytes too.
        # Refusing would block every later backup until hand surgery, leaving
        # the stores unprotected after the very crash. Unreadable still
        # raises; malformed lines warn.
        import json as _json

        raw = _read_bytes()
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
                "%s: %s carried as-is; the GA reader skips them",
                source,
                counted(bad_lines, "malformed GA log line"),
            )
    elif (
        _suffix_folded(source, ".orig")
        or _suffix_folded(source, ".sig", ".pat")
        or fold_ident(source.name) == "best.c"
        or fold_ident(source.name).endswith(".best.c")
        or ".corrupt" in source.name
        or source.name.startswith(DATABASE_FILENAME + ".before-transfer")
        or source.name.startswith(DATABASE_FILENAME + ".before-prune")
        or source.name.startswith(DATABASE_FILENAME + ".before-restore")
        or _PRUNE_SNAPSHOT_SUFFIX in source.name
    ):
        # Kept source pre-images, FLIRT signatures, GA champion sources and
        # ``.corrupt`` salvage copies are opaque bytes (any source encoding;
        # parsing a salvage copy would refuse the file it exists to save). A
        # transfer/prune snapshot is a SQLite database: check schema and
        # integrity like a backup so a corrupt one is never installed as the
        # preserved copy. An unreadable copy is still corrupt.
        _read_bytes()
        if (
            _suffix_folded(source, ".orig", ".sig", ".pat")
            or fold_ident(source.name) == "best.c"
            or fold_ident(source.name).endswith(".best.c")
            or ".corrupt" in source.name
            or (
                # TOML/PGSQL prune snapshots are logical documents under
                # ``.rebrew/prune-snapshots/``; SQLite ones are database files
                # and get the schema/integrity check below.
                _PRUNE_SNAPSHOT_SUFFIX in source.name
                and not source.name.startswith(DATABASE_FILENAME)
            )
        ):
            return
        check = sqlite3.connect(_sqlite_ro_uri(source), uri=True, timeout=30)
        try:
            apply_connection_pragmas(check)
            _check_isolated_schema(check, source)
            if check.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise MetadataStorageError(f"{source}: corrupt backup: integrity check failed")
        except sqlite3.Error as exc:
            raise MetadataStorageError(f"{source}: corrupt backup: {exc}") from exc
        finally:
            check.close()
        return
    elif source.name == _GA_PRUNED_KEYS_REL.name:
        # Pruned-loss tombstones: one run-key (canonical JSON) per line, no
        # trailing newline required. A torn final line from a crash mid-append
        # is unparseable and dropped by ``_pruned_keys``'s readers, so carry
        # the bytes opaque apart from UTF-8: refusing would block every later
        # backup until hand surgery, leaving the stores unprotected after the
        # very crash the tombstones record. Newlines are the only structure.
        raw = _read_bytes()
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise MetadataStorageError(f"{source}: corrupt backup: {exc}") from exc
        if b"\x00" in raw:
            raise MetadataStorageError(f"{source}: corrupt backup: NUL byte in tombstone file")
    elif _suffix_folded(source, ".json") or fold_ident(source.name).endswith(".toml.json"):
        # JSON extras must parse as objects; the uploads ledger reader
        # validates claim-token entries itself. `.toml.json`
        # (`verify_baseline.toml.json`) is JSON, so it validates here, not as TOML.
        if source.name == "decompme-uploads.json":
            _validate_uploads_ledger(source)
        elif source.name == ".rebrew-installed.json":
            # The FLIRT install record maps stock signature keys to sha256
            # (:func:`rebrew.library.flirt._installed_copies`); another shape
            # would install a ledger signature init refuses to read.
            parsed = _load_json_object(source)
            if any(
                not isinstance(entry, dict) or not isinstance(entry.get("sha256"), str)
                for entry in parsed.values()
            ):
                raise MetadataStorageError(
                    f"{source}: corrupt backup: install record entry is invalid"
                )
        elif source.name == "coverage-exports.json":
            # Derived naming record: doctor tolerates absence/malformed
            # content (reads as no off-tree exports), so a corrupt record
            # must not refuse the whole backup — that would leave the
            # stores unprotected over a file nothing authoritative reads.
            # Carry the bytes opaque; parse failure only loses the warning.
            raw = _read_bytes()
            import json as _json3

            try:
                _json3.loads(raw)
            except ValueError:
                logger.warning(
                    "%s: malformed coverage-export record carried as-is; "
                    "doctor reads it as no off-tree exports",
                    source,
                )
        elif (
            len(source.parts) >= 3
            and source.parts[-3:-1] == (".rebrew", "metadata-doc")
            and source.name
            in {
                "rebrew-functions.toml.json",
                "rebrew-functions.toml.slim.json",
                "rebrew-functions.toml.nohist.json",
                "rebrew-data.toml.json",
            }
        ):
            from rebrew.metadata.document import validate_slim_doc_cache

            raw = _read_bytes()
            try:
                validate_slim_doc_cache(raw)
            except (ValueError, RecursionError) as exc:
                raise MetadataStorageError(f"{source}: corrupt backup: {exc}") from exc
        elif source.name == _VERIFY_JSON_REL.name:
            # The verify cache's reader skips one fixed-width stamp line
            # (``rebrew-verify-json <version> ...``) before the JSON object;
            # sidecars from older releases are the bare object.
            raw = _read_bytes()
            if raw.startswith(_VERIFY_JSON_STAMP):
                raw = raw.partition(b"\n")[2]
            import msgspec

            try:
                decoded = msgspec.json.decode(raw)
            except ValueError as exc:
                raise MetadataStorageError(f"{source}: corrupt backup: {exc}") from exc
            if not isinstance(decoded, dict):
                raise MetadataStorageError(f"{source}: corrupt backup: not a JSON object")
        elif source.name == "include-closures.json":
            # ``stamp\nchecksum\nbody`` sidecar (the writer treats
            # mismatch as a miss): valid iff the body hashes to line two
            # and parses as a JSON object.
            raw = _read_bytes()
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
        from rebrew.metadata import rendered_toml
        from rebrew.utils import read_toml_text

        try:
            rendered_toml.loads(read_toml_text(source))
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
    if source.name == _GA_PRUNED_KEYS_REL.name:
        # Matches its writer ``matcher.solutions._record_pruned_keys``.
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


def _invalidate_backup_receipt(root: Path) -> None:
    """Drop the in-tree backup receipt after an in-place restore.

    The receipt proves the bytes it predates were published to the
    recorded bundle; a restore replaces those bytes with the bundle's
    (older) ones, which no backup of the *current* content covers.
    Keeping it would let ``rebrew doctor`` read a just-restored tree as
    freshly backed up while its live state has no backup at all, so the
    next scheduled backup is the one that must re-earn the receipt.
    Best-effort like :func:`_record_backup_receipt`: the restore already
    installed and verified its bytes, so a receipt failure (read-only
    tree) must not fail it — doctor then reports the stale receipt,
    bounded by its age, which is the honest state. The displaced
    receipt bytes are preserved beside it, matching every other restore
    displacement, so a failed invalidation stays recoverable by hand.
    """
    receipt = root / BACKUP_RECEIPT_REL
    try:
        current = receipt.read_bytes()
    except OSError:
        return
    mode = receipt.stat().st_mode & 0o777
    with file_transaction(root, BACKUP_RECEIPT_REL.name):
        try:
            if receipt.read_bytes() != current:
                return
            preserve_displaced(receipt, current, mode=mode)
            receipt.unlink(missing_ok=True)
        except OSError:
            logger.warning("could not invalidate backup receipt at %s", receipt, exc_info=True)


def prune_snapshot_path(root: Path, logical: Path) -> Path:
    """Return where :func:`preserve_prune_snapshot` keeps *logical*'s newest copy."""
    try:
        rel = logical.relative_to(root)
    except ValueError:
        rel = logical.resolve().relative_to(Path(root).resolve())
    return (root / _PRUNE_SNAPSHOT_DIR_REL / rel.as_posix()).with_name(
        logical.name + _PRUNE_SNAPSHOT_SUFFIX
    )


def preserved_copies(target: Path) -> list[Path]:
    """Return *target* and its :func:`rotate_preserved_copy` siblings that exist."""
    found = [target] if target.is_file() else []
    for index in range(1, _PRESERVED_COPY_SLOTS + 1):
        sibling = target.with_name(f"{target.name}.{index}")
        if not sibling.exists():
            break
        if sibling.is_file():
            found.append(sibling)
    return found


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
    from rebrew.utils import atomic_write_bytes

    target = prune_snapshot_path(root, logical)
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
    # writes *dest*, so concurrent prunes would hit the same 0444 destination
    # (readonly-database failures) and interleave, losing or duplicating
    # generations.
    with file_transaction(dest.parent, dest.name):
        previous = dest.read_bytes() if dest.is_file() else None
        # Snapshot aside, not into *dest*: the backup API rewrites its
        # target in place, so the held copy's bytes were already gone
        # before the comparison. Comparing aside first keeps an unchanged
        # database a true no-op — snapshot bytes can differ run to run
        # with no logical change (SQLite header counters), and rotating
        # on that difference alone consumed the bounded sibling slots,
        # one per retry.
        scratch = dest.with_name(dest.name + ".fresh")
        try:
            fresh_bytes = snapshot_metadata_database(location.parent, scratch).read_bytes()
        finally:
            unlink_readonly(scratch)
        if previous is None:
            atomic_write_bytes(dest, fresh_bytes, mode=0o444)
        elif previous != fresh_bytes:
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

        for index in range(1, _PRESERVED_COPY_SLOTS + 1):
            sibling = target.with_name(f"{target.name}.{index}")
            if not sibling.exists():
                break
            if sibling.is_file() and file_bytes_equal(sibling, held):
                unlink_readonly(target)
                return
        else:
            raise OSError(f"preserved copy slot limit exceeded for {target}")
        from rebrew.utils import atomic_write_bytes

        atomic_write_bytes(sibling, held, mode=target.stat().st_mode & 0o777)
        if not file_bytes_equal(sibling, held):
            raise OSError(f"preserved copy verification failed for {sibling}")
        unlink_readonly(target)


def _is_in_binsync_state(root: Path, source: Path) -> bool:
    """Whether *source* sits under a configured BinSync state dir at *root*."""
    rel = source.relative_to(root)
    return any(rel == b or b in rel.parents for b in binsync_state_relpaths(root))


def _hash_file_stream(path: Path, *, chunk_size: int = 1 << 20) -> tuple[int, str]:
    """Return ``(size, sha256_hex)`` for *path* by streaming in fixed chunks."""
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while chunk := handle.read(chunk_size):
            size += len(chunk)
            digest.update(chunk)
    return size, digest.hexdigest()


def _write_backup_manifest(bundle: Path, files: list[tuple[str, int, str]]) -> None:
    """Write the bundle manifest: relative path, size and sha256 per file.

    The manifest lists every file the backup wrote (never the manifest
    itself) so a later reader can confirm the bundle is complete before
    restoring.  ``files`` is ``(relative_path, size, sha256)`` in write order.
    """
    import json as _json

    entries = [
        {
            "path": rel,
            "size": size,
            "sha256": digest,
        }
        for rel, size, digest in files
    ]
    document = {"version": BACKUP_MANIFEST_VERSION, "files": entries}
    from rebrew.utils import atomic_write_bytes

    atomic_write_bytes(
        bundle / BACKUP_MANIFEST_FILENAME,
        (_json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        mode=0o444,
    )


def _verify_backup_manifest(bundle: Path) -> tuple[list[str], list[Any]]:
    """Confirm every file the bundle manifest lists is present and intact.

    Returns ``(relative paths, files entries)`` so callers that also need the
    raw ``files`` list (bundle reuse) do not re-read the same manifest.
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
        # type() rejects bool: isinstance(True, int) would treat JSON true as
        # a 1-byte file and accept a crafted 1-byte payload as verified.
        if not isinstance(rel, str) or type(size) is not int or not isinstance(digest, str):
            raise MetadataStorageError(f"{manifest}: corrupt backup manifest: entry is incomplete")
        if Path(rel).is_absolute() or ".." in Path(rel).parts:
            raise MetadataStorageError(f"{manifest}: corrupt backup manifest: unsafe path {rel!r}")
        target = bundle / rel
        # A symlinked payload is not bundle bytes: ``stat``/open would
        # follow it outside the bundle, so a crafted bundle could verify
        # (and restore) bytes the operator never backed up. Refuse a
        # symlink at every component, like the staging refusal — a
        # legitimate bundle holds no symlinks (staged writes reject
        # them on the way in, `_stage_backup_file`).
        if target.is_symlink() or any(
            part.is_symlink()
            for part in target.parents
            if part != bundle and bundle in part.parents
        ):
            raise MetadataStorageError(f"{target}: backup manifest lists a symlinked file")
        try:
            st = target.stat()
        except OSError as exc:
            raise MetadataStorageError(f"{target}: backup manifest lists a missing file") from exc
        if not stat_mod.S_ISREG(st.st_mode):
            raise MetadataStorageError(f"{target}: backup manifest lists a missing file")
        if st.st_size != size:
            raise MetadataStorageError(f"{target}: backup manifest verification failed")
        with target.open("rb") as fh:
            if hashlib.file_digest(fh, "sha256").hexdigest() != digest:
                raise MetadataStorageError(f"{target}: backup manifest verification failed")
        checked.append(rel)
    if not checked:
        raise MetadataStorageError(f"{manifest}: backup manifest lists no files")
    return checked, entries


def verify_backup_manifest(bundle: Path) -> list[str]:
    """Confirm every file the bundle manifest lists is present and intact.

    Returns the manifest's relative paths on success.  A bundle with no
    manifest (an older backup), a corrupt manifest, a missing file or a
    size/sha256 mismatch raises ``MetadataStorageError`` — restore must
    not trust a bundle it has not re-opened.  Extra files the manifest
    does not list are allowed (the database backup carries the manifest
    beside the ``.sqlite3`` file).
    """
    return _verify_backup_manifest(bundle)[0]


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
        check = sqlite3.connect(_sqlite_ro_uri(database), uri=True, timeout=30)
        try:
            apply_connection_pragmas(check)
            _check_isolated_schema(check, database)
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
        # A PostgreSQL-config bundle cannot restore the documents (they live
        # in the database): fail the drill rather than report green.
        _refuse_pgsql_config(root_dir)
        # The drill promises "restorable", not just "parses": a configured
        # project-relative target binary missing from the manifest (absent at
        # backup time, or hand-assembled bundle) restores an unverifiable
        # tree. Fail naming it; the operator backs it up separately, as for
        # an absolute path.
        missing = _missing_configured_binaries(root_dir, verified)
        if missing:
            raise MetadataStorageError(
                f"{root_dir}: configured target binary not in backup bundle: "
                + ", ".join(str(rel) for rel in missing)
            )
    for source in extra_durable_sources(root_dir):
        rel = source.relative_to(root_dir)
        if rel not in verified:
            # A durable file present in the bundle but absent from its
            # manifest was never hashed at publish: a truncated copy of an
            # only-copy snapshot (prune/transfer/before-restore) would
            # drill green on its name alone and fail restore over the live
            # tree. Fail naming it; a re-backup rewrites the manifest.
            raise MetadataStorageError(
                f"{source}: durable file absent from backup manifest; "
                "re-run the backup to rehash the bundle"
            )
        _validate_extra(source)
    result["checked"] = sorted(str(rel) for rel in verified)
    # A passed drill writes no receipt: it copies nothing off-tree, so a
    # receipt would forge backup evidence for a store that may have changed
    # since the bundle (and doctor would pass it as fresh). Restore evidence
    # stays in the drill's exit code and output.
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
    - The off-tree coverage-export record (``.rebrew/coverage-exports.json``)
      preserves the only naming of exported history no bundle carries, so a
      restored tree's doctor still warns about those directories.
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
    - Every root-name above also rides beside a nested ``metadata_dir``
      (the store directory the config resolves, below the root):
      ``extern-names.json`` is written under ``metadata_dir`` and the
      scan caches beside each store were already collected that way.
      Root-only collection left a nested project's journal, verify
      caches, sync baselines, prune/transfer snapshots and uploads
      ledger unbacked while its stores rode along — the pending-write
      journal is the only copy of unreconciled writes on that tree.
    """
    sources: list[Path] = []
    # Path membership for dedup: each ``p not in sources`` used to rescan the
    # growing list (snapshot globs and flirt trees can add hundreds of paths).
    seen_sources: set[str] = set()

    def _add_source(path: Path) -> None:
        key = os.fspath(path)
        if key not in seen_sources:
            seen_sources.add(key)
            sources.append(path)

    def _add_sources(paths: list[Path]) -> None:
        for path in paths:
            _add_source(path)

    # State bases: the project root plus every directory holding a managed
    # store (a nested ``metadata_dir``). Writers keyed by ``metadata_dir``
    # (extern-names, the scan caches) and by the replication/journal
    # route root sit beside the stores, not necessarily at the root;
    # root-only collection left a nested tree's journal, verify caches,
    # sync baselines and snapshots unbacked while its stores rode along.
    # Store dirs come from the TOML walk (nested projects skipped, so a
    # sibling checkout is never swept in); the SQLite database rides at
    # the root and its beside-the-database snapshots follow it there.
    # A pure-Sqlite nested ``metadata_dir`` has no TOML tree, so the walk
    # alone missed its journal/ledger/extern-names (the DB row's
    # ``exists()`` is what resolves that dir); also adopt any dir holding
    # a carried ``.rebrew`` extra, same skip rules as the TOML walk.
    _base_markers = (
        _GA_RUNS_REL,
        _GA_PRUNED_KEYS_REL,
        _UPLOADS_REL,
        COVERAGE_EXPORTS_REL,
        _VERIFY_CACHE_REL,
        _VERIFY_BASELINE_REL,
        _GHIDRA_SYNC_STATE_REL,
        _VERIFY_JSON_REL,
        _NAME_COVER_REL,
        _EXTERN_NAMES_REL,
        _NAME_TO_VA_CACHE_REL,
        _INCLUDE_CLOSURES_REL,
        Path(".rebrew") / "metadata-journal.toml",
        Path(".rebrew") / "metadata-replication.toml",
    )
    snapshots = root / _SNAPSHOTS_DIR_REL
    state_bases: list[Path] = [root]
    state_bases_set: set[Path] = {root}
    cache_dirs: set[Path] = {root}
    found_trees: dict[Path, list[Path]] = {}
    walk_coverage_tomls: list[Path] = []
    # Track directories descended from a store drop-in (``*.d``) so store
    # discovery preserves ``skip_store_dropins=True`` while base markers,
    # cache dirs, and coverage exports still match the non-drop-in walks.
    dropin_subtrees: set[Path] = set()
    store_dropin_names = {Path(name).with_suffix(".d").name for name in _TOML_STORE_NAMES}

    def _add_state_base(path: Path) -> None:
        if path not in state_bases_set:
            state_bases_set.add(path)
            state_bases.append(path)

    for directory, folders, files in os.walk(root):
        parent = Path(directory)
        if parent != root and _PROJECT_CONFIG_NAME in files:
            folders[:] = []
            continue
        in_dropin = parent in dropin_subtrees
        if not in_dropin:
            file_set = set(files)
            folder_set = set(folders)
            for name in _TOML_STORE_NAMES:
                if name in file_set or Path(name).with_suffix(".d").name in folder_set:
                    members = metadata_paths(parent / name)
                    if members:
                        found_trees.setdefault(parent, []).extend(members)
        if ".rebrew" in folders:
            if any(_kept(parent / _rel) for _rel in _base_markers):
                _add_state_base(parent)
            if (
                _kept(parent / _NAME_COVER_REL)
                or (parent / _DATA_SCAN_ROLES_REL).is_dir()
                or (parent / ".rebrew" / "metadata-doc").is_dir()
            ):
                cache_dirs.add(parent)
        if parent != snapshots:
            for fname in sorted(files):
                if fold_ident(fname).startswith("coverage-") and fname.casefold().endswith(".toml"):
                    candidate = parent / fname
                    if _kept(candidate):
                        walk_coverage_tomls.append(candidate)
        _prune_walk_dirs(folders)
        if in_dropin:
            for folder in folders:
                dropin_subtrees.add(parent / folder)
        else:
            for folder in folders:
                if folder in store_dropin_names:
                    dropin_subtrees.add(parent / folder)

    store_trees = sorted(found_trees.items())
    for _directory, _tree in store_trees:
        _add_state_base(_directory)

    def _add_base_extras(base: Path) -> None:
        ga_runs = base / _GA_RUNS_REL
        if _kept(ga_runs):
            _add_source(ga_runs)
        pruned_keys = base / _GA_PRUNED_KEYS_REL
        if _kept(pruned_keys):
            _add_source(pruned_keys)
        rebrew_dir_root = base / ".rebrew"
        if rebrew_dir_root.is_dir():
            # ``--collect-pairs`` corpora sit under ``.rebrew/`` (``--collect-pairs
            # <.rebrew/x.jsonl>`` or a nested ``<.rebrew/data/train.jsonl>``).
            # Recollecting them costs the run that produced them, so carry
            # nested corpora too, not only top-level ones. ``ga_runs.jsonl``
            # rides above, the ``<name>.jsonl.lock`` sidecar is not ``.jsonl``,
            # and ``_kept`` drops ``.before-restore`` copies. Transient tool
            # workdirs and BinSync peer worktrees are excluded: their bytes are
            # re-derivable (recompile, re-fetch) and carrying them would bloat
            # every bundle with scratch.
            _transient = {"probe", "gaptrace", "qualsweep", "climb-state"}

            def _is_corpus(path: Path) -> bool:
                if not path.is_file() or not _suffix_folded(path, ".jsonl") or not _kept(path):
                    return False
                parts = path.relative_to(base).parts
                if any(part in _transient for part in parts[1:-1]):
                    return False
                return parts[:3] != (".rebrew", "sync", "peers")

            _add_sources(sorted(p for p in rebrew_dir_root.rglob("*") if _is_corpus(p)))
        uploads = base / _UPLOADS_REL
        if _kept(uploads):
            _add_source(uploads)
        coverage_exports = base / COVERAGE_EXPORTS_REL
        if _kept(coverage_exports):
            _add_source(coverage_exports)
        for name in ("metadata-journal.toml", "metadata-replication.toml"):
            state = base / ".rebrew" / name
            if _kept(state):
                _add_source(state)
        for rel in (_VERIFY_CACHE_REL, _VERIFY_BASELINE_REL):
            candidate = base / rel
            if _kept(candidate):
                _add_source(candidate)
        targets_dir = base / _VERIFY_TARGETS_REL
        if targets_dir.is_dir():
            # One walk collects all four carried names (not four rglob passes);
            # bucket order matches the former per-pattern extends.
            carried: dict[str, list[Path]] = {
                "verify_cache.toml": [],
                "verify_baseline.toml": [],
                "verify_cache.json": [],
                "verify_baseline.toml.json": [],
            }
            for p in targets_dir.rglob("*"):
                bucket = carried.get(p.name)
                if bucket is not None and _kept(p):
                    bucket.append(p)
            # A carried verify cache's per-target JSON sidecar rides with it, as
            # the root one does below (losing it costs a re-parse, never a wrong
            # verdict). The baseline has no JSON writer, but restore clears its
            # sidecar too, so a stray one rides, else restore would silently drop
            # bytes a manual copy kept.
            for bucket in carried.values():
                _add_sources(sorted(bucket))
        for rel in (_EXTERN_NAMES_REL, _NAME_TO_VA_CACHE_REL, _INCLUDE_CLOSURES_REL):
            candidate = base / rel
            if _kept(candidate):
                _add_source(candidate)
        ghidra_state = base / _GHIDRA_SYNC_STATE_REL
        if _kept(ghidra_state):
            _add_source(ghidra_state)
        sync_dir = base / _SYNC_DIR_REL
        if sync_dir.is_dir():
            _add_sources(
                sorted(p for p in sync_dir.iterdir() if _suffix_folded(p, ".toml") and _kept(p))
            )
        pgsql_snapshots = base / _PGSQL_SNAPSHOT_DIR_REL
        if pgsql_snapshots.is_dir():
            # ``*.toml`` is the latest snapshot; ``*.toml.<n>`` are the copies a
            # later transfer rotated aside so they were not overwritten.
            _add_sources(
                sorted(p for p in pgsql_snapshots.rglob("*") if _kept(p) and ".toml" in p.suffixes)
            )
        prune_snapshots = base / _PRUNE_SNAPSHOT_DIR_REL
        if prune_snapshots.is_dir():
            # ``*.before-prune`` is the latest snapshot, ``*.before-prune.<n>``
            # rotated ones; ``_kept`` admits them as the only copy of deleted rows.
            _add_sources(
                sorted(
                    p
                    for p in prune_snapshots.rglob("*")
                    if p.is_file() and _kept(p) and _PRUNE_SNAPSHOT_SUFFIX in p.name
                )
            )
        rebrew_dir = base / ".rebrew"
        # Database snapshots live under ``.rebrew/`` beside their database
        # (transfer) and beside the database itself (prune/restore rotated
        # copies). Collect each base's copies, or the nested ones (only
        # copy of pruned or restore-displaced rows) are silently dropped.
        for snapshot_dir in (rebrew_dir, base):
            if snapshot_dir.is_dir():
                _add_sources(
                    sorted(
                        p
                        for pattern in (
                            _BEFORE_TRANSFER_GLOB,
                            _BEFORE_PRUNE_GLOB,
                            _BEFORE_RESTORE_GLOB,
                        )
                        for p in snapshot_dir.glob(pattern)
                        if p.is_file() and _kept(p)
                    )
                )
        if rebrew_dir.is_dir():
            # ``preserve_corrupt`` salvage of a metadata database itself
            # (``<db>.corrupt`` / ``<db>.<ns>.corrupt`` under ``.rebrew/``):
            # opaque bytes like the TOML-store salvage beside each store.
            _add_sources(
                sorted(
                    p
                    for pattern in (
                        DATABASE_FILENAME + ".corrupt",
                        DATABASE_FILENAME + ".*.corrupt",
                    )
                    for p in rebrew_dir.glob(pattern)
                    if p.is_file() and _kept(p)
                )
            )
        source_backups = base / _SOURCE_BACKUP_DIR_REL
        if source_backups.is_dir():
            # Kept pre-images of hand-edited sources a destructive command
            # rewrote or deleted (shared import, skeleton --force).  An
            # in-flight climb/qualifier copy is removed on a clean finish, so
            # what remains is the only copy of bytes the live tree no longer
            # holds.  ``*.before-restore`` is what the last restore displaced
            # and is not a second source of truth.
            _add_sources(
                sorted(
                    p
                    for p in source_backups.iterdir()
                    if p.is_file()
                    and _suffix_folded(p, ".orig")
                    and not fold_ident(p.name).endswith(".before-restore")
                )
            )
        verify_json = base / _VERIFY_JSON_REL
        if _kept(verify_json):
            _add_source(verify_json)
        # Root baseline sidecar: no current writer, but restore clears one beside
        # a restored baseline (below), so it rides the bundle to stay restorable.
        baseline_json = base / Path(str(_VERIFY_BASELINE_REL) + ".json")
        if _kept(baseline_json):
            _add_source(baseline_json)

    for _base in state_bases:
        _add_base_extras(_base)
    # Scan/document caches sit beside the stores (metadata_dir, possibly
    # nested); collect at root and every dir holding one. Walk-based, not
    # toml_store_trees, so SQLite bundles (no TOML trees) find the same dirs.
    for cache_dir in sorted(cache_dirs):
        cover = cache_dir / _NAME_COVER_REL
        if _kept(cover):
            _add_source(cover)
        # Parsed-document and role caches carry input fingerprints; a
        # stale copy degrades to a re-parse, never a wrong verdict.
        for cache_subdir in (
            cache_dir / _DATA_SCAN_ROLES_REL,
            cache_dir / ".rebrew" / "metadata-doc",
        ):
            if cache_subdir.is_dir():
                _add_sources(sorted(p for p in cache_subdir.iterdir() if _kept(p)))

    def _add_coverage_tomls(directory: Path) -> None:
        for p in sorted(directory.iterdir(), key=os.fspath):
            if (
                p.is_file()
                and fold_ident(p.name).startswith("coverage-")
                and _suffix_folded(p, ".toml")
                and _kept(p)
            ):
                _add_source(p)

    if snapshots.is_dir():
        _add_coverage_tomls(snapshots)
    # Coverage exports land in any `--output` dir the operator chose; the
    # documented default is snapshots/ (above) and the legacy db/ dir still
    # holds the only copy of history import-history has not yet imported.
    # Collected during the single walk above (skipping nested projects, hidden
    # dirs and backup bundles).
    _add_sources(walk_coverage_tomls)
    # The walk skips hidden `.rebrew/`, yet it is a valid `--output`
    # (`coverage export --output .rebrew`) whose exports may hold status
    # history import-history has not merged. Sweep only its top level, not
    # the run-state tree (compile cache included). The `.toml` suffix test
    # excludes `coverage-<target>.toml.lock` flock sidecars, as `_kept` does
    # for other sidecars.
    rebrew_dir = root / ".rebrew"
    if rebrew_dir.is_dir():
        _add_coverage_tomls(rebrew_dir)
    # TOML-backend transfer snapshots sit beside each store
    # (`<store>.toml.before-transfer` plus rotated `.1`, `.2`, from
    # metadata_transfer._snapshot_destination): the only copy of what a
    # backend migrate replaced. The SQLite copy under .rebrew/ is carried above.
    for _directory, tree in store_trees:
        for store_file in tree:
            for sibling in sorted(
                store_file.parent.glob(store_file.name + ".before-transfer*"), key=os.fspath
            ):
                if sibling.is_file() and _kept(sibling):
                    _add_source(sibling)
            # ``preserve_corrupt`` salvage: ``<store>.corrupt`` plus
            # timestamped ``<store>.<ns>.corrupt`` from repeat corruption. The
            # store-name glob excludes unrelated ``<other>.corrupt``.
            for sibling in sorted(store_file.parent.glob(store_file.name + ".*.corrupt")):
                if sibling.is_file() and _kept(sibling):
                    _add_source(sibling)
            corrupt = store_file.parent / (store_file.name + ".corrupt")
            if _kept(corrupt):
                _add_source(corrupt)
    flirt_ledger = root / _FLIRT_LEDGER_REL
    if _kept(flirt_ledger):
        _add_source(flirt_ledger)
    flirt_dir = root / _FLIRT_DIR_REL
    if flirt_dir.is_dir():
        _add_sources(
            sorted(
                p
                for p in flirt_dir.rglob("*")
                if p.is_file() and _suffix_folded(p, ".sig", ".pat") and _kept(p)
            )
        )
    for rel in _ga_output_dirs(root):
        ga_root = root / rel
        _add_sources(
            sorted(
                p
                for p in ga_root.rglob("*")
                if _kept(p)
                and (
                    (fold_ident(p.name) == "best.c" or fold_ident(p.name).endswith(".best.c"))
                    or (fold_ident(p.parent.name) == "checkpoints" and _suffix_folded(p, ".json"))
                )
            )
        )
    return sources


def _prune_walk_dirs(folders: list[str], *, skip_store_dropins: bool = False) -> None:
    """Prune hidden, cache, and backup directories from an ``os.walk`` folder list in place."""
    folders[:] = [
        folder
        for folder in folders
        if not folder.startswith(".")
        and folder not in {"node_modules", "__pycache__", TOML_BACKUP_DIRNAME}
        and not folder.startswith(TOML_BACKUP_DIRNAME + "-")
        and (
            not skip_store_dropins
            or Path(folder).with_suffix(".toml").name not in _TOML_STORE_NAMES
        )
    ]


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
        _prune_walk_dirs(folders, skip_store_dropins=True)
    return sorted(found.items())


def metadata_paths(path: Path) -> tuple[Path, ...]:
    """Main TOML plus its ``.d/*.toml`` drop-ins, when present.

    Uses the same collection membership as ``rebrew.metadata.files.metadata_paths``.
    Kept local: ``sqlite`` is a storage backend and must not import the TOML
    file backend (``test_domain_consumers_do_not_import_the_file_backend``).
    """
    try:
        path.stat()
    except FileNotFoundError:
        paths: list[Path] = []
    else:
        paths = [path]
    # ``scandir`` entries answer ``is_file`` from the directory record on
    # most filesystems: no per-member stat, mirroring the TOML backend.
    try:
        with os.scandir(path.with_suffix(".d")) as entries:
            members = sorted(
                (
                    Path(entry.path)
                    for entry in entries
                    if entry.name.casefold().endswith(".toml")
                    and len(entry.name) > len(".toml")
                    and entry.is_file()
                ),
                key=lambda member: member.name,
            )
    except FileNotFoundError, NotADirectoryError:
        members = []
    paths.extend(members)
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

    return load_tomllib(config)


def _config_relpaths(
    root: Path, key: str, *, want_dir: bool | None, required: bool = False
) -> list[Path]:
    """Project-relative paths named by *key* under ``[targets.*]`` at *root*.

    When *want_dir* is ``True``/``False``, only relative in-tree entries that
    exist as a directory/file are returned; ``None`` keeps all relative
    ``..``-free entries whether present on disk or not.  A missing config
    yields no paths. An unparseable config yields no paths only for probe
    callers (doctor listing); a *required* caller (backup, restore) raises.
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
    rels: set[Path] = set()
    for table in targets.values():
        if not isinstance(table, dict):
            continue
        entry = table.get(key)
        if not isinstance(entry, str) or not entry.strip():
            continue
        rel = Path(entry.strip())
        if rel.is_absolute() or ".." in rel.parts:
            continue
        if want_dir is True and not (root / rel).is_dir():
            continue
        if want_dir is False and not (root / rel).is_file():
            continue
        rels.add(rel)
    return sorted(rels)


def binsync_state_relpaths(root: Path, *, required: bool = False) -> list[Path]:
    """Project-relative BinSync state-dir paths named by the project config."""
    return _config_relpaths(root, "binsync_state_dir", want_dir=True, required=required)


def _configured_binary_relpaths(root: Path) -> list[Path]:
    """Project-relative target binaries the config names, present or not."""
    try:
        return _config_relpaths(root, "binary", want_dir=None, required=True)
    except MetadataStorageError as exc:
        config = root / _PROJECT_CONFIG_NAME
        logger.warning(
            "%s: cannot read configured target binaries (completeness unknown): %s",
            config,
            exc,
        )
        raise MetadataStorageError(f"{config}: cannot read configured binaries: {exc}") from exc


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
            # Unreadable config: GA dirs are unknown, not absent; ``()`` would
            # silently drop checkpoints. Log and raise so the backup walk
            # fails instead of publishing without GA runs; doctor reports WARN.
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


def _configured_source_relpaths(root: Path) -> list[Path]:
    """Configured source-tree paths: ``reversed_dir`` per target, ``shared_dir``.

    Defaults mirror config resolution (``src/<target>``, ``src/shared``); an
    explicit empty ``shared_dir`` disables it. Absolute or ``..``-carrying
    entries are kept as configured so callers can name them uncarried.
    """
    config = root / _PROJECT_CONFIG_NAME
    raw: Any = {}
    if config.is_file():
        raw = _read_project_config(config)
    project = raw.get("project") if isinstance(raw, dict) else None
    shared = project.get("shared_dir", "src/shared") if isinstance(project, dict) else "src/shared"
    targets = raw.get("targets") if isinstance(raw, dict) else None
    rels: list[Path] = []
    if isinstance(targets, dict):
        for name, table in targets.items():
            entry = table.get("reversed_dir") if isinstance(table, dict) else None
            text = entry.strip() if isinstance(entry, str) and entry.strip() else f"src/{name}"
            rel = Path(text)
            if rel not in rels:
                rels.append(rel)
    if isinstance(shared, str) and shared.strip():
        rel = Path(shared.strip())
        if rel not in rels:
            rels.append(rel)
    return rels


def uncarried_backup_references(
    root: Path,
) -> tuple[tuple[Path, ...], tuple[Path, ...], tuple[Path, ...], tuple[Path, ...]]:
    """Configured reference paths a metadata backup bundle does not carry.

    Only project-relative, ``..``-free paths that exist are carried
    (:func:`_config_relpaths`); an absolute or parent-relative target
    binary or BinSync state dir is skipped silently. ``rebrew doctor``
    names those here so the gap is visible before the tree is lost.
    Returns ``(binaries, binsync_dirs, ga_output_dirs, source_dirs)`` as
    configured; an uncarried ``[project].output_dir`` (GA checkpoints
    under it) is the third tuple, kept distinct from BinSync dirs so
    doctor can label each gap accurately. Source trees
    (``reversed_dir``/``shared_dir``) never ride a bundle; those that
    exist are the fourth tuple — the canonical C sources a restore
    cannot regenerate.
    """
    config = root / _PROJECT_CONFIG_NAME
    if not config.is_file():
        return (), (), (), ()
    try:
        raw = _read_project_config(config)
    except (ValueError, OSError) as exc:
        # An unreadable config cannot prove nothing is uncarried; "none"
        # would call the bundle complete when binaries may be outside it.
        # Log and raise; ``_warn_uncarried_backup_references`` catches it
        # to keep its never-fail contract.
        logger.warning(
            "%s: cannot read backup references (uncarried paths unknown): %s", config, exc
        )
        raise MetadataStorageError(f"{config}: cannot read backup references: {exc}") from exc
    # An absolute/parent-relative [project].output_dir puts GA checkpoints
    # outside the bundle; name it (third tuple) only when a ga_runs tree
    # exists there (relative to *root*, as GA writes, not the CWD). Default
    # ``output`` is carried.
    ga_skipped: list[Path] = []
    project_table = raw.get("project")
    output_entry = project_table.get("output_dir") if isinstance(project_table, dict) else None
    if isinstance(output_entry, str) and output_entry.strip():
        base = Path(output_entry.strip())
        if (base.is_absolute() or ".." in base.parts) and (root / base / _GA_RUNS_DIR_REL).is_dir():
            ga_skipped.append(Path(output_entry.strip()))
    targets = raw.get("targets")
    if not isinstance(targets, dict):
        return (), (), tuple(ga_skipped), ()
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
    # Source trees never ride a bundle, in-tree or not. Name the ones that
    # exist (``root / rel``), so doctor can say the bundle alone is not a
    # recovery set; a missing tree has nothing to lose.
    source_skipped = tuple(
        rel for rel in _configured_source_relpaths(root) if (root / rel).exists()
    )
    return tuple(binaries), tuple(sync_dirs), tuple(ga_skipped), source_skipped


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
        binaries, sync_dirs, ga_dirs, source_dirs = uncarried_backup_references(root)
    except MetadataStorageError as exc:
        # Never fail (see docstring): the unreadable config is logged above
        # and backup's required paths raise before publishing.
        logger.warning("%s: uncarried backup references unknown", exc)
        return
    for path in binaries:
        logger.warning(
            "%s: the target binary is outside the project and not in this backup. "
            "Copy it separately",
            path,
        )
    for path in sync_dirs:
        logger.warning(
            "%s: the BinSync state is outside the project and not in this backup. "
            "Copy it separately",
            path,
        )
    for path in ga_dirs:
        logger.warning(
            "%s: the GA output is outside the project and not in this backup. Copy it separately",
            path,
        )
    for path in source_dirs:
        logger.warning(
            "%s: source trees are not in this backup. Copy them separately: "
            "the backup alone does not recover the project",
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
            "choose a --dir outside it"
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
        staged_files, staged_entries = _verify_backup_manifest(staged)
        existing_files, existing_entries = _verify_backup_manifest(existing)
    except (MetadataStorageError, OSError) as exc:
        logger.debug("backup bundle match check failed for %s vs %s: %s", staged, existing, exc)
        return False
    if set(staged_files) != set(existing_files):
        return False
    if staged_entries != existing_entries:
        return False
    # Manifests list payloads; extra files must not differ either (a lock or
    # stray file would let "reuse" bless a tree no fresh backup publishes).
    # For the nested (SQLite) destination the existing generation is the
    # destination directory, which also holds prior ``.rebrew-backup-*``
    # generations; prune those from the existing side or reruns never match.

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
        # type() rejects bool: isinstance(True, int) would treat JSON true as
        # size 1 and reuse a corrupt generation as matching.
        if not isinstance(rel, str) or type(size) is not int or not isinstance(digest, str):
            return None
        rows.append((rel, size, digest))
    return tuple(sorted(rows))


def _file_digests(bundle: Path) -> tuple[tuple[str, int, str], ...] | None:
    """Sorted digests of every file under *bundle*, or None if unreadable.

    Used for nested generations, which hold no manifest of their own
    (the manifest lives at the destination root): their identity is the
    exact set of files they contain.
    """

    rows: list[tuple[str, int, str]] = []
    try:
        paths = sorted(
            p for p in bundle.rglob("*") if p.is_file() and p.name != BACKUP_MANIFEST_FILENAME
        )
        for path in paths:
            # Streamed digest (``file_digest``, as ``_verify_backup_manifest``
            # does per entry): ``read_bytes()`` pinned each bundle file whole
            # only to hash it, and a SQLite backup document is the large case.
            with path.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            rows.append((str(path.relative_to(bundle)), path.stat().st_size, digest))
    except OSError as exc:
        logger.warning("backup bundle at %s unreadable, refusing reuse: %s", bundle, exc)
        return None
    return tuple(sorted(rows))


def _nested_bundle_matches(existing: Path, staged: Path) -> bool:
    """Whether a manifest-less nested generation holds the staged bytes."""
    staged_rows = _manifest_digests(staged)
    if staged_rows is None:
        return False
    # Size pre-check: a generation differing in path set or any file size
    # differs without hashing every byte of both bundles (stat-only walk);
    # only a size-identical tree pays the digest pass in ``_file_digests``.
    try:
        existing_sizes = sorted(
            (str(p.relative_to(existing)), p.stat().st_size)
            for p in existing.rglob("*")
            if p.is_file() and p.name != BACKUP_MANIFEST_FILENAME
        )
    except OSError as exc:
        logger.warning("backup bundle at %s unreadable, refusing reuse: %s", existing, exc)
        return False
    if existing_sizes != [(rel, size) for rel, size, _digest in staged_rows]:
        return False
    return _file_digests(existing) == staged_rows


def _existing_matches(destination: Path, staged: Path, *, nested: bool) -> Path | None:
    """First already-published generation byte-identical to *staged*, or None.

    Scans the canonical bundle first, then uuid siblings (nested
    generations inside a ``nested`` destination), reusing the first
    verified match; the staged copy is discarded by the caller.
    """
    candidates = [destination]
    try:
        if nested:
            candidates.extend(sorted(destination.iterdir()))
        else:
            candidates.extend(sorted(destination.parent.glob(f"{destination.name}-*")))
    except OSError as exc:
        # A failed sibling scan reads as "no identical generation exists"
        # and publishes a duplicate; warn so the extra generation is
        # explained instead of looking like changed sources.
        logger.warning(
            "could not scan existing backup generations beside %s (%s); "
            "publishing a new generation",
            destination,
            exc,
        )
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
                assert stage is not None
                assert published is not None
                verify_backup_manifest(stage)

                # Fsync bundle directories before publishing, else a crash
                # after the rename can expose an empty/manifest-lacking
                # generation at *published*; the parent fsync below makes
                # only the rename durable. Deepest first: a subdirectory
                # entry is durable only once its parent is fsynced, so the
                # root alone would lose nested names (``.rebrew/…``).
                # ``fsync_path`` warns on failure (never suppress): a
                # silently skipped directory sync reads as a durable
                # backup when the bundle names may not survive a crash.
                _dirs = [stage, *(p for p in stage.rglob("*") if p.is_dir())]
                for _dir in sorted(_dirs, key=lambda p: len(p.parts), reverse=True):
                    fsync_path(_dir)
                # Identical rerun: converge on the published generation
                # (canonical bundle or earlier uuid sibling); the staged
                # duplicate dies with the staging tree.
                reused = (
                    _existing_matches(self._destination, stage, nested=self._nested)
                    if published != self._destination
                    else None
                )
                if reused is not None:
                    self.published = reused
                else:
                    stage.rename(published)
                    fsync_path(published.parent)
        finally:
            self._cleanup(suppress_error=exc_type is not None)

    def _cleanup(self, *, suppress_error: bool = False) -> None:
        # A failed temp-tree removal (busy mount, read-only file) must not
        # strand the file-transaction guard, or every later backup/restore
        # waits on it. Record the failure, always exit the guard, then raise
        # it; if another exception propagates (*suppress_error*), log it
        # instead of masking that error.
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
        _warn_missing_backup_binaries(root)
        sources.extend(root / rel for rel in target_binary_relpaths(root, required=True))
        for rel in binsync_state_relpaths(root, required=True):
            sources.extend(sorted(p for p in (root / rel).rglob("*") if p.is_file()))
        sources.extend(extras)
        with _StagedBackup(backup_dir / TOML_BACKUP_DIRNAME) as (bundle, staged):
            written: list[tuple[str, int, str]] = []
            for source in sources:
                mode = _BINSYNC_MODE if _is_in_binsync_state(root, source) else _extra_mode(source)
                _stage_backup_file(root, bundle, source, mode, written)
            _write_backup_manifest(bundle, written)
    published = staged.published
    assert published is not None
    _record_backup_receipt(root, backend="toml", files=len(written), bundle=published)
    return published


_BACKUP_STREAM_THRESHOLD = 1 << 20


def _stage_backup_file(
    root: Path, bundle: Path, source: Path, mode: int, written: list[tuple[str, int, str]]
) -> None:
    rel = source.relative_to(root)
    dest = bundle / rel
    if source.stat().st_size <= _BACKUP_STREAM_THRESHOLD:
        from rebrew.utils import atomic_write_bytes

        payload = source.read_bytes()
        atomic_write_bytes(dest, payload, mode=mode)
        if not file_bytes_equal(dest, payload):
            raise MetadataStorageError(f"{dest}: backup verification failed")
        written.append((str(rel), len(payload), hashlib.sha256(payload).hexdigest()))
        return

    import tempfile

    dest.parent.mkdir(parents=True, exist_ok=True)
    src_hash = hashlib.sha256()
    src_size = 0
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", dir=dest.parent)
    tmp_path = Path(tmp_name)
    try:
        with source.open("rb") as src, os.fdopen(fd, "wb") as dst:
            fd = -1
            while chunk := src.read(_BACKUP_STREAM_THRESHOLD):
                src_size += len(chunk)
                src_hash.update(chunk)
                dst.write(chunk)
            dst.flush()
            os.fsync(dst.fileno())
        tmp_path.chmod(mode)
        tmp_path.replace(dest)
    except BaseException:
        if fd >= 0:
            os.close(fd)
        tmp_path.unlink(missing_ok=True)
        raise
    src_digest = src_hash.hexdigest()
    dst_size, dst_digest = _hash_file_stream(dest)
    if dst_size != src_size or dst_digest != src_digest:
        raise MetadataStorageError(f"{dest}: backup verification failed")
    written.append((str(rel), src_size, src_digest))


def restore_metadata_toml(bundle: Path, root: Path) -> tuple[Path, ...]:
    """Restore a verified TOML metadata bundle to *root* and return installed paths.

    Validate the manifest and the planned TOML inputs before installation.
    Install the project config first when present so nested ``metadata_dir``
    paths still resolve. Preserve bytes displaced or removed by the restore
    as ``<file>.before-restore``.
    """
    from rebrew.utils import atomic_write_bytes

    if not bundle.is_dir():
        raise FileNotFoundError(f"no metadata backup bundle at {bundle}")
    verified = {Path(name) for name in verify_backup_manifest(bundle)}
    planned: list[Path] = []
    # Companion set for ``rel not in planned``: extras and BinSync trees can
    # add hundreds of paths, and each probe used to scan the growing list.
    planned_set: set[Path] = set()
    collections: set[Path] = set()

    def _plan(rel: Path) -> None:
        if rel not in planned_set:
            planned_set.add(rel)
            planned.append(rel)

    config = bundle / _PROJECT_CONFIG_NAME
    has_config = Path(_PROJECT_CONFIG_NAME) in verified
    trees = toml_store_trees(bundle)
    if has_config:
        try:
            load_tomllib(config)
        except (ValueError, OSError) as exc:
            raise MetadataStorageError(f"{config}: corrupt backup: {exc}") from exc
        _plan(config.relative_to(bundle))
    for directory, tree in trees:
        for source in tree:
            relative = source.relative_to(bundle)
            if relative not in verified:
                continue
            try:
                load_tomllib(source)
            except (ValueError, OSError) as exc:
                raise MetadataStorageError(f"{source}: corrupt backup: {exc}") from exc
            _plan(relative)
            collections.add(
                relative if source.parent == directory else relative.parent.with_suffix(".toml")
            )
    if has_config:
        _warn_missing_restored_binaries(bundle, verified)
    for rel in target_binary_relpaths(bundle, required=True) if has_config else ():
        if rel in verified:
            _plan(rel)
    for rel in binsync_state_relpaths(bundle, required=True) if has_config else ():
        for entry in sorted(verified):
            if entry.is_relative_to(rel):
                _plan(entry)
    extras = extra_durable_sources(bundle)
    for source in extras:
        rel = source.relative_to(bundle)
        if rel in verified and rel not in planned_set:
            _validate_extra(source)
            _plan(rel)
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
            # Restore every changed member even if one restore fails; chain
            # restore failures so none masks the original error.
            _raise_rollback(original_error, _rollback_files(changed, before))
            raise
        _drop_stale_sidecars(installed)
        _invalidate_backup_receipt(root)
        return tuple(installed)


def _warn_missing_backup_binaries(root: Path) -> None:
    """Log missing configured target binaries and uncarried backup references."""
    for rel in _configured_binary_relpaths(root):
        if not (root / rel).is_file():
            # Publish anyway (the stores still need backing up), but not
            # silently complete: the drill (verify_backup_bundle) refuses
            # this bundle until the binary is backed up separately.
            logger.warning(
                "%s: configured target binary missing; backup bundle will not carry it; "
                "back it up separately and restore it alongside this bundle",
                root / rel,
            )
    _warn_uncarried_backup_references(root)


def _warn_missing_restored_binaries(bundle: Path, verified: set[Path]) -> None:
    """Warn on configured target binaries absent from a restored backup bundle."""
    for rel in _missing_configured_binaries(bundle, verified):
        logger.warning(
            "%s: configured target binary not in backup bundle; "
            "restore it separately or the tree cannot verify",
            bundle / rel,
        )


def _rollback_files(
    paths: list[Path], before: dict[Path, tuple[bytes, int] | None]
) -> list[BaseException]:
    """Restore *paths* in reverse order from *before*, collecting any rollback errors."""
    from rebrew.utils import atomic_write_bytes

    errors: list[BaseException] = []
    for dest in reversed(paths):
        original = before[dest]
        try:
            if original is None:
                # unlink_readonly: a dest installed sealed 0444 (restore
                # installs extra files at their recorded mode) refuses
                # Windows DeleteFile until the write bit clears.
                unlink_readonly(dest, missing_ok=True)
            else:
                atomic_write_bytes(dest, original[0], mode=original[1])
        except BaseException as exc:
            errors.append(exc)
    return errors


def _raise_rollback(original_error: BaseException, restore_errors: list[BaseException]) -> None:
    """Raise a BaseExceptionGroup when rollback itself fails; otherwise let caller re-raise."""
    if restore_errors:
        raise BaseExceptionGroup(
            "metadata restore failed during rollback", [original_error, *restore_errors]
        ) from original_error


def _drop_stale_sidecars(installed: list[Path]) -> None:
    """Drop stale JSON parse-cache sidecars beside restored TOML caches not carried by the bundle."""
    installed_set = set(installed)
    for path in installed:
        # `with_suffix` on `verify_baseline.toml` yields `verify_baseline.json`, not
        # the carried `verify_baseline.toml.json`: clear both spellings.
        sidecars = (
            (path.with_suffix(".json"), Path(str(path) + ".json"))
            if path.name == "verify_baseline.toml"
            else (path.with_suffix(".json"),)
        )
        for sidecar in sidecars:
            if sidecar not in installed_set:
                try:
                    sidecar.unlink(missing_ok=True)
                except OSError as exc:
                    if sidecar.exists():
                        logger.warning(
                            "stale parse-cache sidecar %s not removed after restore (%s); "
                            "it may serve pre-restore rows",
                            sidecar,
                            exc,
                        )


def snapshot_metadata_database(root: Path, dest: Path) -> Path:
    """Create and verify a closed, single-file SQLite backup at *dest*."""

    from rebrew.metadata.locking import file_transaction

    location = root / DATABASE_FILENAME
    if not location.is_file():
        raise FileNotFoundError(f"no metadata database at {location}")
    if dest.resolve() == location.resolve():
        raise ValueError("database snapshot must not replace its source")
    dest.parent.mkdir(parents=True, exist_ok=True)
    # A previous backup sealed this destination 0444 (below); the backup API
    # writes its target, so relax the mode first or a rerun fails with
    # "attempt to write a readonly database" (resealed 0444 after
    # verification). A failed chmod must fail here: the backup API's later
    # error would name the database, not the permission.
    if dest.exists():
        try:
            dest.chmod(0o644)
        except OSError as exc:
            raise MetadataStorageError(
                f"{dest}: cannot make the previous backup writable for replacement: {exc}"
            ) from exc
    with file_transaction(location.parent, location.name):
        db_source = sqlite3.connect(_sqlite_ro_uri(location), uri=True, timeout=30)
        try:
            apply_connection_pragmas(db_source)
            with contextlib.closing(sqlite3.connect(dest, timeout=30)) as target:
                apply_connection_pragmas(target)
                db_source.backup(target)
        finally:
            db_source.close()
    # fsync the closed copy before verifying: callers publish it as durable
    # state (backup bundles, transfer snapshots, ops captures), and a
    # non-durable snapshot loses its generation on power loss.
    fd = os.open(dest, os.O_RDWR)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    # A new *dest* also needs its directory entry fsynced, or power loss
    # drops the file. Best effort, as in _StagedBackup: mounts refusing
    # directory fsync must not fail a verified snapshot.
    with contextlib.suppress(OSError):
        dir_fd = os.open(dest.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    Path(dest).chmod(0o444)
    check = sqlite3.connect(_sqlite_ro_uri(dest), uri=True, timeout=30)
    try:
        apply_connection_pragmas(check)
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
        src = sqlite3.connect(_sqlite_ro_uri(location), uri=True, timeout=30)
        try:
            apply_connection_pragmas(src)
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
            sqlite3.connect(_sqlite_ro_uri(database), uri=True, timeout=30)
        ) as connection:
            connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, database.stat().st_size)
            apply_connection_pragmas(connection)
            _check_isolated_schema(connection, database)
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
    except (sqlite3.Error, ValueError, ParseError) as exc:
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


def _stray_toml_stores(root: Path) -> list[Path]:
    """On-disk managed TOML stores a SQLite project does not read through them.

    A hand-written or pre-migration ``rebrew-libraries.toml`` (and its
    ``.d`` drop-ins) beside a SQLite database is ignored while the routed
    store reads the database row, but it is the bytes a later backend
    switch to TOML would read — and the only copy of a hand edit the
    database never absorbed. Carry it beside the database so a restore
    reinstates it instead of silently discarding it; TOML/PGSQL bundles
    already carry these files as their stores.
    """
    seen: set[Path] = set()
    stores: list[Path] = []
    for _directory, tree in toml_store_trees(root):
        for source in tree:
            if source not in seen:
                seen.add(source)
                stores.append(source)
    return stores


def backup_metadata_database(root: Path, backup_dir: Path) -> Path:
    """Copy the SQLite database, project config and durable project files to *backup_dir*.

    Raise ``ValueError`` when *backup_dir* is inside *root*: an in-tree
    bundle shares the tree's failure domain.  Internal snapshot callers
    staging inside the tree use :func:`snapshot_metadata_database`.
    """
    _refuse_pgsql_config(root)
    backup_dir = _require_off_tree(root, backup_dir)
    with _StagedBackup(backup_dir, nested=True) as (bundle, staged):
        dest = snapshot_metadata_database(root, bundle / METADATA_BACKUP_FILENAME)
        db_size, db_digest = _hash_file_stream(dest)
        written: list[tuple[str, int, str]] = [(METADATA_BACKUP_FILENAME, db_size, db_digest)]
        _warn_missing_backup_binaries(root)
        for rel in target_binary_relpaths(root, required=True):
            _stage_backup_file(root, bundle, root / rel, 0o444, written)
        config = _project_config(root)
        extras = ([config] if config is not None else []) + extra_durable_sources(root)
        # As in the TOML backup: refuse to publish a bundle whose durable
        # extras no longer parse; restore would reject them later.
        for extra in extras:
            if extra != config:
                _validate_extra(extra)
        for extra in extras:
            mode = extra.stat().st_mode & 0o777 if extra == config else _extra_mode(extra)
            _stage_backup_file(root, bundle, extra, mode, written)
        written_paths: set[Path] = {root / rel for rel, _size, _digest in written}
        for stray in _stray_toml_stores(root):
            if stray in written_paths:
                continue
            _validate_extra(stray)
            _stage_backup_file(root, bundle, stray, _extra_mode(stray), written)
            written_paths.add(stray)
        for rel in binsync_state_relpaths(root, required=True):
            for source in sorted(p for p in (root / rel).rglob("*") if p.is_file()):
                _stage_backup_file(root, bundle, source, _BINSYNC_MODE, written)
        _write_backup_manifest(bundle, written)
    published = staged.published
    assert published is not None
    _record_backup_receipt(root, backend="sqlite", files=len(written), bundle=published)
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
    Kept generations are verified against their manifest before
    anything is deleted: with ``--keep 1`` the survivor is the only
    fallback if the newest bundle proves corrupt, so a survivor that
    fails ``verify_backup_bundle`` is named in a warning and the next
    verifiable generation below it is retained instead — pruning must
    never delete the last good restore point to keep a corrupt one.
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
    except OSError as exc:
        # Pruning is housekeeping after a successful backup, so it must not
        # fail the backup — but an unreadable destination must not read as
        # "nothing to prune": generations accumulate unseen and the disk
        # fills until the next backup fails.
        logger.warning("could not list backup generations in %s: %s", dest_dir, exc)
        return []
    # Resolve each kept candidate once: the exclusion test and the
    # protected-set test below both compared resolved spellings, paying a
    # filesystem walk per generation per test.

    def _resolved(child: Path) -> Path:
        try:
            return child.resolve()
        except OSError:
            return child

    candidates = [
        child
        for child in children
        if child.name.startswith(prefix) and child.is_dir() and not child.is_symlink()
    ]
    resolved_by_child = {child: _resolved(child) for child in candidates}
    generations: list[Path] = [child for child in candidates if exclude != resolved_by_child[child]]

    def newest_first(path: Path) -> tuple[int, str]:
        try:
            mtime = path.stat().st_mtime_ns
        except OSError:
            mtime = 0
        return (mtime, path.name)

    generations.sort(key=newest_first, reverse=True)
    # Verify the kept fallback generations before deleting anything:
    # ``--keep 1`` keeps exactly one, and pruning first and verifying
    # after would delete the last good restore point to retain a corrupt
    # one, leaving no usable generation at all. Each unverifiable kept
    # generation is named, then the retention target widens to the
    # nearest verifiable fallback below it (still bounded by the live
    # generations present). Verification never fails the prune itself.
    # The check is the manifest/integrity drill (``_verify_backup_manifest``
    # plus the restore-time staged-store parse), not the full bundle
    # drill: a generation backed up while its target binary was absent
    # is still a usable fallback for the metadata it carries, and
    # treating it as corrupt would prune every good generation.

    def _generation_usable(path: Path) -> bool:
        try:
            _verify_backup_manifest(path)
        except Exception as exc:
            logger.warning("backup generation %s failed restore verification: %s", path, exc)
            return False
        return True

    keep_verified: list[Path] = []
    for kept_gen in generations[:keep]:
        if _generation_usable(kept_gen):
            keep_verified.append(kept_gen)
    if len(keep_verified) < keep:
        for candidate in generations[keep:]:
            if len(keep_verified) >= keep:
                break
            if _generation_usable(candidate):
                keep_verified.append(candidate)
    protected = {resolved_by_child[path] for path in keep_verified}
    removable = [gen for gen in generations if resolved_by_child[gen] not in protected]
    removed: list[Path] = []
    for stale in reversed(removable):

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
    check = sqlite3.connect(_sqlite_ro_uri(backup), uri=True, timeout=30)
    try:
        apply_connection_pragmas(check)
        _check_isolated_schema(check, backup)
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
    # Restore exactly what the backup carries: extra_durable_sources walks
    # the backup root like a live project, returning the GA log, upload
    # ledger, journal, replication sidecar, verify cache/baseline (root and
    # per-target), Ghidra sync state and BinSync baselines. A hand-rolled
    # list once drifted and silently dropped the verify cache and Ghidra
    # state on SQLite restore.
    config = _backup_root / _PROJECT_CONFIG_NAME if Path(_PROJECT_CONFIG_NAME) in verified else None
    if config is not None:
        # Validate the bundle config first (as TOML restore and the drill
        # do): corruption fails as ``corrupt backup``, not missing-binary.
        _validate_extra(config)
        _warn_missing_restored_binaries(_backup_root, verified)
    extras = ([config] if config is not None else []) + extra_durable_sources(_backup_root)
    for _src in extras:
        if _src.relative_to(_backup_root) not in verified:
            continue
        # _validate_extra dispatches on suffix: GA log as JSONL,
        # uploads ledger / Ghidra JSON as JSON objects, rest as TOML.
        _validate_extra(_src)
        _siblings.append((_src, root / _src.relative_to(_backup_root)))
    # Stray on-disk TOML stores carried by the bundle (see
    # ``_stray_toml_stores``): ``extra_durable_sources`` does not walk them,
    # so plan them here or a restore would silently leave them behind.
    seen_siblings: set[tuple[Path, Path]] = set(_siblings)
    for stray in _stray_toml_stores(_backup_root):
        rel = stray.relative_to(_backup_root)
        if rel not in verified:
            continue
        pair = (stray, root / rel)
        if pair not in seen_siblings:
            _validate_extra(stray)
            _siblings.append(pair)
            seen_siblings.add(pair)
    for rel in target_binary_relpaths(_backup_root, required=True) if config is not None else ():
        pair = (_backup_root / rel, root / rel)
        if rel in verified and pair not in seen_siblings:
            _siblings.append(pair)
            seen_siblings.add(pair)
    if config is not None:
        sorted_verified = sorted(verified)
        for rel in binsync_state_relpaths(_backup_root, required=True):
            for entry in sorted_verified:
                pair = (_backup_root / entry, root / entry)
                if entry.is_relative_to(rel) and pair not in seen_siblings:
                    _siblings.append(pair)
                    seen_siblings.add(pair)
    location = root / DATABASE_FILENAME
    location.parent.mkdir(parents=True, exist_ok=True)
    with (
        file_transaction(root, _PROJECT_CONFIG_NAME),
        file_transaction(location.parent, location.name),
    ):
        if location.is_file():
            preserved = location.with_name(location.name + ".before-restore")

            # A rerun must not overwrite the preserved copy (the only copy of
            # what the first restore displaced) with already-restored bytes.
            # Compare logical snapshots so a rerun leaves the sidecar alone
            # even if the physical file was rewritten.
            def _snapshot(
                db: Path, connection: sqlite3.Connection
            ) -> tuple[tuple[str, str], ...] | None:
                # Compare ``(path, content_sha256)`` tuples, keeping a stored
                # 64-hex digest only when it equals the hash of ``content``
                # (as ``_read_named_digests`` does): a hand-paired decoy digest
                # would otherwise make a tampered live row snapshot-equal to
                # the backup and skip preserving it before restore.  Restore
                # is a rare operator action, so reading ``content`` here costs
                # correctness nothing else pays.  Legacy schemas without the
                # column fall back to hashing ``content`` directly.
                try:
                    try:
                        rows = connection.execute(
                            "SELECT path, content_sha256 FROM metadata_documents ORDER BY path"
                        ).fetchall()
                    except sqlite3.OperationalError:
                        return tuple(
                            (
                                str(path),
                                hashlib.sha256(str(content).encode("utf-8")).hexdigest(),
                            )
                            for path, content in connection.execute(
                                "SELECT path, content FROM metadata_documents ORDER BY path"
                            )
                        )
                    result: list[tuple[str, str]] = []
                    # Every row is verified against its content (see above);
                    # ``stored`` keeps the placed digest for the compare.
                    stored: list[tuple[str, str]] = []
                    for path, sha in rows:
                        path_str = str(path)
                        stored.append((path_str, str(sha) if _is_stored_sha256(sha) else ""))
                    paths = [path_str for path_str, _sha in stored]
                    by_path: dict[str, object] = {}
                    for start in range(0, len(paths), 900):
                        chunk = paths[start : start + 900]
                        placeholders = ",".join("?" for _ in chunk)
                        by_path.update(
                            {
                                str(p): c
                                for p, c in connection.execute(
                                    "SELECT path, content FROM metadata_documents "  # ruff: ignore[suspicious-sql-string-construction] -- static SQL, no user input
                                    f"WHERE path IN ({placeholders})",
                                    chunk,
                                )
                            }
                        )
                    for path_str, sha in stored:
                        content = by_path.get(path_str, "")
                        computed = hashlib.sha256(str(content).encode("utf-8")).hexdigest()
                        result.append((path_str, sha if sha == computed else computed))
                    return tuple(result)
                except sqlite3.Error as exc:
                    logger.warning("cannot snapshot metadata database %s for restore: %s", db, exc)
                    return None

            def _snapshot_file(db: Path) -> tuple[tuple[str, str], ...] | None:
                try:
                    conn = sqlite3.connect(_sqlite_ro_uri(db), uri=True, timeout=30)
                    try:
                        apply_connection_pragmas(conn)
                        return _snapshot(db, conn)
                    finally:
                        conn.close()
                except sqlite3.Error as exc:
                    logger.warning("cannot snapshot metadata database %s for restore: %s", db, exc)
                    return None

            # A killed writer's hot journal rolls back only on a read-write
            # connection, and it is deleted below, so read live rows through
            # one. Unreadable rows cannot be preserved: refuse to replace.
            location.chmod(0o644)
            try:
                with contextlib.closing(sqlite3.connect(location, timeout=30)) as live:
                    apply_connection_pragmas(live)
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
                # Must not mask the preserve-read outcome above (including
                # its MetadataStorageError): log a chmod failure instead.
                # The next operation re-chmods writable as needed.
                try:
                    Path(location).chmod(0o444)
                except OSError as exc:
                    logger.warning(
                        "%s: could not restore read-only mode before restore: %s: %s",
                        location,
                        type(exc).__name__,
                        exc,
                    )
            preserved_content = _snapshot_file(preserved) if preserved.is_file() else None
            backup_content = _snapshot_file(backup)
            # A rerun finds the backup's content already live; preserving
            # again would replace the sidecar with restored bytes. A
            # different backup's restore rotates the sidecar aside first, so
            # the first displaced copy survives.
            if current_content not in (backup_content, preserved_content):
                # Stage the new sidecar before touching the old, so a mid-copy
                # crash leaves the previous one intact for the next restore
                # to rotate, never half-written.
                staged = preserved.with_name(f"{preserved.name}.staging")
                # A killed restore leaves this behind; the backup API cannot
                # open an existing database as a fresh target.
                staged.unlink(missing_ok=True)
                # As in backup_metadata_database: a previous restore sealed the
                # copy 0444, and rotation via atomic_write_bytes chmods it
                # writable first. Fail here if that cannot happen, so the
                # operator sees this file, not a later "readonly database".
                if preserved.exists():
                    try:
                        preserved.chmod(0o644)
                    except OSError as exc:
                        raise MetadataStorageError(
                            f"{preserved}: cannot make the preserved database writable "
                            f"for replacement: {exc}"
                        ) from exc
                source = sqlite3.connect(_sqlite_ro_uri(location), uri=True, timeout=30)
                try:
                    apply_connection_pragmas(source)
                    with contextlib.closing(sqlite3.connect(staged, timeout=30)) as target:
                        apply_connection_pragmas(target)
                        source.backup(target)
                finally:
                    source.close()
                # Fsync before publishing, as snapshot_metadata_database
                # does: this sidecar is the only copy of the live rows the
                # restore is about to displace, so a power loss between the
                # replace below and the live-database publish must not lose
                # it. A refused sync aborts the restore with the previous
                # sidecar still intact.
                fd = os.open(staged, os.O_RDWR)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
                Path(staged).chmod(0o444)
                if preserved.is_file() and preserved_content != current_content:
                    rotate_preserved_copy(preserved, preserved.read_bytes())
                staged.replace(preserved)
                fsync_path(preserved.parent)

        from rebrew.utils import atomic_write_bytes, make_writable_for_replace

        # Snapshot the extras first, so a database staging failure rolls them
        # back instead of leaving a half-restored tree.
        _before: dict[Path, tuple[bytes, int] | None] = {
            _dest: (_dest.read_bytes(), _dest.stat().st_mode & 0o777) if _dest.is_file() else None
            for _src, _dest in _siblings
        }
        _installed: list[Path] = []

        def rollback_siblings() -> list[BaseException]:
            return _rollback_files(_installed, _before)

        try:
            for _src, _dest in _siblings:
                _raw = _src.read_bytes()
                _original = _before[_dest]
                if _original is not None and _original[0] != _raw:
                    preserve_displaced(_dest, *_original)
                if _src == config:
                    mode = _src.stat().st_mode & 0o777
                elif config is not None and _is_in_binsync_state(_backup_root, _src):
                    mode = _BINSYNC_MODE
                else:
                    mode = _extra_mode(_dest)
                _installed.append(_dest)
                atomic_write_bytes(_dest, _raw, mode=mode)
                if not file_bytes_equal(_dest, _raw):
                    raise MetadataStorageError(f"{_dest}: restored copy verification failed")
        except BaseException as original_error:
            _raise_rollback(original_error, rollback_siblings())
            raise

        tmp = location.with_name(f"{location.name}.{os.getpid()}.{time.monotonic_ns()}.tmp")
        published = False
        try:
            db_source = sqlite3.connect(_sqlite_ro_uri(backup), uri=True, timeout=30)
            try:
                apply_connection_pragmas(db_source)
                with contextlib.closing(
                    sqlite3.connect(tmp, timeout=30, isolation_level=None)
                ) as target:
                    apply_connection_pragmas(target)
                    db_source.backup(target)
                    # A backup an earlier release wrote is installed under the current schema.
                    target.execute("BEGIN IMMEDIATE")
                    version = target.execute("PRAGMA user_version").fetchone()[0]
                    _upgrade_schema(target, backup, version)
                    target.execute("COMMIT")
            finally:
                db_source.close()
            # Verify the staged copy before it becomes the live database.
            check = sqlite3.connect(_sqlite_ro_uri(tmp), uri=True, timeout=30)
            try:
                apply_connection_pragmas(check)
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
            fd = os.open(tmp, os.O_RDWR)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            Path(tmp).chmod(0o444)
            # A killed writer's stale rollback journal (or WAL sidecar)
            # belongs to the pre-restore database; SQLite would replay it
            # against the new pages. Clear them before publishing and refuse
            # if one remains (a swallowed unlink would keep the old journal).
            for _suffix in ("-journal", "-wal", "-shm"):
                sidecar = location.with_name(location.name + _suffix)
                try:
                    # unlink_readonly: a journal left by a killed writer that
                    # sealed the database 0444 can itself be read-only, and
                    # Windows DeleteFile refuses read-only inodes where POSIX
                    # deletes by directory permission.
                    unlink_readonly(sidecar, missing_ok=True)
                except OSError as exc:
                    if sidecar.exists():
                        raise MetadataStorageError(
                            f"{sidecar}: cannot remove stale SQLite sidecar before restore: {exc}"
                        ) from exc
            try:
                Path(tmp).replace(location)
            except PermissionError:
                if not make_writable_for_replace(location):
                    raise
                try:
                    Path(tmp).replace(location)
                except BaseException:
                    location.chmod(0o444)
                    raise
            published = True
            # Directory fsync is best-effort: Windows cannot open a
            # directory O_RDONLY, and the replace already published, so
            # failing here would roll back a good restore.
            fsync_path(location.parent)
        except BaseException as original_error:
            with contextlib.suppress(OSError):
                unlink_readonly(tmp, missing_ok=True)
            if not published:
                _raise_rollback(original_error, rollback_siblings())
            raise
        # A restored TOML cache invalidates only a sidecar from the previous live tree.
        _drop_stale_sidecars(_installed)
        _invalidate_backup_receipt(root)
    return location
