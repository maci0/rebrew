"""Project-scoped PostgreSQL persistence for managed TOML documents."""

import contextlib
import threading
from collections import OrderedDict
from typing import TYPE_CHECKING, cast
lazy import hashlib
lazy import tomllib
lazy from collections.abc import Generator
lazy from pathlib import Path
lazy from typing import Any

if TYPE_CHECKING:
    from psycopg import Connection

lazy from tomlkit.exceptions import ParseError

lazy from rebrew import __version__
lazy from rebrew.metadata.lazydoc import parse_roundtrip, render
lazy from rebrew.metadata.locking import project_transaction
lazy from rebrew.metadata.sqlite import MetadataStorageError, MetadataUnavailableError
lazy from rebrew.utils import clone_plain, is_racy_stat, load_tomllib, resolved_path

_CONNECTIONS = threading.local()
_PGSQL_PARSED_DOCS: OrderedDict[tuple[tuple[str, str], str, int, str], dict[str, Any]] = (
    OrderedDict()
)
_PGSQL_PARSED_DOCS_MAX = 8
_PGSQL_PARSED_LOCK = threading.Lock()
_TABLE = "public.rebrew_metadata_documents"
#: Canonical-key CHECK on ``path``: the writer emits
#: ``Path.relative_to(root).as_posix()`` (nonempty, relative, no empty/``.``/
#: ``..`` segment); mirror the SQLite CHECK and the isolated-database
#: reader so a hand-inserted key cannot surface through ``documents()``.
#: ``_V4_PATH_CHECK`` is the previous form; the trailing-segment tests
#: (``substr(path, -2)``/``(-3)``) close the ``a/.``/``a/..`` hole the
#: ``%/``-anchored conjuncts missed.
_V4_PATH_CHECK = (
    "path <> '' AND path NOT LIKE '/%' AND path NOT LIKE '%/' "
    "AND position('//' IN path) = 0 AND path NOT LIKE '%/./%' "
    "AND path NOT LIKE '%/../%' AND path <> '.' AND path <> '..' "
    "AND substr(path, 1, 2) <> './' AND substr(path, 1, 3) <> '../'"
)
_PATH_CHECK = _V4_PATH_CHECK + " AND substr(path, -2) <> '/.' AND substr(path, -3) <> '/..'"
_DDL = f"""CREATE TABLE IF NOT EXISTS {_TABLE} (
    project TEXT NOT NULL,
    path TEXT NOT NULL CHECK ({_PATH_CHECK}),
    content TEXT NOT NULL,
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    schema_version INTEGER NOT NULL DEFAULT 1 CHECK (schema_version = 1),
    PRIMARY KEY (project, path)
)"""
#: Prefix-search support for ``documents()``: the primary key's btree serves
#: ``LIKE 'prefix/%'`` only under a C collation; under any other collation
#: PostgreSQL cannot derive a range from LIKE, so the listing scans the
#: project's rows.  ``text_pattern_ops`` indexes byte order regardless of
#: collation, which is what the prefix and range predicates need.
_INDEX_NAME = "rebrew_metadata_documents_path_prefix"
_INDEX_QUALIFIED = f"public.{_INDEX_NAME}"
_INDEX = f"CREATE INDEX IF NOT EXISTS {_INDEX_NAME} ON {_TABLE} (project, path text_pattern_ops)"
#: Partial index for the root-level listing (``documents()`` at the project
#: root, non-recursive): ``position('/' in path) = 0`` is not a range on
#: ``path``, so the listing scanned every project row (SQLite parity:
#: ``metadata_documents_path_root``).  ``_ensure_prefix_index`` verifies
#: and rebuilds it alongside the prefix index.
_ROOT_INDEX_NAME = "rebrew_metadata_documents_path_root"
_ROOT_INDEX_QUALIFIED = f"public.{_ROOT_INDEX_NAME}"
_ROOT_INDEX = (
    f"CREATE INDEX IF NOT EXISTS {_ROOT_INDEX_NAME} ON {_TABLE} (project, path text_pattern_ops) "
    "WHERE position('/' IN path) = 0"
)
#: Expression indexes on the last ``len(name) + 1`` characters of ``path``
#: for each managed document name, mirroring the SQLite path-tail indexes
#: (``metadata/sqlite.py`` ``_TAIL_LENGTHS``, pinned by test against
#: ``METADATA_FILENAMES``).  ``provisioned_documents_named`` filters on
#: ``right(path, len(name) + 1) = '/' || name`` (plus ``path = name`` for
#: the root case); without an index on that expression the lookup scans
#: every row of the project on each call.  The leading ``project`` column
#: keeps the lookup inside one tenant namespace, like the primary key.
_TAIL_LENGTHS = (17, 18, 22)
_TAIL_INDEXES = tuple(
    (f"rebrew_metadata_documents_path_tail{length}", f"right(path, {length})")
    for length in _TAIL_LENGTHS
)
_TAIL_INDEX_DDLS = tuple(
    f"CREATE INDEX IF NOT EXISTS {name} ON {_TABLE} (project, ({expr}))"
    for name, expr in _TAIL_INDEXES
)
# Literal SQL per tail length (no interpolation into the query text):
# each form is the exact expression the matching tail index carries, so
# the planner can use it.  Mirrors ``sqlite.py`` ``_NAMED_DIGESTS_SQL``
# apart from the digest: the server hashes ``content`` (as ``_revision``
# already does), so a remote lookup transfers only ``(path, digest)``
# rows, never every matching document body to re-hash locally.
_NAMED_DIGESTS_SQL = {
    17: (
        "SELECT path, encode(sha256(convert_to(content, 'UTF8')), 'hex') "
        "FROM public.rebrew_metadata_documents "
        "WHERE project = %s AND (path = %s OR right(path, 17) = %s) "
        'ORDER BY path COLLATE "C"'
    ),
    18: (
        "SELECT path, encode(sha256(convert_to(content, 'UTF8')), 'hex') "
        "FROM public.rebrew_metadata_documents "
        "WHERE project = %s AND (path = %s OR right(path, 18) = %s) "
        'ORDER BY path COLLATE "C"'
    ),
    22: (
        "SELECT path, encode(sha256(convert_to(content, 'UTF8')), 'hex') "
        "FROM public.rebrew_metadata_documents "
        "WHERE project = %s AND (path = %s OR right(path, 22) = %s) "
        'ORDER BY path COLLATE "C"'
    ),
}


def _index_row_ok(row: Any, want_predicate: str | None, want_expr: str | None) -> bool:
    if row is None or row[0] is not True:
        return False
    predicate = " ".join(str(row[3]).split()) if row[3] is not None else None
    if predicate != want_predicate:
        return False
    if want_expr is not None:
        # Expression index on ``(project, (right(path, N)))``: ``indkey``
        # holds ``project`` then a zero for the expression, and the
        # definition (``pg_get_indexdef``, a full ``CREATE INDEX`` string)
        # must carry the expression with the leading ``project`` column,
        # so a same-name index on ``path`` alone or on the expression
        # alone — neither of which the ``project = %s AND right(...) = %s``
        # lookup can use — is rebuilt instead of trusted.  Checking the
        # comma-separated column/opclass lists pins the same shape the
        # plain indexes below require.  The parenthesised length keeps
        # N=1 from matching N=17/18 substrings.
        definition = str(row[4]) if len(row) > 4 and row[4] is not None else ""
        return (
            want_expr in definition
            and f"(project, ({want_expr}))" in definition
            and row[1] == "project,"
            and row[2] == "text_ops,"
        )
    return bool(row[1] == "project,path" and row[2] == "text_ops,text_pattern_ops")


def _ensure_prefix_index(connection: Any) -> None:
    """Create the prefix, root-partial and path-tail indexes, rebuilding wrong ones.

    Runs inside the caller's transaction under the first-use advisory lock.
    ``CREATE INDEX IF NOT EXISTS`` alone cannot repair either case that
    matters: an index left invalid by a failed build already carries the
    name, so the create no-ops and ``documents()`` keeps scanning; and a
    same-name index over the wrong columns/opclasses is equally inert.
    Drop and recreate unless the catalog shows a valid index over exactly
    ``(project, path)`` with ``text_pattern_ops`` on ``path`` — and, for the
    root partial index, exactly the ``position('/' in path) = 0`` predicate
    (``pg_get_expr`` deparse, whitespace-normalized).  The path-tail indexes
    are expression indexes on ``(project, (right(path, N)))``; the catalog
    check pins both the deparsed expression and the ``project,`` column and
    opclass lists (the zero ``indkey`` entry for the expression leaves the
    column list ending in a comma), so a same-name index that merely
    mentions ``right(path, N)`` elsewhere is rebuilt too.
    """
    specs: list[tuple[str, str, str | None, str | None]] = [
        (_INDEX, _INDEX_QUALIFIED, None, None),
        (_ROOT_INDEX, _ROOT_INDEX_QUALIFIED, "position('/'::text IN path) = 0", None),
    ]
    for (name, expr), ddl in zip(_TAIL_INDEXES, _TAIL_INDEX_DDLS, strict=True):
        specs.append((ddl, f"public.{name}", None, expr))
    for index_sql, index_qualified, want_predicate, want_expr in specs:
        row = connection.execute(
            "SELECT i.indisvalid, "
            "(SELECT string_agg(a.attname, ',' ORDER BY k.ord) "
            "FROM unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord) "
            "JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum), "
            "(SELECT string_agg(o.opcname, ',' ORDER BY k.ord) "
            "FROM unnest(i.indclass) WITH ORDINALITY AS k(oid, ord) "
            "JOIN pg_opclass o ON o.oid = k.oid), "
            "pg_get_expr(i.indpred, i.indrelid), "
            "pg_get_indexdef(i.indexrelid) "
            "FROM pg_index i WHERE i.indrelid = to_regclass(%s) AND i.indexrelid = to_regclass(%s)",
            (_TABLE, index_qualified),
        ).fetchone()
        if _index_row_ok(row, want_predicate, want_expr):
            continue
        if row is not None:
            connection.execute(f"DROP INDEX IF EXISTS {index_qualified}")
        connection.execute(index_sql)


_PATH_CHECK_DEF = f"CHECK ({_PATH_CHECK})"
_PATH_CHECK_NAME = "rebrew_metadata_documents_path_check"


def validate_pgsql_settings(raw: Any) -> None:
    """Require an explicit connection and stable project namespace."""
    if not isinstance(raw, dict) or set(raw) != {"dsn", "project"}:
        raise ValueError("[metadata.pgsql] requires only dsn and project")
    for key in ("dsn", "project"):
        if not isinstance(raw[key], str) or not raw[key].strip() or "\0" in raw[key]:
            raise ValueError(f"[metadata.pgsql].{key} must be a nonempty string without NUL")


def _driver() -> Any:
    """Load the optional driver only when PostgreSQL storage is used."""
    try:
        import psycopg
    except ImportError:
        raise MetadataUnavailableError(
            "PostgreSQL metadata requires the 'pgsql' extra and the system libpq library. "
            "Install it with: "
            f"uv tool install --reinstall 'rebrew[pgsql] @ git+https://github.com/maci0/rebrew.git@v{__version__}'"
        ) from None
    return psycopg


_PGSQL_SETTINGS_CACHE: OrderedDict[tuple[str, int, int, int, int], tuple[str, str]] = OrderedDict()
_PGSQL_SETTINGS_LOCK = threading.Lock()
_PGSQL_SETTINGS_MAX = 64


def _connections() -> dict[tuple[str, str], Any]:
    active: dict[tuple[str, str], Any] | None = getattr(_CONNECTIONS, "active", None)
    if active is None:
        active = {}
        _CONNECTIONS.active = active
    return active


@contextlib.contextmanager
def reading() -> Generator[None]:
    """Keep one autocommit read connection per PostgreSQL identity on this thread.

    Without it, ``fingerprint()`` -> ``digest()`` -> ``read()`` opens three
    separate TCP/TLS connections and runs ``_present_uncached()`` catalog
    queries on every call. Reentrant; closes all opened readers when the
    outermost block exits.
    """
    if getattr(_CONNECTIONS, "readers", None) is not None:
        yield
        return
    readers: dict[tuple[str, str], Any] = {}
    _CONNECTIONS.readers = readers
    try:
        yield
    finally:
        _CONNECTIONS.readers = None
        for conn in readers.values():
            with contextlib.suppress(Exception):
                conn.close()


def _load_pgsql_identity(location: Path) -> tuple[str, str]:
    """Load and validate ``[metadata.pgsql]`` settings, cached by non-racy file stat."""
    try:
        st = location.stat()
    except OSError:
        st = None
    cache_key = (
        (str(location), st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino)
        if st is not None and not is_racy_stat(st.st_mtime_ns)
        else None
    )
    if cache_key is not None:
        with _PGSQL_SETTINGS_LOCK:
            hit = _PGSQL_SETTINGS_CACHE.get(cache_key)
            if hit is not None:
                _PGSQL_SETTINGS_CACHE.move_to_end(cache_key)
                return hit
    settings = load_tomllib(location).get("metadata", {}).get("pgsql", {})
    validate_pgsql_settings(settings)
    identity = (settings["dsn"], settings["project"])
    if cache_key is not None:
        with _PGSQL_SETTINGS_LOCK:
            _PGSQL_SETTINGS_CACHE[cache_key] = identity
            _PGSQL_SETTINGS_CACHE.move_to_end(cache_key)
            while len(_PGSQL_SETTINGS_CACHE) > _PGSQL_SETTINGS_MAX:
                _PGSQL_SETTINGS_CACHE.popitem(last=False)
    return identity


class PgsqlStore:
    """One document in a shared database, isolated by an explicit project key."""

    name = "pgsql"

    def __init__(self, path: Path, root: Path) -> None:
        self.path = path
        self.root = root
        self.location = root / "rebrew-project.toml"
        self.key = path.relative_to(root).as_posix()
        if ".." in Path(self.key).parts or not resolved_path(path).is_relative_to(root):
            raise MetadataStorageError("metadata path must stay inside the project")
        self.dsn, self.project = _load_pgsql_identity(self.location)
        self.identity = (self.dsn, self.project)

    @contextlib.contextmanager
    def _connection(self) -> Generator[Connection[tuple[str | int, ...]]]:
        active = _connections().get(self.identity)
        driver = _driver()
        try:
            if active is not None:
                yield active
                return
            readers: dict[tuple[str, str], Any] | None = getattr(_CONNECTIONS, "readers", None)
            if readers is not None:
                pooled = readers.get(self.identity)
                if pooled is None:
                    pooled = driver.connect(self.dsn, connect_timeout=30, autocommit=True)
                    pooled.execute("SET statement_timeout = '30s'")
                    readers[self.identity] = pooled
                yield pooled
                return
            with driver.connect(self.dsn, connect_timeout=30, autocommit=True) as connection:
                connection.execute("SET statement_timeout = '30s'")
                yield connection
        except driver.OperationalError as exc:
            # Keep the exception type as the cause (not its message, which can
            # carry DSN/password text) so callers can distinguish a refused
            # connection from an auth/schema failure without leaking secrets.
            raise MetadataUnavailableError(
                f"PostgreSQL metadata backend unavailable ({type(exc).__name__})"
            ) from exc
        except driver.Error as exc:
            # Server diagnostics can contain connection passwords or document content.
            raise MetadataStorageError(
                f"PostgreSQL metadata operation failed ({type(exc).__name__})"
            ) from exc

    def _present(self, connection: Any) -> bool:
        # Schema validation runs four catalog queries; cache the verdict per
        # connection so every _row() does not re-validate. Within a
        # transaction the advisory lock serializes DDL, so the verdict
        # cannot go stale mid-transaction; outside one, a fresh connection
        # re-validates. Keyed by connection id to avoid pinning objects.
        cache: dict[int, bool] = getattr(connection, "_rebrew_present_cache", None) or {}
        if id(connection) in cache:
            return cache[id(connection)]
        result = self._present_uncached(connection)
        # Cache only a present, validated schema.  Caching False would turn a
        # failed catalog read (the connection aborts the statement and the
        # caller turns that into "unavailable") into a remembered miss: the
        # next call on this connection would skip validation and treat a bad
        # or not-yet-visible schema as an empty store.
        if result:
            cache[id(connection)] = result
            with contextlib.suppress(AttributeError, TypeError):
                connection._rebrew_present_cache = cache
        return result

    @staticmethod
    def _present_uncached(connection: Any) -> bool:
        if connection.execute("SELECT to_regclass(%s)", (_TABLE,)).fetchone()[0] is None:
            return False
        columns = connection.execute(
            "SELECT attname, format_type(atttypid, atttypmod), attnotnull FROM pg_attribute "
            "WHERE attrelid = to_regclass(%s) AND attnum > 0 AND NOT attisdropped "
            "ORDER BY attnum",
            (_TABLE,),
        ).fetchall()
        if columns != [
            ("project", "text", True),
            ("path", "text", True),
            ("content", "text", True),
            ("revision", "bigint", True),
            ("schema_version", "integer", True),
        ]:
            raise MetadataStorageError("unsupported PostgreSQL metadata schema")
        # ``write_text`` omits ``revision`` from its INSERT and relies on
        # ``DEFAULT 1``; a table created without that default (or with a
        # different one) passes the column check above yet fails every
        # first write with a NOT NULL violation.  Reject it here, as the
        # SQLite backend rejects a drifted DDL, before any write is tried.
        defaults = {
            str(name): str(expr)
            for name, expr in connection.execute(
                "SELECT attname, pg_get_expr(adbin, adrelid) FROM pg_attribute "
                "LEFT JOIN pg_attrdef ON adrelid = attrelid AND adnum = attnum "
                "WHERE attrelid = to_regclass(%s) AND attname IN ('revision', 'schema_version')",
                (_TABLE,),
            ).fetchall()
        }
        if defaults.get("revision") != "1" or defaults.get("schema_version") != "1":
            raise MetadataStorageError("unsupported PostgreSQL metadata schema")
        # Columns alone cannot tell a table whose primary key or CHECKs were
        # dropped apart from the one this store creates — the SQLite backend
        # rejects that by exact DDL comparison, so mirror it here: the
        # (project, path) primary key backing ON CONFLICT, and the two
        # revision/schema_version CHECKs, must all be present with exactly
        # the definitions this store creates.  Counts alone would accept a
        # PK on the wrong columns or a CHECK like ``revision < 0``.
        # indkey is the key in index order; attnum is table order.  Ordering
        # by attnum would accept PRIMARY KEY (path, project), whose ON CONFLICT
        # (project, path) inference no longer matches this store's upsert.
        # A CHECK added NOT VALID carries the same definition text yet was
        # never validated against existing rows, so a row violating
        # ``revision > 0`` can already be present; convalidated rejects it.
        # attnotnull rejects a primary key that names a nullable column:
        # such a key does not back ON CONFLICT inference.  indisvalid
        # rejects a primary-key index left invalid by a failed concurrent
        # build: it still appears in pg_index with the right columns, but
        # does not enforce uniqueness, so ON CONFLICT inference fails and
        # duplicate (project, path) rows can be inserted.
        pk_columns = connection.execute(
            "SELECT a.attname FROM pg_index i "
            "JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord) ON true "
            "JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum "
            "WHERE i.indrelid = to_regclass(%s) AND i.indisprimary AND i.indisvalid "
            "AND a.attnotnull "
            "ORDER BY k.ord",
            (_TABLE,),
        ).fetchall()
        if [str(name) for (name,) in pk_columns] != ["project", "path"]:
            raise MetadataStorageError("unsupported PostgreSQL metadata schema")
        check_defs = connection.execute(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
            "WHERE conrelid = to_regclass(%s) AND contype = 'c' AND convalidated "
            "ORDER BY pg_get_constraintdef(oid)",
            (_TABLE,),
        ).fetchall()
        expected_checks = [
            "CHECK ((revision > 0))",
            "CHECK ((schema_version = 1))",
            # The canonical-key CHECK ``_DDL`` creates; PostgreSQL prints it
            # verbatim (no simplification of the conjuncts), so an exact
            # match is the drift test.  A table predating it (or carrying
            # the v4 form) is rejected here and rebuilt by the
            # transaction's migration below.
            _PATH_CHECK_DEF,
        ]
        if sorted(str(defn) for (defn,) in check_defs) != sorted(expected_checks):
            raise MetadataStorageError("unsupported PostgreSQL metadata schema")
        # The prefix index is a performance aid, not an integrity boundary:
        # a pre-existing table is upgraded by the transaction path, but a
        # missing or invalid index must not brick reads, so it is not
        # validated here.
        return True

    @staticmethod
    def _upgrade_schema(connection: Any) -> None:
        """Bring a pre-CHECK table up to ``_DDL`` plus the prefix index, in place.

        Runs inside the caller's transaction under the first-use advisory
        lock.  The canonical-key CHECK is added ``NOT VALID`` and then
        validated: validation scans existing rows and fails if any violates
        it, which raises and rolls the whole transaction back, leaving the
        table untouched (reject, never drop rows).  A table missing the
        ``revision > 0`` or ``schema_version = 1`` CHECK gets it the same
        way (``NOT VALID``, then validated) — without that, a pre-CHECK
        table passed ``VALIDATE`` yet kept failing ``_present`` on its
        missing validated checks, so every transaction rolled back on a
        table the upgrade claimed to fix and no writer could ever repair
        it.  A table already carrying the v4 CHECK has it replaced under
        the same name in the same transaction (drop, add ``NOT VALID``,
        validate), so no ``_v4``/``_v5`` pair competes and a violating row
        rolls the swap back; a table already carrying the current CHECK
        keeps it (validation is a no-op then).  The prefix index is
        ensured too (see :func:`_ensure_prefix_index`): a missing or
        invalid one is dropped and rebuilt, never left to no-op.
        """
        connection.execute("SELECT pg_advisory_xact_lock(%s)", (7354829341,))
        # ``_present`` requires ``DEFAULT 1`` on revision/schema_version
        # (``write_text`` omits revision and relies on it), so a table
        # created without those defaults must gain them here; otherwise
        # the upgrade leaves the table failing ``_present`` forever.
        # Idempotent SET DEFAULT on already-correct columns is a no-op.
        for column in ("revision", "schema_version"):
            connection.execute(f"ALTER TABLE {_TABLE} ALTER COLUMN {column} SET DEFAULT 1")
        present_checks = {
            str(defn)
            for (defn,) in connection.execute(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                "WHERE conrelid = to_regclass(%s) AND contype = 'c'",
                (_TABLE,),
            ).fetchall()
        }
        try:
            # ``CHECK ((revision > 0))`` is the verbatim spelling ``_DDL``
            # creates (see ``_present_uncached``); add whichever validated
            # CHECK a pre-CHECK table lacks, ``NOT VALID`` first so a
            # violating existing row rolls the whole upgrade back.
            for name, definition in (
                (
                    "rebrew_metadata_documents_revision_check",
                    "CHECK ((revision > 0))",
                ),
                (
                    "rebrew_metadata_documents_schema_version_check",
                    "CHECK ((schema_version = 1))",
                ),
            ):
                if definition not in present_checks:
                    connection.execute(
                        f"ALTER TABLE {_TABLE} ADD CONSTRAINT {name} {definition} NOT VALID"
                    )
                    connection.execute(f"ALTER TABLE {_TABLE} VALIDATE CONSTRAINT {name}")
            if _PATH_CHECK_DEF not in present_checks:
                if f"CHECK ({_V4_PATH_CHECK})" in present_checks:
                    connection.execute(f"ALTER TABLE {_TABLE} DROP CONSTRAINT {_PATH_CHECK_NAME}")
                connection.execute(
                    f"ALTER TABLE {_TABLE} ADD CONSTRAINT {_PATH_CHECK_NAME} "
                    f"CHECK ({_PATH_CHECK}) NOT VALID"
                )
            connection.execute(f"ALTER TABLE {_TABLE} VALIDATE CONSTRAINT {_PATH_CHECK_NAME}")
        except MetadataStorageError:
            raise
        except Exception as exc:
            raise MetadataStorageError("unsupported PostgreSQL metadata schema") from exc
        _ensure_prefix_index(connection)
        cache = getattr(connection, "_rebrew_present_cache", None)
        if isinstance(cache, dict):
            with contextlib.suppress(AttributeError, TypeError):
                cache.pop(id(connection), None)

    def _row(self) -> tuple[str, int] | None:
        with self._connection() as connection:
            if not self._present(connection):
                return None
            row = connection.execute(
                "SELECT content, revision, schema_version FROM public.rebrew_metadata_documents "
                "WHERE project = %s AND path = %s",
                (self.project, self.key),
            ).fetchone()
            if row is None:
                return None
            if row[2] != 1 or int(row[1]) < 1:
                raise MetadataStorageError("unsupported PostgreSQL metadata schema")
            return str(row[0]), int(row[1])

    def _revision(self) -> tuple[int, str] | None:
        """Read the revision and the server-side content digest, without the body."""
        with self._connection() as connection:
            if not self._present(connection):
                return None
            row = connection.execute(
                "SELECT revision, schema_version, "
                "encode(sha256(convert_to(content, 'UTF8')), 'hex') "
                "FROM public.rebrew_metadata_documents WHERE project = %s AND path = %s",
                (self.project, self.key),
            ).fetchone()
            if row is None:
                return None
            if row[1] != 1 or int(row[0]) < 1:
                raise MetadataStorageError("unsupported PostgreSQL metadata schema")
            return int(row[0]), str(row[2])

    def _revision_meta(self) -> int | None:
        """Read revision and validate schema_version without detoasting or hashing content."""
        with self._connection() as connection:
            if not self._present(connection):
                return None
            row = connection.execute(
                "SELECT revision, schema_version "
                "FROM public.rebrew_metadata_documents WHERE project = %s AND path = %s",
                (self.project, self.key),
            ).fetchone()
            if row is None:
                return None
            if row[1] != 1 or int(row[0]) < 1:
                raise MetadataStorageError("unsupported PostgreSQL metadata schema")
            return int(row[0])

    def read(
        self,
        description: str,
        *,
        validate: Any = None,
        roundtrip: bool = False,
        clone: bool = True,  # noqa: ARG002 - protocol parity; cache hits always clone
    ) -> dict[str, Any]:
        """Read and validate without creating tables or rows."""
        if not roundtrip:
            cache_key: tuple[tuple[str, str], str, int, str] | None = None
            # Only consult/populate the cross-call cache outside an active
            # transaction so uncommitted writes are never served or cached.
            if self.identity not in _connections():
                meta = self._revision()
                if meta is None:
                    return {}
                rev, sha = meta
                cache_key = (self.identity, self.key, rev, sha)
                with _PGSQL_PARSED_LOCK:
                    hit = _PGSQL_PARSED_DOCS.get(cache_key)
                    if hit is not None:
                        _PGSQL_PARSED_DOCS.move_to_end(cache_key)
                if hit is not None:
                    # Never hand out the cached parse: like the SQLite
                    # backend, a concurrent reader mutating its copy must
                    # not corrupt the entry others validate.
                    doc = cast("dict[str, Any]", clone_plain(hit))
                    if validate is not None:
                        validate(doc)
                    return doc
            row = self._row()
            if row is None:
                return {}
            try:
                from rebrew.metadata import lazydoc

                parsed = lazydoc.loads(row[0])
            except (tomllib.TOMLDecodeError, ParseError) as exc:
                raise MetadataStorageError(f"invalid {description} for {self.key}: {exc}") from exc
            if cache_key is not None and row[1] == cache_key[2]:
                with _PGSQL_PARSED_LOCK:
                    # Another thread may have stored this key while we
                    # parsed; keep one cache-owned object, as SQLite does.
                    retained = _PGSQL_PARSED_DOCS.get(cache_key)
                    if retained is None:
                        _PGSQL_PARSED_DOCS[cache_key] = parsed
                        retained = parsed
                    _PGSQL_PARSED_DOCS.move_to_end(cache_key)
                    while len(_PGSQL_PARSED_DOCS) > _PGSQL_PARSED_DOCS_MAX:
                        _PGSQL_PARSED_DOCS.popitem(last=False)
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
            raise MetadataStorageError(f"invalid {description} for {self.key}: {exc}") from exc

    def write(self, doc: dict[str, Any], _description: str) -> None:
        """Replace a document, preserving its revision when content is unchanged."""
        self.write_text(render(doc) or "\n")

    def _provisioned(self, connection: Any) -> bool:
        # Mirror ``SqliteStore._provisioned``: only internal ``.rebrew/``
        # rows (replication state) do not count as a populated store, so a
        # never-migrated project reads as unprovisioned instead of
        # authoritatively empty.  The C-collation range is the exact
        # complement of the ``.rebrew/`` prefix and rides the
        # ``text_pattern_ops`` prefix index (``path < '.rebrew/'`` catches
        # shorter/less paths; ``>= '.rebrew0'`` catches paths diverging
        # above ``/`` at the prefix position), case-sensitively.
        row = connection.execute(
            "SELECT 1 FROM public.rebrew_metadata_documents WHERE project = %s "
            'AND (path COLLATE "C" < %s OR path COLLATE "C" >= %s) LIMIT 1',
            (self.project, ".rebrew/", ".rebrew0"),
        ).fetchone()
        return row is not None

    def provisioned(self) -> bool:
        """Whether this project holds any document besides internal ``.rebrew/`` state.

        Mirrors ``SqliteStore.provisioned``: a missing table, or one
        holding only internal rows for this project, is not a populated
        store.  An unreachable server raises on access instead.
        """
        with self._connection() as connection:
            return self._present(connection) and self._provisioned(connection)

    def provisioned_documents_named(self, name: str) -> tuple[tuple[str, str], ...] | None:
        """Hash every document named *name* in this project, or None before first use.

        Mirrors ``SqliteStore.provisioned_documents_named`` (which
        ``named_documents_token`` consumes for the memo): the
        ``(path, content SHA-256)`` of each document whose path is exactly
        *name* or ends in ``/name``, case-sensitively, in C path order.
        The suffix predicate rides the path-tail expression indexes for
        the four managed names; any other name keeps the exact suffix
        form with bound parameters and no formatted SQL.  A missing table
        is unprovisioned (None), never an empty token — like SQLite's
        ``_provisioned`` gate, a caller must not treat "no storage yet"
        as "no documents".
        """
        with self._connection() as connection:
            if not self._present(connection) or not self._provisioned(connection):
                return None
            if len(name) + 1 in _NAMED_DIGESTS_SQL:
                rows = connection.execute(
                    _NAMED_DIGESTS_SQL[len(name) + 1],
                    (self.project, name, "/" + name),
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT path, encode(sha256(convert_to(content, 'UTF8')), 'hex') "
                    "FROM public.rebrew_metadata_documents "
                    "WHERE project = %s "
                    "AND (path = %s OR right(path, length(%s) + 1) = %s) "
                    'ORDER BY path COLLATE "C"',
                    (self.project, name, name, "/" + name),
                ).fetchall()
            return tuple((str(path), str(digest)) for path, digest in rows)

    def text(self) -> str | None:
        """The stored document text; None when absent."""
        row = self._row()
        return row[0] if row else None

    def write_text(self, content: str) -> None:
        """Replace a document with rendered text, preserving its revision when unchanged."""
        with self.transaction(), self._connection() as connection:
            self._revision_meta()
            connection.execute(
                "INSERT INTO public.rebrew_metadata_documents AS current "
                "(project, path, content, schema_version) VALUES (%s, %s, %s, 1) "
                "ON CONFLICT (project, path) DO UPDATE "
                "SET content = excluded.content, revision = current.revision + 1 "
                "WHERE current.content <> excluded.content",
                (self.project, self.key, content),
            )

    def exists(self) -> bool:
        """Whether the selected project contains this document."""
        return self._revision_meta() is not None

    def snapshot(self) -> bytes | None:
        """Return the complete logical document for review guards."""
        row = self._row()
        return row[0].encode("utf-8") if row else None

    def digest(self) -> str | None:
        """Hash a complete logical snapshot (computed server-side without downloading content)."""
        row = self._revision()
        return row[1] if row is not None else None

    def fingerprint(self) -> tuple[tuple[str, int, int, int, int], ...]:
        """Fingerprint the observed revision and content within this connection and project.

        Content changes advance the revision. A deletion observed between reads
        yields an empty fingerprint. A delete and recreate between reads starts
        again at revision 1, so the content digest tells the documents apart.
        """
        row = self._revision()
        if row is None:
            return ()
        revision, digest = row
        scope = hashlib.sha256(repr(self.identity).encode("utf-8")).hexdigest()
        return ((scope + ":" + self.key + ":" + digest, revision, 0, 0, 1),)

    def inputs(self) -> tuple[Path, ...]:
        """Watch connection settings; remote edits are detected by fingerprints."""
        return (self.location,)

    @contextlib.contextmanager
    def transaction(self) -> Generator[None]:
        """Serialize project writers across clients, sharing one reentrant transaction."""
        with project_transaction(self.root, self.path.name):
            if self.identity in _connections():
                yield
                return
            with self._connection() as connection, connection.transaction():
                connection.execute("SET LOCAL lock_timeout = '30s'")
                try:
                    present = self._present(connection)
                except MetadataStorageError:
                    # A table predating the canonical-key CHECK, carrying
                    # its v4 form, or missing the prefix index: upgrade
                    # in place under the same advisory lock that
                    # serializes first-use DDL, then re-validate — any
                    # other drift still raises.
                    self._upgrade_schema(connection)
                    present = self._present(connection)
                if present:
                    # ``_present`` deliberately ignores the prefix index
                    # (a performance aid, not integrity), so a missing or
                    # invalid one would otherwise degrade ``documents()``
                    # to a scan forever.  Repair it here, under the same
                    # advisory lock that serializes first-use DDL; an
                    # already-valid index costs one catalog read.
                    connection.execute("SELECT pg_advisory_xact_lock(%s)", (7354829341,))
                    _ensure_prefix_index(connection)
                if not present:
                    # Serialize first-use DDL across projects sharing the same database.
                    connection.execute("SELECT pg_advisory_xact_lock(%s)", (7354829341,))
                    connection.execute(_DDL)
                    # Every index ``_ensure_prefix_index`` maintains: the
                    # prefix index alone leaves the root listing
                    # (``position('/' in path) = 0``) and the named-document
                    # lookup scanning until the next present-branch
                    # transaction repairs them.
                    connection.execute(_INDEX)
                    connection.execute(_ROOT_INDEX)
                    for ddl in _TAIL_INDEX_DDLS:
                        connection.execute(ddl)
                    # Clear any connection-local schema validation after DDL.
                    cache = getattr(connection, "_rebrew_present_cache", None)
                    if isinstance(cache, dict):
                        with contextlib.suppress(AttributeError, TypeError):
                            cache.pop(id(connection), None)
                lock = int.from_bytes(
                    hashlib.sha256(self.project.encode("utf-8")).digest()[:8], "big", signed=True
                )
                connection.execute("SELECT pg_advisory_xact_lock(%s)", (lock,))
                _connections()[self.identity] = connection
                try:
                    yield
                finally:
                    _connections().pop(self.identity, None)

    def remove(self) -> None:
        """Delete this document without affecting other projects or documents."""
        with self.transaction(), self._connection() as connection:
            self._revision_meta()
            connection.execute(
                "DELETE FROM public.rebrew_metadata_documents WHERE project = %s AND path = %s",
                (self.project, self.key),
            )

    def documents(self, *, recursive: bool = False) -> tuple[Path, ...]:
        """Discover project-relative document paths in the configured namespace."""
        with self._connection() as connection:
            if not self._present(connection):
                return ()
            prefix = self.path.parent.relative_to(self.root).as_posix()
            # Half-open ranges on the (project, path) key, SQLite-branch
            # parity: ``path`` in [``prefix``/ , ``prefix``0) is exactly the
            # paths under ``prefix/`` (``/`` is 0x2F, ``0`` 0x30), case-
            # sensitive and wildcard-free — no LIKE, so no escaping.  The
            # adjacency holds only in byte (C) order: under a linguistic
            # collation punctuation is ignorable at primary strength, so
            # ``my_dir-…``/``my_dir0…`` can enter the range and
            # ``my_dir/…`` leave it.  Spell the collation on both sides of
            # every comparison and on ORDER BY (SQLite's BINARY default
            # gives this for free); the ``text_pattern_ops`` index serves
            # these C-order ranges, unlike the column-collation PK.
            if prefix == ".":
                rows = connection.execute(
                    "SELECT path FROM public.rebrew_metadata_documents WHERE project = %s "
                    'ORDER BY path COLLATE "C"'
                    if recursive
                    else "SELECT path FROM public.rebrew_metadata_documents WHERE project = %s "
                    "AND position('/' in path) = 0 ORDER BY path COLLATE \"C\"",
                    (self.project,),
                ).fetchall()
            elif recursive:
                rows = connection.execute(
                    "SELECT path FROM public.rebrew_metadata_documents WHERE project = %s "
                    'AND ((path COLLATE "C" >= %s AND path COLLATE "C" < %s) OR path = %s) '
                    'ORDER BY path COLLATE "C"',
                    (self.project, prefix + "/", prefix + "0", prefix),
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT path FROM public.rebrew_metadata_documents WHERE project = %s "
                    'AND path COLLATE "C" >= %s AND path COLLATE "C" < %s '
                    "AND position('/' in substr(path, length(%s) + 2)) = 0 "
                    'ORDER BY path COLLATE "C"',
                    (self.project, prefix + "/", prefix + "0", prefix),
                ).fetchall()
        result = []
        resolved_root = resolved_path(self.root)
        for (raw_key,) in rows:
            key = str(raw_key)
            if key == ".rebrew/metadata-replication.toml":
                continue
            path = self.root / key
            # SQLite branch parity: writer keys are canonical — nonempty, no
            # empty/``.``/``..`` segment.  ``""`` has ``position('/' in '') = 0``
            # and surfaced as the project root on a flat listing.
            if (
                not key
                or any(part in ("", ".", "..") for part in key.split("/"))
                or Path(key).is_absolute()
                or not resolved_path(path).is_relative_to(resolved_root)
            ):
                raise MetadataStorageError("invalid PostgreSQL metadata path")
            result.append(path)
        return tuple(result)
