"""Project-scoped PostgreSQL persistence for managed TOML documents."""

import contextlib
import threading
from typing import TYPE_CHECKING
lazy import hashlib
lazy import tomllib
lazy from collections.abc import Generator
lazy from pathlib import Path
lazy from typing import Any

if TYPE_CHECKING:
    from psycopg import Connection

lazy from tomlkit.exceptions import ParseError

lazy from rebrew.metadata.lazydoc import parse_roundtrip, render
lazy from rebrew.metadata.locking import project_transaction
lazy from rebrew.metadata.sqlite import MetadataStorageError, MetadataUnavailableError
lazy from rebrew.utils import load_tomllib

_CONNECTIONS = threading.local()
_TABLE = "public.rebrew_metadata_documents"
_DDL = f"""CREATE TABLE IF NOT EXISTS {_TABLE} (
    project TEXT NOT NULL,
    path TEXT NOT NULL,
    content TEXT NOT NULL,
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    schema_version INTEGER NOT NULL DEFAULT 1 CHECK (schema_version = 1),
    PRIMARY KEY (project, path)
)"""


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
            "PostgreSQL metadata requires rebrew[pgsql] and the system libpq library"
        ) from None
    return psycopg


def _connections() -> dict[tuple[str, str], Any]:
    active: dict[tuple[str, str], Any] | None = getattr(_CONNECTIONS, "active", None)
    if active is None:
        active = {}
        _CONNECTIONS.active = active
    return active


class PgsqlStore:
    """One document in a shared database, isolated by an explicit project key."""

    name = "pgsql"

    def __init__(self, path: Path, root: Path) -> None:
        self.path = path
        self.root = root
        self.location = root / "rebrew-project.toml"
        self.key = path.relative_to(root).as_posix()
        if ".." in Path(self.key).parts or not path.resolve().is_relative_to(root):
            raise MetadataStorageError("metadata path must stay inside the project")
        settings = load_tomllib(self.location).get("metadata", {}).get("pgsql", {})
        validate_pgsql_settings(settings)
        self.dsn = settings["dsn"]
        self.project = settings["project"]
        self.identity = (self.dsn, self.project)

    @contextlib.contextmanager
    def _connection(self) -> Generator[Connection[tuple[str | int, ...]]]:
        active = _connections().get(self.identity)
        driver = _driver()
        try:
            if active is not None:
                yield active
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

    def _present_uncached(self, connection: Any) -> bool:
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
        if sorted(str(defn) for (defn,) in check_defs) != [
            "CHECK ((revision > 0))",
            "CHECK ((schema_version = 1))",
        ]:
            raise MetadataStorageError("unsupported PostgreSQL metadata schema")
        return True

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

    def read(
        self, description: str, *, validate: Any = None, roundtrip: bool = False
    ) -> dict[str, Any]:
        """Read and validate without creating tables or rows."""
        row = self._row()
        if row is None:
            return {}
        try:
            if roundtrip:
                return parse_roundtrip(row[0], validate)
            doc = tomllib.loads(row[0])
        except (tomllib.TOMLDecodeError, ParseError) as exc:
            raise MetadataStorageError(f"invalid {description} for {self.key}: {exc}") from exc
        if validate is not None:
            validate(doc)
        return doc

    def write(self, doc: dict[str, Any], description: str) -> None:
        """Replace a document, preserving its revision when content is unchanged."""
        self.write_text(render(doc) or "\n", description)

    def provisioned(self) -> bool:
        """The database is the storage; an unreachable server raises on access instead."""
        return True

    def text(self) -> str | None:
        """The stored document text; None when absent."""
        row = self._row()
        return row[0] if row else None

    def write_text(self, content: str, description: str) -> None:
        """Replace a document with rendered text, preserving its revision when unchanged."""
        with self.transaction(), self._connection() as connection:
            self._row()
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
        return self._row() is not None

    def snapshot(self) -> bytes | None:
        """Return the complete logical document for review guards."""
        row = self._row()
        return row[0].encode() if row else None

    def digest(self) -> str | None:
        """Hash a complete logical snapshot."""
        content = self.snapshot()
        return hashlib.sha256(content).hexdigest() if content is not None else None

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
        scope = hashlib.sha256(repr(self.identity).encode()).hexdigest()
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
                if not self._present(connection):
                    # Serialize first-use DDL across projects sharing the same database.
                    connection.execute("SELECT pg_advisory_xact_lock(%s)", (7354829341,))
                    connection.execute(_DDL)
                    # Clear any connection-local schema validation after DDL.
                    try:
                        cache = getattr(connection, "_rebrew_present_cache", None)
                        if isinstance(cache, dict):
                            cache.pop(id(connection), None)
                    except AttributeError, TypeError:
                        pass
                lock = int.from_bytes(
                    hashlib.sha256(self.project.encode()).digest()[:8], "big", signed=True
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
            self._row()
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
            escaped = prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            if prefix == ".":
                query = (
                    "SELECT path FROM public.rebrew_metadata_documents WHERE project = %s "
                    "ORDER BY path"
                    if recursive
                    else "SELECT path FROM public.rebrew_metadata_documents WHERE project = %s "
                    "AND position('/' in path) = 0 ORDER BY path"
                )
                rows = connection.execute(query, (self.project,)).fetchall()
            elif recursive:
                rows = connection.execute(
                    "SELECT path FROM public.rebrew_metadata_documents WHERE project = %s "
                    "AND (path = %s OR path LIKE %s ESCAPE '\\') ORDER BY path",
                    (self.project, prefix, escaped + "/%"),
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT path FROM public.rebrew_metadata_documents WHERE project = %s "
                    "AND path LIKE %s ESCAPE '\\' "
                    "AND position('/' in substr(path, length(%s) + 2)) = 0 ORDER BY path",
                    (self.project, escaped + "/%", prefix),
                ).fetchall()
        result = []
        for (raw_key,) in rows:
            key = str(raw_key)
            if key == ".rebrew/metadata-replication.toml":
                continue
            path = self.root / key
            if (
                Path(key).is_absolute()
                or ".." in Path(key).parts
                or not path.resolve().is_relative_to(self.root)
            ):
                raise MetadataStorageError("invalid PostgreSQL metadata path")
            result.append(path)
        return tuple(result)
