"""Project-scoped PostgreSQL persistence for managed TOML documents."""

import contextlib
import logging
import threading
from collections import OrderedDict
from typing import TYPE_CHECKING, LiteralString, NamedTuple, cast
lazy import atexit
lazy import hashlib
lazy import tomllib
lazy from collections.abc import Generator
lazy from pathlib import Path
lazy from typing import Any
lazy from urllib.parse import parse_qsl, unquote, urlparse

if TYPE_CHECKING:
    from psycopg import Connection

lazy from tomlkit.exceptions import ParseError

lazy from rebrew import __version__
lazy from rebrew.metadata.lazydoc import parse_roundtrip, render
lazy from rebrew.metadata.locking import project_transaction
lazy from rebrew.metadata.records import check_contained_leaf, resolve_contained_dir
lazy from rebrew.metadata.sqlite import MetadataStorageError, MetadataUnavailableError
lazy from rebrew.utils import (
    clone_plain,
    is_loopback_bind_host,
    is_racy_stat,
    load_tomllib,
    resolved_path,
)

logger = logging.getLogger(__name__)

_CONNECTIONS = threading.local()
#: Every pooled reader/writer connection opened by this module, so
#: :func:`close_all_connections` can release them at process exit.  Keyed by
#: ``id(connection)``; entries drop when ``reading()``/``transaction`` close
#: theirs, so the registry holds only connections actually in use.  Without
#: it a long-lived worker's thread-local connections pin their sockets for
#: the process lifetime.
_ALL_CONNECTIONS: dict[int, Any] = {}
_ALL_CONNECTIONS_LOCK = threading.Lock()
_ALL_CONNECTIONS_ATEXIT_REGISTERED = False


def _track_connection(connection: Any) -> None:
    global _ALL_CONNECTIONS_ATEXIT_REGISTERED
    with _ALL_CONNECTIONS_LOCK:
        _ALL_CONNECTIONS[id(connection)] = connection
        if not _ALL_CONNECTIONS_ATEXIT_REGISTERED:
            try:
                atexit.register(close_all_connections)
            except BaseException:
                _ALL_CONNECTIONS.pop(id(connection), None)
                raise
            _ALL_CONNECTIONS_ATEXIT_REGISTERED = True


def _untrack_connection(connection: Any) -> None:
    with _ALL_CONNECTIONS_LOCK:
        _ALL_CONNECTIONS.pop(id(connection), None)


def close_all_connections() -> None:
    """Close every tracked PostgreSQL connection (atexit / worker shutdown).

    ``reading()`` already closes its readers on the outermost exit; this
    covers a ``reading()`` block a thread never exited (its thread-local
    readers outlive the request) and any in-flight writer.  Idempotent:
    the registry empties on the first call.
    """
    with _ALL_CONNECTIONS_LOCK:
        connections = list(_ALL_CONNECTIONS.values())
        _ALL_CONNECTIONS.clear()
    for connection in connections:
        try:
            connection.close()
        except Exception as exc:
            logger.warning("PostgreSQL connection close failed during shutdown: %s", exc)


#: Keyed by ``(DSN digest, project)``: the raw DSN (with its password) must
#: not linger in a long-lived map key.
_PGSQL_PARSED_DOCS: OrderedDict[tuple[str, str, int, str], dict[str, Any]] = OrderedDict()
_PGSQL_PARSED_DOCS_MAX = 8
_PGSQL_PARSED_LOCK = threading.Lock()
_TABLE = "public.rebrew_metadata_documents"
#: Canonical-key CHECK on ``path``, matching the writer's
#: ``Path.relative_to(root).as_posix()`` (nonempty, relative, no empty/``.``/
#: ``..`` segment, no embedded NUL), the SQLite CHECK and the isolated-database
#: reader, so a hand-inserted key cannot surface through ``documents()``.
#: ``_V4_PATH_CHECK`` is the first prior form; the trailing-segment tests close
#: its ``a/.``/``a/..`` hole. They use ``right`` because PostgreSQL's
#: negative-start ``substr`` is not a tail (``substr('a/..', -3)`` is the
#: whole string), unlike SQLite's. ``_PRE_NUL_PATH_CHECK`` is the form that
#: still admitted embedded NULs (SQLite rejects them with ``instr(path,
#: char(0)) = 0``); ``position(chr(0) IN path) = 0`` closes that hole.
_V4_PATH_CHECK = (
    "path <> '' AND path NOT LIKE '/%' AND path NOT LIKE '%/' "
    "AND position('//' IN path) = 0 AND path NOT LIKE '%/./%' "
    "AND path NOT LIKE '%/../%' AND path <> '.' AND path <> '..' "
    "AND substr(path, 1, 2) <> './' AND substr(path, 1, 3) <> '../'"
)
_PRE_NUL_PATH_CHECK = _V4_PATH_CHECK + " AND right(path, 2) <> '/.' AND right(path, 3) <> '/..'"
#: Backslash = 92: keys are ``Path.as_posix()`` (forward slashes only), so a
#: ``\`` segment separator is foreign and would split listings differently
#: on Windows-facing consumers. ``_PRE_BACKSLASH_PATH_CHECK`` is the form
#: before it, a prior definition the writer upgrade may replace.
_PRE_BACKSLASH_PATH_CHECK = _PRE_NUL_PATH_CHECK + " AND position(chr(0) IN path) = 0"
_PATH_CHECK = _PRE_BACKSLASH_PATH_CHECK + " AND position(chr(92) IN path) = 0"
#: Tenant key CHECK: nonempty without NUL, matching ``validate_pgsql_settings``.
_PROJECT_CHECK = "project <> '' AND position(chr(0) IN project) = 0"
#: CHECK names and source text. The names are those PostgreSQL gave the
#: unnamed column CHECKs of older tables, so upgrades find both under one name.
_PATH_CHECK_NAME = "rebrew_metadata_documents_path_check"
_PROJECT_CHECK_NAME = "rebrew_metadata_documents_project_check"
#: Empty ``content`` is refused (SQLite v14 parity): every writer stores
#: rendered TOML or ``"\n"`` for an empty document, and an empty body parses
#: as a phantom empty store instead of a refused schema. A pre-existing
#: table without it carried a ``typeof``-only CHECK (SQLite's ``_V13`` form
#: -- name ``rebrew_metadata_documents_content_check`` over
#: ``typeof(content) = 'text'``, which PostgreSQL tables never had, so
#: :data:`_PRIOR_CONTENT_CHECKS` also admits the bare absent form below).
_CONTENT_CHECK_NAME = "rebrew_metadata_documents_content_check"
_CONTENT_CHECK = "content <> ''"
_CHECKS = {
    _PROJECT_CHECK_NAME: f"CHECK ({_PROJECT_CHECK})",
    _PATH_CHECK_NAME: f"CHECK ({_PATH_CHECK})",
    _CONTENT_CHECK_NAME: f"CHECK ({_CONTENT_CHECK})",
    "rebrew_metadata_documents_revision_check": "CHECK (revision > 0 AND revision < 9223372036854775807)",
    "rebrew_metadata_documents_schema_version_check": "CHECK (schema_version = 1)",
}
_SHA256_GENERATED = "encode(sha256(convert_to(content, 'UTF8')), 'hex')"
_DDL = f"""CREATE TABLE IF NOT EXISTS {_TABLE} (
    project TEXT NOT NULL CONSTRAINT {_PROJECT_CHECK_NAME} CHECK ({_PROJECT_CHECK}),
    path TEXT NOT NULL CONSTRAINT {_PATH_CHECK_NAME} CHECK ({_PATH_CHECK}),
    content TEXT NOT NULL CONSTRAINT {_CONTENT_CHECK_NAME} CHECK ({_CONTENT_CHECK}),
    revision BIGINT NOT NULL DEFAULT 1
        CONSTRAINT rebrew_metadata_documents_revision_check CHECK (revision > 0 AND revision < 9223372036854775807),
    schema_version INTEGER NOT NULL DEFAULT 1
        CONSTRAINT rebrew_metadata_documents_schema_version_check CHECK (schema_version = 1),
    content_sha256 TEXT GENERATED ALWAYS AS ({_SHA256_GENERATED}) STORED,
    PRIMARY KEY (project, path)
)"""
#: Prefix search for ``documents()``: the primary key btree serves
#: ``LIKE 'prefix/%'`` only under C collation (otherwise the listing scans the
#: project). ``text_pattern_ops`` indexes byte order under any collation, as
#: the prefix and range predicates need.
_INDEX_NAME = "rebrew_metadata_documents_path_prefix"
_INDEX = f"CREATE INDEX IF NOT EXISTS {_INDEX_NAME} ON {_TABLE} (project, path text_pattern_ops)"
#: Partial index for the non-recursive root listing of ``documents()``:
#: ``position('/' in path) = 0`` is no range on ``path``, so it scanned every
#: project row (SQLite parity: ``metadata_documents_path_root``).
#: ``_ensure_prefix_index`` verifies and rebuilds it with the prefix index.
_ROOT_INDEX_NAME = "rebrew_metadata_documents_path_root"
_ROOT_INDEX = (
    f"CREATE INDEX IF NOT EXISTS {_ROOT_INDEX_NAME} ON {_TABLE} (project, path text_pattern_ops) "
    "WHERE position('/' IN path) = 0"
)
#: Expression indexes on the last ``len(name) + 1`` characters of ``path``
#: per managed document name, mirroring the SQLite path-tail indexes
#: (``metadata/sqlite.py`` ``_TAIL_LENGTHS``, test-pinned to
#: ``METADATA_FILENAMES``). ``provisioned_documents_named`` filters on
#: ``right(path, len(name) + 1) = '/' || name`` (plus ``path = name`` at root),
#: which otherwise scans the project per call. The leading ``project`` column
#: scopes the lookup to one tenant, like the primary key. The trailing
#: ``path`` key plus ``INCLUDE (content_sha256)`` (the stored generated
#: digest column, SQLite parity: its v11 tail indexes carry
#: ``path, content_sha256``) makes each index covering for that query's
#: ``(path, digest)`` rows, so the server reads digests from the index
#: instead of detoasting ``content`` and re-hashing it per matched row.
#: Plain (non-unique) indexes, like SQLite's: uniqueness of ``path`` per
#: project is the primary key's job, and a UNIQUE tail key over
#: ``(project, right(path, N), path)`` could never fire beyond it (the
#: trailing ``path`` already decides uniqueness) while charging every write
#: a uniqueness check. ``_ensure_prefix_index`` rebuilds a UNIQUE-shaped
#: tail index left by an older release as this plain shape.
_TAIL_LENGTHS = (17, 18, 22)
_TAIL_INDEXES = tuple(
    (f"rebrew_metadata_documents_path_tail{length}", f"right(path, {length})")
    for length in _TAIL_LENGTHS
)
_TAIL_INDEX_DDLS = tuple(
    f"CREATE INDEX IF NOT EXISTS {name} ON {_TABLE} (project, ({expr}), path) "
    "INCLUDE (content_sha256)"
    for name, expr in _TAIL_INDEXES
)
# Literal SQL per tail length (no interpolation), each the exact expression
# its tail index carries so the planner uses it. Mirrors ``sqlite.py``
# ``_NAMED_DIGESTS_SQL``: digests read the stored generated
# ``content_sha256`` column (INCLUDEd in each tail index), so lookups
# transfer ``(path, digest)`` rows from the index, never document bodies.
# ``UNION ALL`` of the two arms, as in ``sqlite.py``: ``path = name`` and
# ``right(path, len(name)+1) = '/'||name`` are disjoint, so no dedup is
# needed and each arm rides its index instead of an OR bitmap sort.
_NAMED_DIGESTS_SQL: dict[int, LiteralString] = {
    17: (
        "SELECT path, content_sha256 "
        "FROM public.rebrew_metadata_documents "
        "WHERE project = %s AND path = %s "
        "UNION ALL "
        "SELECT path, content_sha256 "
        "FROM public.rebrew_metadata_documents "
        "WHERE project = %s AND right(path, 17) = %s "
        'ORDER BY path COLLATE "C"'
    ),
    18: (
        "SELECT path, content_sha256 "
        "FROM public.rebrew_metadata_documents "
        "WHERE project = %s AND path = %s "
        "UNION ALL "
        "SELECT path, content_sha256 "
        "FROM public.rebrew_metadata_documents "
        "WHERE project = %s AND right(path, 18) = %s "
        'ORDER BY path COLLATE "C"'
    ),
    22: (
        "SELECT path, content_sha256 "
        "FROM public.rebrew_metadata_documents "
        "WHERE project = %s AND path = %s "
        "UNION ALL "
        "SELECT path, content_sha256 "
        "FROM public.rebrew_metadata_documents "
        "WHERE project = %s AND right(path, 22) = %s "
        'ORDER BY path COLLATE "C"'
    ),
}


#: Indexes this store maintains, by name, with the DDL that creates each.
_INDEXES = (
    (_INDEX_NAME, _INDEX),
    (_ROOT_INDEX_NAME, _ROOT_INDEX),
    *((name, ddl) for (name, _expr), ddl in zip(_TAIL_INDEXES, _TAIL_INDEX_DDLS, strict=True)),
)
#: Serializes DDL on the shared table across every project in the database.
_DDL_LOCK = 7354829341
#: Same-name table copy in the session's temporary schema, built from the same
#: DDL, so the schema check is independent of the server's expression deparse.
_REFERENCE_TABLE = "pg_temp.rebrew_metadata_documents"
#: Prior path-CHECK expressions a writer may replace under ``_PATH_CHECK_NAME``.
#: Built as named constraints on the reference table so their deparsed form
#: matches what ``pg_get_expr`` returns for a live table still on that form.
_PRIOR_PATH_CHECKS = (
    ("rebrew_metadata_documents_v4_path_check", _V4_PATH_CHECK),
    ("rebrew_metadata_documents_pre_nul_path_check", _PRE_NUL_PATH_CHECK),
    ("rebrew_metadata_documents_pre_backslash_path_check", _PRE_BACKSLASH_PATH_CHECK),
)
#: Prior content-CHECK expression a writer may replace under
#: ``_CONTENT_CHECK_NAME``: the ``typeof``-only form, which PostgreSQL
#: tables never carried (those upgrade by the absent-CHECK path in
#: ``_upgrade_schema``). Kept so a table carrying it under this name is
#: replaced, not refused as drift.
#: Prior revision-CHECK expression a writer may replace under
#: ``rebrew_metadata_documents_revision_check``: the pre-cap form.
_PRIOR_REVISION_CHECKS = (("rebrew_metadata_documents_pre_cap_revision_check", "revision > 0"),)
_PRIOR_CONTENT_CHECKS = (
    ("rebrew_metadata_documents_pre_empty_content_check", "typeof(content) = 'text'"),
)
# ``attgenerated`` pins the digest column as server-computed: a plain
# ``content_sha256 TEXT`` column has the same name/type/notnull tuple, and
# without it ``_present`` would accept a table where the writers (which
# never name the column) leave it NULL and a hand UPDATE can pair content
# with a decoy digest the readers then trust as the generated one.
_COLUMNS_SQL = (
    "SELECT attname, format_type(atttypid, atttypmod), attnotnull, attgenerated FROM pg_attribute "
    "WHERE attrelid = to_regclass(%s) AND attnum > 0 AND NOT attisdropped "
    "ORDER BY attnum"
)
# ``write_text`` omits ``revision`` from its INSERT and relies on its default.
_DEFAULTS_SQL = (
    "SELECT attname, pg_get_expr(adbin, adrelid) FROM pg_attribute "
    "LEFT JOIN pg_attrdef ON adrelid = attrelid AND adnum = attnum "
    "WHERE attrelid = to_regclass(%s) AND attname IN ('revision', 'schema_version') "
    "ORDER BY attname"
)
# indkey is index order, attnum table order; ordering by attnum would accept
# PRIMARY KEY (path, project), which ON CONFLICT (project, path) does not
# infer. indisvalid rejects a key a failed build left invalid; attnotnull a
# key over a nullable column.
_PRIMARY_KEY_SQL = (
    "SELECT a.attname FROM pg_index i "
    "JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord) ON true "
    "JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum "
    "WHERE i.indrelid = to_regclass(%s) AND i.indisprimary AND i.indisvalid "
    "AND a.attnotnull "
    "ORDER BY k.ord"
)
# convalidated: a CHECK added NOT VALID was never checked against existing rows.
_VALID_CHECKS_SQL = (
    "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
    "WHERE conrelid = to_regclass(%s) AND contype = 'c' AND convalidated "
    "ORDER BY pg_get_constraintdef(oid)"
)
# Expression only: ``pg_get_constraintdef`` appends " NOT VALID" to an
# unvalidated CHECK, which the upgrade validates instead of refusing.
_NAMED_CHECKS_SQL = (
    "SELECT conname, pg_get_expr(conbin, conrelid) FROM pg_constraint "
    "WHERE conrelid = to_regclass(%s) AND contype = 'c'"
)
# One row per table index: validity, access method, each key's definition
# (column name or deparsed expression) and operator class, partial predicate.
_INDEX_SHAPES_SQL = (
    "SELECT c.relname, i.indisvalid, i.indisunique, am.amname, "
    "ARRAY(SELECT pg_get_indexdef(i.indexrelid, k, true) "
    "FROM generate_series(1, i.indnatts) AS k ORDER BY k), "
    "ARRAY(SELECT o.opcname FROM unnest(i.indclass) WITH ORDINALITY AS u(oid, ord) "
    "JOIN pg_opclass o ON o.oid = u.oid ORDER BY u.ord), "
    "pg_get_expr(i.indpred, i.indrelid, true) "
    "FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
    "JOIN pg_am am ON am.oid = c.relam "
    "WHERE i.indrelid = to_regclass(%s)"
)


class _Reference(NamedTuple):
    """Catalog answers for a table built from this module's DDL."""

    table: tuple[Any, ...]
    checks: dict[str, str]
    prior_path_checks: frozenset[str]
    prior_content_checks: frozenset[str]
    prior_revision_checks: frozenset[str]
    indexes: dict[str, tuple[Any, ...]]


#: Keyed by DSN digest and server version: releases and DSN session settings
#: (``search_path``) can both change the deparse. The digest keeps the DSN
#: password out of a long-lived map key. Locked: schema checks from
#: verify/dashboard workers share the map, and an unlocked check-then-store
#: races the dict under free-threaded builds (and double-builds the temp
#: table on one connection).
_REFERENCES: dict[tuple[str, int], _Reference] = {}
_REFERENCES_LOCK = threading.Lock()
_REFERENCES_MAX = 8


def _dsn_digest(dsn: str) -> str:
    """Digest *dsn* for cache keys, so a password never lingers in a key."""
    return hashlib.sha256(dsn.encode("utf-8")).hexdigest()


def _table_shape(connection: Any, table: str) -> tuple[Any, ...]:
    """Columns, defaults, primary key and validated CHECKs of *table*."""
    return tuple(
        connection.execute(sql, (table,)).fetchall()
        for sql in (_COLUMNS_SQL, _DEFAULTS_SQL, _PRIMARY_KEY_SQL, _VALID_CHECKS_SQL)
    )


def _index_shapes(connection: Any, table: str) -> dict[str, tuple[Any, ...]]:
    return {
        str(row[0]): tuple(row[1:])
        for row in connection.execute(_INDEX_SHAPES_SQL, (table,)).fetchall()
    }


def _reference(connection: Any, dsn: str) -> _Reference:
    """Build the table and its indexes in ``pg_temp``, read the catalog, drop them.

    Needs the database's TEMPORARY privilege and a writable transaction once
    per process, DSN and server version.  Nothing persists: the copy is
    dropped in the same transaction (or savepoint), and a failure rolls it back.
    """
    key = (_dsn_digest(dsn), int(connection.info.server_version))
    with _REFERENCES_LOCK:
        cached = _REFERENCES.get(key)
        if cached is not None:
            return cached
        # Hold the lock across the temp-table build: concurrent leaders on
        # one connection would CREATE/DROP the same ``pg_temp`` name, and
        # the map store must not race a free-threaded resize. Builds are
        # once per (DSN, server version).
        with connection.transaction():
            connection.execute(_DDL.replace(_TABLE, _REFERENCE_TABLE))
            for _name, ddl in _INDEXES:
                connection.execute(ddl.replace(_TABLE, _REFERENCE_TABLE))
            table = _table_shape(connection, _REFERENCE_TABLE)
            indexes = _index_shapes(connection, _REFERENCE_TABLE)
            for prior_name, prior_expr in (
                *_PRIOR_PATH_CHECKS,
                *_PRIOR_CONTENT_CHECKS,
                *_PRIOR_REVISION_CHECKS,
            ):
                connection.execute(
                    f"ALTER TABLE {_REFERENCE_TABLE} ADD CONSTRAINT {prior_name} "
                    f"CHECK ({prior_expr})"
                )
            checks = dict(connection.execute(_NAMED_CHECKS_SQL, (_REFERENCE_TABLE,)).fetchall())
            connection.execute(f"DROP TABLE {_REFERENCE_TABLE}")
        reference = _Reference(
            table=table,
            checks={name: str(checks[name]) for name in _CHECKS},
            prior_path_checks=frozenset(
                str(checks[prior_name]) for prior_name, _expr in _PRIOR_PATH_CHECKS
            ),
            prior_content_checks=frozenset(
                str(checks[prior_name]) for prior_name, _expr in _PRIOR_CONTENT_CHECKS
            ),
            prior_revision_checks=frozenset(
                str(checks[prior_name]) for prior_name, _expr in _PRIOR_REVISION_CHECKS
            ),
            indexes={name: indexes[name] for name, _ddl in _INDEXES},
        )
        if key not in _REFERENCES and len(_REFERENCES) >= _REFERENCES_MAX:
            _REFERENCES.pop(next(iter(_REFERENCES)))
        _REFERENCES[key] = reference
        return reference


def _stale_indexes(connection: Any, reference: _Reference) -> list[tuple[str, str]]:
    shapes = _index_shapes(connection, _TABLE)
    return [(name, ddl) for name, ddl in _INDEXES if shapes.get(name) != reference.indexes[name]]


def _connection_dead(connection: Any) -> bool:
    """Whether a pooled connection is known closed/broken and must not be reused.

    psycopg marks a connection ``closed`` once its socket is gone or it was
    closed locally; a connection mid-transaction reports an ``INERROR``
    transaction status after a server error. A merely idle connection is
    neither, so live pooled readers are untouched. Duck-typed with
    ``getattr`` defaults: test doubles need no attribute.
    """
    if getattr(connection, "closed", False):
        return True
    # ``INERROR`` is psycopg's enum member name; compare by name so this
    # module needs no import of the enum (the driver loads lazily).
    status = getattr(connection, "status", None)
    return status is not None and str(status).endswith(".INERROR")


def _clear_present_cache(connection: Any) -> None:
    cache = getattr(connection, "_rebrew_present_cache", None)
    if isinstance(cache, dict):
        with contextlib.suppress(AttributeError, TypeError):
            cache.pop(id(connection), None)


def _ensure_prefix_index(connection: Any, reference: _Reference) -> None:
    """Create the prefix, root-partial and path-tail indexes, rebuilding wrong ones.

    ``CREATE INDEX IF NOT EXISTS`` alone cannot repair an index left invalid
    by a failed build, or a same-name index over other columns, operator
    classes, expression or predicate: the name exists, so the create no-ops.
    Each index whose catalog shape differs from the reference copy's is
    dropped and recreated.  The DDL lock (shared by every project in the
    database) is taken only when one differs, and the shapes are read again
    under it, so a transaction on a correct table takes no global lock.
    """
    if not _stale_indexes(connection, reference):
        return
    connection.execute("SELECT pg_advisory_xact_lock(%s)", (_DDL_LOCK,))
    for name, ddl in _stale_indexes(connection, reference):
        connection.execute(f"DROP INDEX IF EXISTS public.{name}")
        connection.execute(ddl)


#: libpq ``sslmode`` values that refuse a cleartext fallback. ``prefer`` /
#: ``allow`` / ``disable`` (and an omitted mode, which is ``prefer`` in
#: libpq) can still speak plain TCP to a remote server.
_SECURE_SSLMODES = frozenset({"require", "verify-ca", "verify-full"})


def _pgsql_dsn_params(dsn: str) -> dict[str, str]:
    """Parse a libpq URI or keyword DSN into a lowercase-key map (best effort).

    Enough to read ``host`` / ``hostaddr`` / ``sslmode`` / ``service`` for the
    transport gate. Quoted keyword values and ``pg_service.conf`` contents are
    not expanded: a ``service=`` DSN still needs an explicit secure
    ``sslmode`` in the string so the gate is visible without opening the
    service file.
    """
    stripped = dsn.strip()
    lower = stripped.casefold()
    if lower.startswith(("postgres://", "postgresql://")):
        parts = urlparse(stripped)
        params = {
            key.casefold(): value for key, value in parse_qsl(parts.query, keep_blank_values=True)
        }
        if parts.hostname:
            params.setdefault("host", unquote(parts.hostname))
        return params
    params: dict[str, str] = {}
    for token in stripped.split():
        if "=" not in token:
            continue
        key, _, value = token.partition("=")
        params[key.casefold()] = value
    return params


def _pgsql_host_is_local(host: str | None, *, has_hostaddr: bool) -> bool:
    """True for loopback, Unix-domain sockets, or the default local socket."""
    if not host:
        # No host and no hostaddr → libpq's default Unix socket / localhost.
        return not has_hostaddr
    if host.startswith("/"):
        return True
    # ``is_loopback_bind_host`` (utils) is the leaf twin of
    # ``config.env.is_loopback_host``; ``config`` would cycle through
    # ``metadata.storage`` back to this module.
    return is_loopback_bind_host(host)


def _require_pgsql_tls(dsn: str) -> None:
    """Refuse a non-loopback DSN that does not force TLS (``sslmode`` require+)."""
    params = _pgsql_dsn_params(dsn)
    sslmode = (params.get("sslmode") or "").casefold()
    if sslmode in _SECURE_SSLMODES:
        return
    host = params.get("hostaddr") or params.get("host")
    # A bare ``service=`` name hides the host in ``pg_service.conf``; require
    # the secure mode in the project DSN so a cloned tree cannot opt into
    # cleartext by omitting it from the service file alone.
    if "service" in params and host is None:
        raise ValueError(
            "[metadata.pgsql].dsn must set sslmode=require (or verify-ca/verify-full) "
            "when using a libpq service name; loopback and Unix-socket hosts may omit it"
        )
    if _pgsql_host_is_local(host, has_hostaddr="hostaddr" in params):
        return
    raise ValueError(
        "[metadata.pgsql].dsn must set sslmode=require (or verify-ca/verify-full) "
        "for a non-loopback host; plain libpq (prefer/allow/disable) is refused"
    )


def validate_pgsql_settings(raw: Any) -> None:
    """Require an explicit connection, stable project namespace, and TLS off-loopback."""
    if not isinstance(raw, dict) or set(raw) != {"dsn", "project"}:
        raise ValueError("[metadata.pgsql] requires only dsn and project")
    for key in ("dsn", "project"):
        if not isinstance(raw[key], str) or not raw[key].strip() or "\0" in raw[key]:
            raise ValueError(f"[metadata.pgsql].{key} must be a nonempty string without NUL")
    _require_pgsql_tls(raw["dsn"])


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
            _untrack_connection(conn)
            try:
                conn.close()
            except Exception as exc:
                logger.warning("PostgreSQL reader close failed: %s", exc)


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
            if active is not None and not _connection_dead(active):
                yield cast("Connection[tuple[str | int, ...]]", active)
                return
            readers: dict[tuple[str, str], Any] | None = getattr(_CONNECTIONS, "readers", None)
            if readers is not None:
                pooled = readers.get(self.identity)
                if pooled is not None and _connection_dead(pooled):
                    # A pooled reader whose server side died (restart,
                    # failover, idle timeout) would fail every later read
                    # in this thread/``reading()`` block with the same
                    # wedged handle; drop it so the block reconnects once.
                    readers.pop(self.identity, None)
                    _untrack_connection(pooled)
                    try:
                        pooled.close()
                    except Exception as exc:
                        logger.warning("dead PostgreSQL pooled reader close failed: %s", exc)
                    pooled = None
                if pooled is None:
                    pooled = driver.connect(self.dsn, connect_timeout=30, autocommit=True)
                    try:
                        # statement_timeout bounds one statement; idle_in_transaction
                        # bounds a writer stuck on an advisory lock (which
                        # statement_timeout cannot: no statement runs while waiting).
                        pooled.execute("SET statement_timeout = '30s'")
                        pooled.execute("SET idle_in_transaction_session_timeout = '30s'")
                    except BaseException:
                        # A half-set-up pooled connection must not leak its
                        # socket or enter the pool: close it here (the
                        # non-pooled branch below closes via ``with``).
                        try:
                            pooled.close()
                        except Exception as close_exc:
                            logger.warning(
                                "half-set-up PostgreSQL connection close failed: %s", close_exc
                            )
                        raise
                    _track_connection(pooled)
                    readers[self.identity] = pooled
                yield cast("Connection[tuple[str | int, ...]]", pooled)
                return
            with driver.connect(self.dsn, connect_timeout=30, autocommit=True) as connection:
                connection.execute("SET statement_timeout = '30s'")
                connection.execute("SET idle_in_transaction_session_timeout = '30s'")
                yield cast("Connection[tuple[str | int, ...]]", connection)
        except driver.OperationalError as exc:
            # Chain the exception type, not its message (may hold DSN/password
            # text), so callers tell refused connections from auth/schema
            # failures without leaking secrets.
            raise MetadataUnavailableError(
                f"PostgreSQL metadata backend unavailable ({type(exc).__name__})"
            ) from exc
        except driver.Error as exc:
            # Server diagnostics can contain connection passwords or document content.
            raise MetadataStorageError(
                f"PostgreSQL metadata operation failed ({type(exc).__name__})"
            ) from exc

    def _present(self, connection: Any) -> bool:
        # Validation costs four catalog queries; cache the verdict per
        # connection id (no object pinning) so _row() skips it. The advisory
        # lock serializes DDL, so it cannot go stale mid-transaction; a fresh
        # connection re-validates.
        cache: dict[int, bool] = getattr(connection, "_rebrew_present_cache", None) or {}
        if id(connection) in cache:
            return cache[id(connection)]
        result = self._present_uncached(connection)
        # Cache only a validated schema. Caching False would remember a failed
        # catalog read ("unavailable"), and the next call would skip
        # validation and read a bad or not-yet-visible schema as empty.
        if result:
            cache[id(connection)] = result
            with contextlib.suppress(AttributeError, TypeError):
                connection._rebrew_present_cache = cache
        return result

    def _present_uncached(self, connection: Any) -> bool:
        if connection.execute("SELECT to_regclass(%s)", (_TABLE,)).fetchone()[0] is None:
            return False
        # Exact DDL comparison, as in SQLite: ordered columns, the defaults
        # ``write_text`` relies on, the (project, path) primary key behind
        # ON CONFLICT and the validated CHECKs must equal a copy built from
        # this DDL on this server. Counts alone would accept a wrong-column
        # key or ``revision < 0``; a table predating the current path CHECK
        # is rejected here and upgraded by ``transaction``.
        reference = _reference(connection, self.dsn)
        if _table_shape(connection, _TABLE) != reference.table:
            raise MetadataStorageError("unsupported PostgreSQL metadata schema")
        # Indexes aid performance, not integrity: a missing or invalid one
        # must not brick reads; writers repair them.
        return True

    def _upgrade_schema(self, connection: Any) -> None:
        """Bring an older table up to ``_DDL`` plus its indexes, in place.

        Runs inside the caller's transaction under the DDL lock.  Each CHECK
        is looked up by name.  A missing one is added ``NOT VALID`` and then
        validated: validation scans existing rows and fails if any violates
        it, which rolls the whole transaction back and leaves the table as it
        was (reject, never drop rows).  A prior path CHECK (v4, or the
        trailing-segment form that still admitted NULs) or prior content
        CHECK (the ``typeof``-only form) is dropped and the current one
        added under the same name in the same transaction.  A CHECK under
        one of these names with any other definition is drift this upgrade
        does not own, and is refused.  Missing ``DEFAULT 1`` values on
        ``revision``/``schema_version`` are restored, a plain (non-generated)
        ``content_sha256`` column is replaced by the generated one, and the
        indexes are ensured (see :func:`_ensure_prefix_index`).
        """
        connection.execute("SELECT pg_advisory_xact_lock(%s)", (_DDL_LOCK,))
        try:
            reference = _reference(connection, self.dsn)
            # SET DEFAULT on a column that already has it is a no-op.
            for column in ("revision", "schema_version"):
                connection.execute(f"ALTER TABLE {_TABLE} ALTER COLUMN {column} SET DEFAULT 1")
            # Stored generated digest column (SQLite content_sha256 parity):
            # a table predating it gains it in place; the server computes
            # every existing row's value from its own content, so no row
            # can fail it. IF NOT EXISTS keeps a current table a no-op.
            # A plain (non-generated) digest column is drift ``_present``
            # refuses: drop and re-add it generated, which loses nothing --
            # its values are recomputable from ``content`` and the server
            # recomputes them. CASCADE drops the path-tail indexes that
            # INCLUDE it; ``_ensure_prefix_index`` below recreates them.
            digest_generated = {
                str(name): str(generated)
                for name, _type, _notnull, generated in connection.execute(
                    _COLUMNS_SQL, (_TABLE,)
                ).fetchall()
            }
            if digest_generated.get("content_sha256", "s") != "s":
                connection.execute(f"ALTER TABLE {_TABLE} DROP COLUMN content_sha256 CASCADE")
            connection.execute(
                f"ALTER TABLE {_TABLE} ADD COLUMN IF NOT EXISTS content_sha256 "
                f"TEXT GENERATED ALWAYS AS ({_SHA256_GENERATED}) STORED"
            )
            present = dict(connection.execute(_NAMED_CHECKS_SQL, (_TABLE,)).fetchall())
            # ``pg_get_constraintdef`` spells each validated CHECK as
            # ``CHECK <expression>``; keep that form for the comparison
            # below (``reference.checks`` holds the bare expression form).
            validated = {
                str(definition).removeprefix("CHECK ")
                for (definition,) in connection.execute(_VALID_CHECKS_SQL, (_TABLE,)).fetchall()
            }
            priors: dict[str, frozenset[str]] = {
                _PATH_CHECK_NAME: reference.prior_path_checks,
                _CONTENT_CHECK_NAME: reference.prior_content_checks,
                "rebrew_metadata_documents_revision_check": reference.prior_revision_checks,
            }
            for name, source in _CHECKS.items():
                found = present.get(name)
                if found is not None and found != reference.checks[name]:
                    if found not in priors.get(name, frozenset()):
                        raise MetadataStorageError("unsupported PostgreSQL metadata schema")
                    connection.execute(f"ALTER TABLE {_TABLE} DROP CONSTRAINT {name}")
                    found = None
                if found is None:
                    connection.execute(
                        f"ALTER TABLE {_TABLE} ADD CONSTRAINT {name} {source} NOT VALID"
                    )
                    connection.execute(f"ALTER TABLE {_TABLE} VALIDATE CONSTRAINT {name}")
                elif reference.checks[name] not in validated:
                    # Present but never validated (added ``NOT VALID`` by an
                    # earlier crashed writer): validate now. An already
                    # validated CHECK needs no re-scan of every row.
                    connection.execute(f"ALTER TABLE {_TABLE} VALIDATE CONSTRAINT {name}")
        except MetadataStorageError:
            raise
        except Exception as exc:
            raise MetadataStorageError("unsupported PostgreSQL metadata schema") from exc
        _ensure_prefix_index(connection, reference)
        _clear_present_cache(connection)

    def _fetch_doc_row(
        self, query: LiteralString, *, rev_idx: int = 0, schema_idx: int = 1
    ) -> tuple[Any, ...] | None:
        with self._connection() as connection:
            if not self._present(connection):
                return None
            row = connection.execute(query, (self.project, self.key)).fetchone()
            if row is None:
                return None
            if row[schema_idx] != 1 or int(row[rev_idx]) < 1:
                raise MetadataStorageError("unsupported PostgreSQL metadata schema")
            return row

    def _row(self) -> tuple[str, int] | None:
        row = self._fetch_doc_row(
            "SELECT content, revision, schema_version FROM public.rebrew_metadata_documents "
            "WHERE project = %s AND path = %s",
            rev_idx=1,
            schema_idx=2,
        )
        return (str(row[0]), int(row[1])) if row is not None else None

    def _revision(self) -> tuple[int, str] | None:
        """Read the revision and the server-side content digest, without the body."""
        row = self._fetch_doc_row(
            "SELECT revision, schema_version, content_sha256 "
            "FROM public.rebrew_metadata_documents WHERE project = %s AND path = %s"
        )
        return (int(row[0]), str(row[2])) if row is not None else None

    def _revision_meta(self) -> int | None:
        """Read revision and validate schema_version without detoasting or hashing content."""
        row = self._fetch_doc_row(
            "SELECT revision, schema_version FROM public.rebrew_metadata_documents "
            "WHERE project = %s AND path = %s"
        )
        return int(row[0]) if row is not None else None

    def read(
        self,
        description: str,
        *,
        validate: Any = None,
        roundtrip: bool = False,
        clone: bool = True,  # ruff: ignore[unused-method-argument] -- protocol parity; cache hits always clone
    ) -> dict[str, Any]:
        """Read and validate without creating tables or rows."""
        if not roundtrip:
            cache_key: tuple[str, str, int, str] | None = None
            # Use the cross-call cache only outside a transaction, so
            # uncommitted writes are never served or cached.
            if self.identity not in _connections():
                meta = self._revision()
                if meta is None:
                    return {}
                rev, sha = meta
                cache_key = (
                    _dsn_digest(str(self.identity)),
                    self.key,
                    rev,
                    sha,
                )
                with _PGSQL_PARSED_LOCK:
                    hit = _PGSQL_PARSED_DOCS.get(cache_key)
                    if hit is not None:
                        _PGSQL_PARSED_DOCS.move_to_end(cache_key)
                if hit is not None:
                    # Never hand out the cached parse (as in SQLite): a
                    # reader mutating it would corrupt others' entry.
                    # Verify the fetched body against the probe digest
                    # before trusting the cache, as ``digest()`` and
                    # ``read()`` do below: the cached parse is keyed by
                    # the probe row, so a hand UPDATE pairing new content
                    # with the old generated digest (or a probe/read race
                    # committing between them) must re-parse the fresh
                    # body, never serve the stale parse.
                    body = self._row()
                    if body is not None and (
                        hashlib.sha256(body[0].encode("utf-8")).hexdigest() == cache_key[3]
                    ):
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
            # Do not cache under the probe's key if a commit landed between
            # probe and read (delete + recreate can reuse the revision).
            if (
                cache_key is not None
                and hashlib.sha256(row[0].encode("utf-8")).hexdigest() == cache_key[3]
            ):
                with _PGSQL_PARSED_LOCK:
                    # A peer may have stored this key meanwhile; keep one
                    # cache-owned object, as SQLite does.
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
        # As ``SqliteStore._provisioned``: internal ``.rebrew/`` rows
        # (replication state) alone do not make a populated store, so a
        # never-migrated project reads as unprovisioned, not authoritatively
        # empty. The case-sensitive C-collation range is the exact complement
        # of ``.rebrew/`` on the ``text_pattern_ops`` index (``< '.rebrew/'``
        # catches lesser paths, ``>= '.rebrew0'`` those above ``/`` there).
        # ``UNION ALL`` arms, not ``OR``: each arm is a range the
        # ``(project, path text_pattern_ops)`` index serves, whereas
        # ``OR`` bitmap-scans every project row on the internal-only
        # path this probe exists to avoid.
        row = connection.execute(
            "SELECT 1 FROM public.rebrew_metadata_documents WHERE project = %s "
            'AND path COLLATE "C" < %s '
            "UNION ALL "
            "SELECT 1 FROM public.rebrew_metadata_documents WHERE project = %s "
            'AND path COLLATE "C" >= %s LIMIT 1',
            (self.project, ".rebrew/", self.project, ".rebrew0"),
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
                    (self.project, name, self.project, "/" + name),
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT path, content_sha256 "
                    "FROM public.rebrew_metadata_documents "
                    "WHERE project = %s AND path = %s "
                    "UNION ALL "
                    "SELECT path, content_sha256 "
                    "FROM public.rebrew_metadata_documents "
                    "WHERE project = %s AND right(path, length(%s) + 1) = %s "
                    'ORDER BY path COLLATE "C"',
                    (self.project, name, self.project, name, "/" + name),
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
                    # A table predating the current path CHECK, with its v4
                    # form, or missing a default: upgrade under the DDL lock
                    # and re-validate; other drift raises.
                    self._upgrade_schema(connection)
                    present = self._present(connection)
                if present:
                    # ``_present`` ignores indexes, so a missing or invalid one
                    # would leave ``documents()`` scanning forever. Checking
                    # correct ones costs one catalog read, no lock.
                    _ensure_prefix_index(connection, _reference(connection, self.dsn))
                else:
                    # Serialize first-use DDL across projects sharing the same database.
                    connection.execute("SELECT pg_advisory_xact_lock(%s)", (_DDL_LOCK,))
                    connection.execute(_DDL)
                    for _name, ddl in _INDEXES:
                        connection.execute(cast("LiteralString", ddl))
                    # Clear any connection-local schema validation after DDL.
                    _clear_present_cache(connection)
                lock = int.from_bytes(
                    hashlib.sha256(self.project.encode("utf-8")).digest()[:8], "big", signed=True
                )
                connection.execute("SELECT pg_advisory_xact_lock(%s)", (lock,))
                _track_connection(connection)
                _connections()[self.identity] = connection
                try:
                    yield
                finally:
                    _connections().pop(self.identity, None)
                    _untrack_connection(connection)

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
            # Half-open ranges on (project, path), as in SQLite:
            # [``prefix``/ , ``prefix``0) is exactly the paths under
            # ``prefix/`` (``/`` 0x2F, ``0`` 0x30), case-sensitive, no LIKE so
            # no escaping. This holds only in byte (C) order: linguistic
            # collations ignore punctuation at primary strength, letting
            # ``my_dir-…``/``my_dir0…`` in and ``my_dir/…`` out. Spell the
            # collation on every comparison and ORDER BY (SQLite's BINARY
            # default does this); the ``text_pattern_ops`` index serves these
            # ranges, unlike the column-collation PK.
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
                # ``prefix`` sorts before ``prefix/`` in C order, so the
                # UNION ALL of the exact row and the range arm is already
                # ordered: each arm rides the ``text_pattern_ops`` index in
                # order with no sort, unlike the ``OR`` form (SQLite parity:
                # ``SqliteStore.documents``).
                rows = connection.execute(
                    "SELECT path FROM public.rebrew_metadata_documents "
                    "WHERE project = %s AND path = %s "
                    "UNION ALL "
                    "SELECT path FROM public.rebrew_metadata_documents WHERE project = %s "
                    'AND path COLLATE "C" >= %s AND path COLLATE "C" < %s '
                    'ORDER BY path COLLATE "C"',
                    (self.project, prefix, self.project, prefix + "/", prefix + "0"),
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
        dir_cache: dict[str, tuple[Path, bool]] = {"": (resolved_root, True)}

        for (raw_key,) in rows:
            key = str(raw_key)
            if key == ".rebrew/metadata-replication.toml":
                continue
            path = self.root / key
            # As in SQLite: writer keys are nonempty with no empty/``.``/``..``
            # segment. ``""`` (``position('/' in '') = 0``) surfaced as the
            # project root on a flat listing.
            if (
                not key
                or any(part in ("", ".", "..") for part in key.split("/"))
                or Path(key).is_absolute()
            ):
                raise MetadataStorageError("invalid PostgreSQL metadata path")
            parent_rel, sep, name = key.rpartition("/")
            parent, parent_exists = (
                resolve_contained_dir(
                    resolved_root, parent_rel, dir_cache, "invalid PostgreSQL metadata path"
                )
                if sep
                else (resolved_root, True)
            )
            if parent_exists:
                check_contained_leaf(
                    resolved_root, parent, name, "invalid PostgreSQL metadata path"
                )
            result.append(path)
        return tuple(result)
