"""Read-only HTTP dashboard over live project coverage or portable snapshots.

Live views derive from canonical metadata, source bindings, inventory, binaries
and link evidence. No coverage export or database configuration is required.
Portable mode is explicit (Dashboard(..., snapshots=True) / --snapshots).
Every response pins immutable snapshots and failed-target diagnostics together.
Healthy targets remain readable when siblings fail; health then says degraded.

Endpoints
---------
``GET /``                       → accessible HTML shell
``GET /app.js``                 → deferred dashboard client
``GET /views.js``               → lazy Sections/Globals/History chunk, imported on first use
``GET /favicon.svg``            → content-hashed favicon
``GET /og.svg``                 → content-hashed share card
``GET /api/bootstrap``          → targets, failures and first target summary/functions
``GET /api/health``             → uncached liveness, readable target count and server totals
``GET /api/metrics``            → uncached Prometheus text exposition of the server totals
``GET /api/targets``            → readable targets and per-target failures
``GET /api/summary?target=``    → function stats and coverage
``GET /api/functions?target=``  → functions (status/module/q/limit/offset)
``GET /api/sections?target=``    → section cells and byte buckets
``GET /api/globals?target=``    → data rows (module/q/limit/offset)
``GET /api/history?target=``    → durable status transitions (q/limit/offset)

Target-scoped routes require a target (400 when absent, 404 when unknown).
Status filters use the shared vocabulary. A present empty module matches blank
module fields. Search matches names/symbols literally or a hexadecimal address.
Functions, globals and history use count/total/limit/offset/paged envelopes;
section/target lists are unpaged. Limits default to 100, clamp to 5000; invalid
or negative offsets become zero. Rows use shared cols arrays and compact JSON.

Methods are GET/HEAD only: known paths reject other methods with 405 and Allow;
unknown paths return 404. All errors have error/code fields. Host validation,
CSP, no-sniff headers and escaped correlated logs protect the loopback service.
Non-loopback binds warn at startup; source paths and detailed input errors are
withheld from remote clients. There is no authentication. Connections have a
30-second keep-alive deadline and a 64-handler cap; overload returns 503 with
Retry-After. Request bodies are never read and force connection closure.

Every request runs under one W3C trace-context span, continuing a caller's
``traceparent`` when it sends one; the access and error log lines carry the
span's trace id, and ``REBREW_OTLP_ENDPOINT`` exports the spans over OTLP/HTTP
(see ``rebrew.telemetry``, mirroring ``rebrew ops serve``).

Successful responses negotiate zstd, then br, then gzip with quality weights. ETags key
on the live input version or portable file state plus the exact route/query;
health is no-store. Static assets are content-hashed and precompressed. The
served client drops its full-line comments (they stay in the source).
See PERFORMANCE.md for measured wire sizes. Tests enforce the wire budget.
Reload re-reads the live view; view/target/filter navigation is stored in the
URL hash. Details, API schema and transfer measurements live in
COVERAGE_DOCUMENT.md, dashboard-api.yaml and PERFORMANCE.md.
"""

from __future__ import annotations

import logging
import re
import threading
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, ClassVar, override
lazy import errno
lazy import gzip
lazy import hashlib
lazy import json
lazy import math
lazy import os
lazy import signal
lazy import socket
lazy import sys
lazy import time
lazy import traceback
lazy import unicodedata
lazy import weakref
lazy import zlib
lazy from collections import deque
lazy from collections.abc import Callable, Generator, Mapping, Sequence
lazy from compression import zstd
lazy from email.utils import formatdate
lazy from pathlib import Path
lazy from types import MappingProxyType
lazy from urllib.parse import parse_qs, urlparse

import typer
lazy import msgspec
lazy from rich.markup import escape

from rebrew import __version__, telemetry
from rebrew.cli import RootOption, console, error_exit, json_print, option_default, require_root
from rebrew.coverage.dashboard_assets import (
    APP_JS_BYTES,
    APP_JS_ETAG,
    APP_JS_VERSION,
    APP_JS_WIRE,
    BOOT_GUARD_HASH,
    CACHE_IMMUTABLE,
    CACHE_REVALIDATE,
    FAVICON_ETAG,
    FAVICON_SVG,
    FAVICON_SVG_BYTES,
    FAVICON_VERSION,
    INDEX_ETAG,
    INDEX_HTML,
    INDEX_HTML_BYTES,
    SOCIAL_ETAG,
    SOCIAL_SVG,
    SOCIAL_SVG_BYTES,
    SOCIAL_VERSION,
    VIEWS_JS_BYTES,
    VIEWS_JS_ETAG,
    VIEWS_JS_VERSION,
    VIEWS_JS_WIRE,
    app_js_br,
    app_js_deflate,
    app_js_gzip,
    app_js_zstd,
    favicon_br,
    favicon_deflate,
    favicon_gzip,
    favicon_zstd,
    index_html_br,
    index_html_deflate,
    index_html_gzip,
    index_html_zstd,
    social_br,
    social_deflate,
    social_gzip,
    social_zstd,
    views_js_br,
    views_js_deflate,
    views_js_gzip,
    views_js_zstd,
)
lazy from rebrew.compression import WireEncoding, precompress
lazy from rebrew.coverage.project import (
    ProjectCoverageError,
    ProjectCoverageView,
    load_project_coverage,
)
lazy from rebrew.coverage.toml import (
    CoverageSnapshot,
    CoverageTomlError,
    Function,
    Global,
    load_all_coverage_from,
)
lazy from rebrew.metadata.bindings import FUNCTION_KINDS as FUNCTION_KINDS
lazy from rebrew.metadata.functions import canonical_status
lazy from rebrew.utils import (
    SECURITY_HEADERS as _SECURITY_HEADERS,
)
lazy from rebrew.utils import (
    allowed_hosts_for as _shared_allowed_hosts_for,
)
lazy from rebrew.utils import (
    escape_log_text,
    floor_pct,
    fold_host,
    html_safe_text,
    is_loopback_bind_host,
    parse_header_q,
    preset_module_key,
    redact_log_personal_data,
    replace_lone_surrogates,
)
lazy from rebrew.utils import (
    local_interface_ips as _local_interface_ips_impl,
)
lazy from rebrew.workspace import VA_MAX
lazy from rebrew.workspace.status import COVERAGE_DB_STATUSES

log = logging.getLogger(__name__)

_REQUEST_ID_VALUE = 0
_DEFAULT_LIMIT = 100
_MAX_LIMIT = 5000
#: Query vocabularies of the target-scoped routes (``docs/dashboard-api.yaml``):
#: a name outside its route's vocabulary answers 400 ``invalid_status``,
#: like a status outside the filter vocabulary. ``/api/summary`` and
#: ``/api/sections`` declare only ``target``, so ``limit``/``offset`` (and any
#: typo) are refused there rather than silently ignored.
_SUMMARY_QUERY_PARAMS = frozenset({"target"})
_SECTION_QUERY_PARAMS = frozenset({"target"})
_FUNCTION_QUERY_PARAMS = frozenset({"target", "status", "module", "q", "limit", "offset"})
_GLOBAL_QUERY_PARAMS = frozenset({"target", "module", "q", "limit", "offset"})
_HISTORY_QUERY_PARAMS = frozenset({"target", "q", "limit", "offset"})
#: Maximum function rows in the bootstrap response. Pagination resumes at loadedCount.
_BOOTSTRAP_FUNCTION_LIMIT = 40
#: Bound the number of open handler threads and their sockets.
_MAX_ACTIVE_CONNECTIONS = 64
#: Retry-After delay in seconds for a server_busy response.
_BUSY_RETRY_AFTER_S = 1
#: Minimum response size in bytes for compression.
_MIN_COMPRESS_BYTES = 256
#: Gzip compression effort for dynamic JSON responses.
_GZIP_LEVEL = 5
#: Brotli compression effort for dynamic JSON responses, between gzip-5 and
#: zstd-5 in cost; quality 5 keeps the per-request CPU near the other two.
_BROTLI_LEVEL = 5
_DEFLATE_LEVEL = 5
#: Zstandard compression effort for dynamic JSON responses.
_ZSTD_LEVEL = 5
_BOOTSTRAP_WIRE_BUDGET_BYTES = 1024
#: Handle longer paging values by sign and limit without converting them to integers.
_PAGING_DIGIT_LIMIT = 64
_ACTIVE_CONNECTIONS = 0


def _static_asset_blobs() -> dict[
    int,
    tuple[
        Callable[[], bytes], Callable[[], bytes], Callable[[], bytes], Callable[[], bytes], bytes
    ],
]:
    """Map static asset identity to its precompressed accessors and raw bytes."""
    return {
        id(INDEX_HTML): (
            index_html_zstd,
            index_html_br,
            index_html_gzip,
            index_html_deflate,
            INDEX_HTML_BYTES,
        ),
        id(APP_JS_WIRE): (app_js_zstd, app_js_br, app_js_gzip, app_js_deflate, APP_JS_BYTES),
        id(VIEWS_JS_WIRE): (
            views_js_zstd,
            views_js_br,
            views_js_gzip,
            views_js_deflate,
            VIEWS_JS_BYTES,
        ),
        id(FAVICON_SVG): (
            favicon_zstd,
            favicon_br,
            favicon_gzip,
            favicon_deflate,
            FAVICON_SVG_BYTES,
        ),
        id(SOCIAL_SVG): (
            social_zstd,
            social_br,
            social_gzip,
            social_deflate,
            SOCIAL_SVG_BYTES,
        ),
    }


#: Correlation id per request, carried by the access line, 5xx line, and escaped
#: traceback so a failure pivots to its request despite interleaving threads.
#: Atomic because ``itertools.count``'s ``next`` is a plain read-modify-write
#: that handler threads (and the accept thread, minting refusal ids) can race.
_REQUEST_IDS = threading.Lock()


def _next_request_id() -> str:
    """The next correlation id, unique across handler threads."""
    global _REQUEST_ID_VALUE
    with _REQUEST_IDS:
        _REQUEST_ID_VALUE += 1
        return f"r{_REQUEST_ID_VALUE}"


#: The request in flight on this thread, so ``handle_error`` (called on the
#: handler's thread without the instance) can name it.
_REQUEST_LOCAL = threading.local()


def _stamp_request(request_id: str, line: str) -> None:
    """Record correlation id and the bounded ``METHOD route`` for this thread.

    The line is reduced here, at the one choke point every stored line
    passes through, so the fault logs that read it later cannot retain a
    raw request target (query included) even from a future caller.
    """
    parts = line.split(maxsplit=2)
    if len(parts) >= 2:
        line = f"{parts[0]} {_log_route(parts[1])}"
    _REQUEST_LOCAL.request_id = request_id
    _REQUEST_LOCAL.request_line = line


_trace_id = telemetry.current_trace_id


def _log_route(target: str) -> str:
    """The route a retained log line may name: a known path, else ``/unknown``.

    The query is dropped and an unknown path is bucketed, the same bound the
    request span uses: a ``?q=`` search typed into the access log would
    otherwise retain whatever name, address, or symbol the visitor searched
    for, and an unknown path retains the path itself.
    """
    route = urlparse(target).path
    return route if route in _KNOWN_ROUTES else "/unknown"


def _log_target(handler: Any) -> str:
    """The loggable route for a handler: its path, else its request line's target."""
    path = getattr(handler, "path", "") or ""
    if path:
        return _log_route(path)
    parts = (getattr(handler, "requestline", "") or "").split()
    return _log_route(parts[1]) if len(parts) >= 2 else "/unknown"


def _request_context() -> tuple[str, str]:
    """The stamped ``(request_id, request_line)``, escaped for the log stream."""
    request_id = getattr(_REQUEST_LOCAL, "request_id", "-")
    line = escape_log_text(getattr(_REQUEST_LOCAL, "request_line", ""))
    return request_id, line or "-"


def _warn_request(message: str, *args: Any, exc_info: Any = None) -> None:
    """Warn with the request in flight named first, like the error lines are.

    A route's own warning (a byte count past the section size) explains a
    response the access line reports as a plain 200,
    so it has to carry the same id or the operator reading the page has to
    grep the message text to learn which request hit the bad row.  Off the
    server the same ``Dashboard`` serves the CLI, which has no request in
    flight and reports ``-``.
    """
    # Concatenate first so the format string stays a lazy template (a
    # ``+`` in the call trips G003); the id cannot be a caller placeholder.
    template = "%s trace_id=%s " + message
    log.warning(template, _request_context()[0], _trace_id(), *args, exc_info=exc_info)


#: Both log streams (access lines on ``console``, errors on ``log``) start with
#: this labeled UTC stamp, so one grep orders all output. ``%(asctime)s``
#: defaults to localtime, which under DST would misalign the streams and
#: ``main``'s UTC stamps.
_LOG_TIME_FORMAT = telemetry.SERVER_LOG_TIME_FORMAT
#: Handler names, so a re-attach replaces the previous run's handler instead of
#: stacking a second one on the same stream.
_DASHBOARD_HANDLER_NAME = "rebrew-dashboard"
_PACKAGE_HANDLER_NAME = "rebrew-dashboard-package"

#: The ``function_stats`` byte counts summary percentages divide by, validated
#: as one set: an unused count can still make the row unreadable.
_FUNCTION_STAT_BYTE_COUNTS = ("matched_bytes", "covered_bytes", "total_bytes")
_FUNCTION_COLS = ("va", "name", "symbol", "size", "status", "module", "files")
_GLOBAL_COLS = ("va", "name", "decl", "size", "module")
_HISTORY_COLS = ("va", "name", "old_status", "new_status", "changed_at")
#: Section rows ship in table-column order, so the SELECT order is this tuple's.
_SECTION_COLS = (
    "name",
    "size",
    "total_cells",
    "exact",
    "reloc",
    "near_match",
    "stub",
    "proven",
    "size_mismatch",
    "thunk",
    "data",
    "padding",
    "none",
    "other",
)
#: Routes that require ``?target=``.
_TARGET_ROUTES = frozenset(
    {
        "/api/summary",
        "/api/functions",
        "/api/sections",
        "/api/globals",
        "/api/history",
    }
)
#: Same-origin paths of the mark (the shell links it) and the share card (no page names it).
_FAVICON_PATH = "/favicon.svg"
_SOCIAL_PATH = "/og.svg"
#: Constant shell and assets: they read no coverage, so they answer while
#: the coverage inputs are unreadable and the shell can show its boot failure.
_STATIC_ROUTES = frozenset({"/", "/app.js", "/views.js", _FAVICON_PATH, _SOCIAL_PATH})
#: Paths ``Dashboard.handle`` serves; only these may short-circuit to 304.
_ROUTES = _STATIC_ROUTES | {"/api/bootstrap", "/api/targets"} | _TARGET_ROUTES
#: Routes that answer 200 but must carry no validator and no cache directive.
#: ``/api/health`` reads the documents, so a revalidated body could report "ok"
#: after coverage became unreadable. Absence from ``_ROUTES`` stops the 304
#: short-circuit; this stops the ``ETag`` a client could revalidate by hand.
_UNCACHEABLE_ROUTES = frozenset({"/api/health", "/api/metrics"})
#: Every path ``Dashboard.handle`` serves; decides 404 vs 405 (paths outside
#: have no resource for an ``Allow`` header, so answer ``not_found``).
_KNOWN_ROUTES = _ROUTES | _UNCACHEABLE_ROUTES
#: Page-like spellings of the shell a browser user reaches by typing or by a
#: stale bookmark (``/index.html``, ``/favicon.ico``). An unserved path answers
#: the JSON ``not_found`` envelope, which renders as raw JSON with no way back
#: to the dashboard; these aliases serve the shell instead. ``/api/…`` typos
#: stay JSON: an API client branched on ``code`` there, never a person.
_PAGE_ALIASES = frozenset({"/index.html", "/favicon.ico"})
#: ``code`` for the errors http.server raises before routing (400/414/431/505);
#: any other parse error falls back to ``request_error``.
_HTTP_ERROR_CODES: dict[int, str] = {
    HTTPStatus.BAD_REQUEST: "bad_request",
    HTTPStatus.REQUEST_URI_TOO_LONG: "uri_too_long",
    HTTPStatus.REQUEST_HEADER_FIELDS_TOO_LARGE: "header_fields_too_large",
    HTTPStatus.HTTP_VERSION_NOT_SUPPORTED: "http_version_not_supported",
}
# Seconds a keep-alive connection may sit idle before its handler thread exits.
_KEEPALIVE_IDLE_TIMEOUT_S = 30.0
# Max resolver threads left blocked by timed-out (uncancellable) getaddrinfo;
# past it, fall back to loopback aliases (mirrors ops staging's DNS slots).
_DNS_RESOLUTION_LIMIT = 4
_DNS_SLOTS = threading.BoundedSemaphore(_DNS_RESOLUTION_LIMIT)
# Elapsed time at which a request is logged and counted as slow.
_SLOW_REQUEST_MS = 500.0

#: Request latency histogram bounds (ms), as in the ops server: mean and max
#: alone hide a p95 degradation behind one outlier.
LATENCY_BUCKETS_MS = (100.0, 1000.0, 10000.0, 60000.0, float("inf"))
# The bootstrap JSON shares the initial congestion window with the HTML shell
# and client script, so it uses the same compression settings as those assets.
_BOOTSTRAP_PATH = "/api/bootstrap"
#: RFC 6928 initial send window of 10 segments of 1460 bytes. The shell,
#: client script and compressed bootstrap share this budget.
_INITCWND_BYTES = 10 * 1460
#: Reserve for the two static entry response headers (boot guard is inline);
#: test_cold_flight_fits_the_window_against_measured_headers checks the window.
_ENTRY_HEADER_RESERVE_BYTES = 2 * 500
_ENTRY_WIRE_BUDGET_BYTES = _INITCWND_BYTES - _ENTRY_HEADER_RESERVE_BYTES
# Tie-break for equal positive q-values: zstd (fastest decompress), br
# (browsers without zstd, e.g. Safari; ~14% under gzip on the entry flight), gzip,
# then deflate (legacy HTTP/1.1 clients; raw DEFLATE per RFC 9110).
_ENCODING_PREFERENCE: tuple[WireEncoding, ...] = ("zstd", "br", "gzip", "deflate")
#: The only spelling a paging parameter accepts: ASCII digits, optionally under
#: a minus sign. ``int`` also accepts ``1_0``, ``+``, and Unicode digits, which
#: would get a real page size instead of the documented fallback.
_PAGING_INT_RE = re.compile(r"-?[0-9]+")


def _raw_param(params: dict[str, list[str]], name: str) -> str | None:
    """The first value of *name*, or ``None`` when the parameter is absent.

    The first value, because a repeated parameter is documented to take its
    first: which one is a choice, and every parameter that reads the query has
    to make the same one.
    """
    values = params.get(name)
    return values[0] if values else None


def _paging_int(raw: str, ceiling: int) -> int | None:
    """*raw* as an integer no larger than *ceiling*, or ``None`` when it is not one.

    ``None`` is the "fall back" answer every caller gives its default, so the
    one place that decides what a number is decides it for every paging
    parameter.  A value too long to parse is not one: it falls back when it is
    negative and clamps to *ceiling* when it is not, because only the positive
    direction has a documented answer to clamp to.
    """
    text = raw.strip(" \t\n\r\f\v")
    if _PAGING_INT_RE.fullmatch(text) is None:
        return None
    negative = text.startswith("-")
    digits = text.removeprefix("-").lstrip("0") or "0"
    if len(digits) > _PAGING_DIGIT_LIMIT:
        # Too long to convert. Positive: documented clamp (``limit``'s ceiling,
        # ``offset``'s ``VA_MAX``). Negative: documented fallback (offset 0,
        # default page size), not the ceiling.
        return None if negative else ceiling
    number = int(digits)
    return min(-number if negative else number, ceiling)


def _int_param(params: dict[str, list[str]], name: str, default: int) -> int:
    """Parse a positive int page-size query param, clamped to ``[1, _MAX_LIMIT]``.

    Missing, empty, non-numeric, or non-positive values fall back to *default*
    so ``limit=0`` / ``limit=-1`` never silently return an empty page, and
    ``limit=1_0`` never silently becomes a page of ten.
    """
    value = _paging_int(_raw_param(params, name) or "", _MAX_LIMIT)
    if value is None or value <= 0:
        return default
    return value


def _offset_param(params: dict[str, list[str]]) -> int:
    """Parse a non-negative int ``offset`` query param.

    Missing, empty, non-numeric, or negative values fall back to zero.
    Zero is valid.  Values are **not** capped at ``_MAX_LIMIT`` — that bound
    is for page size only; clamping skip would make rows past the cap
    unreachable via ``limit``+``offset`` pagination.  They are clamped to
    ``VA_MAX`` so an oversized skip is an empty page, not a 500.
    """
    value = _paging_int(_raw_param(params, "offset") or "", VA_MAX)
    if value is None or value < 0:
        return 0
    return value


def _opt_query(params: dict[str, list[str]], name: str) -> str | None:
    """Return a stripped optional query value, or None when missing/blank."""
    raw = _raw_param(params, name)
    if raw is None:
        return None
    # NFC: a target name from a macOS volume (or a browser on one) arrives
    # NFD, and every stored key — config, file stem, snapshot — is NFC.
    # ASCII names are already NFC.
    text = raw.strip()
    stripped = text if text.isascii() else unicodedata.normalize("NFC", text)
    return stripped or None


def _query_scope(query: str) -> str:
    """Short suffix naming one path+query pair, or ``""`` when there is none.

    Raw request bytes are not put in the tag: an attacker-chosen path or
    query would then control a response header, and the tag grows without
    bound.  A truncated hash keeps the ETag header a fixed size and still
    separates every representation the server routes on.
    """
    if not query:
        return ""
    return "-" + hashlib.sha256(query.encode("utf-8", "surrogateescape")).hexdigest()[:8]


def _module_query(params: dict[str, list[str]]) -> str | None:
    """Module filter: None when absent, else the stripped value.

    A present empty value matches rows stored with a blank module. This is
    not :func:`_opt_query`: a blank ``target`` is missing, a blank ``module``
    is a value. Callers must parse the query with ``keep_blank_values=True``
    or ``module=`` never arrives.
    """
    if "module" not in params:
        return None
    module = (_raw_param(params, "module") or "").strip()
    # preset_module_key (NFC, upper), the stored spelling: `?module=server`
    # selects SERVER rows. Blank stays blank (a stored value).
    return preset_module_key(module)


def _byte_count(value: Any) -> int:
    """Return a non-negative byte count, or raise ValueError.

    Absent and JSON null are 0. Only a real ``int`` counts: ``bool`` is an
    ``int`` subclass (``int(True) == 1``), and a float would truncate.
    """
    if value is None:
        return 0
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"byte count must be a non-negative int, got {value!r}")
    if value < 0:
        raise ValueError(f"negative byte count {value}")
    return value


def _va_query(term: str) -> int | None:
    """Integer address when *term* is hex, else ``None``.

    Four or more hex digits, optional ``0x`` prefix. ``0x401000`` and
    ``00401000`` name the same address. Shorter text stays a name search
    so ``add`` is not read as ``0xadd``.
    """
    text = term.strip()
    if len(text) >= 2 and text[0] == "0" and text[1] in "xX":
        text = text[2:]
    if len(text) < 4 or len(text) > 16:
        return None
    if any(c not in "0123456789abcdefABCDEF" for c in text):
        return None
    value = int(text, 16)
    if value > VA_MAX:
        return None
    return value


def _fold(text: str) -> str:
    """Case-fold one search field. Empty stays empty (SQL NULL matched nothing).

    NFC first so an NFD spelling (macOS volume / NFD query) matches the NFC
    stored name; ``casefold`` (not ``lower``/ASCII-only folding) then unifies
    ``CAFÉ`` with ``café`` and ``STRASSE`` with ``straße``, which an ASCII
    fold left distinct. Matches :func:`rebrew.utils.fold_ident`.
    """
    if not text:
        return ""
    if text.isascii():
        return text.lower()
    return unicodedata.normalize("NFC", text).casefold()


def _folded_match(needle: str, wanted_va: int | None, va: int, name: str, symbol: str = "") -> bool:
    """Whether a folded name or symbol contains *needle*, or the VA matches.

    The term is literal: SQL wildcards are ordinary characters here.  Callers
    pre-fold the needle and texts because the in-memory readers test every row.
    """
    return va == wanted_va or needle in name or needle in symbol


def _module_matcher(module: str | None) -> Callable[[str], bool]:
    """Cached module-key equality, or accept-all when *module* is None."""
    if module is None:
        return lambda _m: True
    cache: dict[str, bool] = {}

    def _ok(m: str) -> bool:
        hit = cache.get(m)
        if hit is None:
            hit = preset_module_key(m) == module
            cache[m] = hit
        return hit

    return _ok


# Weak references guard against reused IDs without retaining old snapshots.
_FOLD_CACHE_LOCK = threading.Lock()
_FOLDED: dict[int, tuple[weakref.ReferenceType[CoverageSnapshot], tuple[tuple[str, str], ...]]] = {}
_FOLDED_GLOBALS: dict[int, tuple[weakref.ReferenceType[CoverageSnapshot], tuple[str, ...]]] = {}
_FOLDED_HISTORY: dict[int, tuple[weakref.ReferenceType[CoverageSnapshot], Mapping[int, str]]] = {}
_FOLDED_HISTORY_STATUS: dict[
    int, tuple[weakref.ReferenceType[CoverageSnapshot], tuple[str, ...]]
] = {}


def _cached_fold[T](
    cache: dict[int, tuple[weakref.ReferenceType[CoverageSnapshot], T]],
    snapshot: CoverageSnapshot,
    build: Callable[[], T],
) -> T:
    key = id(snapshot)
    with _FOLD_CACHE_LOCK:
        hit = cache.get(key)
        if hit is not None and hit[0]() is snapshot:
            return hit[1]
    folded = build()
    reference = weakref.ref(snapshot)
    with _FOLD_CACHE_LOCK:
        # Re-check: a peer may have stored this snapshot meanwhile. Keep the
        # newest entries rather than wiping snapshots still being served.
        raced = cache.get(key)
        if raced is not None and raced[0]() is snapshot:
            return raced[1]
        cache[key] = (reference, folded)
        while len(cache) > 8:
            del cache[next(iter(cache))]
    return folded


def _folded_functions(snapshot: CoverageSnapshot) -> tuple[tuple[str, str], ...]:
    """Folded ``(name, symbol)`` per function, built once per snapshot object."""
    return _cached_fold(
        _FOLDED,
        snapshot,
        lambda: tuple((_fold(fn.name), _fold(fn.symbol)) for fn in snapshot.code_functions),
    )


def _folded_globals(snapshot: CoverageSnapshot) -> tuple[str, ...]:
    """Folded global names, built once per snapshot object."""
    return _cached_fold(
        _FOLDED_GLOBALS,
        snapshot,
        lambda: tuple(_fold(item.name) for item in snapshot.ordered_globals),
    )


def _folded_history_names(snapshot: CoverageSnapshot) -> Mapping[int, str]:
    """Folded function name per VA, built once per snapshot object.

    History rows carry only a VA, so a name query folds every current
    function name; caching per snapshot matches ``functions``/``globals``.
    Built from ``functions_by_va`` so duplicate VAs keep the same winner
    the response name lookup uses.  Published as a
    :class:`~types.MappingProxyType`: the cached dict is handed to every
    concurrent request thread that misses together, so a mutable return
    would let one request's write corrupt another's name lookup.
    """
    return _cached_fold(
        _FOLDED_HISTORY,
        snapshot,
        lambda: MappingProxyType(
            {va: _fold(fn.name) for va, fn in snapshot.functions_by_va.items()}
        ),
    )


def _folded_history_status(snapshot: CoverageSnapshot) -> tuple[str, ...]:
    """Folded ``"old new"`` status text per history row, built once per snapshot.

    The history search matches against this joined string; caching it per
    snapshot matches the function/global folds above.
    """
    return _cached_fold(
        _FOLDED_HISTORY_STATUS,
        snapshot,
        lambda: tuple(
            _fold(_history_text(row.get("old_status")))
            + " "
            + _fold(_history_text(row.get("new_status")))
            for row in snapshot.history
        ),
    )


#: The mapping one request reads, pinned for its duration: ``bootstrap`` and
#: ``handle`` read several collections, and the loader re-stats per call, so a
#: response could straddle a rebuild. Nested scopes reuse the outer pin (only
#: the outermost restores), so nested routes read one build.
_CURRENT_SNAPSHOTS: ContextVar[Mapping[str, CoverageSnapshot] | None] = ContextVar(
    "rebrew_dashboard_snapshots", default=None
)


_CURRENT_PROJECT: ContextVar[ProjectCoverageView | None] = ContextVar(
    "rebrew_dashboard_project", default=None
)


def _readable_snapshots(dashboard: Dashboard) -> Mapping[str, CoverageSnapshot]:
    """The dashboard's snapshots, refusing a directory that yields none.

    The one rule behind the two probes that must not answer "ok" over an empty
    page: ``rebrew coverage serve``'s startup check and ``/api/health``.  A project
    with no readable target has nothing to serve, and a directory whose every
    document is corrupt reads the same way — either way there is nothing to
    serve, and the reader that skips an unreadable document says so on the log
    stream rather than here.
    """
    snapshots = dashboard.snapshots()
    if not snapshots:
        failures = dashboard.failures()
        if failures:
            raise CoverageTomlError(
                "; ".join(f"{target}: {reason}" for target, reason in failures.items())
            )
        raise CoverageTomlError(f"{dashboard.source}: no readable coverage targets")
    return snapshots


def _history_va(row: Mapping[str, Any]) -> int:
    """A history row's VA, 0 for a document that stores nothing usable there.

    Missing, malformed and negative addresses use the zero fallback.
    """
    va = row.get("va")
    # bool is an int subclass; ``va = true`` is not an address.
    return va if isinstance(va, int) and not isinstance(va, bool) and va >= 0 else 0


def _history_text(value: Any) -> str:
    """A history text column as ``str``, for a row read out of a document.

    TOML has no null, and the writer stores a transition's absent
    old/new status as the empty string; this is the same answer for anything
    that is not text, so a hand-edited row cannot crash a page.
    """
    return value if isinstance(value, str) else ""


def _coverage_etag(source: Path) -> str:
    """Hash the sorted snapshot names and stat tuples for a portable ETag.

    The inode catches replacement and ctime catches an in-place rewrite
    that restores mtime. The hash keeps the tag size fixed across target counts.
    """
    parts: list[str] = []
    # One scandir pass instead of glob + per-file Path.stat: the dirent
    # cache avoids re-walking the tree per request, and ``entry.stat()``
    # follows the same stat the glob path took. Names matching
    # ``coverage-*.toml`` (including an empty ``*``) are kept, in name
    # order, so the tag is unchanged.
    try:
        with os.scandir(source) as listed:
            entries = sorted(
                (
                    entry
                    for entry in listed
                    if entry.name.startswith("coverage-") and entry.name.endswith(".toml")
                ),
                key=lambda entry: entry.name,
            )
    except FileNotFoundError:
        # A missing source is the documented empty view (bootstrap/targets
        # serve []), so it legitimately hashes as empty. Any other listing
        # failure (permission, not-a-directory) is NOT empty: hashing it
        # as "" would revalidate a conditional request as 304 against a
        # stale body. Raise so the handler maps it to 500 database_error.
        entries = []
    except OSError as exc:
        raise CoverageTomlError(f"cannot list coverage source: {exc}") from exc
    for entry in entries:
        try:
            st = entry.stat()
        except OSError as exc:
            # A matched file that cannot be stat'ed (removed mid-listing,
            # permission) must change the tag, not vanish from it: omitting
            # it collides with the listing without that file.
            raise CoverageTomlError(f"cannot stat coverage file {entry.name!r}: {exc}") from exc
        parts.append(
            f"{entry.name}:{st.st_mtime_ns:x}:{st.st_size:x}:{st.st_ino:x}:{st.st_ctime_ns:x}"
        )
    # surrogateescape: undecodable filename bytes must hash, not crash the
    # ETag; NFC puts NFC/NFD spellings on one tag. ASCII joins are already NFC.
    joined_raw = "|".join(parts)
    joined = joined_raw if joined_raw.isascii() else unicodedata.normalize("NFC", joined_raw)
    return hashlib.sha256(joined.encode("utf-8", errors="surrogateescape")).hexdigest()[:16]


def _project_snapshots(root: Path) -> Mapping[str, CoverageSnapshot]:
    try:
        return load_project_coverage(root).snapshots
    except ProjectCoverageError as exc:
        raise CoverageTomlError(str(exc)) from exc


def _table_envelope(
    target: str,
    key: str,
    cols: tuple[str, ...],
    rows: list[list[Any]],
    *,
    total: int,
    limit: int,
    offset: int,
    paged: bool = True,
) -> dict[str, Any]:
    return {
        "target": target,
        "count": len(rows),
        "total": total,
        "limit": limit,
        "offset": offset,
        "paged": paged,
        "cols": list(cols),
        key: rows,
    }


class Dashboard:
    """Read a live project by default, or explicit portable documents.

    ``load`` is an optional injected reader; snapshots=True selects the portable
    file reader. Responses pin one immutable view, including target failures.
    """

    def __init__(
        self,
        source: Path,
        *,
        snapshots: bool = False,
        load: Callable[[Path], Mapping[str, CoverageSnapshot]] | None = None,
        served: Callable[[], dict[str, Any]] | None = None,
        expose_paths: bool = False,
    ) -> None:
        self.source = Path(source)
        self.portable = snapshots
        self.live = not snapshots and load is None
        self._load = load or (load_all_coverage_from if snapshots else _project_snapshots)
        #: Running server totals the probe reports; ``None`` off the HTTP
        #: server (tests, direct queries), where no request has been served.
        self.served = served
        #: Whether responses may carry the absolute coverage directory; False on
        #: a non-loopback bind, which would leak the project path.
        self.expose_paths = expose_paths

    def snapshots(self) -> Mapping[str, CoverageSnapshot]:
        """Every readable target's snapshot, keyed by target name.

        Returns the pinned mapping when a request scope holds one (see
        :data:`_CURRENT_SNAPSHOTS`), so a response built from several calls
        reads one build.
        """
        pinned = _CURRENT_SNAPSHOTS.get()
        if pinned is not None:
            return pinned
        return self._load(self.source)

    @contextmanager
    def _snapshot_scope(self) -> Generator[None]:
        """Pin one mapping for the duration of one response."""
        if _CURRENT_SNAPSHOTS.get() is not None:
            yield
            return
        try:
            view = load_project_coverage(self.source) if self.live else None
        except ProjectCoverageError as exc:
            raise CoverageTomlError(str(exc)) from exc
        project_token = _CURRENT_PROJECT.set(view)
        token = _CURRENT_SNAPSHOTS.set(
            view.snapshots if view is not None else self._load(self.source)
        )
        try:
            yield
        finally:
            _CURRENT_SNAPSHOTS.reset(token)
            _CURRENT_PROJECT.reset(project_token)

    def failures(self) -> dict[str, str]:
        """Failed live targets, pinned with the healthy snapshots in a response."""
        if not self.live:
            return {}
        view = _CURRENT_PROJECT.get() or load_project_coverage(self.source)
        return {
            target: reason
            if self.expose_paths
            else "Project inputs could not be read; inspect the server log"
            for target, reason in view.failures.items()
        }

    def targets(self) -> list[str]:
        """Return readable target names in sorted order."""
        return sorted(self.snapshots())

    def bootstrap(self) -> dict[str, Any]:
        """Targets plus the first target's summary/functions in one payload.

        Collapses the HTML app's cold-start waterfall (targets → summary +
        functions) into a single round trip.  Filter/paging still use the
        dedicated endpoints after the first paint.  The nested reads share one
        pinned snapshot.
        """
        # Only the failures member needs scrubbing here (its keys are target
        # names from the project file); the route scrubs the whole payload
        # once in `_json`, so scrubbing the first page twice is pure waste.
        payload = self._bootstrap_payload()
        if failures := payload.get("failures"):
            payload["failures"] = _scrub_invisible(failures)
        return payload

    def _bootstrap_payload(self) -> dict[str, Any]:
        """Build the bootstrap payload before response sanitization."""
        with self._snapshot_scope():
            targets = self.targets()
            payload: dict[str, Any] = {
                "targets": targets,
                "count": len(targets),
                "total": len(targets),
                "limit": len(targets),
                "offset": 0,
                "paged": False,
                "target": None,
                "summary": None,
                "functions": None,
            }
            if failures := self.failures():
                payload["failures"] = failures
            if not targets:
                return payload
            target = targets[0]
            payload["target"] = target
            payload["summary"] = self._summary_lookup(target)
            if payload["summary"] is not None:
                payload["functions"] = self.functions(target, limit=_BOOTSTRAP_FUNCTION_LIMIT)
            return payload

    def _summary_lookup(self, target: str) -> dict[str, Any] | None:
        """Return the target summary, or None if there is no readable snapshot.

        The snapshot derives function_stats from the validated function rows.
        """
        snapshot = self.snapshots().get(target)
        if snapshot is None:
            return None
        stats = snapshot.function_stats
        # Headline = (matched function bytes + identified library rows) / .text,
        # excluding padding (unlike status). Identified bytes (incl. stubs) are a
        # separate field; an all-STUB binary is not ~100%.
        matched_b, identified_b, total_b = (
            _byte_count(stats.get(name)) for name in _FUNCTION_STAT_BYTE_COUNTS
        )
        # Counts past .text size (stale SIZE, spans outside .text) would exceed
        # 100%: cap at a full section and log the excess.
        for name, value in (("matched_bytes", matched_b), ("covered_bytes", identified_b)):
            if total_b and value > total_b:
                _warn_request(
                    "function_stats for %r: %s is %d, past the %d-byte .text; capping",
                    target,
                    name,
                    value,
                    total_b,
                )
        return {
            "target": target,
            "function_stats": stats,
            # 0.0 without a .text size (floor_pct's "no denominator"): a missing
            # section is not complete coverage.
            "coverage_pct": floor_pct(min(matched_b, total_b) if total_b else 0, total_b),
            "identified_pct": floor_pct(min(identified_b, total_b) if total_b else 0, total_b),
        }

    def functions(
        self,
        target: str,
        *,
        status: str | None = None,
        module: str | None = None,
        q: str | None = None,
        limit: int = _DEFAULT_LIMIT,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Paged function rows for *target*, filtered by status/module/query."""
        snapshot = self.snapshots().get(target)
        rows: Sequence[Function] = snapshot.code_functions if snapshot is not None else ()
        if snapshot is not None and (status or module is not None or q):
            wanted_status = canonical_status(status) if status else None
            end_offset = offset + limit
            page_rows: list[Function] = []
            page_append = page_rows.append
            total = 0
            module_ok = _module_matcher(module)

            if q:
                needle = _fold(q)
                wanted_va = _va_query(q)
                for fn, (f_name, f_sym) in zip(rows, _folded_functions(snapshot), strict=True):
                    if wanted_status is not None and fn.status != wanted_status:
                        continue
                    if not module_ok(fn.module):
                        continue
                    if not _folded_match(needle, wanted_va, fn.va, f_name, f_sym):
                        continue
                    if offset <= total < end_offset:
                        page_append(fn)
                    total += 1
            else:
                for fn in rows:
                    if wanted_status is not None and fn.status != wanted_status:
                        continue
                    if not module_ok(fn.module):
                        continue
                    if offset <= total < end_offset:
                        page_append(fn)
                    total += 1
            page: Sequence[Function] = page_rows
        else:
            total = len(rows)
            page = rows[offset : offset + limit]
        return _table_envelope(
            target,
            "functions",
            _FUNCTION_COLS,
            [
                [
                    f"0x{fn.va:08x}",
                    fn.name,
                    fn.symbol,
                    fn.size,
                    fn.status,
                    fn.module,
                    _files_display(fn.files),
                ]
                for fn in page
            ],
            total=total,
            limit=limit,
            offset=offset,
        )

    def sections(self, target: str) -> dict[str, Any]:
        """Unpaged section rows for *target* (bucket counts under ``cols``)."""
        # One pass: section_name keys ``[sections."…"]``, so size is a lookup.
        # Rows ship as arrays under ``cols`` like other list routes (per-row
        # keys outweigh the numbers; this response is never paged).
        snapshot = self.snapshots().get(target)
        rows: list[list[Any]] = []
        if snapshot is not None:
            for name, section in sorted(snapshot.sections.items()):
                counts = section.bucket_counts
                # ``_SECTION_COLS`` names match the reader's count keys: one lookup
                # per column; a missing one is a KeyError, not a silent zero.
                rows.append([name, section.size, *(counts[column] for column in _SECTION_COLS[2:])])
        return _table_envelope(
            target,
            "sections",
            _SECTION_COLS,
            rows,
            total=len(rows),
            limit=len(rows),
            offset=0,
            paged=False,
        )

    def globals(
        self,
        target: str,
        *,
        module: str | None = None,
        q: str | None = None,
        limit: int = _DEFAULT_LIMIT,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Paged global rows for *target*, filtered by module/query."""
        snapshot = self.snapshots().get(target)
        rows: Sequence[Global] = snapshot.ordered_globals if snapshot is not None else ()
        if snapshot is not None and (module is not None or q):
            end_offset = offset + limit
            page_rows: list[Global] = []
            page_append = page_rows.append
            total = 0
            module_ok = _module_matcher(module)

            if q:
                needle = _fold(q)
                wanted_va = _va_query(q)
                for item, f_name in zip(rows, _folded_globals(snapshot), strict=True):
                    if not module_ok(item.module):
                        continue
                    if not _folded_match(needle, wanted_va, item.va, f_name):
                        continue
                    if offset <= total < end_offset:
                        page_append(item)
                    total += 1
            else:
                for item in rows:
                    if not module_ok(item.module):
                        continue
                    if offset <= total < end_offset:
                        page_append(item)
                    total += 1
            page: Sequence[Global] = page_rows
        else:
            total = len(rows)
            page = rows[offset : offset + limit]
        return _table_envelope(
            target,
            "globals",
            _GLOBAL_COLS,
            [[f"0x{item.va:08x}", item.name, item.decl, item.size, item.module] for item in page],
            total=total,
            limit=limit,
            offset=offset,
        )

    def history(
        self, target: str, *, q: str | None = None, limit: int = _DEFAULT_LIMIT, offset: int = 0
    ) -> dict[str, Any]:
        """Paged status-history rows for *target*, filtered by query."""
        snapshot = self.snapshots().get(target)
        all_rows = snapshot.history if snapshot is not None else ()
        by_va = snapshot.functions_by_va if snapshot is not None else {}
        if snapshot is not None and q:
            needle = _fold(q)
            wanted_va = _va_query(q)
            folded_names = _folded_history_names(snapshot)
            folded_status = _folded_history_status(snapshot)
            # Newest-first paging needs the trailing match window. Bound the
            # buffer to ``offset+limit`` (and the row count) so a filtered
            # query does not materialize every match before slicing.
            keep = offset + limit
            window: deque[Mapping[str, Any]] | None = (
                deque(maxlen=min(keep, len(all_rows)) if all_rows else 0) if keep > 0 else None
            )
            total = 0
            for index, row in enumerate(all_rows):
                va = _history_va(row)
                if not _folded_match(
                    needle,
                    wanted_va,
                    va,
                    folded_names.get(va, ""),
                    folded_status[index],
                ):
                    continue
                total += 1
                if window is not None:
                    window.append(row)
            # Newest-first ``offset``/``limit`` map onto an oldest-first window
            # of the trailing matches (same transform as the unfiltered slice).
            start, stop, _ = slice(offset, offset + limit).indices(total)
            lo, hi = total - stop, total - start
            if window is not None and window:
                base = total - len(window)
                page: Sequence[Mapping[str, Any]] = list(window)[lo - base : hi - base]
            else:
                page = ()
        else:
            total = len(all_rows)
            # Map the newest-first page to its window in the oldest-first snapshot.
            start, stop, _ = slice(offset, offset + limit).indices(total)
            page = all_rows[total - stop : total - start]
        rows_out: list[list[Any]] = []
        for row in reversed(page):
            va = _history_va(row)
            # A VA with no current function row (removed) keeps name ''.
            fn = by_va.get(va)
            rows_out.append(
                [
                    f"0x{va:08x}",
                    fn.name if fn is not None else "",
                    # old_status/new_status are absent for a VA's first transition;
                    # sent as "" like other text columns, so clients never null-check.
                    _history_text(row.get("old_status")),
                    _history_text(row.get("new_status")),
                    _history_text(row.get("changed_at")),
                ]
            )
        return _table_envelope(
            target,
            "history",
            _HISTORY_COLS,
            rows_out,
            total=total,
            limit=limit,
            offset=offset,
        )

    def target_known(self, target: str) -> bool:
        """True when *target* has a readable coverage document."""
        if not target:
            return False
        return target in self.snapshots()

    def has_representation(self, path: str, query: dict[str, list[str]]) -> bool:
        """True when a GET of routed *path* would answer 200 (so 304 may stand in).

        Every precondition the route itself rejects on has to be replayed
        here, or a revalidation answers 304 for a request the same GET
        answers 400/404/500 with: the client would read a stale body as the
        current one instead of being told its query was wrong.
        """
        if path not in _TARGET_ROUTES:
            if path in ("/api/bootstrap", "/api/targets"):
                # No query precondition, but the 200 depends on reading coverage:
                # replay ``handle``'s read, or a held validator would turn an
                # unreadable-source 500 into a stale 304.
                try:
                    with self._snapshot_scope():
                        self.targets()
                        self.failures()
                except Exception as exc:
                    # No representation: the caller must not answer 304 for a
                    # read that would now 500. Log so the unreadable source is
                    # debuggable; a silent False hides why revalidation broke.
                    # Via _warn_request, not a plain warning: off the server
                    # the formatter still prefixes the stamped id, but the
                    # dashboard's own logger uses the plain EscapingFormatter,
                    # so the id must ride in the message like every sibling
                    # warning or the line pivots to no request.
                    _warn_request(
                        "dashboard revalidation read failed for %s: %s", path, exc, exc_info=True
                    )
                    return False
            return True
        target = _opt_query(query, "target") or ""
        if path == "/api/summary":
            if set(query) - _SUMMARY_QUERY_PARAMS:
                return False
            return bool(target) and self._summary_lookup(target) is not None
        if not self.target_known(target):
            return False
        if path == "/api/sections" and set(query) - _SECTION_QUERY_PARAMS:
            return False
        if path == "/api/functions":
            # A status (or any parameter name) outside the vocabulary answers
            # 400: no representation.
            if set(query) - _FUNCTION_QUERY_PARAMS:
                return False
            status = _opt_query(query, "status")
            if status is not None and canonical_status(status) not in COVERAGE_DB_STATUSES:
                return False
        elif path == "/api/globals":
            if set(query) - _GLOBAL_QUERY_PARAMS:
                return False
        elif path == "/api/history" and set(query) - _HISTORY_QUERY_PARAMS:
            return False
        return True

    def response_etag(self, path: str) -> str:
        """Return a strong tag for static assets or a weak tag for the coverage version.

        A nonempty query scopes the weak tag to both the path and the query.
        Queryless JSON routes share the coverage version's tag.
        """
        parsed = urlparse(path)
        if parsed.path == "/" or parsed.path in _PAGE_ALIASES:
            return INDEX_ETAG
        if parsed.path == "/app.js":
            return APP_JS_ETAG
        if parsed.path == "/views.js":
            return VIEWS_JS_ETAG
        if parsed.path == _FAVICON_PATH:
            return FAVICON_ETAG
        if parsed.path == _SOCIAL_PATH:
            return SOCIAL_ETAG
        scope = _query_scope(f"{parsed.path}?{parsed.query}" if parsed.query else "")
        if self.portable:
            stamp = _coverage_etag(self.source)
        else:
            # Reuse this request's pinned view, else coverage loads twice (ETag,
            # then handle).
            view = _CURRENT_PROJECT.get()
            if view is None:
                try:
                    view = load_project_coverage(self.source)
                except ProjectCoverageError as exc:
                    raise CoverageTomlError(str(exc)) from exc
            stamp = hashlib.sha256(
                repr(view.versions).encode("utf-8", errors="surrogateescape")
            ).hexdigest()[:16]
        return f'W/"{stamp}{scope}"'

    def handle(self, method: str, path: str, query: dict[str, list[str]]) -> tuple[int, str, str]:
        """Route a request.  Returns (status, content-type, body)."""
        parsed = urlparse(path)
        # 404 before 405: an unknown path has no resource for ``Allow`` (a GET
        # of it answers ``not_found`` too). Page-like aliases are the exception:
        # a typed ``/index.html`` or a browser's ``/favicon.ico`` probe gets the
        # shell (GET/HEAD only, like every static route below), not raw JSON.
        if parsed.path in _PAGE_ALIASES:
            if method not in ("GET", "HEAD"):
                return self._error(
                    405, "method_not_allowed", "method not allowed (read-only; GET, HEAD only)"
                )
            return 200, "text/html; charset=utf-8", INDEX_HTML
        if parsed.path not in _KNOWN_ROUTES:
            return self._error(404, "not_found", "no such endpoint")
        if method not in ("GET", "HEAD"):
            return self._error(
                405, "method_not_allowed", "method not allowed (read-only; GET, HEAD only)"
            )
        static = {
            "/": ("text/html; charset=utf-8", INDEX_HTML),
            "/app.js": ("application/javascript; charset=utf-8", APP_JS_WIRE),
            "/views.js": ("application/javascript; charset=utf-8", VIEWS_JS_WIRE),
            _FAVICON_PATH: ("image/svg+xml", FAVICON_SVG),
            _SOCIAL_PATH: ("image/svg+xml", SOCIAL_SVG),
        }.get(parsed.path)
        if static is not None:
            return 200, static[0], static[1]
        if parsed.path == "/api/bootstrap":
            return self._json(200, self._bootstrap_payload())
        if parsed.path == "/api/health":
            # Liveness plus one real read (the loader's stat-keyed scan, not the
            # query chain, so slow routes cannot flap it): a moved, emptied, or
            # unreadable db/ reports 500. Running request, 5xx, 4xx, revalidation
            # totals and the in-flight connection gauge (admission's count) ride
            # along so failing runs do not probe "ok".
            with self._snapshot_scope():
                payload: dict[str, Any] = {
                    "status": "ok",
                    "targets": len(_readable_snapshots(self)),
                }
                if failures := self.failures():
                    payload.update(status="degraded", failures=failures)
            if self.expose_paths:
                # Named for what it is: a directory of coverage documents.
                # The old key was `db`, from the SQLite store this replaced.
                payload["coverage_source"] = str(self.source)
            if self.served is not None:
                # The decide-nothing stamps ride the totals dict for the
                # metrics exposition only; the probe body stays the
                # documented Health schema (docs/dashboard-api.yaml).
                _served = {
                    k: v
                    for k, v in self.served().items()
                    if k not in ("unmeasured_latency_count", "latency_figures_decide_nothing")
                }
                payload.update(_served)
            # Trace export health: current loss (spans dropped or failed since the
            # collector last accepted a batch) degrades to 503; lifetime totals do
            # not, so a past outage does not keep a recovered server degraded.
            _export_stats = telemetry.export_stats()
            payload.update(
                trace_spans_queued=_export_stats["queued"],
                trace_spans_dropped=_export_stats["dropped"],
                trace_spans_failed=_export_stats["failed"],
            )
            if telemetry.export_losing():
                payload["status"] = "degraded"
            # Degraded answers 503: probes and load balancers read the status.
            # The body still carries the failures map for debugging.
            return self._json(503 if payload["status"] == "degraded" else 200, payload)
        if parsed.path == "/api/metrics":
            # Prometheus text of /api/health's totals. Uncacheable (revalidation
            # would freeze counters). Without served_totals (only serve wires
            # them) the route answers the 404 envelope.
            if self.served is None:
                return self._error(404, "not_found", "no such endpoint")
            return 200, "text/plain; version=0.0.4; charset=utf-8", _metrics_text(self.served())
        if parsed.path == "/api/targets":
            with self._snapshot_scope():
                targets = self.targets()
                failures = self.failures()
            return self._json(
                200,
                {
                    "targets": targets,
                    **({"failures": failures} if failures else {}),
                    "count": len(targets),
                    "total": len(targets),
                    "limit": len(targets),
                    "offset": 0,
                    "paged": False,
                },
            )

        # Every path above answered; the rest are the target-scoped routes,
        # which all require ?target=.
        target = _opt_query(query, "target") or ""
        if not target:
            return self._error(400, "missing_target", "missing required query parameter 'target'")
        with self._snapshot_scope():
            if parsed.path == "/api/summary":
                # One document read: missing → 404 unknown target, else 200; no
                # separate target_known probe. Unknown query names answer
                # 400 ``invalid_status`` like the paged list routes, after
                # the 404 so an unknown target keeps its documented code.
                result = self._summary_lookup(target)
                if result is None:
                    return self._error(404, "unknown_target", f"unknown target {target!r}")
                unknown = sorted(set(query) - _SUMMARY_QUERY_PARAMS)
                if unknown:
                    return self._error(
                        400,
                        "invalid_status",
                        f"unknown query parameter {unknown[0]!r} "
                        f"(expected one of {sorted(_SUMMARY_QUERY_PARAMS)})",
                    )
                return self._json(200, result)
            if not self.target_known(target):
                return self._error(404, "unknown_target", f"unknown target {target!r}")
            if parsed.path == "/api/sections":
                unknown = sorted(set(query) - _SECTION_QUERY_PARAMS)
                if unknown:
                    return self._error(
                        400,
                        "invalid_status",
                        f"unknown query parameter {unknown[0]!r} "
                        f"(expected one of {sorted(_SECTION_QUERY_PARAMS)})",
                    )
                return self._json(200, self.sections(target))
            q = _opt_query(query, "q")
            limit = _int_param(query, "limit", _DEFAULT_LIMIT)
            offset = _offset_param(query)
            if parsed.path == "/api/functions":
                # The spec's InvalidRequest (shared by the three paged list
                # routes): a parameter name outside this route's vocabulary
                # is a client mistake (400), like an unknown status below,
                # not a silently ignored filter. A typo'd ``statsu=STUB``
                # otherwise answers the unfiltered page and reads as "no
                # functions in that status".
                unknown = sorted(set(query) - _FUNCTION_QUERY_PARAMS)
                if unknown:
                    return self._error(
                        400,
                        "invalid_status",
                        f"unknown query parameter {unknown[0]!r} "
                        f"(expected one of {sorted(_FUNCTION_QUERY_PARAMS)})",
                    )
                status = _opt_query(query, "status")
                if status is not None and canonical_status(status) not in COVERAGE_DB_STATUSES:
                    # An unknown status is a client mistake, not an empty page.
                    # Accepted = statuses a stored row can hold, so every
                    # summary status links to its filtered list.
                    return self._error(
                        400,
                        "invalid_status",
                        f"unknown status {status!r} (expected one of {sorted(COVERAGE_DB_STATUSES)})",
                    )
                return self._json(
                    200,
                    self.functions(
                        target,
                        status=status,
                        module=_module_query(query),
                        q=q,
                        limit=limit,
                        offset=offset,
                    ),
                )
            if parsed.path == "/api/globals":
                unknown = sorted(set(query) - _GLOBAL_QUERY_PARAMS)
                if unknown:
                    return self._error(
                        400,
                        "invalid_status",
                        f"unknown query parameter {unknown[0]!r} "
                        f"(expected one of {sorted(_GLOBAL_QUERY_PARAMS)})",
                    )
                return self._json(
                    200,
                    self.globals(
                        target, module=_module_query(query), q=q, limit=limit, offset=offset
                    ),
                )
            # Guard against registering a target route without a handler.
            if parsed.path == "/api/history":
                unknown = sorted(set(query) - _HISTORY_QUERY_PARAMS)
                if unknown:
                    return self._error(
                        400,
                        "invalid_status",
                        f"unknown query parameter {unknown[0]!r} "
                        f"(expected one of {sorted(_HISTORY_QUERY_PARAMS)})",
                    )
                return self._json(200, self.history(target, q=q, limit=limit, offset=offset))
            # Unreachable while ``_KNOWN_ROUTES`` and these branches agree. 404,
            # not a raise (500 ``internal_error``), for an unserved path.
            return self._error(404, "not_found", "no such endpoint")

    @staticmethod
    def _json(status: int, payload: dict[str, Any]) -> tuple[int, str, Any]:
        scrubbed = _scrub_invisible(payload)
        if _PREFER_JSON_BYTES.get():
            try:
                body_bytes = msgspec.json.encode(scrubbed)
            except TypeError:
                body_bytes = json.dumps(scrubbed, separators=(",", ":")).encode("utf-8")
            return (
                status,
                "application/json; charset=utf-8",
                body_bytes,
            )
        try:
            body = msgspec.json.encode(scrubbed).decode("utf-8")
        except TypeError:
            body = json.dumps(scrubbed, separators=(",", ":"))
        return (
            status,
            "application/json; charset=utf-8",
            body,
        )

    @staticmethod
    def _error(status: int, code: str, message: str) -> tuple[int, str, str]:
        """JSON error envelope: a stable ``code`` plus the human ``error`` text.

        ``code`` is what a client branches on; ``error`` stays prose for the
        dashboard's own error line and for anyone reading the response.
        Personal data is redacted here, at the one choke point every error
        passes through: several routes interpolate the caller's own
        ``target``/``status``/query-name values, and echoing them verbatim
        would reflect an email or home path back in a retained response
        (and any log that records the body), as ``bounded`` already does
        for the ops server.
        """
        return Dashboard._json(status, {"error": redact_log_personal_data(message), "code": code})


_PREFER_JSON_BYTES: ContextVar[bool] = ContextVar(
    "rebrew_dashboard_prefer_json_bytes", default=False
)


def _scrub_invisible(value: Any) -> Any:
    """*value* with invisible bidi, zero-width, control and lone-surrogate characters removed.

    Row text reaches a response from a target binary, BinSync state, or an
    import table.  Those characters render as nothing while reordering or
    hiding the text around them, so a name or status cell can be made to read
    as something else, and a screen reader announces control characters
    wrongly (WCAG 1.3.1, 4.1.2).  Scrubbed once on the way out rather than in
    the client, which keeps the entry assets inside the cold-load wire budget.

    Keys are scrubbed too, not just values: ``/api/summary`` returns
    ``function_stats`` from the target's document, so a key is as
    target-controlled as a name cell.  Two keys that differ only in invisible
    characters collapse to one; the client reads fixed keys, so a dropped
    duplicate costs nothing, while an unscrubbed one can reorder the text
    around it on screen.

    Any ``Mapping`` is rebuilt as a plain ``dict``, not just a ``dict``: the
    snapshot hands over ``MappingProxyType`` (that is what makes it frozen), and
    a proxy is not JSON-serializable.  Rebuilding is also what lets the keys be
    scrubbed, which a proxy cannot do in place.
    """
    vtype = type(value)
    if vtype is str:
        if value.isascii() and value.isprintable():
            return value
        # Lone surrogates (surrogateescape bytes from binary names) pass
        # html_safe_text untouched; strict msgspec encoding would raise
        # where the CLI's _json_safe replaces them with U+FFFD.
        return replace_lone_surrogates(html_safe_text(value))
    if vtype is int or vtype is bool or value is None:
        return value
    if vtype is float:
        return value if math.isfinite(value) else 0.0
    if vtype is list:
        out_list: list[Any] | None = None
        for idx, item in enumerate(value):
            itype = type(item)
            if itype is str:
                if item.isascii() and item.isprintable():
                    if out_list is not None:
                        out_list.append(item)
                    continue
                new_item: Any = replace_lone_surrogates(html_safe_text(item))
            elif itype is int or itype is bool or item is None:
                if out_list is not None:
                    out_list.append(item)
                continue
            elif itype is float:
                if math.isfinite(item):
                    if out_list is not None:
                        out_list.append(item)
                    continue
                new_item = 0.0
            else:
                new_item = _scrub_invisible(item)
                if new_item is item:
                    if out_list is not None:
                        out_list.append(item)
                    continue
            if out_list is None:
                out_list = list(value[:idx])
            out_list.append(new_item)
        return value if out_list is None else out_list
    if vtype is dict:
        out_dict: dict[Any, Any] | None = None
        for k, item in value.items():
            if type(k) is str:
                new_k: Any = (
                    k
                    if (k.isascii() and k.isprintable())
                    else replace_lone_surrogates(html_safe_text(k))
                )
            elif isinstance(k, str):
                new_k = (
                    str(k)
                    if (k.isascii() and k.isprintable())
                    else replace_lone_surrogates(html_safe_text(k))
                )
            else:
                new_k = k
            itype = type(item)
            if itype is str:
                new_item = (
                    item
                    if (item.isascii() and item.isprintable())
                    else replace_lone_surrogates(html_safe_text(item))
                )
            elif itype is int or itype is bool or item is None:
                new_item = item
            elif itype is float:
                new_item = item if math.isfinite(item) else 0.0
            else:
                new_item = _scrub_invisible(item)
            if out_dict is None:
                if new_k is k and new_item is item:
                    continue
                out_dict = {}
                for prev_k, prev_v in value.items():
                    if prev_k is k:
                        break
                    out_dict[prev_k] = prev_v
            out_dict[new_k] = new_item
        return value if out_dict is None else out_dict
    if vtype is tuple:
        # The reader yields tuples for stored lists (a function's ``files``);
        # handle them in case a route echoes one.
        return [_scrub_invisible(item) for item in value]
    if isinstance(value, str):
        if value.isascii() and value.isprintable():
            return value
        return replace_lone_surrogates(html_safe_text(value))
    if isinstance(value, list):
        return [_scrub_invisible(item) for item in value]
    if isinstance(value, Mapping):
        return {
            (
                (
                    key
                    if (key.isascii() and key.isprintable())
                    else replace_lone_surrogates(html_safe_text(key))
                )
                if isinstance(key, str)
                else key
            ): _scrub_invisible(item)
            for key, item in value.items()
        }
    if isinstance(value, tuple):
        return [_scrub_invisible(item) for item in value]
    if isinstance(value, float) and not math.isfinite(value):
        # NaN/Infinity read as unmeasured (0.0), never bare ``NaN`` (strict
        # parsers reject it; ``json_print`` uses ``allow_nan=False``). The
        # dashboard's one choke point.
        return 0.0
    return value


def _files_display(files: Sequence[str]) -> str:
    """Join the stored function file list for a table cell."""
    return ", ".join(str(name) for name in files)


def _local_interface_ips() -> set[str]:
    """The host's own addresses, for a wildcard bind's Host allow-list.

    Resolve the local hostname for addresses used on wildcard binds.
    An unresolvable hostname yields an empty set.
    """
    return _local_interface_ips_impl(
        _DNS_SLOTS, timeout_s=10, limit=_DNS_RESOLUTION_LIMIT, label="dashboard", log=log
    )


def allowed_hosts_for(host: str, port: int) -> frozenset[str]:
    """Host-header values that must be accepted for a server bound to *host*:*port*.

    Loopback binds also accept their numeric/localhost aliases (users open
    ``localhost`` and ``127.0.0.1`` interchangeably); anything else would
    break normal use.  Every other Host value is rejected by
    :func:`_host_allowed`, which keeps browser-based attackers (DNS
    rebinding against ``127.0.0.1``, cross-site reads of the JSON APIs)
    from reaching the dashboard.

    Wildcard binds also accept loopback aliases and IP addresses resolved
    for the local host.
    """
    return _shared_allowed_hosts_for(host, port, _local_interface_ips)


def _host_allowed(host_header: str, allowed: frozenset[str]) -> bool:
    """True when the request's Host header matches one of *allowed* exactly."""
    return fold_host(host_header.strip()) in allowed


def _parse_accept_encoding(
    accept_encoding: str, codings: tuple[str, ...] = ("gzip", "br", "zstd", "deflate", "*")
) -> dict[str, float]:
    """Map coding → q-value for *codings* (missing codings are absent; invalid q → 0)."""
    accepted: dict[str, float] = {}
    for part in accept_encoding.lower().split(","):
        coding, *parameters = part.split(";")
        coding = coding.strip()
        if coding not in codings:
            continue
        accepted[coding] = parse_header_q(parameters)
    return accepted


def _encoding_q(accepted: dict[str, float], coding: str) -> float:
    """Effective q for *coding*; an explicit ``coding;q=0`` beats ``*``."""
    if coding in accepted:
        return accepted[coding]
    return accepted.get("*", 0.0)


def _identity_refused(accept_encoding: str) -> bool:
    """Whether the client refused the identity coding (``identity;q=0``, no fallback).

    Per RFC 9110 an explicit ``identity;q=0`` (or ``*;q=0`` with no other
    coding accepted) refuses the uncompressed form too; serving it anyway
    hands the client bytes it said it cannot accept.
    """
    accepted = _parse_accept_encoding(accept_encoding, ("identity", "*"))
    if "identity" in accepted:
        return accepted["identity"] <= 0
    return accepted.get("*", 1.0) <= 0


def _negotiate_encoding(accept_encoding: str) -> WireEncoding | None:
    """Pick ``zstd``, ``br``, ``gzip`` or ``deflate`` by q-value; zstd wins ties."""
    accepted = _parse_accept_encoding(accept_encoding)
    best: WireEncoding | None = None
    best_q = 0.0
    for coding in _ENCODING_PREFERENCE:
        weight = _encoding_q(accepted, coding)
        if weight <= 0:
            continue
        # Strictly higher q wins; equal q keeps the earlier preference entry.
        if best is None or weight > best_q:
            best = coding
            best_q = weight
    return best


def _compress(body: bytes, encoding: WireEncoding) -> bytes:
    """Compress *body* at the per-request effort for *encoding*.

    Gzip ``mtime=0`` like every other compressor here: the ETag is the
    uncompressed hash, so two identical bodies must produce identical gzip
    bytes or the same tag serves a different body across requests.
    """
    if encoding == "zstd":
        return zstd.compress(body, level=_ZSTD_LEVEL)
    if encoding == "br":
        import brotli

        return brotli.compress(body, quality=_BROTLI_LEVEL)
    if encoding == "gzip":
        return gzip.compress(body, compresslevel=_GZIP_LEVEL, mtime=0)
    if encoding == "deflate":
        compressor = zlib.compressobj(level=_DEFLATE_LEVEL, wbits=-15)
        return compressor.compress(body) + compressor.flush()
    raise ValueError(
        f"unknown wire encoding {encoding!r}; expected 'zstd', 'br', 'gzip' or 'deflate'"
    )


#: Max-effort bootstrap blobs by (body hash, encoding) with the lock guarding
#: them. The cold-start body is identical across visitors until coverage
#: changes, so keying on its hash makes max-effort compression build-once
#: instead of brotli-11 (~3 ms per 40-row page) per cold visit. One entry; a
#: changed body has a new hash, never a stale blob.
_BOOTSTRAP_BLOB_LOCK = threading.Lock()
_BOOTSTRAP_BLOBS: dict[tuple[str, WireEncoding], bytes] = {}


def _precompress_cached(body: bytes, encoding: WireEncoding) -> bytes | None:
    """Max-effort *encoding* of *body*, cached by content hash (see above)."""
    key_hash = hashlib.sha256(body).hexdigest()
    with _BOOTSTRAP_BLOB_LOCK:
        if key_hash != next(iter(_BOOTSTRAP_BLOBS), ("", encoding))[0]:
            _BOOTSTRAP_BLOBS.clear()
        hit = _BOOTSTRAP_BLOBS.get((key_hash, encoding))
    if hit is not None:
        return hit if hit else None
    compressed = precompress(body, encoding)
    with _BOOTSTRAP_BLOB_LOCK:
        if key_hash != next(iter(_BOOTSTRAP_BLOBS), ("", encoding))[0]:
            _BOOTSTRAP_BLOBS.clear()
        _BOOTSTRAP_BLOBS[key_hash, encoding] = compressed or b""
    return compressed


def _maybe_compress(
    body: bytes, accept_encoding: str, *, cold_start: bool = False
) -> tuple[bytes, WireEncoding | None]:
    """Return ``(body, encoding)``; compress only when it shrinks the wire bytes.

    *cold_start* picks the max-effort levels for the preloaded bootstrap body;
    see ``_BOOTSTRAP_PATH``.
    """
    if len(body) < _MIN_COMPRESS_BYTES:
        return body, None
    encoding = _negotiate_encoding(accept_encoding)
    if encoding is None:
        return body, None
    if cold_start:
        compressed = _precompress_cached(body, encoding)
        return (body, None) if compressed is None else (compressed, encoding)
    compressed = _compress(body, encoding)
    if len(compressed) >= len(body):
        return body, None
    return compressed, encoding


def _precompressed_static(
    accept_encoding: str,
    *,
    zstd_blob: Callable[[], bytes],
    br_blob: Callable[[], bytes],
    gzip_blob: Callable[[], bytes],
    deflate_blob: Callable[[], bytes] | None = None,
    raw: bytes,
) -> tuple[bytes, WireEncoding | None]:
    """Serve a lazily cached precompressed blob for the negotiated encoding.

    A blob that did not shrink is stored as the raw body, so the per-request
    "did it shrink" rule applies here too: raw bytes must not be labelled
    compressed.
    """
    encoding = _negotiate_encoding(accept_encoding)
    if encoding is None:
        return raw, None
    if encoding == "zstd":
        blob = zstd_blob()
    elif encoding == "br":
        blob = br_blob()
    elif encoding == "gzip":
        blob = gzip_blob()
    elif deflate_blob is not None:
        blob = deflate_blob()
    else:
        return raw, None
    return (raw, None) if blob == raw else (blob, encoding)


def _if_none_match(header: str, etag: str) -> bool:
    """True when *header* is ``*`` or lists *etag* (weak/strong compare on value)."""
    raw = header.strip()
    if not raw:
        return False
    if raw == "*":
        return True
    for part in raw.split(","):
        candidate = part.strip()
        if candidate == etag:
            return True
        # RFC 9110 weak comparison: strip a leading W/ on either side.
        if candidate.startswith("W/") and candidate[2:] == etag:
            return True
        if etag.startswith("W/") and etag[2:] == candidate:
            return True
    return False


def _success_cache_control(path: str, query: dict[str, list[str]]) -> str:
    """Immutable for the current content-hashed asset URLs; revalidate everything else."""
    if path in _UNCACHEABLE_ROUTES:
        return "no-store"
    # Hashed URLs pin immutable bytes (changes get new URLs); unhashed
    # (hand-typed) requests revalidate.
    if path == "/app.js" and _opt_query(query, "v") == APP_JS_VERSION:
        return CACHE_IMMUTABLE
    if path == "/views.js" and _opt_query(query, "v") == VIEWS_JS_VERSION:
        return CACHE_IMMUTABLE
    if path == _FAVICON_PATH and _opt_query(query, "v") == FAVICON_VERSION:
        return CACHE_IMMUTABLE
    if path == _SOCIAL_PATH and _opt_query(query, "v") == SOCIAL_VERSION:
        return CACHE_IMMUTABLE
    return CACHE_REVALIDATE


#: Browser hardening on every response, including the 403 and 503 written
#: outside ``_Handler``, so none carries a weaker set. CSP: inline CSS in the
#: shell, same-origin JS (/app.js) and JSON; ``img-src 'self'`` for
#: /favicon.svg (avoids a /favicon.ico 404). No ``data:`` source: nothing
#: paints one.
_CSP = (
    f"default-src 'none'; script-src 'self' '{BOOT_GUARD_HASH}'; "
    "style-src 'unsafe-inline'; "
    "connect-src 'self'; img-src 'self'; form-action 'none'; base-uri 'none'"
)


def _security_headers(cache_control: str) -> tuple[tuple[str, str], ...]:
    """The hardening set every response carries, in wire order.

    ``Cache-Control`` is the one member that differs per status, and it rides
    with the rest so a response reads the same whichever of the two writers
    emitted it.
    """
    return (*_SECURITY_HEADERS, ("Cache-Control", cache_control), ("Content-Security-Policy", _CSP))


def _send_over_capacity(
    request: socket.socket | tuple[bytes, socket.socket], request_id: str, active: int, cap: int
) -> None:
    """Answer a connection refused by the admission cap with 503 ``server_busy``.

    Written straight to the accepted socket, since no handler exists to route
    it.  Same envelope, same hardening, same ``X-Request-Id`` every routed
    response carries, plus ``Retry-After``: a client that is being shed should
    be able to tell "come back in a second" from "the server died", and a bare
    close tells it neither.  A peer that hung up mid-write is not a fault.
    """
    body = json.dumps(
        {
            "error": f"too many connections in flight ({active} of {cap}); retry shortly",
            "code": "server_busy",
        },
        separators=(",", ":"),
    ).encode("utf-8")
    # Count shed requests as 5xx and as requests, like ``log_request``
    # does, so ``/api/health`` and shutdown totals show refusals — before
    # the write path, so a non-socket get_request (no response to send)
    # still accounts for the refusal the caller closes. No latency sample:
    # leave buckets alone (so histogram_quantile stays on timed work) and
    # bump ``_unmeasured_latency_count`` so avg/max/buckets are never read
    # as a latency verdict while ``_requests`` outruns them.
    with _Handler._stats_lock:
        _Handler._requests += 1
        _Handler._server_errors += 1
        _Handler._unmeasured_latency_count += 1
    if not isinstance(request, socket.socket):
        # A non-socket get_request (a UNIX-family server sharing this code)
        # has no HTTP response to write; the caller still closes the request.
        log.info(
            "%s cannot write a refusal to a %s trace_id=%s",
            request_id,
            type(request).__name__,
            _trace_id(),
        )
        return
    lines = [
        "HTTP/1.1 503 Service Unavailable",
        # IMF-fixdate (RFC 9110) needs English names: email.utils hardcodes
        # them; strftime follows LC_TIME ("Mi., 28 Sep 2026").
        f"Date: {formatdate(usegmt=True)}",
        f"Retry-After: {_BUSY_RETRY_AFTER_S}",
        "Content-Type: application/json; charset=utf-8",
        f"Content-Length: {len(body)}",
        "Connection: close",
        "Vary: Accept-Encoding",
        f"X-Request-Id: {request_id}",
    ]
    lines += [f"{name}: {value}" for name, value in _security_headers("no-store")]
    try:
        # Bound the write: this runs on the accept thread, so a peer that
        # never reads would otherwise freeze every later connection.
        # _KEEPALIVE_IDLE_TIMEOUT_S is the handler socket timeout's own knob.
        request.settimeout(_KEEPALIVE_IDLE_TIMEOUT_S)
        request.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body)
    except OSError as exc:
        log.info(
            "%s client vanished before the refusal reached it trace_id=%s: %s",
            request_id,
            _trace_id(),
            exc,
        )


def _stamped(level: str, message: str) -> str:
    """The leading stamp every line on the server's console stream carries.

    Access lines, error records, and the lifecycle lines around a run all
    start with it, so one timestamp column orders the whole stream and one
    grep finds a request by id.
    """
    return f"{time.strftime(_LOG_TIME_FORMAT, time.gmtime())} {level:<8} {message}"


def _server_notice(level: str, message: str) -> None:
    """Write one lifecycle line (bind, warning, shutdown) to the log stream.

    ``message`` is Rich markup; the surrounding text is local (host, port,
    resolved path), never request-derived.
    """
    console.print(_stamped(level, message), soft_wrap=not console.is_terminal)


# The dashboard's own lines put their request id in the message and escape
# every remote-controlled part before formatting; a record raised deeper in
# the request path knows neither, so this formatter supplies the stamped id.
_CorrelatedFormatter = telemetry.make_correlated_formatter(lambda: _request_context()[0])


def _attach_server_log_handler() -> Callable[[], None]:
    """Route dashboard and library records to the access-log console.

    Both handlers use UTC timestamps. The package handler adds the active
    request ID and available trace ID to library records; both handlers
    escape the rendered line (:class:`rebrew.telemetry.EscapingFormatter`). The dashboard
    logger is raised to INFO; the package logger keeps its configured level.

    Return an idempotent disposer that restores the replaced handlers,
    propagation settings, and dashboard log level.
    """
    return telemetry.attach_server_log_handler(
        log,
        stream=console.file,
        handler_name=_DASHBOARD_HANDLER_NAME,
        package_handler_name=_PACKAGE_HANDLER_NAME,
        own_formatter=telemetry.utc_formatter(_LOG_TIME_FORMAT, cls=telemetry.EscapingFormatter),
        package_formatter=telemetry.utc_formatter(_LOG_TIME_FORMAT, cls=_CorrelatedFormatter),
    )


def _log_failed_request(reason: str, path: str, exc: BaseException, request_id: str) -> None:
    """Log an ERROR record with the reason, path, and escaped traceback.

    For request failures, the request ID matches the access log. A server
    failure outside a request uses ``"-"``. Callers pass a ``_log_route``
    result (or a fixed phrase), never a raw request target: the query is
    the visitor's search text and stays out of the retained log.
    """
    frames = "".join(traceback.format_exception(exc)).rstrip()
    # Bucket here too: a path-shaped argument never retains its query.
    shown = _log_route(path) if path.startswith("/") else path
    log.error(
        "%s %s for %s trace_id=%s\n%s",
        request_id,
        reason,
        escape_log_text(shown),
        _trace_id(),
        escape_log_text(frames),
    )


class _Handler(BaseHTTPRequestHandler):
    dashboard: Dashboard
    #: Host headers this server must answer; everything else gets 403.
    allowed_hosts: frozenset[str] = frozenset()
    # HTTP/1.1 keep-alive across shell, /api/bootstrap, and filter fetches;
    # every response sets Content-Length for framing.
    protocol_version = "HTTP/1.1"
    # Socket timeout (StreamRequestHandler.setup) drops idle or half-open
    # keep-alive clients pinning a thread and descriptor.
    timeout: ClassVar[float | None] = _KEEPALIVE_IDLE_TIMEOUT_S
    # Headers and body are two unbuffered writes; Nagle would delay the
    # body by a delayed-ACK round trip.
    disable_nagle_algorithm = True
    #: Access-log clock for the request in flight (see handle_one_request).
    _request_started: float
    #: Correlation id stamped per request; ``"-"`` until the first one is parsed.
    _request_id: str = "-"
    #: Body length the access line reports; ``"-"`` until a body is built.
    _response_size: int | str = "-"
    #: Served-request totals, printed once when the server stops.
    _stats_lock: ClassVar[threading.Lock] = threading.Lock()
    _requests: ClassVar[int] = 0
    _server_errors: ClassVar[int] = 0
    #: 4xx answered, the dominant read-only API failure; 5xx alone would
    #: let an all-404 run probe "ok".
    _client_errors: ClassVar[int] = 0
    #: 304s from the ETag short-circuit; over ``requests``, the revalidation
    #: hit rate.
    _not_modified: ClassVar[int] = 0
    #: Connections dropped past the idle timeout; they never reach
    #: ``log_request``, so only this counts them in ``/api/health`` and shutdown.
    _timeouts: ClassVar[int] = 0
    #: Connections refused by the in-flight cap (503 ``server_busy``) before any
    #: handler. Twin of the ops server's ``busy_refusals``: the saturation
    #: signal probes alert on. ``_send_over_capacity`` also bumps ``_requests``,
    #: ``_server_errors``, and ``_unmeasured_latency_count`` for the same refusal.
    _busy_refusals: ClassVar[int] = 0
    #: Requests past ``_SLOW_REQUEST_MS``; over ``requests``, the slow share,
    #: which one outlier in ``_slowest_ms`` cannot show.
    _slow_requests: ClassVar[int] = 0
    _slowest_ms: ClassVar[float] = 0.0
    #: Exemplar for the latency histogram: trace/span ids of the slowest
    #: measured request (see ops server's ``_slowest_exemplar``).
    _slowest_exemplar: ClassVar[tuple[str, str]] = ("", "")
    #: Sum of handler latency in integer ns (float ms only at snapshot; a float
    #: sum drifts). The mean ``/api/health`` reports divides by the measured
    #: sample count (sum of ``_latency_ms_buckets``), not ``_requests``: busy
    #: refusals bump ``_requests`` with no latency sample and must not dilute
    #: the average into a false improvement.
    _latency_ns_total: ClassVar[int] = 0
    #: Non-cumulative latency histogram counts, one per ``LATENCY_BUCKETS_MS`` bound.
    #: Measured samples only: an unmeasured stand-in enters no bucket, so
    #: ``sum(buckets)`` is the measured-sample count every latency mean
    #: divides by (global and per-route alike) and the histogram count
    #: never mixes in a 0.0 the clock refused to measure.
    _latency_ms_buckets: ClassVar[list[int]] = [0] * len(LATENCY_BUCKETS_MS)
    #: Answered requests whose elapsed_ms was missing, non-finite, or negative,
    #: counted with no latency sample (no bucket, no ns, no max). Twin of the ops
    #: server's ``_unmeasured_latency_count``: when non-zero, or when
    #: ``_requests`` exceeds the bucket sum (busy refusals with no sample),
    #: latency figures decide nothing (``/api/metrics`` publishes the gauge).
    _unmeasured_latency_count: ClassVar[int] = 0
    #: Per-route counters, bounded by ``_KNOWN_ROUTES`` plus ``/unknown``, to
    #: show which route degraded.
    _per_route: ClassVar[dict[str, dict[str, Any]]] = {}

    @classmethod
    def reset_served_totals(cls) -> None:
        """Zero the lifetime totals, so a run reports its own requests only."""
        with cls._stats_lock:
            cls._requests = 0
            cls._server_errors = 0
            cls._client_errors = 0
            cls._not_modified = 0
            cls._timeouts = 0
            cls._busy_refusals = 0
            cls._slow_requests = 0
            cls._slowest_ms = 0.0
            cls._slowest_exemplar = ("", "")
            cls._latency_ns_total = 0
            cls._latency_ms_buckets = [0] * len(LATENCY_BUCKETS_MS)
            cls._unmeasured_latency_count = 0
            cls._per_route = {}

    def _respond(self, method: str) -> None:
        # getattr: requestline is set by parse_request, and a handler built
        # without a socket (tests) has none to correlate on.
        _stamp_request(self._request_id, getattr(self, "requestline", ""))

        def _send_error(code: int, kind: str, message: str) -> None:
            status, content_type, body = self.dashboard._error(code, kind, message)
            body_bytes = body.encode("utf-8")
            self._response_size = len(body_bytes)
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body_bytes)))
            self.send_header("Vary", "Accept-Encoding")
            self._write_security_headers(cache_control="no-store")
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(body_bytes)

        if not _host_allowed(self.headers.get("Host", ""), self.allowed_hosts):
            # A rejected Host (DNS rebinding, copied URL, scan) is not a typo:
            # WARNING with the request id and refused Host, beyond the INFO 403
            # access line. No peer address; the id is the pivot.
            log.warning(
                "%s rejected request with Host %r trace_id=%s",
                self._request_id,
                escape_log_text(self.headers.get("Host", "")) or "-",
                _trace_id(),
            )
            _send_error(
                403, "host_not_allowed", "request Host not allowed (wrong or missing Host header)"
            )
            return

        # A client refusing identity, zstd, br and gzip gets 406 in the error
        # envelope. Checked after routing, so unknown paths still 404 and
        # wrong methods 405. Two routed paths share that routing-first rule:
        # page aliases serve the shell (a representation the encoding gate
        # applies to, like ``/``), and ``/api/metrics`` on a dashboard built
        # without server totals is the ``not_found`` resource, not a metrics
        # representation an encoding refusal can precede.
        _route_path = urlparse(self.path).path
        if (
            method in ("GET", "HEAD")
            and (
                (
                    _route_path in _KNOWN_ROUTES
                    and not (_route_path == "/api/metrics" and self.dashboard.served is None)
                )
                or _route_path in _PAGE_ALIASES
            )
            and _identity_refused(self.headers.get("Accept-Encoding", ""))
            and _negotiate_encoding(self.headers.get("Accept-Encoding", "")) is None
        ):
            _send_error(
                406,
                "not_acceptable",
                "no acceptable encoding (identity refused; zstd, br, gzip and deflate not accepted)",
            )
            return

        # Read the ETag (asset hash or coverage version) BEFORE the query, so a
        # rebuild can only cost a refetch, never tag an old body with a new
        # ETag. A matching If-None-Match on routed GET/HEAD answers 304 without
        # querying. Target-scoped routes lacking ``?target=``, with an unknown
        # target, or an out-of-vocabulary ``status`` have no representation
        # (even for ``If-None-Match: *`` or the DB-wide ETag): they 400/404.
        parsed = urlparse(self.path)
        # keep_blank_values: a present ``module=`` filters blank modules.
        query = parse_qs(parsed.query, keep_blank_values=True)
        logged_error = False
        route_started = time.perf_counter()
        etag = ""  # read only on the 304 and 200 paths, which compute it first
        body: str | bytes
        try:
            prefer_bytes = type(self.dashboard).handle is Dashboard.handle
            json_bytes_token = _PREFER_JSON_BYTES.set(True) if prefer_bytes else None
            try:
                if parsed.path not in _KNOWN_ROUTES and parsed.path not in _PAGE_ALIASES:
                    # 404 without loading coverage, so unreadable live inputs cannot make it a 500.
                    status, content_type, body = self.dashboard.handle(method, self.path, query)
                else:
                    # One pinned view spans ETag and query (loaded once, reused by
                    # ``handle`` and nested ``_snapshot_scope``s), so they cannot disagree.
                    # Page aliases serve the shell with its strong tag, so they
                    # take the static (no-coverage-read) lane like ``/``.
                    with (
                        nullcontext()
                        if parsed.path in _STATIC_ROUTES or parsed.path in _PAGE_ALIASES
                        else self.dashboard._snapshot_scope()
                    ):
                        # A live project whose inputs went unreadable fails here, so the
                        # tag shares the route's 500 database_error mapping below.
                        etag = self.dashboard.response_etag(self.path)
                        # The target probe reads the coverage documents, so it shares the
                        # 500 guard below.
                        if (
                            method in ("GET", "HEAD")
                            and (parsed.path in _ROUTES or parsed.path in _PAGE_ALIASES)
                            and _if_none_match(self.headers.get("If-None-Match", ""), etag)
                            and self.dashboard.has_representation(parsed.path, query)
                        ):
                            status, content_type, body = HTTPStatus.NOT_MODIFIED, "", ""
                        else:
                            status, content_type, body = self.dashboard.handle(
                                method, self.path, query
                            )
            finally:
                if json_bytes_token is not None:
                    _PREFER_JSON_BYTES.reset(json_bytes_token)
        except CoverageTomlError as exc:
            # Empty or unreadable source: 500 database_error (unreadable targets
            # may be skipped). Details stay in the local log, not host paths to LAN.
            _log_failed_request(
                "dashboard query failed", _log_route(self.path), exc, self._request_id
            )
            logged_error = True
            status, content_type, body = self.dashboard._error(
                500, "database_error", "database error"
            )
        except Exception as exc:  # last-resort handler guard
            # Other errors (route bug, sidecar OSError) also answer 500 rather
            # than a connection reset.
            _log_failed_request(
                "dashboard handler failed", _log_route(self.path), exc, self._request_id
            )
            logged_error = True
            status, content_type, body = self.dashboard._error(
                500, "internal_error", "internal server error"
            )
        if status >= 500 and not logged_error:
            # A route's own 500 (corrupt function_stats) has no exception: the
            # request line names the path, the caller's log explains the row.
            log.error(
                "%s dashboard %s %s returned %d trace_id=%s",
                self._request_id,
                method,
                _log_route(self.path),
                status,
                _trace_id(),
            )
        if status == HTTPStatus.NOT_MODIFIED:
            self._send_not_modified(etag, _success_cache_control(parsed.path, query))
            return

        encoding: WireEncoding | None = None
        if status == 200:
            # Shell and static clients are immutable per process: serve the
            # lazily cached zstd/br/gzip/deflate blobs.
            accept = self.headers.get("Accept-Encoding", "")
            if (static_spec := _static_asset_blobs().get(id(body))) is not None:
                zstd_blob, br_blob, gzip_blob, deflate_blob, raw_bytes = static_spec
                body_bytes, encoding = _precompressed_static(
                    accept,
                    zstd_blob=zstd_blob,
                    br_blob=br_blob,
                    gzip_blob=gzip_blob,
                    deflate_blob=deflate_blob,
                    raw=raw_bytes,
                )
            else:
                raw_body = body if isinstance(body, bytes) else body.encode("utf-8")
                body_bytes, encoding = _maybe_compress(
                    raw_body, accept, cold_start=parsed.path == _BOOTSTRAP_PATH
                )
        else:
            body_bytes = body if isinstance(body, bytes) else body.encode("utf-8")

        self._response_size = len(body_bytes)
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body_bytes)))
        # Uncacheable routes carry no validator: a probe ETag would outlive
        # its read and revalidate a stale "ok".
        cacheable = status == 200 and parsed.path not in _UNCACHEABLE_ROUTES
        if cacheable:
            self.send_header("ETag", etag)
        if encoding:
            self.send_header("Content-Encoding", encoding)
        # Every routed response varies on Accept-Encoding so shared caches
        # never serve undecodable bodies (errors too, for uniformity).
        self.send_header("Vary", "Accept-Encoding")
        if status == 200:
            # Route cost separates query from transfer in the Network panel.
            # Entry assets carry it too: cold flight is measured with real
            # headers, and a changing route time signals cold-flight regression.
            route_ms = (time.perf_counter() - route_started) * 1000.0
            # As in log_request: backwards or non-finite clock steps must not
            # emit ``dur=-1``/``nan``/``inf`` (the Server-Timing test rejects them).
            # An unmeasured clock decides nothing: omit the header (and warn)
            # instead of emitting a 0.0 stand-in a reader passes as instant.
            if not math.isfinite(route_ms) or route_ms < 0:
                log.warning(
                    "%s Server-Timing route duration unmeasured trace_id=%s; "
                    "figure decides nothing",
                    self._request_id,
                    _trace_id(),
                )
            else:
                self.send_header("Server-Timing", f"route;dur={route_ms:.1f}")
        self._write_security_headers(
            cache_control=(
                _success_cache_control(parsed.path, query) if status == 200 else "no-store"
            )
        )
        if status == 405:
            self.send_header("Allow", "GET, HEAD")
        self.end_headers()
        # HEAD: headers only (RFC 9110); body length still advertised.
        if method != "HEAD":
            self.wfile.write(body_bytes)

    def _send_not_modified(self, etag: str, cache_control: str) -> None:
        self.send_response(304)
        self.send_header("ETag", etag)
        self.send_header("Vary", "Accept-Encoding")
        self._write_security_headers(cache_control=cache_control)
        self.end_headers()

    def _write_security_headers(self, *, cache_control: str) -> None:
        """Browser hardening shared by every response, including early 403s.

        Revalidation keeps responses current for live projects and portable
        snapshots. Content-hashed JavaScript and favicon URLs are immutable.
        Health probes and errors use ``no-store``.
        """
        for name, value in _security_headers(cache_control):
            self.send_header(name, value)

    @override
    def end_headers(self) -> None:
        # Routes never read rfile, so a request body would parse as the next
        # pipelined request: close (send_header also sets close_connection).
        # headers is unset when send_error fires before parse_request (414).
        headers = getattr(self, "headers", None)
        if headers is not None and (
            headers.get("Content-Length", "0").strip() not in ("", "0")
            or headers.get("Transfer-Encoding")
        ):
            self.send_header("Connection", "close")
        super().end_headers()

    def do_GET(self) -> None:  # (http.server API)
        self._traced_respond("GET")

    def do_HEAD(self) -> None:  # (http.server API)
        self._traced_respond("HEAD")

    def _traced_respond(self, method: str) -> None:
        """Answer under one span per request, continuing the caller's trace.

        The trace ID links access and error logs to the request span. Use
        a ``KIND_SERVER`` span named ``<method> <route>`` (the route is
        bounded by the served set, never the raw path), carrying the request
        id and the response status, and failing the span on a 5xx.  The span
        closes only after the access line is written, so that line carries
        the same trace id as the span it describes.
        """
        route = urlparse(self.path).path
        bounded = route if route in _KNOWN_ROUTES else "/unknown"
        opened_now = telemetry.current()
        if opened_now is not None and opened_now.kind == telemetry.KIND_SERVER:
            self._respond(method)
            return
        with telemetry.span(
            f"{method} {bounded}",
            kind=telemetry.KIND_SERVER,
            traceparent=self.headers.get("traceparent"),
        ) as opened:
            opened.set("http.request.method", method)
            opened.set("http.route", bounded)
            opened.set("rebrew.request_id", self._request_id)
            self._respond(method)

    @override
    def send_response(self, code: int, message: str | None = None) -> None:
        """Status line, ``Date``, and the request id; no ``Server`` banner.

        ``BaseHTTPRequestHandler.send_response`` also emits ``Server:
        BaseHTTP/0.6 Python/<patch>``.  It is 38 bytes on every response,
        charged against the per-response header reserve on the cold-load
        congestion window, and it names the interpreter patch level to a LAN
        client that has no use for it.

        ``X-Request-Id`` carries the same ``r<N>`` the access and error log
        lines use, so a caller holding a 500 can hand the operator one token.
        """
        self.log_request(code, self._response_size)
        opened = telemetry.current()
        if opened is not None and opened.kind == telemetry.KIND_SERVER:
            opened.set("http.response.status_code", int(code))
            if code >= 500:
                opened.fail(f"status {code}")
        self.send_response_only(code, message)
        self.send_header("Date", self.date_time_string())
        self.send_header("X-Request-Id", self._request_id)

    @override
    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """Answer http.server's own errors with the routes' JSON envelope.

        http.server raises 501 only for a method with no ``do_*`` handler;
        every method but GET/HEAD goes through ``_respond`` for the documented
        405 + ``Allow``.  Parse errors (400/414/431/505) keep their status but
        drop the stdlib HTML page and close the connection.
        """
        if code == HTTPStatus.NOT_IMPLEMENTED and self.command:
            # Methods without do_* land here; span the 405 so its access line
            # carries a trace_id like GET/HEAD.
            self._traced_respond(self.command)
            return
        # Parse errors (400/414/431/505) precede routing: run them under one
        # KIND_SERVER span (route /unknown; path untrusted or unparsed) so
        # lines carry a trace_id and send_response fails it on 5xx.
        if telemetry.current() is None:
            method = self.command or ((getattr(self, "requestline", "").split() or ["-"])[0])
            with telemetry.span(
                f"{method} /unknown",
                kind=telemetry.KIND_SERVER,
                # Unparsed request line: no ``headers``, no traceparent.
                traceparent=getattr(self, "headers", {}).get("traceparent"),
            ) as opened:
                opened.set("http.request.method", method)
                opened.set("http.route", "/unknown")
                opened.set("rebrew.request_id", self._request_id)
                self._send_error_parsed(code, message)
            return
        self._send_error_parsed(code, message)

    def _send_error_parsed(self, code: int, message: str | None) -> None:
        _stamp_request(self._request_id, getattr(self, "requestline", ""))
        status = HTTPStatus(code)
        # No route logs pre-routing rejections: log with the request id at the
        # status's level (malformed request: client's; 5xx: ours).
        log.log(
            logging.ERROR if code >= 500 else logging.WARNING,
            "%s rejected %s %s: code %d, message %s trace_id=%s",
            self._request_id,
            escape_log_text(
                getattr(self, "command", "")
                or (getattr(self, "requestline", "").split() or ["-"])[0]
            ),
            _log_target(self),
            code,
            escape_log_text(message or status.phrase),
            _trace_id(),
        )
        # Scrub like ``Dashboard._json``: http.server messages quote the request
        # line, which may carry an RLO. Redact personal data too, as
        # ``Dashboard._error`` does: the stdlib builds this message from the
        # raw request line, so an email or home path in it must not be
        # reflected into the retained response body.
        body = json.dumps(
            {
                "error": redact_log_personal_data(html_safe_text(message))
                if message
                else status.phrase,
                "code": _HTTP_ERROR_CODES.get(code, "request_error"),
            },
            separators=(",", ":"),
        ).encode("utf-8")
        self._response_size = len(body)
        self.send_response(code, message)
        self.send_header("Connection", "close")
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Vary", "Accept-Encoding")
        self._write_security_headers(cache_control="no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    @override
    def log_message(self, format: str, *args: Any) -> None:  # quiet default logging
        # markup=False: the request line is remote text ("/[bold]x" must not be
        # Rich markup: log tampering, escape injection). soft_wrap keeps one
        # entry per line. Stamp and level match ``log`` records so both streams
        # sort together. No peer address: on non-loopback binds a client IP is
        # personal data the request id, route, and trace id make unnecessary.
        console.print(
            escape_log_text(_stamped("INFO", format % args)),
            markup=False,
            soft_wrap=not console.is_terminal,
        )

    @override
    def log_error(self, format: str, *args: Any) -> None:  # (http.server API)
        """One WARNING carrying the request id for a fault http.server reports.

        ``handle_one_request`` catches a read or write that ran past
        ``timeout`` and calls ``log_error`` before closing the connection.
        Left on ``log_message`` it lands on the access stream as one more INFO
        line with the peer address and no id, so the one fault a keep-alive
        server hits routinely (a client that stopped reading mid-response, or
        an idle socket the handler gave up on) is indistinguishable from a
        served request and reaches no counter.  It counts toward ``timeouts``
        rather than either error total: the request never got a response, so
        it has no status to file it under, and the peer is the one that
        stopped.
        """
        with self._stats_lock:
            type(self)._timeouts += 1
        log.warning(
            "%s %s trace_id=%s: %s",
            self._request_id,
            escape_log_text(format),
            _trace_id(),
            escape_log_text(" ".join(str(arg) for arg in args)),
        )

    @override
    def handle_one_request(self) -> None:  # (http.server API)
        # Per-request clock and correlation id (keep-alive reuses the handler
        # instance), shared by the access line and its error lines.
        self._request_started = time.perf_counter()
        self._request_id = _next_request_id()
        self._response_size = "-"
        # Reset the line with the id: parse errors skip ``_respond``, and a
        # stale keep-alive line would misattribute faults.
        _stamp_request(self._request_id, "")
        super().handle_one_request()

    @override
    def log_request(
        self, code: int | str = "-", size: int | str = "-"
    ) -> None:  # (http.server API)
        """Request line, status, handler time, and the served-request totals."""
        started = getattr(self, "_request_started", None)
        # A missing/corrupt start, or a backwards/non-finite clock step,
        # would poison lifetime totals (negative mean, NaN/inf in JSON and
        # Prometheus): count the request with latency unmeasured (0.0), as
        # the ops server does, and bump ``_unmeasured_latency_count`` so
        # avg/max/buckets are never read as a latency verdict while
        # stand-ins are mixed in. The start must be a real float/int here:
        # ``perf_counter() - True`` invents a whole-uptime phantom sample,
        # and subtracting a huge int or str raises out of the access log.
        if (
            isinstance(started, bool)
            or not isinstance(started, int | float)
            or (isinstance(started, float) and not math.isfinite(started))
        ):
            unmeasured = True
            elapsed_ms = 0.0
        else:
            try:
                elapsed_ms = (time.perf_counter() - started) * 1000.0
            except OverflowError, TypeError, ValueError:
                unmeasured = True
                elapsed_ms = 0.0
            else:
                unmeasured = not math.isfinite(elapsed_ms) or elapsed_ms < 0
                if unmeasured:
                    elapsed_ms = 0.0
        # Integer ns (float sums drift), converted at snapshot; saturates
        # past float-max ns while buckets/max keep the finite sample.
        elapsed_ns = telemetry.latency_ns_from_ms(elapsed_ms)
        status_text = str(code).lstrip("-")
        status = (
            int(status_text)
            if status_text.isascii() and status_text.isdigit() and len(status_text.lstrip("0")) <= 6
            else 0
        )
        with self._stats_lock:
            type(self)._requests += 1
            if unmeasured:
                type(self)._unmeasured_latency_count += 1
            if status >= 500:
                type(self)._server_errors += 1
            elif status >= 400:
                # 400-499: client errors, counted so all-404/405 runs do not
                # report a clean error rate.
                type(self)._client_errors += 1
            elif status == int(HTTPStatus.NOT_MODIFIED):
                # The ETag short-circuit, so revalidations are visible as their
                # own outcome rather than lost in the 200s they avoided.
                type(self)._not_modified += 1
            if not unmeasured:
                if elapsed_ms > type(self)._slowest_ms:
                    _ctx = telemetry.current_span_context()
                    type(self)._slowest_exemplar = (
                        (_ctx.get("trace_id", ""), _ctx.get("span_id", "")) if _ctx else ("", "")
                    )
                type(self)._slowest_ms = max(type(self)._slowest_ms, elapsed_ms)
                type(self)._latency_ns_total += elapsed_ns
                for _index, _bound in enumerate(LATENCY_BUCKETS_MS):
                    if elapsed_ms <= _bound:
                        type(self)._latency_ms_buckets[_index] += 1
                        break
                else:
                    type(self)._latency_ms_buckets[-1] += 1
                if elapsed_ms >= _SLOW_REQUEST_MS:
                    type(self)._slow_requests += 1
            route = urlparse(getattr(self, "path", "") or "").path
            route = route if route in _KNOWN_ROUTES else "/unknown"
            entry = type(self)._per_route.setdefault(
                route,
                {
                    "requests": 0,
                    "server_errors": 0,
                    "client_errors": 0,
                    "latency_ns_total": 0,
                    "latency_ms_max": 0.0,
                    "slow_requests": 0,
                    "latency_samples": 0,
                    "unmeasured_latency": 0,
                },
            )
            entry["requests"] += 1
            if unmeasured:
                entry["unmeasured_latency"] += 1
            else:
                entry["latency_samples"] += 1
                entry["latency_ns_total"] += elapsed_ns
                entry["latency_ms_max"] = max(entry["latency_ms_max"], elapsed_ms)
                if elapsed_ms >= _SLOW_REQUEST_MS:
                    entry["slow_requests"] += 1
            if status >= 500:
                entry["server_errors"] += 1
            elif status >= 400:
                entry["client_errors"] += 1
        req_method = escape_log_text(
            getattr(self, "command", "") or (getattr(self, "requestline", "").split() or ["-"])[0]
        )
        req_target = _log_target(self)
        tid = _trace_id()
        if elapsed_ms >= _SLOW_REQUEST_MS:
            # An outlier, not a fault: report the latency. The request line is
            # remote text, escaped like all request-derived strings.
            log.warning(
                "%s slow request %.1fms trace_id=%s: %s %s",
                self._request_id,
                elapsed_ms,
                tid,
                req_method,
                req_target,
            )
        self.log_message(
            '%s "%s %s" %s %s %.1fms trace_id=%s',
            self._request_id,
            req_method,
            req_target,
            str(code),
            str(size),
            elapsed_ms,
            tid,
        )


#: Connections holding a handler thread now, and its lock. Module-level (like
#: ``_Handler``'s counters) so ``/api/health`` reports what admission compares
#: against ``_MAX_ACTIVE_CONNECTIONS``.
_ACTIVE_LOCK = threading.Lock()


def _reserve_connection_slot(cap: int) -> int | None:
    """Take one handler slot, or report the in-flight count when the cap is full.

    Returns the count that refused the connection, so the caller logs and
    answers with the same number.
    """
    global _ACTIVE_CONNECTIONS
    with _ACTIVE_LOCK:
        if cap <= _ACTIVE_CONNECTIONS:
            return _ACTIVE_CONNECTIONS
        _ACTIVE_CONNECTIONS += 1
        return None


def _release_connection_slot() -> None:
    global _ACTIVE_CONNECTIONS
    with _ACTIVE_LOCK:
        # Floor at zero: a double-release (handler thread plus a failed
        # handoff path) must not drive the gauge negative, or the next
        # admissions would exceed ``_MAX_ACTIVE_CONNECTIONS``.
        if _ACTIVE_CONNECTIONS > 0:
            _ACTIVE_CONNECTIONS -= 1


def active_connections() -> int:
    """Connections currently holding a handler thread (a gauge, not a total)."""
    with _ACTIVE_LOCK:
        return _ACTIVE_CONNECTIONS


def _finite_count(value: Any) -> int:
    """Counter as int, or 0 when corrupt: ``int(2.9)`` truncates, ``int(inf)`` raises.

    Twin of ``rebrew.ops.http._finite_count``: a fractional, non-finite,
    bool, negative, or past-2**53 float count reads as 0 rather than
    truncating to an invented count or crashing the snapshot. Negatives
    read as 0: counters only increase.
    """
    if isinstance(value, bool) or not isinstance(value, int | float):
        return 0
    if isinstance(value, float):
        return (
            int(value) if math.isfinite(value) and value.is_integer() and 0 <= value <= 2**53 else 0
        )
    return max(value, 0)


def _finite_ms(value: Any) -> float:
    """A non-negative latency reading as a finite float, ``0.0`` when unusable.

    ``round()`` alone passes NaN/inf through (and raises on a huge int),
    which then reaches Prometheus as a bare ``nan``/``inf`` token and the
    health JSON only via the scrubber's rebuild. Corrupt counters are the
    threat model the ns-total path already saturates against
    (:func:`rebrew.telemetry.latency_ms_from_ns`); a max/slowest reading
    gets the same finite-or-zero read instead of leaking the corrupt value.
    Genuine readings are finite by construction (``log_request`` zeroes a
    non-finite elapsed), so this only fires on a corrupt counter. A negative
    reading is corrupt too: latency cannot be negative, and ``-25.0`` beside
    a positive total would emit a negative Prometheus gauge.
    """
    if isinstance(value, bool) or not isinstance(value, int | float):
        return 0.0
    if isinstance(value, float) and not math.isfinite(value):
        return 0.0
    try:
        if value < 0:
            return 0.0
        rounded = round(float(value), 1)
    except OverflowError, ValueError, TypeError:
        return 0.0
    return rounded if math.isfinite(rounded) and rounded >= 0 else 0.0


def _latency_avg_ms(total_ms: float, requests: Any) -> float:
    """Mean latency, ``0.0`` without a usable positive request count.

    ``total_ms / requests`` raises ``OverflowError`` when a corrupt count
    is a huge int past float range (``1.0 / 10**400``), taking the whole
    health/metrics snapshot down with it; a corrupt negative or bool count
    would report a negative (or unit) mean beside a positive total.
    Compare before converting, like ``_clamp_percent``: any count past
    float range against a finite total averages to ``0.0`` at 1dp.
    """
    if isinstance(requests, bool) or not isinstance(requests, int | float):
        return 0.0
    # A fractional count is not a count: dividing by 0.5 reports twice the
    # total as the mean, and 2.9 invents a denominator nobody measured
    # (like ``ops.http._finite_count``, non-integral floats read as corrupt).
    if isinstance(requests, float) and not (math.isfinite(requests) and requests.is_integer()):
        return 0.0
    try:
        if requests <= 0:
            return 0.0
        averaged = total_ms / requests
    except OverflowError, ZeroDivisionError, TypeError, ValueError:
        return 0.0
    return _finite_ms(averaged)


def served_totals() -> dict[str, Any]:
    """Running totals and the in-flight gauge for ``/api/health``.

    Read under the same lock that ``log_request`` updates, so the probe never
    reports a total from a torn read.  ``active_connections`` is a gauge
    alongside them: a run shedding clients at the in-flight cap logs a refusal
    per connection, but without the count a probe watching the probe has no way
    to see the saturation building before the refusals start.

    ``client_errors`` and ``not_modified`` ride with the 5xx total so the probe
    carries the whole error rate (both ends of it) and the revalidation hit
    rate, not just the one half an operator would page on.  ``timeouts`` rides
    with them because a request that timed out never reaches ``log_request``
    and so has no status in any other total; ``busy_refusals`` rides with them
    for the same reason (cap refusals are answered before a handler exists).  ``slow_requests`` rides with them
    because ``slowest_ms`` is a worst case: one outlier sets it for the whole
    run, and a route that degrades to sit just under the threshold on every
    request never moves it.  ``latency_ms_total``/``latency_ms_avg`` ride
    with them for the same reason the ops server reports both: the mean
    separates a route degraded on every request from one outlier.
    """
    with _Handler._stats_lock:
        latency_ms_total = telemetry.latency_ms_from_ns(_Handler._latency_ns_total)
        # Mean over timed samples only. Busy refusals inflate ``_requests``
        # with no bucket entry; dividing by ``_requests`` would pull the
        # average down and pass a latency regression as load rises.
        measured_samples = sum(_Handler._latency_ms_buckets)
        per_route = {}
        for route, entry in sorted(_Handler._per_route.items()):
            latency_ms = telemetry.latency_ms_from_ns(entry["latency_ns_total"])
            # Per-route mean over this route's measured samples only, like
            # the global mean: dividing by ``requests`` would dilute a
            # route's latency with unmeasured 0.0 stand-ins (and refusals
            # that never reach this table) and pass a regression as the
            # unmeasured share grows. Entries a test built without the
            # sample counters fall back to ``requests``.
            samples = entry.get("latency_samples", entry["requests"])
            per_route[route] = {
                "requests": _finite_count(entry["requests"]),
                "server_errors": _finite_count(entry["server_errors"]),
                "client_errors": _finite_count(entry["client_errors"]),
                "latency_ms_total": _finite_ms(latency_ms),
                "latency_ms_max": _finite_ms(entry["latency_ms_max"]),
                "latency_ms_avg": _latency_avg_ms(latency_ms, samples),
                "slow_requests": _finite_count(entry["slow_requests"]),
                "unmeasured_latency": _finite_count(entry.get("unmeasured_latency", 0)),
            }
        totals = {
            "requests": _Handler._requests,
            "server_errors": _Handler._server_errors,
            "client_errors": _Handler._client_errors,
            "not_modified": _Handler._not_modified,
            "timeouts": _Handler._timeouts,
            "busy_refusals": _Handler._busy_refusals,
            "slow_requests": _Handler._slow_requests,
            "slowest_ms": _finite_ms(_Handler._slowest_ms),
            "latency_exemplar": _Handler._slowest_exemplar,
            "latency_ms_total": _finite_ms(latency_ms_total),
            "latency_ms_avg": _latency_avg_ms(latency_ms_total, measured_samples),
            "latency_buckets": list(_Handler._latency_ms_buckets),
            "unmeasured_latency_count": _Handler._unmeasured_latency_count,
            "latency_figures_decide_nothing": bool(
                _Handler._unmeasured_latency_count or _Handler._requests != measured_samples
            ),
            "per_route": per_route,
        }
    totals["active_connections"] = active_connections()
    _stats = telemetry.export_stats()
    totals["trace_spans_queued"] = _stats["queued"]
    totals["trace_spans_dropped"] = _stats["dropped"]
    totals["trace_spans_failed"] = _stats["failed"]
    return totals


def _metrics_text(totals: dict[str, Any]) -> str:
    """Prometheus exposition of :func:`served_totals`, mirroring the ops server's ``/metrics``.

    Route labels come pre-bounded by ``log_request`` (known routes plus
    ``/unknown``), so cardinality stays flat. Trace-export losses ride
    along: a dead collector is invisible in request totals, and the gauge
    on the health body has no scrape to alert on.
    """
    # served_totals() already snapshots export stats into the totals dict;
    # reuse it instead of a second telemetry call per scrape when present.
    if "trace_spans_queued" in totals:
        _export_stats = {
            "queued": totals["trace_spans_queued"],
            "dropped": totals.get("trace_spans_dropped", 0),
            "failed": totals.get("trace_spans_failed", 0),
        }
    else:
        _export_stats = telemetry.export_stats()
    # Re-read the float fields through the same finite guard as the snapshot:
    # a caller handing in a corrupt totals dict must not emit bare nan/inf or
    # raise in the ``:.1f`` formatting the way ``served_totals`` no longer can.
    totals = {
        **totals,
        "latency_ms_total": _finite_ms(totals.get("latency_ms_total")),
        "slowest_ms": _finite_ms(totals.get("slowest_ms")),
        "per_route": {
            route: {
                **entry,
                "latency_ms_total": _finite_ms(entry.get("latency_ms_total")),
                "latency_ms_max": _finite_ms(entry.get("latency_ms_max")),
                "latency_ms_avg": _finite_ms(entry.get("latency_ms_avg")),
            }
            for route, entry in totals.get("per_route", {}).items()
        },
    }
    _per_route = sorted(totals["per_route"].items())
    _cumulative: list[int] = []
    _running = 0
    for _bucket in totals.get("latency_buckets", []):
        _running += _bucket
        _cumulative.append(_running)
    lines: list[str] = []
    for metric, kind, help_text, value in (
        ("requests_total", "counter", "Total dashboard requests answered.", totals["requests"]),
        (
            "server_errors_total",
            "counter",
            "Total dashboard requests answered with a 5xx status.",
            totals["server_errors"],
        ),
        (
            "client_errors_total",
            "counter",
            "Total dashboard requests answered with a 4xx status.",
            totals["client_errors"],
        ),
        (
            "not_modified_total",
            "counter",
            "Total dashboard 304 revalidations.",
            totals["not_modified"],
        ),
        (
            "timeouts_total",
            "counter",
            "Handler faults that timed out before a response was written.",
            totals["timeouts"],
        ),
        (
            "busy_refusals_total",
            "counter",
            "Connections refused by the in-flight cap (503 server_busy), answered before a handler thread existed.",
            totals["busy_refusals"],
        ),
        (
            "slow_requests_total",
            "counter",
            "Requests at or over the slow threshold.",
            totals["slow_requests"],
        ),
        (
            "latency_ms_total",
            "counter",
            "Total latency of answered requests, in milliseconds.",
            f"{totals['latency_ms_total']:.1f}",
        ),
        (
            "latency_ms_max",
            "gauge",
            "Maximum latency of an answered request, in milliseconds.",
            f"{totals['slowest_ms']:.1f}",
        ),
        (
            "active_connections",
            "gauge",
            "Connections currently holding a handler thread.",
            totals["active_connections"],
        ),
        (
            "trace_spans_dropped_total",
            "counter",
            "Finished spans dropped because the export queue was full.",
            _export_stats["dropped"],
        ),
        (
            "trace_spans_failed_total",
            "counter",
            "Finished spans lost to a failed export POST.",
            _export_stats["failed"],
        ),
        (
            "trace_spans_queued",
            "gauge",
            "Finished spans waiting for export.",
            _export_stats["queued"],
        ),
    ):
        name = f"rebrew_dashboard_{metric}"
        lines.extend((f"# HELP {name} {help_text}", f"# TYPE {name} {kind}", f"{name} {value}"))
    # Count must match the +Inf bucket: busy refusals and other paths that
    # bump ``requests`` without a latency sample would otherwise make
    # ``histogram_quantile`` read a count larger than every bucket (a p95
    # that never lands). ``requests_total`` still carries the full load.
    _latency_count = _cumulative[-1] if _cumulative else 0
    # The decide-nothing verdict is part of the totals snapshot itself:
    # served_totals() stamps it under the stats lock, so this scrape
    # judges the figures it publishes, not whatever the live counters
    # reached between the snapshot and the exposition. A caller handing
    # in totals without the stamped fields gets the same verdict derived
    # from those totals (requests vs bucket sum), never a torn re-read.
    _unmeasured = totals.get("unmeasured_latency_count")
    if isinstance(_unmeasured, bool) or not isinstance(_unmeasured, int):
        _unmeasured = (
            1
            if (
                totals.get("latency_figures_decide_nothing")
                or totals.get("requests") != _latency_count
            )
            else 0
        )
    _incomplete = totals["requests"] != _latency_count
    _decide_nothing = (
        1 if (_unmeasured or _incomplete or totals.get("latency_figures_decide_nothing")) else 0
    )
    lines.extend(
        (
            "# HELP rebrew_dashboard_latency_figures_decide_nothing 1 when latency avg/max/buckets omit requests that have no latency sample (unmeasured clock stand-ins, busy refusals) and must not decide latency.",
            "# TYPE rebrew_dashboard_latency_figures_decide_nothing gauge",
            f"rebrew_dashboard_latency_figures_decide_nothing {_decide_nothing}",
            "# HELP rebrew_dashboard_unmeasured_latency_count Answered requests whose elapsed_ms was missing, non-finite, or negative, or busy refusals counted in requests with no latency sample.",
            "# TYPE rebrew_dashboard_unmeasured_latency_count counter",
            f"rebrew_dashboard_unmeasured_latency_count {_unmeasured}",
        )
    )
    lines.extend(
        (
            "# HELP rebrew_dashboard_latency Latency of answered requests, in milliseconds.",
            "# TYPE rebrew_dashboard_latency histogram",
            *(
                f'rebrew_dashboard_latency_bucket{{le="{"+Inf" if bound == float("inf") else int(bound)}"}} '
                f"{_cumulative[i] if i < len(_cumulative) else _running}"
                + (
                    f' # {{trace_id="{totals.get("latency_exemplar", ("", ""))[0]}",'
                    f'span_id="{totals.get("latency_exemplar", ("", ""))[1]}"}} {totals["slowest_ms"]:.1f}'
                    if bound == float("inf") and totals.get("latency_exemplar", ("", ""))[0]
                    else ""
                )
                for i, bound in enumerate(LATENCY_BUCKETS_MS)
            ),
            f"rebrew_dashboard_latency_count {_latency_count}",
            f"rebrew_dashboard_latency_sum {totals['latency_ms_total']:.1f}",
        )
    )
    for metric, kind, help_text, field, is_float in (
        (
            "requests_total",
            "counter",
            "Requests per route (bounded by the served set).",
            "requests",
            False,
        ),
        ("server_errors_total", "counter", "5xx responses per route.", "server_errors", False),
        ("client_errors_total", "counter", "4xx responses per route.", "client_errors", False),
        (
            "latency_ms_total",
            "counter",
            "Total latency per route, in milliseconds.",
            "latency_ms_total",
            True,
        ),
        (
            "latency_ms_max",
            "gauge",
            "Maximum latency per route, in milliseconds.",
            "latency_ms_max",
            True,
        ),
        (
            "latency_ms_avg",
            "gauge",
            "Mean measured latency per route, in milliseconds.",
            "latency_ms_avg",
            True,
        ),
        ("slow_requests_total", "counter", "Slow requests per route.", "slow_requests", False),
        (
            "unmeasured_latency_total",
            "counter",
            "Unmeasured latency stand-ins per route.",
            "unmeasured_latency",
            False,
        ),
    ):
        name = f"rebrew_dashboard_per_route_{metric}"
        lines.extend(
            (
                f"# HELP {name} {help_text}",
                f"# TYPE {name} {kind}",
                *(
                    f'{name}{{route="{route}"}} {f"{entry[field]:.1f}" if is_float else entry[field]}'
                    for route, entry in _per_route
                ),
            )
        )
    return "\n".join(lines) + "\n"


class _DashboardServer(ThreadingHTTPServer):
    """Server that reports a fault on the same stream as the access log.

    Log socket failures with the request ID. Log disconnects at INFO without
    counting them as server errors. Count timeouts separately and log them
    at WARNING. Other failures count as server errors and log a traceback
    at ERROR.
    """

    #: Connections allowed to hold a handler thread at once; see
    #: ``_MAX_ACTIVE_CONNECTIONS``.  Instance-level so a test can lower it.
    _max_active_connections: int = _MAX_ACTIVE_CONNECTIONS

    @override
    def process_request(
        self, request: socket.socket | tuple[bytes, socket.socket], client_address: Any
    ) -> None:
        """Admit a connection only while a handler slot is free.

        ``ThreadingHTTPServer`` spends one OS thread and one descriptor per
        accepted socket, for as long as the peer holds it, and the per-handler
        idle timeout is the only thing that ends that.  A client that opens
        connections and then says nothing therefore grows both counts without
        bound, so the connection past the cap is answered 503 ``server_busy``
        and closed.  The refusal is a response, not a bare close: a client that
        sees the connection drop has to guess between "the server died" and
        "try again", while 503 plus ``Retry-After`` says both, in the same
        error envelope every other failure uses.
        """
        active = _reserve_connection_slot(self._max_active_connections)
        if active is not None:
            # Its own correlation id, not the accept thread's unset one, so the
            # refusal the client holds points at the line the log carries.
            request_id = _next_request_id()
            _stamp_request(request_id, "")
            # No peer address, as in ``log_message``: an IP in a retained log is
            # personal data the request id and trace id already replace.
            with _Handler._stats_lock:
                _Handler._busy_refusals += 1
            # One KIND_SERVER span (``/unknown``: no handler parsed the
            # request line, so no route is trusted) so the saturation
            # warning carries the trace id its ``X-Request-Id`` answers
            # with, like every routed refusal and the ops server's twin;
            # without it the line an operator pages on reads ``trace_id=-``
            # with no span to pivot to. The span closes after the bytes are
            # sent (or the send fails), so it times the refusal it describes.
            with telemetry.span("GET /unknown", kind=telemetry.KIND_SERVER) as opened:
                opened.set("http.request.method", "GET")
                opened.set("http.route", "/unknown")
                opened.set("rebrew.request_id", request_id)
                opened.set("http.response.status_code", 503)
                opened.fail("status 503")
                log.warning(
                    "%s refusing connection trace_id=%s: %d already in flight (cap %d)",
                    request_id,
                    _trace_id(),
                    active,
                    self._max_active_connections,
                )
                _send_over_capacity(request, request_id, active, self._max_active_connections)
            self.shutdown_request(request)
            return
        # ``ThreadingMixIn.process_request`` returns once the thread runs;
        # releasing here would exceed the cap. The handler thread releases
        # the slot; this path releases only if the thread never starts.
        handed_off = False
        try:
            super().process_request(request, client_address)
            handed_off = True
        finally:
            if not handed_off:
                _release_connection_slot()

    @override
    def process_request_thread(
        self, request: socket.socket | tuple[bytes, socket.socket], client_address: Any
    ) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            _release_connection_slot()

    @override
    def handle_error(
        self, request: socket.socket | tuple[bytes, socket.socket], client_address: Any
    ) -> None:
        exc = sys.exc_info()[1]
        request_id, line = _request_context()
        if isinstance(exc, ConnectionError):
            # Peer hung up mid-response (reset, broken pipe, or abort, incl.
            # ConnectionAbortedError from a closing peer): not a fault. INFO, no
            # error count.
            log.info(
                "%s client disconnected serving %s trace_id=%s: %s",
                request_id,
                line,
                _trace_id(),
                type(exc).__name__,
            )
            return
        if isinstance(exc, TimeoutError):
            # Write past the handler timeout (client stopped reading): served,
            # so counted as a timeout, not 5xx.
            with _Handler._stats_lock:
                _Handler._timeouts += 1
            log.warning(
                "%s client stopped reading serving %s trace_id=%s: %s",
                request_id,
                line,
                _trace_id(),
                type(exc).__name__,
            )
            return
        with _Handler._stats_lock:
            _Handler._server_errors += 1
        log.error(
            "%s unhandled %s serving %s trace_id=%s\n%s",
            request_id,
            type(exc).__name__,
            line,
            _trace_id(),
            escape_log_text(traceback.format_exc().rstrip()),
        )


app = typer.Typer(
    help="Serve a read-only dashboard from live project metadata or portable snapshots.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew coverage serve --snapshots snapshots/  # Offline exports\n\n"
        "  rebrew coverage serve  # Serve on http://127.0.0.1:8000\n\n"
        "  rebrew coverage serve --port 9000  # Custom port\n\n"
        "  # Print bind URL + coverage source, then exit\n"
        "  rebrew coverage serve --print-url --json\n\n"
        "[bold]Endpoints:[/bold]\n\n"
        "  / · · · · · · · · · · · · · HTML shell (targets, summary, function search)\n\n"
        "  /app.js · · · · · · · · · · Deferred dashboard client\n\n"
        "  /views.js · · · · · · · · · Lazy Sections/Globals/History chunk (imported on first use)\n\n"
        "  /favicon.svg · · · · · · ·  The rebrew mark\n\n  /og.svg · · · · · · · · · · ·  Share card (no page names it)\n\n"
        "  /api/bootstrap · · · · · ·  Targets + first target summary/functions\n\n"
        "  /api/health · · · · · · · · Liveness: server up + coverage readable\n\n"
        "  /api/metrics · · · · · · · Prometheus text exposition of the server totals\n\n"
        "  /api/targets · · · · · · ·  List targets\n\n"
        "  /api/summary?target= · · ·  Coverage stats (target required)\n\n"
        "  /api/functions?target= · ·  Function rows (status/module/q/limit/offset)\n\n"
        "  /api/sections?target= · · · Per-section cell stats\n\n"
        "  /api/globals?target= · · ·  Global data rows (module/q/limit/offset)\n\n"
        "  /api/history?target= · · ·  Status-change history (q/limit/offset)\n\n"
        '[dim]Read-only: project inputs and snapshot files are only read. Target-scoped routes need ?target= (400 if missing, 404 if unknown; in portable mode a target is one readable coverage-<target>.toml; an unknown status= is 400, not an empty page). A present empty module= matches a blank module. Non-GET/HEAD on a served route → 405 with Allow: GET, HEAD; a path the server does not serve → 404 whatever the method; a source with no readable target → 500 database_error on /api/health. A connection past the in-flight cap → 503 server_busy with Retry-After. Error bodies are {"error": "<message>", "code": "<code>"}; branch on code.[/dim]'
    ),
)


@app.callback(invoke_without_command=True)
def main(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host"),
    port: int = typer.Option(8000, "--port", "-p", help="Bind port", min=0, max=65535),
    root: Path | None = RootOption,
    snapshots: Path | None = typer.Option(
        None, "--snapshots", help="Serve portable exports instead of a live project"
    ),
    print_url: bool = typer.Option(
        False, "--print-url", help="Print the dashboard URL without serving; required with --json"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Serve the coverage view as a read-only web dashboard."""
    print_url = option_default(print_url, False)
    if json_output and not print_url:
        error_exit("--json requires --print-url; omit --json to start the server", json_mode=True)
    if snapshots is not None and root is not None:
        error_exit("--root and --snapshots are mutually exclusive", json_mode=json_output)
    source = (
        snapshots.resolve() if snapshots is not None else require_root(root, json_mode=json_output)
    )

    # Fail fast on a directory with nothing readable in it: the same rule
    # /api/health probes, so a run that starts is a run whose probe can answer.
    try:
        _readable_snapshots(Dashboard(source, snapshots=snapshots is not None))
    except CoverageTomlError as exc:
        error_exit(str(exc), json_mode=json_output)

    if print_url:
        url_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
        url = f"http://{url_host}:{port}"
        if json_output:
            json_print({"url": url, "coverage_source": str(source)})
        else:
            print(url)
        return

    # Non-loopback binds expose the read-only coverage API with no auth
    # (SECURITY.md).  Warn once at startup so ``--host 0.0.0.0`` is never silent.
    if host not in ("127.0.0.1", "localhost", "::1"):
        _server_notice(
            "WARNING",
            f"[yellow]warning:[/] dashboard bound to {escape(host)}:{port} with no "
            "authentication — any client that can reach this host can read the "
            "coverage documents",
        )

    try:
        server = _DashboardServer((host, port), _Handler)
    except OSError as exc:
        if exc.errno == errno.EADDRINUSE:
            error_exit(
                f"Port {port} on {host} is already in use (another dashboard or server?). "
                "Stop it, or pick a free port with --port.",
            )
        raise
    # Handlers must not keep the process alive after Ctrl+C: daemon threads
    # skip ThreadingMixIn._threads, so server_close() does not wait on idle
    # keep-alive clients; block_on_close stays unset.
    server.daemon_threads = True
    # Warm max-effort precompression here (~52 ms shell + client across
    # zstd/br/gzip/deflate, ~22 ms lazy routes) so the first visitor does not
    # pay brotli (~40 ms) before paint, nor the first lazy tab (~15 ms br).
    # Favicon and share card too (immutable, fetched once).
    for zstd_blob, br_blob, gzip_blob, deflate_blob, _ in _static_asset_blobs().values():
        zstd_blob()
        br_blob()
        gzip_blob()
        deflate_blob()
    _Handler.dashboard = Dashboard(
        source,
        snapshots=snapshots is not None,
        served=served_totals,
        expose_paths=is_loopback_bind_host(host),
    )
    _Handler.allowed_hosts = allowed_hosts_for(host, port)
    _Handler.reset_served_totals()
    _server_notice(
        "INFO",
        f"[green]Rebrew dashboard on http://{escape(host)}:{port}[/] — "
        f"[dim]serving {escape(str(source))} (Ctrl+C to stop)[/dim]",
    )
    restore_log: Callable[[], None] | None = None

    def _stop(_signum: int, _frame: Any) -> None:
        # SIGTERM (docker stop, systemd) takes Ctrl+C's graceful path
        # (server_close(), shutdown totals, no mid-response drops) via
        # shutdown() on a fresh thread, as in ops serve. Windows never delivers
        # SIGTERM; Ctrl+C raises KeyboardInterrupt (see shutdown_windows.go in
        # the Relumea jobs service), caught below.
        threading.Thread(target=server.shutdown, daemon=True).start()

    sigterm = getattr(signal, "SIGTERM", None)
    previous = signal.signal(sigterm, _stop) if sigterm is not None else None
    try:
        try:
            stop_telemetry = telemetry.configure_from_env("relumea-rebrew", __version__)
        except ValueError as exc:
            error_exit(str(exc), json_mode=json_output)
    except BaseException:
        server.server_close()
        if sigterm is not None:
            signal.signal(sigterm, previous)
        raise
    try:
        restore_log = _attach_server_log_handler()
        server.serve_forever()
    except KeyboardInterrupt:
        _server_notice("INFO", "[dim]Dashboard stopped.[/dim]")
    except Exception as exc:
        # Log accept-loop faults with the run's stamp and level (not a raw
        # traceback after a "normal stop" line), then propagate (non-zero exit).
        _log_failed_request("dashboard server failed", "the accept loop", exc, "-")
        raise
    finally:
        server.server_close()
        # Lifetime totals (volume, 4xx/5xx, worst latency); /api/health
        # carries them while running.
        totals = served_totals()
        _server_notice(
            "INFO",
            f"[dim]served {totals['requests']} requests "
            f"({totals['not_modified']} revalidated), "
            f"{totals['server_errors']} server errors, "
            f"{totals['client_errors']} client errors, "
            f"{totals['timeouts']} timeouts, "
            f"{totals['busy_refusals']} busy refusals, "
            f"{totals['slow_requests']} slow, "
            f"slowest {totals['slowest_ms']:.1f}ms, "
            f"{totals.get('trace_spans_dropped', 0)} trace spans dropped, "
            f"{totals.get('trace_spans_failed', 0)} trace spans failed[/dim]",
        )
        with _Handler._stats_lock:
            _unmeasured = _Handler._unmeasured_latency_count
            _latency_samples = sum(_Handler._latency_ms_buckets)
            _requests = _Handler._requests
        if _unmeasured or _requests != _latency_samples:
            # Avg/max/buckets mixed 0.0 stand-ins, or ``_requests`` outran
            # the bucket sum (busy refusals): same decide-nothing signal
            # ``/api/metrics`` publishes. Separate line so the served totals
            # notice stays byte-stable when every sample was measured.
            _server_notice(
                "WARNING",
                f"[dim]latency figures decide nothing "
                f"({_unmeasured} unmeasured stand-ins; "
                f"{_requests} requests / {_latency_samples} latency samples)[/dim]",
            )
        # Last: the totals line is the run's own output, so the log stream it
        # shares is restored only once the run has said everything.
        if restore_log is not None:
            restore_log()
        stop_telemetry()
        if sigterm is not None:
            signal.signal(sigterm, previous)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
