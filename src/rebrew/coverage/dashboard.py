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
``GET /api/history?target=``    → durable status transitions (limit/offset)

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

import hashlib
import logging
import math
import re
import threading
from contextlib import contextmanager
from contextvars import ContextVar
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, ClassVar, override
lazy import errno
lazy import gzip
lazy import json
lazy import signal
lazy import socket
lazy import sys
lazy import time
lazy import traceback
lazy import unicodedata
lazy import weakref
lazy from collections.abc import Callable, Generator, Mapping, Sequence
lazy from compression import zstd
lazy from email.utils import formatdate
lazy from pathlib import Path
lazy from types import MappingProxyType
lazy from urllib.parse import parse_qs, urlparse

import typer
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
    app_js_gzip,
    app_js_zstd,
    favicon_br,
    favicon_gzip,
    favicon_zstd,
    index_html_br,
    index_html_gzip,
    index_html_zstd,
    social_br,
    social_gzip,
    social_zstd,
    views_js_br,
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
    escape_log_text,
    floor_pct,
    fold_host,
    html_safe_text,
    parse_header_q,
    preset_module_key,
)
lazy from rebrew.workspace import VA_MAX
lazy from rebrew.workspace.status import COVERAGE_DB_STATUSES

log = logging.getLogger(__name__)

_APP_JS_BYTES = APP_JS_BYTES
_APP_JS_ETAG = APP_JS_ETAG
_APP_JS_VERSION = APP_JS_VERSION
_APP_JS_WIRE = APP_JS_WIRE
_BOOT_GUARD_HASH = BOOT_GUARD_HASH
_CACHE_IMMUTABLE = CACHE_IMMUTABLE
_CACHE_REVALIDATE = CACHE_REVALIDATE
_FAVICON_ETAG = FAVICON_ETAG
_FAVICON_SVG = FAVICON_SVG
_FAVICON_SVG_BYTES = FAVICON_SVG_BYTES
_FAVICON_VERSION = FAVICON_VERSION
_SOCIAL_ETAG = SOCIAL_ETAG
_SOCIAL_SVG = SOCIAL_SVG
_SOCIAL_SVG_BYTES = SOCIAL_SVG_BYTES
_SOCIAL_VERSION = SOCIAL_VERSION
_INDEX_ETAG = INDEX_ETAG
_INDEX_HTML = INDEX_HTML
_INDEX_HTML_BYTES = INDEX_HTML_BYTES
_VIEWS_JS_BYTES = VIEWS_JS_BYTES
_VIEWS_JS_ETAG = VIEWS_JS_ETAG
_VIEWS_JS_VERSION = VIEWS_JS_VERSION
_VIEWS_JS_WIRE = VIEWS_JS_WIRE
_app_js_br = app_js_br
_app_js_gzip = app_js_gzip
_app_js_zstd = app_js_zstd
_index_html_br = index_html_br
_index_html_gzip = index_html_gzip
_index_html_zstd = index_html_zstd
_views_js_br = views_js_br
_views_js_gzip = views_js_gzip
_views_js_zstd = views_js_zstd
_favicon_br = favicon_br
_favicon_gzip = favicon_gzip
_favicon_zstd = favicon_zstd
_social_br = social_br
_social_gzip = social_gzip
_social_zstd = social_zstd
_REQUEST_ID_VALUE = 0
_DEFAULT_LIMIT = 100
_MAX_LIMIT = 5000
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
#: Zstandard compression effort for dynamic JSON responses.
_ZSTD_LEVEL = 5
_BOOTSTRAP_WIRE_BUDGET_BYTES = 1024
_WireEncoding = WireEncoding
#: Handle longer paging values by sign and limit without converting them to integers.
_PAGING_DIGIT_LIMIT = 64
_ACTIVE_CONNECTIONS = 0

#: Correlation id per request: the access line, the 5xx line, and the escaped
#: traceback all carry it, so an operator can pivot from a failure back to the
#: request that produced it even while other threads interleave their lines.
#: ``itertools.count``'s ``next`` is a plain read-modify-write; two handler
#: threads (and the accept thread, which mints a refusal id) can read the same
#: value and stamp two requests with one id, so a failure pivots to the wrong
#: request.  An atomic counter is the whole fix: the id is still a plain int.
_REQUEST_IDS = threading.Lock()


def _next_request_id() -> str:
    """The next correlation id, unique across handler threads."""
    global _REQUEST_ID_VALUE
    with _REQUEST_IDS:
        _REQUEST_ID_VALUE += 1
        return f"r{_REQUEST_ID_VALUE}"


#: The request in flight on this thread.  ``socketserver`` hands a fault to
#: ``handle_error`` on the handler's own thread but not the handler instance,
#: so this lets that fault name the request it belongs to.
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


def _warn_request(message: str, *args: Any) -> None:
    """Warn with the request in flight named first, like the error lines are.

    A route's own warning (a byte count past the section size) explains a
    response the access line reports as a plain 200,
    so it has to carry the same id or the operator reading the page has to
    grep the message text to learn which request hit the bad row.  Off the
    server the same ``Dashboard`` serves the CLI, which has no request in
    flight and reports ``-``.
    """
    # Concatenated into a name first so the format string stays a plain
    # template with its arguments lazy; a literal ``+`` in the call is the
    # eager-format rule (G003), and the id is the one part of the line that
    # cannot be a caller-supplied placeholder.
    template = "%s trace_id=%s " + message
    log.warning(template, _request_context()[0], _trace_id(), *args)


#: Both log streams (access lines on ``console``, errors on ``log``) start with
#: this stamp, so one grep orders the whole server output.  Both are stamped in
#: UTC and label it: ``%(asctime)s`` defaults to localtime, so on a host in a
#: DST zone the error lines would sit an hour away from the access lines for
#: half the year and repeat a stamp on a fall-back night, and neither would
#: line up with the UTC stamps ``main`` writes.
_LOG_TIME_FORMAT = telemetry.SERVER_LOG_TIME_FORMAT
#: Handler names, so a re-attach replaces the previous run's handler instead of
#: stacking a second one on the same stream.
_DASHBOARD_HANDLER_NAME = "rebrew-dashboard"
_PACKAGE_HANDLER_NAME = "rebrew-dashboard-package"

#: The ``function_stats`` byte counts the summary percentages divide by.  All
#: three are validated the same way, so they are read as one set: a count the
#: summary ignores is still a count that can make the row unreadable.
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
#: Same-origin paths the shell links for the mark and the share card.
_FAVICON_PATH = "/favicon.svg"
_SOCIAL_PATH = "/og.svg"
#: Paths ``Dashboard.handle`` serves; only these may short-circuit to 304.
_ROUTES = (
    frozenset(
        {"/", "/app.js", "/views.js", _FAVICON_PATH, _SOCIAL_PATH, "/api/bootstrap", "/api/targets"}
    )
    | _TARGET_ROUTES
)
#: Routes that answer 200 but must carry no validator and no cache directive.
#: ``/api/health`` reads the documents, so a revalidated body would keep
#: reporting "ok" for a process whose coverage has since gone unreadable.
#: It is deliberately not in ``_ROUTES`` either: that stops the 304
#: short-circuit, while this stops the ``ETag`` a client could otherwise hold
#: and revalidate by hand.
_UNCACHEABLE_ROUTES = frozenset({"/api/health", "/api/metrics"})
#: Every path ``Dashboard.handle`` serves.  Membership is the 404-vs-405
#: decision: a path outside this set has no resource to carry an ``Allow``
#: header, so it answers ``not_found`` whatever method it was asked for.
_KNOWN_ROUTES = _ROUTES | _UNCACHEABLE_ROUTES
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
# Resolver threads that may remain blocked after a timed-out lookup: a hung
# getaddrinfo cannot be cancelled, so retain at most this many and fall back
# to loopback aliases until one finishes (mirrors ops staging's DNS slots).
_DNS_RESOLUTION_LIMIT = 4
_DNS_SLOTS = threading.BoundedSemaphore(_DNS_RESOLUTION_LIMIT)
# Elapsed time at which a request is logged and counted as slow.
_SLOW_REQUEST_MS = 500.0
#: Largest finite sample that still converts to integer ns: past it
#: ``elapsed_ms * 1_000_000`` overflows to inf and ``round`` raises.
#: (``float_info.max / 1e6 * 1e6`` itself rounds up to inf.)
_MAX_LATENCY_MS = 1e302


def _latency_ms_from_ns(ns: float) -> float:
    """Integer-ns latency sum as float ms, saturating past float range.

    ``huge_int / 1_000_000`` raises ``OverflowError`` (a corrupt or
    test-built total past float max): the snapshot reads the largest
    finite ms instead of crashing the health probe.
    """
    if isinstance(ns, float) and not math.isfinite(ns):
        return sys.float_info.max if ns > 0 else 0.0
    try:
        return ns / 1_000_000
    except OverflowError:
        return sys.float_info.max if ns > 0 else 0.0


def _finite_latency_ms(value: Any) -> float:
    """A legacy already-ms total as finite float ms (``+inf`` saturates)."""
    if isinstance(value, float):
        if value == float("inf"):
            return sys.float_info.max
        return value if math.isfinite(value) else 0.0
    if isinstance(value, int):
        return _latency_ms_from_ns(value * 1_000_000)
    return 0.0


#: Latency histogram upper bounds in ms for the request metric, mirroring
#: the ops server: without buckets an operator gets only mean and maximum,
#: so a p95 degradation hidden behind one outlier is invisible.
LATENCY_BUCKETS_MS = (100.0, 1000.0, 10000.0, 60000.0, float("inf"))
# The bootstrap JSON shares the initial congestion window with the HTML shell
# and client script, so it uses the same compression settings as those assets.
_BOOTSTRAP_PATH = "/api/bootstrap"
#: RFC 6928 initial send window of 10 segments of 1460 bytes. The shell,
#: client script and compressed bootstrap share this budget.
_INITCWND_BYTES = 10 * 1460
#: Reserve for the two static entry response headers. The boot guard is inline.
#: test_cold_flight_fits_the_window_against_measured_headers checks the full
#: window using actual response headers.
_ENTRY_HEADER_RESERVE_BYTES = 2 * 500
_ENTRY_WIRE_BUDGET_BYTES = _INITCWND_BYTES - _ENTRY_HEADER_RESERVE_BYTES
# Preference when several encodings share the same positive q-value: zstd
# (fastest decompress), then br (universal in browsers that lack zstd, e.g.
# Safari, where it beats gzip by ~14% on the entry flight), then gzip.
_ENCODING_PREFERENCE: tuple[_WireEncoding, ...] = ("zstd", "br", "gzip")
#: Filename shape :mod:`rebrew.coverage.toml` writes and reads: one document per
#: target.  Repeated here because the ETag and the freshness probe stat the
#: documents themselves, and a second spelling of the glob would name a
#: different set of files than the reader parses.  It is also the only place a
#: served response names a coverage file.
_COVERAGE_GLOB = "coverage-*.toml"

#: The only spelling a paging parameter accepts: ASCII digits, optionally under
#: a minus sign.  ``int`` reads more than that — an underscore group (``1_0`` is
#: 10), a ``+`` a client never sent, and any Unicode decimal digit — so a value
#: that is not a number at all would be answered with a real page size instead of
#: the documented fallback, which reads as the server ignoring the parameter.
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
        # Too long to turn into an int without building one.  Positive, the
        # documented clamp: a value past ``limit``'s ceiling is that ceiling,
        # past ``offset``'s is ``VA_MAX``, and both are numbers a client sent.
        # Negative, the documented fallback, which the ceiling cannot answer:
        # a negative skip is no skip at all, so clamping one to ``VA_MAX`` sent
        # the page past the end of the table (an empty page that reads as "no
        # rows") where the contract says 0, and a negative page size became the
        # page-size cap instead of the default.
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
    stripped = unicodedata.normalize("NFC", raw.strip())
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
    # preset_module_key (NFC, then upper), the spelling the rows are stored
    # in: a hand-typed `?module=server` selects the SERVER rows instead of
    # silently returning none.  A blank stays blank, which is a stored value.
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
    return unicodedata.normalize("NFC", text).casefold()


def _folded_match(needle: str, wanted_va: int | None, va: int, name: str, symbol: str = "") -> bool:
    """Whether a folded name or symbol contains *needle*, or the VA matches.

    The term is literal: SQL wildcards are ordinary characters here.  Callers
    pre-fold the needle and texts because the in-memory readers test every row.
    """
    return va == wanted_va or needle in name or needle in symbol


# Weak references guard against reused IDs without retaining old snapshots.
_FOLD_CACHE_LOCK = threading.Lock()
_FOLDED: dict[int, tuple[weakref.ReferenceType[CoverageSnapshot], tuple[tuple[str, str], ...]]] = {}
_FOLDED_GLOBALS: dict[int, tuple[weakref.ReferenceType[CoverageSnapshot], tuple[str, ...]]] = {}
_FOLDED_HISTORY: dict[int, tuple[weakref.ReferenceType[CoverageSnapshot], Mapping[int, str]]] = {}


def _folded_functions(snapshot: CoverageSnapshot) -> tuple[tuple[str, str], ...]:
    """Folded ``(name, symbol)`` per function, built once per snapshot object."""
    key = id(snapshot)
    with _FOLD_CACHE_LOCK:
        hit = _FOLDED.get(key)
        if hit is not None and hit[0]() is snapshot:
            return hit[1]
    folded = tuple((_fold(fn.name), _fold(fn.symbol)) for fn in snapshot.code_functions)
    reference = weakref.ref(snapshot)
    with _FOLD_CACHE_LOCK:
        # Re-check: a peer may have stored this snapshot while the fold ran,
        # and wiping the whole dict would drop the other snapshots a live
        # dashboard is still serving.  Keep the newest entries instead.
        raced = _FOLDED.get(key)
        if raced is not None and raced[0]() is snapshot:
            return raced[1]
        _FOLDED[key] = (reference, folded)
        while len(_FOLDED) > 8:
            del _FOLDED[next(iter(_FOLDED))]
    return folded


def _folded_globals(snapshot: CoverageSnapshot) -> tuple[str, ...]:
    """Folded global names, built once per snapshot object."""
    key = id(snapshot)
    with _FOLD_CACHE_LOCK:
        hit = _FOLDED_GLOBALS.get(key)
        if hit is not None and hit[0]() is snapshot:
            return hit[1]
    folded = tuple(_fold(item.name) for item in snapshot.ordered_globals)
    reference = weakref.ref(snapshot)
    with _FOLD_CACHE_LOCK:
        raced = _FOLDED_GLOBALS.get(key)
        if raced is not None and raced[0]() is snapshot:
            return raced[1]
        _FOLDED_GLOBALS[key] = (reference, folded)
        while len(_FOLDED_GLOBALS) > 8:
            del _FOLDED_GLOBALS[next(iter(_FOLDED_GLOBALS))]
    return folded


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
    key = id(snapshot)
    with _FOLD_CACHE_LOCK:
        hit = _FOLDED_HISTORY.get(key)
        if hit is not None and hit[0]() is snapshot:
            return hit[1]
    folded: Mapping[int, str] = MappingProxyType(
        {va: _fold(fn.name) for va, fn in snapshot.functions_by_va.items()}
    )
    reference = weakref.ref(snapshot)
    with _FOLD_CACHE_LOCK:
        raced = _FOLDED_HISTORY.get(key)
        if raced is not None and raced[0]() is snapshot:
            return raced[1]
        _FOLDED_HISTORY[key] = (reference, folded)
        while len(_FOLDED_HISTORY) > 8:
            del _FOLDED_HISTORY[next(iter(_FOLDED_HISTORY))]
    return folded


#: The mapping one request reads, pinned for its duration.  ``bootstrap`` and
#: ``handle`` each build one response from more than one collection, and the
#: loader re-stats the directory on every call: two calls in one response can
#: straddle a rebuild and pair one build's targets with the next build's rows.
#: The SQLite reader pinned the same window with one read transaction; a frozen
#: snapshot makes a single collection consistent, and this makes the response
#: consistent.  Nested scopes reuse the outer pin and only the outermost
#: restores it, so a route that calls another route still reads one build.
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
    for path in sorted(source.glob(_COVERAGE_GLOB)):
        try:
            st = path.stat()
        except OSError:
            continue
        parts.append(
            f"{path.name}:{st.st_mtime_ns:x}:{st.st_size:x}:{st.st_ino:x}:{st.st_ctime_ns:x}"
        )
    # surrogateescape: a legal but undecodable filename byte (surrogateescape
    # name from os) must hash, not crash the ETag; NFC keeps the NFC/NFD
    # spellings of one name on one tag.
    joined = unicodedata.normalize("NFC", "|".join(parts))
    return hashlib.sha256(joined.encode("utf-8", errors="surrogateescape")).hexdigest()[:16]


def _project_snapshots(root: Path) -> Mapping[str, CoverageSnapshot]:
    try:
        return load_project_coverage(root).snapshots
    except ProjectCoverageError as exc:
        raise CoverageTomlError(str(exc)) from exc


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
        #: Whether a wire response may carry the absolute coverage directory.
        #: False on a non-loopback bind, where any client that can reach the
        #: host would otherwise learn the operator's project path.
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
        # Every member, whichever branch built it: a failure's key is a target
        # name from the project file.  The route scrubs once, in `_json`.
        scrubbed: dict[str, Any] = _scrub_invisible(self._bootstrap_payload())
        return scrubbed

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
        # Headline coverage = matched function bytes plus identified library
        # rows, over .text. Alignment padding is not in this figure, so it
        # is not the status code account. Identified bytes (incl. stubs)
        # stay a separate field. An all-STUB binary is not ~100%.
        matched_b, identified_b, total_b = (
            _byte_count(stats.get(name)) for name in _FUNCTION_STAT_BYTE_COUNTS
        )
        # A byte count past the .text size (stale SIZE fields, a function span
        # outside .text) divides to 102.4%, and the coverage cards would render
        # that as a broken number.  The share is capped at a full section and
        # the excess is logged rather than shown.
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
            # 0.0 when there is no .text size to divide by (floor_pct's own
            # "no denominator" answer): matched bytes with no section are
            # not 100% coverage, so substituting the count for the
            # denominator there would read a missing section as complete.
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
            needle = _fold(q) if q else ""
            wanted_va = _va_query(q) if q else None
            folds = _folded_functions(snapshot) if q else ()
            filtered: list[Function] = []
            for index, fn in enumerate(rows):
                if wanted_status is not None and fn.status != wanted_status:
                    continue
                if module is not None and preset_module_key(fn.module) != module:
                    continue
                if q and not _folded_match(
                    needle, wanted_va, fn.va, folds[index][0], folds[index][1]
                ):
                    continue
                filtered.append(fn)
            rows = filtered
        page = rows[offset : offset + limit]
        return {
            "target": target,
            "count": len(page),
            "total": len(rows),
            "limit": limit,
            "offset": offset,
            "paged": True,
            "cols": list(_FUNCTION_COLS),
            "functions": [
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
        }

    def sections(self, target: str) -> dict[str, Any]:
        """Unpaged section rows for *target* (bucket counts under ``cols``)."""
        # One pass: the section_name is the key of the document's
        # ``[sections."…"]`` table, so the join the SQLite reader used to reach
        # the section's own size is a field lookup.  Rows ship as arrays under
        # ``cols`` like every other list route; a per-row key costs more than
        # the numbers it labels once a target has a few hundred sections, and
        # this response is never paged.
        snapshot = self.snapshots().get(target)
        rows: list[list[Any]] = []
        if snapshot is not None:
            for name, section in sorted(snapshot.sections.items()):
                counts = section.bucket_counts
                # The served column order (``_SECTION_COLS``) is the bucket
                # name order: the SQLite SELECT aliased ``exact_count`` and its
                # siblings, and the reader named the counts after the columns
                # they are served in, so this is a key lookup per column.  A
                # column the reader does not emit is a KeyError here rather
                # than a silent zero.
                rows.append([name, section.size, *(counts[column] for column in _SECTION_COLS[2:])])
        return {
            "target": target,
            "count": len(rows),
            "total": len(rows),
            "limit": len(rows),
            "offset": 0,
            "paged": False,
            "cols": list(_SECTION_COLS),
            "sections": rows,
        }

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
            needle = _fold(q) if q else ""
            wanted_va = _va_query(q) if q else None
            folds = _folded_globals(snapshot) if q else ()
            filtered: list[Global] = []
            for index, item in enumerate(rows):
                if module is not None and preset_module_key(item.module) != module:
                    continue
                if q and not _folded_match(needle, wanted_va, item.va, folds[index]):
                    continue
                filtered.append(item)
            rows = filtered
        page = rows[offset : offset + limit]
        return {
            "target": target,
            "count": len(page),
            "total": len(rows),
            "limit": limit,
            "offset": offset,
            "paged": True,
            "cols": list(_GLOBAL_COLS),
            "globals": [
                [f"0x{item.va:08x}", item.name, item.decl, item.size, item.module] for item in page
            ],
        }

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
            rows = tuple(
                row
                for row in all_rows
                if _folded_match(
                    needle,
                    wanted_va,
                    va := _history_va(row),
                    folded_names.get(va, ""),
                    _fold(_history_text(row.get("old_status")))
                    + " "
                    + _fold(_history_text(row.get("new_status"))),
                )
            )
        else:
            rows = all_rows
        # Map the newest-first page to its window in the oldest-first snapshot.
        start, stop, _ = slice(offset, offset + limit).indices(len(rows))
        page = rows[len(rows) - stop : len(rows) - start]
        return {
            "target": target,
            "count": len(page),
            "total": len(rows),
            "limit": limit,
            "offset": offset,
            "paged": True,
            "cols": list(_HISTORY_COLS),
            "history": [
                [
                    f"0x{_history_va(row):08x}",
                    # A VA with no current function row (removed since) keeps
                    # name ''.  The SQLite reader LEFT JOINed ``functions`` for
                    # exactly this field.
                    (by_va[_history_va(row)].name if _history_va(row) in by_va else ""),
                    # old_status/new_status are absent for a VA's first recorded
                    # transition.  Sent as "" like every other text column
                    # here, so a client reading rows under `cols` never has to
                    # null-check one route and not the others.
                    _history_text(row.get("old_status")),
                    _history_text(row.get("new_status")),
                    _history_text(row.get("changed_at")),
                ]
                for row in reversed(page)
            ],
        }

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
                # These routes take no query precondition, but their 200
                # still rides on reading the coverage source: replay that
                # read (the same one ``handle`` makes) or a held validator
                # turns the 500 a GET answers while the source is unreadable
                # into a stale 304.
                try:
                    with self._snapshot_scope():
                        self.targets()
                        self.failures()
                except Exception:
                    return False
            return True
        target = _opt_query(query, "target") or ""
        if path == "/api/summary":
            return bool(target) and self._summary_lookup(target) is not None
        if not self.target_known(target):
            return False
        if path == "/api/functions":
            # A status outside the stored vocabulary makes the route answer
            # 400, not an empty page, so no representation exists to stand in
            # for.
            status = _opt_query(query, "status")
            if status is not None and canonical_status(status) not in COVERAGE_DB_STATUSES:
                return False
        return True

    def response_etag(self, path: str) -> str:
        """Return a strong tag for static assets or a weak tag for the coverage version.

        A nonempty query scopes the weak tag to both the path and the query.
        Queryless JSON routes share the coverage version's tag.
        """
        parsed = urlparse(path)
        if parsed.path == "/":
            return _INDEX_ETAG
        if parsed.path == "/app.js":
            return _APP_JS_ETAG
        if parsed.path == "/views.js":
            return _VIEWS_JS_ETAG
        if parsed.path == _FAVICON_PATH:
            return _FAVICON_ETAG
        if parsed.path == _SOCIAL_PATH:
            return _SOCIAL_ETAG
        scope = _query_scope(f"{parsed.path}?{parsed.query}" if parsed.query else "")
        if self.portable:
            stamp = _coverage_etag(self.source)
        else:
            # Reuse the view pinned for this request when there is one: the
            # handler reads the ETag before the query, so without this every
            # request loaded live coverage twice (once here, once in handle).
            view = _CURRENT_PROJECT.get()
            if view is None:
                try:
                    view = load_project_coverage(self.source)
                except ProjectCoverageError as exc:
                    raise CoverageTomlError(str(exc)) from exc
            stamp = hashlib.sha256(repr(view.versions).encode()).hexdigest()
        return f'W/"{stamp}{scope}"'

    def handle(self, method: str, path: str, query: dict[str, list[str]]) -> tuple[int, str, str]:
        """Route a request.  Returns (status, content-type, body)."""
        parsed = urlparse(path)
        # 404 before 405: a path this server does not serve has no resource to
        # list methods for, and ``Allow: GET, HEAD`` on a 405 for an unknown
        # path advertises a resource that is absent.  A GET of the same
        # unknown path already answers ``not_found``.
        if parsed.path not in _KNOWN_ROUTES:
            return self._error(404, "not_found", "no such endpoint")
        if method not in ("GET", "HEAD"):
            return self._error(
                405, "method_not_allowed", "method not allowed (read-only; GET, HEAD only)"
            )
        if parsed.path == "/":
            return 200, "text/html; charset=utf-8", _INDEX_HTML
        if parsed.path == "/app.js":
            return 200, "application/javascript; charset=utf-8", _APP_JS_WIRE
        if parsed.path == "/views.js":
            return 200, "application/javascript; charset=utf-8", _VIEWS_JS_WIRE
        if parsed.path == _FAVICON_PATH:
            return 200, "image/svg+xml", _FAVICON_SVG
        if parsed.path == _SOCIAL_PATH:
            return 200, "image/svg+xml", _SOCIAL_SVG
        if parsed.path == "/api/bootstrap":
            return self._json(200, self._bootstrap_payload())
        if parsed.path == "/api/health":
            # Liveness plus one real read of the coverage documents: a process
            # whose db/ has been moved, emptied, or filled with unreadable
            # documents must report 500, not a cheerful 200 over an empty page.
            # The read is the loader's own stat-keyed scan, not the full query
            # chain, so a slow route cannot make the probe flap.  The running
            # request, 5xx, 4xx, and revalidation totals ride along: otherwise
            # the only error count
            # the server has is the one it prints when it stops, so a run that
            # fails every query still probes "ok" for its whole life, and one
            # whose every request 404s reports no error at all.  So does
            # the in-flight connection gauge, the count admission refuses on.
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
                payload.update(self.served())
            # Whether the traces that explain these requests are actually
            # leaving the process: request totals say nothing about a
            # collector that stopped accepting them.  Loss degrades the
            # probe to 503 (not merely a counter in a 200 body): a probe
            # reading only the status code must not keep routing to a
            # server whose traces — the pivot from metric to log — are
            # silently vanishing.
            payload.update(
                trace_spans_queued=telemetry.export_stats()["queued"],
                trace_spans_dropped=telemetry.export_stats()["dropped"],
                trace_spans_failed=telemetry.export_stats()["failed"],
            )
            if payload.get("trace_spans_dropped") or payload.get("trace_spans_failed"):
                payload["status"] = "degraded"
            # Degraded answers 503, not 200: a probe or load balancer reads
            # the status code, not the body, so a 200 here routes traffic to
            # (and pages nobody about) a server already failing live targets.
            # The body is unchanged, so a body-reading client still sees the
            # failures map it needs to debug the partial outage.
            return self._json(503 if payload["status"] == "degraded" else 200, payload)
        if parsed.path == "/api/metrics":
            # Prometheus text exposition of the same totals /api/health
            # carries as JSON, so a scrape can alert on error rate and
            # latency without polling and diffing JSON itself. Uncacheable
            # like health: a revalidated body would freeze the counters.
            # Only a serving Dashboard wires the totals (serve passes
            # served_totals); without them there is nothing truthful to
            # expose, so the route answers the 404 envelope.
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
                # Single document read: no document → 404 unknown target,
                # otherwise 200.  Avoids a second target_known probe on the
                # happy path while keeping status codes accurate.
                result = self._summary_lookup(target)
                if result is None:
                    return self._error(404, "unknown_target", f"unknown target {target!r}")
                return self._json(200, result)
            if not self.target_known(target):
                return self._error(404, "unknown_target", f"unknown target {target!r}")
            if parsed.path == "/api/functions":
                status = _opt_query(query, "status")
                if status is not None and canonical_status(status) not in COVERAGE_DB_STATUSES:
                    # An unknown status is a client mistake, not an empty
                    # page: matching nothing reads as "this target has no
                    # STTUB functions", which is a wrong answer.  The
                    # accepted set is the one a stored row can hold, so
                    # every status the summary renders links to its own
                    # filtered list.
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
                        q=_opt_query(query, "q"),
                        limit=_int_param(query, "limit", _DEFAULT_LIMIT),
                        offset=_offset_param(query),
                    ),
                )
            if parsed.path == "/api/sections":
                return self._json(200, self.sections(target))
            if parsed.path == "/api/globals":
                return self._json(
                    200,
                    self.globals(
                        target,
                        module=_module_query(query),
                        q=_opt_query(query, "q"),
                        limit=_int_param(query, "limit", _DEFAULT_LIMIT),
                        offset=_offset_param(query),
                    ),
                )
            # Guard against registering a target route without a handler.
            if parsed.path == "/api/history":
                return self._json(
                    200,
                    self.history(
                        target,
                        q=_opt_query(query, "q"),
                        limit=_int_param(query, "limit", _DEFAULT_LIMIT),
                        offset=_offset_param(query),
                    ),
                )
            # Unreachable while ``_KNOWN_ROUTES`` and these branches agree.
            # 404 rather than a raise: the client asked for a path this server
            # does not serve, which is exactly what the 404 above the 405
            # answers, and an exception here would surface as 500
            # ``internal_error`` for a client-side mistake.
            return self._error(404, "not_found", "no such endpoint")

    @staticmethod
    def _json(status: int, payload: dict[str, Any]) -> tuple[int, str, str]:
        return (
            status,
            "application/json; charset=utf-8",
            json.dumps(_scrub_invisible(payload), separators=(",", ":")),
        )

    @staticmethod
    def _error(status: int, code: str, message: str) -> tuple[int, str, str]:
        """JSON error envelope: a stable ``code`` plus the human ``error`` text.

        ``code`` is what a client branches on; ``error`` stays prose for the
        dashboard's own error line and for anyone reading the response.
        """
        return Dashboard._json(status, {"error": message, "code": code})


def _scrub_invisible(value: Any) -> Any:
    """*value* with invisible bidi, zero-width and control characters removed.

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
    if isinstance(value, str):
        return html_safe_text(value)
    if isinstance(value, list):
        return [_scrub_invisible(item) for item in value]
    if isinstance(value, Mapping):
        return {
            (html_safe_text(key) if isinstance(key, str) else key): _scrub_invisible(item)
            for key, item in value.items()
        }
    if isinstance(value, tuple):
        # The reader hands over tuples where the document stores a list
        # (a function's ``files``); this response never contains one, but a
        # route that echoed a snapshot field would otherwise raise here.
        return [_scrub_invisible(item) for item in value]
    if isinstance(value, float) and not math.isfinite(value):
        # JSON cannot represent NaN/Infinity: a corrupt stored measurement
        # must read as unmeasured (0.0), never as a bare ``NaN`` token that
        # strict parsers reject. ``json_print`` enforces this with
        # ``allow_nan=False``; this is the dashboard's one choke point.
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
    # getaddrinfo blocks with no timeout: a hung resolver would pin server
    # startup for the kernel timeout, so resolve on a thread with a bound join.
    _result: list[Any] = []
    _error: list[BaseException] = []

    if not _DNS_SLOTS.acquire(blocking=False):
        log.warning(
            "dashboard: local interface resolution skipped (%d hung); "
            "host allow-list falls back to loopback aliases",
            _DNS_RESOLUTION_LIMIT,
        )
        return set()

    def _resolve() -> None:
        try:
            _result.append(socket.getaddrinfo(socket.gethostname(), None))
        except BaseException as exc:
            _error.append(exc)
        finally:
            _DNS_SLOTS.release()

    _thread = threading.Thread(target=_resolve, daemon=True)
    try:
        _thread.start()
    except BaseException:
        _DNS_SLOTS.release()
        raise
    _thread.join(10)
    if _thread.is_alive():
        log.warning(
            "dashboard: local interface resolution timed out; host allow-list "
            "falls back to loopback aliases"
        )
        return set()
    if _error:
        log.warning(
            "dashboard: local interface resolution failed (%s); host allow-list "
            "falls back to loopback aliases",
            _error[0],
        )
        return set()
    return {str(info[4][0]) for info in _result[0] if info[4]}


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
    wildcard = host in ("0.0.0.0", "::", "")  # noqa: S104 -- host classification, not a bind
    loopback = wildcard or host in ("127.0.0.1", "localhost", "::1")
    names = {host} if host else set()
    if loopback:
        names |= {"127.0.0.1", "localhost", "::1"}
    if wildcard:
        names |= _local_interface_ips()
    hosts: set[str] = set()
    for name in names:
        display = f"[{name}]" if ":" in name else name
        hosts.add(fold_host(f"{display}:{port}"))
        if port == 80:  # default port may be omitted in a Host header
            hosts.add(fold_host(display))
    return frozenset(hosts)


def _host_allowed(host_header: str, allowed: frozenset[str]) -> bool:
    """True when the request's Host header matches one of *allowed* exactly."""
    return fold_host(host_header.strip()) in allowed


def _parse_accept_encoding(
    accept_encoding: str, codings: tuple[str, ...] = ("gzip", "br", "zstd", "*")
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


def _negotiate_encoding(accept_encoding: str) -> _WireEncoding | None:
    """Pick ``zstd``, ``br`` or ``gzip`` by q-value; zstd wins ties."""
    accepted = _parse_accept_encoding(accept_encoding)
    best: _WireEncoding | None = None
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


def _compress(body: bytes, encoding: _WireEncoding) -> bytes:
    """Compress *body* at the per-request effort for *encoding*.

    Gzip ``mtime=0`` like every other compressor here: the ETag is the
    uncompressed hash, so two identical bodies must produce identical gzip
    bytes or the same tag serves a different body across requests.
    """
    if encoding == "zstd":
        return zstd.compress(body, level=_ZSTD_LEVEL)
    if encoding == "br":
        import brotli

        compressed: bytes = brotli.compress(body, quality=_BROTLI_LEVEL)
        return compressed
    if encoding == "gzip":
        return gzip.compress(body, compresslevel=_GZIP_LEVEL, mtime=0)
    raise ValueError(f"unknown wire encoding {encoding!r}; expected 'zstd', 'br' or 'gzip'")


#: Max-effort bootstrap blobs by (body hash, encoding) with the lock guarding
#: them.  The cold-start body is rebuilt per request, but it is a 304 on
#: every repeat load and identical across visitors until the coverage
#: changes, so caching by content hash makes the max-effort pass build-once
#: like the static blobs instead of paying brotli-11 (~3 ms on a 40-row
#: page) on every cold visit.  One entry: the previous body's blobs are
#: dead weight, and a rebuild is a new hash.  The hash is the key, so a
#: changed body can never be served under its predecessor's blob.
_BOOTSTRAP_BLOB_LOCK = threading.Lock()
_BOOTSTRAP_BLOBS: dict[tuple[str, _WireEncoding], bytes] = {}


def _precompress_cached(body: bytes, encoding: _WireEncoding) -> bytes | None:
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
        _BOOTSTRAP_BLOBS[(key_hash, encoding)] = compressed or b""
    return compressed


def _maybe_compress(
    body: bytes, accept_encoding: str, *, cold_start: bool = False
) -> tuple[bytes, _WireEncoding | None]:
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
    raw: bytes,
) -> tuple[bytes, _WireEncoding | None]:
    """Serve a lazily cached precompressed blob for the negotiated encoding.

    A blob that did not shrink is stored as the raw body, so the per-request
    "did it shrink" rule applies here too: raw bytes must not be labelled
    compressed.
    """
    encoding = _negotiate_encoding(accept_encoding)
    if encoding is None:
        return raw, None
    blob = zstd_blob() if encoding == "zstd" else br_blob() if encoding == "br" else gzip_blob()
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
    # Each hashed URL pins bytes that cannot change under it, so a stale
    # mark or client is a new URL, not a revalidation.  An unhashed request
    # for the same path revalidates, which is what a hand-typed URL gets.
    if path == "/app.js" and _opt_query(query, "v") == _APP_JS_VERSION:
        return _CACHE_IMMUTABLE
    if path == "/views.js" and _opt_query(query, "v") == _VIEWS_JS_VERSION:
        return _CACHE_IMMUTABLE
    if path == _FAVICON_PATH and _opt_query(query, "v") == _FAVICON_VERSION:
        return _CACHE_IMMUTABLE
    if path == _SOCIAL_PATH and _opt_query(query, "v") == _SOCIAL_VERSION:
        return _CACHE_IMMUTABLE
    return _CACHE_REVALIDATE


#: Browser hardening on every response, including the 403 and the 503, which
#: are written before (or without) a handler.  Shared so a response built
#: outside ``_Handler`` cannot carry a weaker set than one built inside it.
#: The CSP keeps CSS inline in the shell and JS same-origin at /app.js, and
#: confines JSON fetching to same-origin; ``img-src 'self' data:`` allows the
#: same-origin /favicon.svg mark, which stops a /favicon.ico 404 per load.
_CSP = (
    f"default-src 'none'; script-src 'self' '{_BOOT_GUARD_HASH}'; "
    "style-src 'unsafe-inline'; "
    "connect-src 'self'; img-src 'self' data:; form-action 'none'; base-uri 'none'"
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
    ).encode()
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
    # A 5xx is a 5xx wherever it is written: ``log_request`` counts one for a
    # routed response, and a run that is being shed is a run the error total on
    # ``/api/health`` and at shutdown has to show.  It is a request the client
    # made and the server answered, so it counts against the volume too: a run
    # that answered nothing but refusals would otherwise report zero requests
    # served while every client it had was being turned away.
    with _Handler._stats_lock:
        _Handler._requests += 1
        _Handler._server_errors += 1
    lines = [
        "HTTP/1.1 503 Service Unavailable",
        # IMF-fixdate: RFC 9110 requires the English day/month names, and
        # email.utils is where they are hardcoded.  strftime reads them from
        # the process LC_TIME, so it emits "Mi., 28 Sep 2026" wherever
        # something set a non-C locale.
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


class _EscapingFormatter(telemetry.EscapingFormatter):
    """The shared escaping formatter (see ``rebrew.telemetry.EscapingFormatter``)."""


class _CorrelatedFormatter(_EscapingFormatter):
    """Render a record raised inside another ``rebrew`` module for this stream.

    The dashboard's own lines put their request id in the message and escape
    every remote-controlled part before formatting, because they are the lines
    written from a request.  A record raised deeper in the request path (the
    coverage loader skipping a document that stopped parsing) knows neither:
    it names no request and carries whatever the document held.  The formatter
    supplies the id of the request in flight on this thread and escapes the
    rendered line, so a library warning joins the access log as one record of
    one request instead of a second format on the same terminal.
    """

    @override
    def format(self, record: logging.LogRecord) -> str:
        request_id, _ = _request_context()
        line = super().format(record)
        if request_id == "-":
            return line
        # The trace id rides the same prefix as the request id, so a library
        # warning raised inside a request (the coverage loader skipping a
        # document) joins the access line in both correlations.
        trace_id = _trace_id()
        return f"{request_id} {trace_id} {line}" if trace_id != "-" else f"{request_id} {line}"


def _attach_server_log_handler() -> Callable[[], None]:
    """Route dashboard and library records to the access-log console.

    Both handlers use UTC timestamps. The package handler adds the active
    request ID and available trace ID to library records; both handlers
    escape the rendered line (:class:`_EscapingFormatter`). The package
    logger keeps its configured level.

    Return an idempotent disposer that restores the replaced handlers,
    propagation settings, and dashboard log level.
    """
    return telemetry.attach_server_log_handler(
        log,
        stream=console.file,
        handler_name=_DASHBOARD_HANDLER_NAME,
        package_handler_name=_PACKAGE_HANDLER_NAME,
        own_formatter=telemetry.utc_formatter(_LOG_TIME_FORMAT, cls=_EscapingFormatter),
        package_formatter=telemetry.utc_formatter(_LOG_TIME_FORMAT, cls=_CorrelatedFormatter),
        set_level_info=False,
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
    # Browsers speak HTTP/1.1; keep the TCP connection open across the HTML
    # shell plus /api/bootstrap (and later filter fetches) instead of a fresh
    # handshake per request.  Content-Length is set on every response so
    # persistent connections stay framed correctly.
    protocol_version = "HTTP/1.1"
    # Socket timeout (StreamRequestHandler.setup): an idle or half-open
    # keep-alive client is dropped instead of pinning its handler thread and
    # descriptor for the server's lifetime.
    timeout: ClassVar[float | None] = _KEEPALIVE_IDLE_TIMEOUT_S
    # Headers and body leave as two writes on an unbuffered socket, so Nagle
    # holds the body's first segment until the header block is acknowledged:
    # a delayed-ACK round trip on the critical path to first byte.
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
    #: 4xx the server answered.  A counter beside the 5xx total because the
    #: dominant failure of a read-only API is a client asking for a path or a
    #: query it should not have, and with the 5xx count alone a run whose every
    #: request 404s probes "ok" for its whole life.
    _client_errors: ClassVar[int] = 0
    #: Requests answered 304 by the ETag short-circuit.  Over ``requests`` this
    #: is the revalidation hit rate, which is the number that says whether a
    #: rebuild is being picked up or whether clients are refetching a page that
    #: did not change.
    _not_modified: ClassVar[int] = 0
    #: Connections dropped after a read or write ran past the idle timeout.
    #: A request that timed out never reaches ``log_request`` (it has no
    #: response to log), so without this total those requests are absent from
    #: every number ``/api/health`` and the shutdown line report.
    _timeouts: ClassVar[int] = 0
    #: Connections refused by the in-flight cap (503 ``server_busy``), answered
    #: before a handler thread existed, so they reach no ``log_request`` total
    #: and are absent from every other count.  The ops server's
    #: ``busy_refusals`` twin: the saturation signal a probe alerts on must
    #: survive as a number, not only as one WARNING line per refused client.
    _busy_refusals: ClassVar[int] = 0
    #: Requests past ``_SLOW_REQUEST_MS``.  ``_slowest_ms`` alone is a
    #: worst-case value: one outlier sets it for the whole run, and a route
    #: that degraded to sit just under the threshold on every request never
    #: moves it.  Over ``requests`` this is the share of traffic that is slow,
    #: which is the number that tells the two apart.
    _slow_requests: ClassVar[int] = 0
    _slowest_ms: ClassVar[float] = 0.0
    #: Sum of handler latency over served requests, in integer nanoseconds
    #: (converted to float ms once at snapshot; a float running sum would
    #: drift over a long-lived server).  With ``_requests`` it gives the
    #: mean ``/api/health`` reports beside ``_slowest_ms``: a route that
    #: degraded moderately on every request moves the mean while the
    #: worst case stays pinned by the same outlier.
    _latency_ns_total: ClassVar[int] = 0
    #: Non-cumulative latency histogram counts, one per ``LATENCY_BUCKETS_MS`` bound.
    _latency_ms_buckets: ClassVar[list[int]] = [0] * len(LATENCY_BUCKETS_MS)
    #: Per-route counters, bounded by ``_KNOWN_ROUTES`` plus ``/unknown``:
    #: the global mean/slowest cannot say which route degraded, and the
    #: slow-request WARNING names one request but no aggregate does.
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
            cls._latency_ns_total = 0
            cls._latency_ms_buckets = [0] * len(LATENCY_BUCKETS_MS)
            cls._per_route = {}

    def _respond(self, method: str) -> None:
        # getattr: requestline is set by parse_request, and a handler built
        # without a socket (tests) has none to correlate on.
        _stamp_request(self._request_id, getattr(self, "requestline", ""))
        if not _host_allowed(self.headers.get("Host", ""), self.allowed_hosts):
            # The access line below reports this as one more INFO 403, which is
            # indistinguishable from a client's typo once the run's INFO stream
            # is a screen long.  A rejected Host is not a client mistake: it is
            # someone reaching for this server by name (DNS rebinding, a copied
            # URL, a scan), so it gets a WARNING carrying the id an operator can
            # pivot from and the Host value that was refused.  No peer address:
            # the request id gives the same pivot without retaining a client IP.
            log.warning(
                "%s rejected request with Host %r trace_id=%s",
                self._request_id,
                escape_log_text(self.headers.get("Host", "")) or "-",
                _trace_id(),
            )
            status, content_type, body = self.dashboard._error(
                403, "host_not_allowed", "request Host not allowed (wrong or missing Host header)"
            )
            body_bytes = body.encode("utf-8")
            self._response_size = len(body_bytes)
            self.send_response(403)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body_bytes)))
            self.send_header("Vary", "Accept-Encoding")
            self._write_security_headers(cache_control="no-store")
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(body_bytes)
            return

        # A client that refused every coding this server can send
        # (identity refused, neither zstd, br nor gzip accepted) has no
        # representation here: 406 in the error envelope, like any other
        # routed refusal, rather than bytes it said it cannot read.  The
        # check runs after routing decides the path/method, so an unknown
        # path still answers 404 and a wrong method 405.
        if (
            method in ("GET", "HEAD")
            and urlparse(self.path).path in _KNOWN_ROUTES
            and _identity_refused(self.headers.get("Accept-Encoding", ""))
            and _negotiate_encoding(self.headers.get("Accept-Encoding", "")) is None
        ):
            status, content_type, body = self.dashboard._error(
                406,
                "not_acceptable",
                "no acceptable encoding (identity refused; zstd, br and gzip not accepted)",
            )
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
            return

        # Read the ETag (asset hash or coverage version) BEFORE the query: a
        # coverage rebuild between query and stat would otherwise tag the old
        # body with the new ETag, and the browser would revalidate that stale
        # body as fresh until the next rebuild.  An old ETag on a new body
        # only costs one extra refetch.  A matching If-None-Match on a routed
        # GET/HEAD answers 304 without running the query.  A target-scoped
        # route without ``?target=``, with an unknown target, or with a
        # ``status`` outside the vocabulary has no representation to
        # revalidate (``If-None-Match: *`` and the DB-wide ETag included), so
        # it falls through to its 400/404.
        parsed = urlparse(self.path)
        # keep_blank_values: a present ``module=`` filters blank modules.
        query = parse_qs(parsed.query, keep_blank_values=True)
        logged_error = False
        route_started = time.perf_counter()
        etag = ""  # read only on the 304 and 200 paths, which compute it first
        try:
            # One pinned view spans the ETag and the query: the ETag read
            # loads live coverage once, ``handle`` reuses that pin, and a
            # rebuild between them cannot tag an old body with a new ETag
            # (or vice versa).  ``_snapshot_scope`` is nestable, so routes
            # that open their own scope reuse this pin.
            with self.dashboard._snapshot_scope():
                # A live project whose inputs went unreadable fails here, so the
                # tag shares the route's 500 database_error mapping below.
                etag = self.dashboard.response_etag(self.path)
                # The target probe reads the coverage documents, so it shares the
                # 500 guard below.
                if (
                    method in ("GET", "HEAD")
                    and parsed.path in _ROUTES
                    and _if_none_match(self.headers.get("If-None-Match", ""), etag)
                    and self.dashboard.has_representation(parsed.path, query)
                ):
                    status, content_type, body = HTTPStatus.NOT_MODIFIED, "", ""
                else:
                    status, content_type, body = self.dashboard.handle(method, self.path, query)
        except CoverageTomlError as exc:
            # An empty or unreadable coverage source returns 500 database_error.
            # Individual unreadable targets can be skipped. Log details
            # locally so LAN clients do not receive host paths.
            _log_failed_request(
                "dashboard query failed", _log_route(self.path), exc, self._request_id
            )
            logged_error = True
            status, content_type, body = self.dashboard._error(
                500, "database_error", "database error"
            )
        except Exception as exc:  # last-resort handler guard
            # Any other unexpected error (a bug in a route, an OSError on a
            # sidecar read) gets the same treatment: without this the thread
            # dies and the client sees a connection reset instead of a 500.
            _log_failed_request(
                "dashboard handler failed", _log_route(self.path), exc, self._request_id
            )
            logged_error = True
            status, content_type, body = self.dashboard._error(
                500, "internal_error", "internal server error"
            )
        if status >= 500 and not logged_error:
            # A route that answers 500 on its own (corrupt function_stats) is
            # a server-side failure with no exception to attach: the request
            # line names the path and the caller's own log explains the row.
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

        encoding: _WireEncoding | None = None
        if status == 200:
            # Shell HTML and the static clients are immutable for a given
            # process: serve the lazily cached zstd/br/gzip blobs instead of
            # recompressing every request.
            accept = self.headers.get("Accept-Encoding", "")
            if body is _INDEX_HTML:
                body_bytes, encoding = _precompressed_static(
                    accept,
                    zstd_blob=_index_html_zstd,
                    br_blob=_index_html_br,
                    gzip_blob=_index_html_gzip,
                    raw=_INDEX_HTML_BYTES,
                )
            elif body is _APP_JS_WIRE:
                body_bytes, encoding = _precompressed_static(
                    accept,
                    zstd_blob=_app_js_zstd,
                    br_blob=_app_js_br,
                    gzip_blob=_app_js_gzip,
                    raw=_APP_JS_BYTES,
                )
            elif body is _VIEWS_JS_WIRE:
                body_bytes, encoding = _precompressed_static(
                    accept,
                    zstd_blob=_views_js_zstd,
                    br_blob=_views_js_br,
                    gzip_blob=_views_js_gzip,
                    raw=_VIEWS_JS_BYTES,
                )
            elif body is _FAVICON_SVG:
                body_bytes, encoding = _precompressed_static(
                    accept,
                    zstd_blob=_favicon_zstd,
                    br_blob=_favicon_br,
                    gzip_blob=_favicon_gzip,
                    raw=_FAVICON_SVG_BYTES,
                )
            elif body is _SOCIAL_SVG:
                body_bytes, encoding = _precompressed_static(
                    accept,
                    zstd_blob=_social_zstd,
                    br_blob=_social_br,
                    gzip_blob=_social_gzip,
                    raw=_SOCIAL_SVG_BYTES,
                )
            else:
                body_bytes, encoding = _maybe_compress(
                    body.encode("utf-8"), accept, cold_start=parsed.path == _BOOTSTRAP_PATH
                )
        else:
            body_bytes = body.encode("utf-8")

        self._response_size = len(body_bytes)
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body_bytes)))
        # An uncacheable route answers 200 with no validator: the probe's
        # ETag, once handed out, would outlive the document read that
        # produced it, and a client revalidating it by hand gets a stale
        # "ok" for coverage that has since gone unreadable.
        cacheable = status == 200 and parsed.path not in _UNCACHEABLE_ROUTES
        if cacheable:
            self.send_header("ETag", etag)
        if encoding:
            self.send_header("Content-Encoding", encoding)
        # Every routed response varies on Accept-Encoding: a shared cache
        # that stored a compressed 200 must not serve it to a client that
        # cannot decode it.  Errors are no-store, but Vary costs nothing on
        # a one-off body and keeps the contract uniform.
        self.send_header("Vary", "Accept-Encoding")
        if status == 200:
            # Route cost, so the Network panel separates the query from
            # the transfer.  The entry assets carry it too: their cold
            # flight is measured against the real header block, and a
            # near-constant route time that stops being near-constant
            # is the cold-flight regression signal.
            route_ms = (time.perf_counter() - route_started) * 1000.0
            # Same guard as log_request: a non-finite or backwards clock
            # step must not emit ``dur=-1``/``nan``/``inf``, which the
            # existing Server-Timing test rejects as non-finite/negative.
            if not math.isfinite(route_ms) or route_ms < 0:
                route_ms = 0.0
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
        # Every route is body-less and never reads rfile, so a request body
        # would be parsed as the next pipelined request.  Close instead.
        # send_header("Connection", "close") also sets close_connection.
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
            # A method with no do_* handler arrives here, not in do_GET/do_HEAD,
            # so without this the 405 runs outside any span and its access line
            # carries trace_id=- while every GET/HEAD twin carries one.
            self._traced_respond(self.command)
            return
        # Parse errors (400/414/431/505) arrive before routing, outside any
        # span: their access/error lines carried trace_id=- and no span
        # existed to pivot to, unlike every routed twin.  Run the refusal
        # under one KIND_SERVER span (route /unknown: the path is untrusted
        # or unparsed) so send_response's status fails it on a 5xx.
        if telemetry.current() is None:
            method = self.command or ((getattr(self, "requestline", "").split() or ["-"])[0])
            with telemetry.span(
                f"{method} /unknown",
                kind=telemetry.KIND_SERVER,
                # A request line that fails to parse never reached
                # parse_headers, so ``headers`` may not exist yet and no
                # traceparent can be continued.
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
        # Rejected before routing, so there is no route to log the failure:
        # the record carries the id of the request whose access line is in the
        # stream, at the level the status deserves (a malformed request is the
        # client's, a 5xx is ours), instead of a bare INFO line with no id.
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
        # Scrub like every routed body (``Dashboard._json``): http.server's own
        # messages quote the request line, so an RLO in a crafted request would
        # otherwise reach the client as unscrubbed formatting text.
        body = json.dumps(
            {
                "error": html_safe_text(message) if message else status.phrase,
                "code": _HTTP_ERROR_CODES.get(code, "request_error"),
            },
            separators=(",", ":"),
        ).encode()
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
    def log_message(self, fmt: str, *args: Any) -> None:  # quiet default logging
        # markup=False: the logged request line is remote-controlled text; a
        # path like "/[bold]x" must not be interpreted as Rich markup (log
        # tampering / terminal escape injection).  soft_wrap: a long request
        # line must stay one log entry instead of wrapping into several.  The
        # stamp and level match the ``log`` records, so the access line and the
        # error line for one request sort and read as one stream.
        # No peer address: the dashboard can bind a non-loopback host, and a
        # client IP in an access log retained beside the operator's other
        # logs is personal data with no investigation use the request id,
        # route, and trace id do not already give.
        console.print(
            escape_log_text(_stamped("INFO", fmt % args)),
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
        # Access-log clock: stamped per request so log_request can report how
        # long the handler took.  A keep-alive connection runs many requests
        # through one handler instance, so this cannot be set once at init.
        # The correlation id is stamped here too, for the same reason: one
        # id per request, shared by the access line and every error line it
        # produces.
        self._request_started = time.perf_counter()
        self._request_id = _next_request_id()
        self._response_size = "-"
        # Reset the line with the id: a parse error never reaches ``_respond``,
        # and a stale line from the previous request on this keep-alive thread
        # would point a fault at the wrong request.
        _stamp_request(self._request_id, "")
        super().handle_one_request()

    @override
    def log_request(
        self, code: int | str = "-", size: int | str = "-"
    ) -> None:  # (http.server API)
        """Request line, status, handler time, and the served-request totals."""
        started = getattr(self, "_request_started", None)
        elapsed_ms = 0.0 if started is None else (time.perf_counter() - started) * 1000.0
        # A backwards or non-finite clock step would poison the lifetime
        # latency totals (negative mean, NaN/inf served_totals JSON +
        # Prometheus text) forever after; the request still counts, its
        # latency reads as unmeasured (0.0) like the ops server does.
        if not math.isfinite(elapsed_ms) or elapsed_ms < 0:
            elapsed_ms = 0.0
        # Saturate only the integer-ns contribution past float-max ns;
        # buckets/max keep the finite sample itself.
        elapsed_for_ns = min(elapsed_ms, _MAX_LATENCY_MS)
        # Integer-ns accumulation, converted once at snapshot: a float
        # running sum over a long-lived server drifts with every add.
        # Round to nearest, not truncate: ``int(1.005 * 1e6)`` is 1004999
        # (the float product lands a hair below 1005000).
        elapsed_ns = round(elapsed_for_ns * 1_000_000)
        status_text = str(code).lstrip("-")
        status = (
            int(status_text)
            if status_text.isascii() and status_text.isdigit() and len(status_text.lstrip("0")) <= 6
            else 0
        )
        with self._stats_lock:
            type(self)._requests += 1
            if status >= 500:
                type(self)._server_errors += 1
            elif status >= 400:
                # 400-499: a client error.  Counted beside the 5xx total so a
                # run answering only 404s or 405s does not report a clean error
                # rate on /api/health and at shutdown.
                type(self)._client_errors += 1
            elif status == int(HTTPStatus.NOT_MODIFIED):
                # The ETag short-circuit, so revalidations are visible as their
                # own outcome rather than lost in the 200s they avoided.
                type(self)._not_modified += 1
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
                    "requests": 0.0,
                    "server_errors": 0.0,
                    "client_errors": 0.0,
                    "latency_ns_total": 0,
                    "latency_ms_max": 0.0,
                    "slow_requests": 0.0,
                },
            )
            entry["requests"] += 1
            entry["latency_ns_total"] = entry.get("latency_ns_total", 0) + elapsed_ns
            entry["latency_ms_max"] = max(entry["latency_ms_max"], elapsed_ms)
            if elapsed_ms >= _SLOW_REQUEST_MS:
                entry["slow_requests"] += 1
            if status >= 500:
                entry["server_errors"] += 1
            elif status >= 400:
                entry["client_errors"] += 1
        if elapsed_ms >= _SLOW_REQUEST_MS:
            # An outlier, not a fault: the access line already reports the
            # status, and this reports the one number that says the route is
            # the problem.  The request line is remote text, so it is escaped
            # like every other request-derived string on this stream.
            log.warning(
                "%s slow request %.1fms trace_id=%s: %s %s",
                self._request_id,
                elapsed_ms,
                _trace_id(),
                escape_log_text(
                    getattr(self, "command", "")
                    or (getattr(self, "requestline", "").split() or ["-"])[0]
                ),
                _log_target(self),
            )
        self.log_message(
            '%s "%s %s" %s %s %.1fms trace_id=%s',
            self._request_id,
            escape_log_text(
                getattr(self, "command", "")
                or (getattr(self, "requestline", "").split() or ["-"])[0]
            ),
            _log_target(self),
            str(code),
            str(size),
            elapsed_ms,
            _trace_id(),
        )


#: Connections holding a handler thread right now, with the lock guarding it.
#: Module-level, like ``_Handler``'s counters, so the number ``/api/health``
#: reports is the number admission compares against ``_MAX_ACTIVE_CONNECTIONS``.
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
        _ACTIVE_CONNECTIONS -= 1


def active_connections() -> int:
    """Connections currently holding a handler thread (a gauge, not a total)."""
    with _ACTIVE_LOCK:
        return _ACTIVE_CONNECTIONS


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
        latency_ms_total = _latency_ms_from_ns(_Handler._latency_ns_total)
        totals = {
            "requests": _Handler._requests,
            "server_errors": _Handler._server_errors,
            "client_errors": _Handler._client_errors,
            "not_modified": _Handler._not_modified,
            "timeouts": _Handler._timeouts,
            "busy_refusals": _Handler._busy_refusals,
            "slow_requests": _Handler._slow_requests,
            "slowest_ms": round(_Handler._slowest_ms, 1),
            "latency_ms_total": round(latency_ms_total, 1),
            "latency_ms_avg": (
                round(latency_ms_total / _Handler._requests, 1) if _Handler._requests else 0.0
            ),
            "latency_buckets": list(_Handler._latency_ms_buckets),
            "per_route": {
                route: {
                    "requests": int(entry["requests"]),
                    "server_errors": int(entry["server_errors"]),
                    "client_errors": int(entry["client_errors"]),
                    "latency_ms_total": round(
                        _latency_ms_from_ns(entry["latency_ns_total"])
                        if "latency_ns_total" in entry
                        else _finite_latency_ms(entry.get("latency_ms_total", 0.0)),
                        1,
                    ),
                    "latency_ms_max": round(entry["latency_ms_max"], 1),
                    "latency_ms_avg": (
                        round(
                            (
                                _latency_ms_from_ns(entry["latency_ns_total"])
                                if "latency_ns_total" in entry
                                else _finite_latency_ms(entry.get("latency_ms_total", 0.0))
                            )
                            / entry["requests"],
                            1,
                        )
                        if entry["requests"]
                        else 0.0
                    ),
                    "slow_requests": int(entry["slow_requests"]),
                }
                for route, entry in sorted(_Handler._per_route.items())
            },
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
    lines = [
        "# HELP rebrew_dashboard_requests_total Total dashboard requests answered.",
        "# TYPE rebrew_dashboard_requests_total counter",
        f"rebrew_dashboard_requests_total {totals['requests']}",
        "# HELP rebrew_dashboard_server_errors_total Total dashboard requests answered with a 5xx status.",
        "# TYPE rebrew_dashboard_server_errors_total counter",
        f"rebrew_dashboard_server_errors_total {totals['server_errors']}",
        "# HELP rebrew_dashboard_client_errors_total Total dashboard requests answered with a 4xx status.",
        "# TYPE rebrew_dashboard_client_errors_total counter",
        f"rebrew_dashboard_client_errors_total {totals['client_errors']}",
        "# HELP rebrew_dashboard_not_modified_total Total dashboard 304 revalidations.",
        "# TYPE rebrew_dashboard_not_modified_total counter",
        f"rebrew_dashboard_not_modified_total {totals['not_modified']}",
        "# HELP rebrew_dashboard_timeouts_total Handler faults that timed out before a response was written.",
        "# TYPE rebrew_dashboard_timeouts_total counter",
        f"rebrew_dashboard_timeouts_total {totals['timeouts']}",
        "# HELP rebrew_dashboard_busy_refusals_total Connections refused by the in-flight cap (503 server_busy), answered before a handler thread existed.",
        "# TYPE rebrew_dashboard_busy_refusals_total counter",
        f"rebrew_dashboard_busy_refusals_total {totals['busy_refusals']}",
        "# HELP rebrew_dashboard_slow_requests_total Requests at or over the slow threshold.",
        "# TYPE rebrew_dashboard_slow_requests_total counter",
        f"rebrew_dashboard_slow_requests_total {totals['slow_requests']}",
        "# HELP rebrew_dashboard_latency_ms_total Total latency of answered requests, in milliseconds.",
        "# TYPE rebrew_dashboard_latency_ms_total counter",
        f"rebrew_dashboard_latency_ms_total {totals['latency_ms_total']:.1f}",
        "# HELP rebrew_dashboard_latency_ms_max Maximum latency of an answered request, in milliseconds.",
        "# TYPE rebrew_dashboard_latency_ms_max gauge",
        f"rebrew_dashboard_latency_ms_max {totals['slowest_ms']:.1f}",
        "# HELP rebrew_dashboard_active_connections Connections currently holding a handler thread.",
        "# TYPE rebrew_dashboard_active_connections gauge",
        f"rebrew_dashboard_active_connections {totals['active_connections']}",
        "# HELP rebrew_dashboard_trace_spans_dropped_total Finished spans dropped because the export queue was full.",
        "# TYPE rebrew_dashboard_trace_spans_dropped_total counter",
        f"rebrew_dashboard_trace_spans_dropped_total {telemetry.export_stats()['dropped']}",
        "# HELP rebrew_dashboard_trace_spans_failed_total Finished spans lost to a failed export POST.",
        "# TYPE rebrew_dashboard_trace_spans_failed_total counter",
        f"rebrew_dashboard_trace_spans_failed_total {telemetry.export_stats()['failed']}",
        "# HELP rebrew_dashboard_trace_spans_queued Finished spans waiting for export.",
        "# TYPE rebrew_dashboard_trace_spans_queued gauge",
        f"rebrew_dashboard_trace_spans_queued {telemetry.export_stats()['queued']}",
        "# HELP rebrew_dashboard_latency Latency of answered requests, in milliseconds.",
        "# TYPE rebrew_dashboard_latency histogram",
        *(
            f'rebrew_dashboard_latency_bucket{{le="{"+Inf" if bound == float("inf") else bound}"}} '
            f"{sum(totals.get('latency_buckets', [])[: i + 1])}"
            for i, bound in enumerate(LATENCY_BUCKETS_MS)
        ),
        f"rebrew_dashboard_latency_count {totals['requests']}",
        f"rebrew_dashboard_latency_sum {totals['latency_ms_total']:.1f}",
        "# HELP rebrew_dashboard_per_route_requests_total Requests per route (bounded by the served set).",
        "# TYPE rebrew_dashboard_per_route_requests_total counter",
        *(
            f'rebrew_dashboard_per_route_requests_total{{route="{route}"}} {entry["requests"]}'
            for route, entry in sorted(totals["per_route"].items())
        ),
        "# HELP rebrew_dashboard_per_route_server_errors_total 5xx responses per route.",
        "# TYPE rebrew_dashboard_per_route_server_errors_total counter",
        *(
            f'rebrew_dashboard_per_route_server_errors_total{{route="{route}"}} {entry["server_errors"]}'
            for route, entry in sorted(totals["per_route"].items())
        ),
        "# HELP rebrew_dashboard_per_route_client_errors_total 4xx responses per route.",
        "# TYPE rebrew_dashboard_per_route_client_errors_total counter",
        *(
            f'rebrew_dashboard_per_route_client_errors_total{{route="{route}"}} {entry["client_errors"]}'
            for route, entry in sorted(totals["per_route"].items())
        ),
        "# HELP rebrew_dashboard_per_route_latency_ms_total Total latency per route, in milliseconds.",
        "# TYPE rebrew_dashboard_per_route_latency_ms_total counter",
        *(
            f'rebrew_dashboard_per_route_latency_ms_total{{route="{route}"}} {entry["latency_ms_total"]:.1f}'
            for route, entry in sorted(totals["per_route"].items())
        ),
        "# HELP rebrew_dashboard_per_route_latency_ms_max Maximum latency per route, in milliseconds.",
        "# TYPE rebrew_dashboard_per_route_latency_ms_max gauge",
        *(
            f'rebrew_dashboard_per_route_latency_ms_max{{route="{route}"}} {entry["latency_ms_max"]:.1f}'
            for route, entry in sorted(totals["per_route"].items())
        ),
        "# HELP rebrew_dashboard_per_route_slow_requests_total Slow requests per route.",
        "# TYPE rebrew_dashboard_per_route_slow_requests_total counter",
        *(
            f'rebrew_dashboard_per_route_slow_requests_total{{route="{route}"}} {entry["slow_requests"]}'
            for route, entry in sorted(totals["per_route"].items())
        ),
    ]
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
        # ``ThreadingMixIn.process_request`` returns as soon as the handler
        # thread is running.  Releasing the slot here would admit past the
        # cap while that thread still holds the descriptor, and releasing
        # only on ``BaseException`` never runs: a started thread does not
        # raise, so every admitted connection permanently consumes one slot
        # until the cap refuses everything.  The handler thread gives the
        # slot back; this path gives it back only when that thread never
        # starts.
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
            # The peer hung up before the response was written (a reset, a
            # broken pipe, or an abort from a client that closed the socket
            # mid-write).  Nothing the server can do about it, so it is not a
            # fault: INFO, and no contribution to the error count.  Narrowed
            # from BrokenPipe/ConnectionReset alone, which left
            # ConnectionAbortedError — the one a peer that closes rather than
            # resets raises — reported as an unhandled fault with a traceback
            # and counted against the 5xx total a probe reads.
            log.info(
                "%s client disconnected serving %s trace_id=%s: %s",
                request_id,
                line,
                _trace_id(),
                type(exc).__name__,
            )
            return
        if isinstance(exc, TimeoutError):
            # A write that ran past the per-handler timeout: the client
            # stopped reading a body it had already asked for.  The peer is
            # the slow one, and the request was served, so this joins the
            # timeout total rather than the 5xx one.  Counted as neither, the
            # only trace was a traceback naming a client that hung up.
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
        "  /favicon.svg · · · · · · ·  The rebrew mark\n\n  /og.svg · · · · · · · · · · ·  Share card (link previews)\n\n"
        "  /api/bootstrap · · · · · ·  Targets + first target summary/functions\n\n"
        "  /api/health · · · · · · · · Liveness: server up + coverage readable\n\n"
        "  /api/metrics · · · · · · · Prometheus text exposition of the server totals\n\n"
        "  /api/targets · · · · · · ·  List targets\n\n"
        "  /api/summary?target= · · ·  Coverage stats (target required)\n\n"
        "  /api/functions?target= · ·  Function rows (status/module/q/limit/offset)\n\n"
        "  /api/sections?target= · · · Per-section cell stats\n\n"
        "  /api/globals?target= · · ·  Global data rows (module/q/limit/offset)\n\n"
        "  /api/history?target= · · ·  Status-change history (limit/offset)\n\n"
        '[dim]Read-only: project inputs and snapshot files are only read. Target-scoped routes need ?target= (400 if missing, 404 if unknown; in portable mode a target is one readable coverage-<target>.toml; an unknown status= is 400, not an empty page). A present empty module= matches a blank module. Non-GET/HEAD on a served route → 405 with Allow: GET, HEAD; a path the server does not serve → 404 whatever the method; a source with no readable target → 500 database_error on /api/health. A connection past the in-flight cap → 503 server_busy with Retry-After. Error bodies are {"error": "<message>", "code": "<code>"}; branch on code.[/dim]'
    ),
)


@app.callback(invoke_without_command=True)
def main(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host"),
    port: int = typer.Option(8000, "--port", "-p", help="Bind port"),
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
    # Request handlers must not keep the process alive after Ctrl+C.  A daemon
    # thread is left out of ThreadingMixIn._threads, so server_close()'s join
    # has nothing to wait on and returns while an idle keep-alive client is
    # still up; block_on_close is deliberately not set either.
    server.daemon_threads = True
    # Warm the blobs' max-effort precompression (measured ~52 ms for shell +
    # client across zstd/br/gzip, ~22 ms for the lazy routes) here, off the
    # first visitor's cold flight: lazy-on-first-request otherwise makes that
    # visitor pay the brotli passes (~40 ms) before the shell and client can
    # paint/boot, and the first lazy-tab switch pay its chunk's (~15 ms br)
    # before the view can paint.  Favicon and share card ride along so their
    # first (and only, immutable) fetch is never the cold one either.
    for warm in (
        _index_html_zstd,
        _index_html_br,
        _index_html_gzip,
        _app_js_zstd,
        _app_js_br,
        _app_js_gzip,
        _views_js_zstd,
        _views_js_br,
        _views_js_gzip,
        _favicon_zstd,
        _favicon_br,
        _favicon_gzip,
        _social_zstd,
        _social_br,
        _social_gzip,
    ):
        warm()
    _Handler.dashboard = Dashboard(
        source,
        snapshots=snapshots is not None,
        served=served_totals,
        expose_paths=host in ("127.0.0.1", "localhost", "::1"),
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
        # SIGTERM (docker stop, systemd) must run the same graceful path as
        # Ctrl+C: without it the process dies without server_close(), the
        # shutdown totals never print, and in-flight handler sockets are
        # dropped mid-response.  shutdown() from a fresh thread, mirroring
        # ops serve's stop handler. On Windows SIGTERM is never delivered;
        # Ctrl+C raises KeyboardInterrupt instead (see shutdown_windows.go
        # in the Relumea jobs service), which is caught below.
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
        # A fault in the accept loop otherwise reaches the operator as a raw
        # traceback, unstamped, on a stream the shutdown line has just declared
        # a normal stop.  Record it with the stamp and level the rest of the
        # run uses, then let it propagate as the non-zero exit it is.
        _log_failed_request("dashboard server failed", "the accept loop", exc, "-")
        raise
    finally:
        server.server_close()
        # Lifetime totals: the per-request access line says how one request
        # went, this says how the run went (volume, both ends of the error
        # rate, worst latency).  /api/health carries the same numbers while the
        # run is still going.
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
