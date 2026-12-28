"""HTTP worker transport, admission caps, bearer auth, progress streaming, and metrics."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import override
lazy import contextlib
lazy import hashlib
lazy import heapq
lazy import hmac
lazy import logging
lazy import math
lazy import select
lazy import socket
lazy import sys
lazy import time
lazy import traceback
lazy import typing
lazy from collections.abc import Callable, Collection, Mapping
lazy from email.utils import formatdate
lazy from typing import Any
lazy from urllib.parse import urlsplit

lazy import msgspec

from rebrew.ops.core import (
    AUTH_THROTTLED,
    BUSY_RETRY_AFTER_SECONDS,
    CALLER_GONE,
    CANCEL_POLL_SECONDS,
    CANCELLATION_VAR,
    CROSS_ORIGIN,
    DNS_TIMEOUT_SECONDS,
    ENGINE_ERROR,
    HOST_NOT_ALLOWED,
    IDEMPOTENCY_HEADER,
    IDEMPOTENCY_KEY_IN_PROGRESS,
    IDEMPOTENCY_KEY_REUSED,
    IDEMPOTENCY_MAX_ENTRIES,
    IDEMPOTENCY_MAX_INFLIGHT,
    IDEMPOTENCY_RETENTION_SECONDS,
    INVALID_REQUEST,
    LATENCY_BUCKETS_MS,
    MAX_CONNECTIONS,
    MAX_REQUEST_BYTES,
    METHOD_NOT_ALLOWED,
    NOT_ACCEPTABLE,
    PROGRESS_MEDIA_TYPE,
    PROGRESS_VAR,
    REPLY_HEADERS_VAR,
    RETRY_AFTER_MAX_SECONDS,
    SLOW_REQUEST_MS,
    SOCKET_TIMEOUT_SECONDS,
    TIMEOUT_HEADER,
    UNAUTHORIZED,
    UNKNOWN_OP,
    WORKER_BUSY,
    Cancellation,
    WorkerConfig,
    bounded,
    error_body,
    escape_log_text,
    logger,
    next_request_id,
    ops_binding,
    progress_frame,
    request_id,
    stamp_request,
    trace_id,
)
lazy from rebrew import telemetry
lazy from rebrew.errors import EXITS as _EXITS
lazy from rebrew.utils import SECURITY_HEADERS as _SECURITY_HEADERS
lazy from rebrew.utils import allowed_hosts_for as _shared_allowed_hosts_for
lazy from rebrew.utils import fold_host, parse_finite_float, parse_header_q
lazy from rebrew.utils import local_interface_ips as _local_interface_ips_impl

_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
#: The one JSON media type this server answers with, charset included (the
#: dashboard and the overload reply spell it the same way).  Requests are
#: only accepted with media type ``application/json`` (any parameter), but
#: replies are always UTF-8 JSON, so the parameter is stated, not inherited.
_JSON_CONTENT_TYPE = "application/json; charset=utf-8"
#: Statuses never kept as an ``Idempotency-Key`` replay: 499 ``caller-gone``
#: and 504 ``deadline-exceeded`` stop the op unfinished, and a retry after
#: either is what the key exists for.
_NOT_REPLAYED = frozenset({499, 504})

#: Authentication throttling: after this many bearer failures from one
#: peer inside the window, further attempts are refused 429 without a
#: compare and sleep for a bounded delay first. A successful bearer does
#: not reset the count (the peer IP is shared behind loopback/a proxy).
#: The ops token is high-entropy and the
#: transport is normally loopback/mesh-only, but a non-loopback bind must
#: not offer unlimited online guesses (compare_digest is instant).
_AUTH_FAIL_BURST = 5
_AUTH_FAIL_DELAY_S = 1.0
_AUTH_FAIL_WINDOW_S = 60.0
_AUTH_MAX_PEERS = 4096

#: Resolver threads that may remain blocked after a timed-out lookup: a hung
#: getaddrinfo cannot be cancelled, so retain at most this many and fall back
#: to loopback aliases until one finishes (mirrors ops staging's DNS slots).
_DNS_RESOLUTION_LIMIT = 4
_DNS_SLOTS = threading.BoundedSemaphore(_DNS_RESOLUTION_LIMIT)

_MAX_FAST_INT_MS = 10**308
_MAX_FAST_NS = 10**300


def _finite_count(value: Any) -> int:
    """Counter as int, or 0 when corrupt: ``int(2.9)`` truncates, ``int(inf)`` raises.

    Negatives read as 0: a torn or hand-edited per-op map must not export a
    negative Prometheus counter (monotonic counters only increase).
    """
    vtype = type(value)
    if vtype is int:
        return max(value, 0)
    if vtype is bool or isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0
    if isinstance(value, float):
        # Past 2**53 a float cannot name every integer (``int(float(2**60 + 1))``
        # invents ``2**60``), like ``utils.try_parse_int``; a corrupt counter
        # there reads as 0 rather than exporting an invented count.
        return (
            int(value) if math.isfinite(value) and value.is_integer() and 0 <= value <= 2**53 else 0
        )
    return max(value, 0)


def _finite_latency_ms(value: Any) -> float:
    """Latency figure as float, or 0.0 when corrupt: NaN/inf must not decide.

    A torn or hand-edited per-op map (or a poisoned global max) otherwise
    exports ``nan``/``inf`` Prometheus gauges, or round()/format() raises
    out of /health and /metrics, reading as an unmeasured latency that
    silently decides. 0.0 here is a labelled stand-in like
    ``_finite_count``'s, never a measured instant sample.
    """
    vtype = type(value)
    if vtype is float:
        return value if (math.isfinite(value) and value >= 0.0) else 0.0
    if vtype is bool or isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    # Check floats in their own type first: ``math.isfinite`` coerces an
    # int to float and raises OverflowError past float range (a corrupt
    # huge-int max must read as unmeasured, not crash /health).
    if isinstance(value, float) and not math.isfinite(value):
        return 0.0
    if value < 0:
        return 0.0
    try:
        result = float(value)
    except OverflowError:
        return 0.0
    return result if math.isfinite(result) else 0.0


#: One claimed ``Idempotency-Key``: in flight (``done`` unset) or holding the
#: completed reply a byte-identical retry replays.  ``fingerprint`` binds the
#: key to its op/path and body so reuse with another request is refused.
class _IdempotencyEntry:
    __slots__ = ("done", "fingerprint", "headers", "key", "reply", "status", "when")

    def __init__(self, fingerprint: bytes, key: str = "") -> None:
        self.fingerprint = fingerprint
        self.done = threading.Event()
        self.status: int | None = None
        self.reply: bytes | None = None
        self.headers: dict[str, str] | None = None
        self.when: float | None = None
        #: The ledger key, so the expiry heap can drop this entry without a
        #: second index; empty only for a stand-in built outside the ledger.
        self.key = key


def _local_interface_ips() -> set[str]:
    """The host's own addresses, for a wildcard bind's Host allow-list."""
    return _local_interface_ips_impl(
        _DNS_SLOTS,
        timeout_s=DNS_TIMEOUT_SECONDS,
        limit=_DNS_RESOLUTION_LIMIT,
        label="ops",
        log=logger,
    )


def allowed_hosts_for(host: str, port: int) -> frozenset[str]:
    """Host-header values the ops server must answer (DNS-rebinding guard).

    Mirrors the dashboard's allow-list: loopback binds accept their numeric
    and localhost aliases; a wildcard bind also accepts the machine's own
    addresses. Anything else gets 403 before the bearer check.
    """
    return _shared_allowed_hosts_for(host, port, _local_interface_ips)


class OpsServer(ThreadingHTTPServer):
    """HTTP server answering ``POST /<op>`` for one worker configuration and token.

    At most *concurrency* calls hold a slot at once, from reading the body
    to writing the reply; a call finding none free is answered 503.

    *answer* answers every ``POST /<name>`` with ``(status, reply)`` from the
    worker configuration, the name and the body; *ops* is the op names it
    serves, which bound the per-op metrics and the span names (any other name
    is ``/unknown``) and decide a non-POST answer: 405 ``Allow: POST`` for a
    served op, 404 otherwise.  Both default to rebrew's own (:data:`OPS`,
    :func:`dispatch`); another engine passes its op table and dispatcher.

    Carries request metrics (see :meth:`record_request` and
    :meth:`metrics_snapshot`) behind ``/health`` and ``/metrics`` on the
    same port: counters plus latency, so an operator can pivot from a
    metric anomaly to the access lines that name the op and its id.

    A graceful stop is :meth:`request_stop` (from a signal handler: refuse new
    calls and end :meth:`serve_forever`), then :meth:`drain` (wait for the calls
    in flight).
    """

    daemon_threads = True
    #: Instance-level so tests and embedded engines can lower the admission cap.
    _max_connections = MAX_CONNECTIONS

    def __init__(
        self,
        address: tuple[str, int],
        config: WorkerConfig,
        token: str,
        concurrency: int,
        allowed_hosts: frozenset[str] = frozenset(),
        *,
        ops: Collection[str] | None = None,
        answer: Callable[[WorkerConfig, str, bytes], tuple[int, bytes]] | None = None,
    ) -> None:
        super().__init__(address, OpsHandler)
        try:
            if ops is None:
                ops = ops_binding("OPS", {}).keys()
            if answer is None:
                answer = ops_binding("dispatch", None)
            self.config = config
            self.ops = frozenset(ops)
            self._valid_routes_ops = self.ops
            self._valid_routes: frozenset[str] = frozenset(f"/{name}" for name in self.ops) | {
                "/health",
                "/metrics",
                "/unknown",
            }
            self.answer = answer
            self.token = token
            self._bearer_token = token
            self._bearer_expected = f"Bearer {token}".encode("utf-8", errors="surrogateescape")
            self.slots = threading.BoundedSemaphore(concurrency)
            self._active = 0
            self._connections = 0
            self._connections_lock = threading.Lock()
            self._draining = False
            # Exemplar for the latency histogram: trace/span ids of the
            # slowest measured request, set while its span is open (the
            # caller records after the span closes).  Prometheus text
            # exemplars ride the bucket lines, so a latency alert pivots
            # to that request's trace instead of guessing by timestamp.
            self._slowest_exemplar: tuple[str, str] = ("", "")
            self._idle = threading.Condition()
            self.allowed_hosts = (
                ops_binding("allowed_hosts_for", allowed_hosts_for)(
                    address[0], self.server_address[1]
                )
                | allowed_hosts
            )
            self._metrics_lock = threading.Lock()
            self._request_count = 0
            self._error_count = 0
            self._server_error_count = 0
            self._client_error_count = 0
            self._latency_ns_total = 0
            self._latency_ms_max = 0.0
            self._latency_ms_buckets = [0] * len(LATENCY_BUCKETS_MS)
            # Requests whose elapsed_ms was non-finite or negative: still
            # counted, but their 0.0 stand-in must not decide an avg/max
            # without a label (``latency_figures_decide_nothing``).
            self._unmeasured_latency_count = 0
            self._started_at = ops_binding("time", time).monotonic()
            self._busy_refusals = 0
            # Answered requests at or over SLOW_REQUEST_MS.  ``latency_ms_max``
            # alone is a worst case one outlier pins for the run; this count
            # separates a route degraded on every call from one outlier, and
            # the matching WARNING in ``log_request`` names the op in flight.
            self._slow_requests = 0
            # Faults that escaped a handler thread.  ``record_request`` never sees
            # them (``send_response`` did not run), so without this counter a
            # handler that crashes on every call leaves /health and /metrics at
            # zero errors while the process dumps tracebacks.
            self._unhandled_errors = 0
            # Handler faults whose socket timed out before a response was
            # written.  Like ``_unhandled_errors`` these never reach
            # ``record_request``; like the dashboard's ``timeouts`` they count
            # as neither client nor server error, because the peer stopped.
            self._timeouts = 0
            # Auth failures (401) and throttled refusals (429) from
            # ``_require_bearer``.  Without these an operator pivots from a
            # ``client_error`` spike to logs that cannot say whether it is
            # token guessing or ordinary caller mistakes; the health/metrics
            # surface must name the attack-shaped signal directly.
            self._auth_failures = 0
            self._auth_throttled_total = 0
            self.concurrency = concurrency
            # Per-op breakdown, bounded by the op set: one entry per known op
            # plus "/unknown" for paths outside it.  Without it a metric anomaly
            # cannot say which op is slow or failing; the access line names the
            # op but no counter does.
            self._per_op: dict[str, dict[str, Any]] = {}
            self._auth_fail_lock = threading.Lock()
            self._auth_fails: dict[str, tuple[int, float]] = {}
            self._idempotency_lock = threading.Lock()
            self._idempotency: dict[str, _IdempotencyEntry] = {}
            # (when, seq, entry) completion heap, oldest first: a claim's
            # expiry sweep pops the head instead of scanning the whole
            # ledger per call.  ``seq`` breaks ties between equal stamps.
            # A row whose entry left the dict (cap eviction, abandon) or
            # was re-completed at a later stamp is stale and skipped.
            self._idempotency_heap: list[tuple[float, int, _IdempotencyEntry]] = []
            self._idempotency_seq = 0
            #: Completed entries currently in the ledger: the cap counts
            # these, not heap rows (stale rows linger until popped).
            self._idempotency_completed = 0
            #: In-flight entries currently in the ledger (``done`` unset):
            # the in-flight cap counts these, since completed-entry
            # eviction never touches a claim still running.
            self._idempotency_inflight = 0
        except BaseException:
            # TCPServer has already bound and activated its socket. A failure in
            # post-bind setup must not leave that descriptor behind for a caller
            # that never received a server object to close.
            self.server_close()
            raise

    @override
    def process_request(self, request: Any, client_address: Any) -> None:
        """Bound accepted sockets before ``ThreadingHTTPServer`` spawns a thread."""
        with self._connections_lock:
            active = self._connections
            if active < self._max_connections:
                self._connections += 1
                refused = None
            else:
                refused = active
        if refused is not None:
            self._refuse_connection(request, refused)
            self.shutdown_request(request)
            return
        # The handler releases the slot. If its thread never starts, this accept
        # path must return the slot instead of permanently reducing the cap.
        handed_off = False
        try:
            super().process_request(request, client_address)
            handed_off = True
        finally:
            if not handed_off:
                with self._connections_lock:
                    self._connections -= 1

    @override
    def process_request_thread(self, request: Any, client_address: Any) -> None:
        """Run one request thread, releasing its connection slot on exit."""
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._connections_lock:
                self._connections -= 1

    def _refuse_connection(self, request: Any, active: int) -> None:
        """Answer one over-cap connection without creating a handler thread.

        The refusal runs under one KIND_SERVER span (``/unknown``: no
        handler parsed the request line, so no route is trusted) so its
        warning carries the trace id its ``X-Request-Id`` answers with,
        like every routed refusal; without it the saturation line an
        operator pages on read ``trace_id=-`` with no span to pivot to.
        The span closes after the bytes are sent (or the send fails), so
        the exported span times the refusal it describes.
        """
        request_id = next_request_id()
        stamp_request(request_id)
        detail = (
            f"too many connections in flight ({active} of {self._max_connections}); retry shortly"
        )
        body = error_body(WORKER_BUSY, detail, 503)
        with self._metrics_lock:
            self._busy_refusals += 1
        # No handler ran and no clock was read: 0.0 here would read as a
        # measured instant refusal in avg/buckets. NaN routes through
        # record_request's unmeasured path (global + per-op decide-nothing).
        self.record_request(503, float("nan"), "/unknown")
        with telemetry.span("POST /unknown", kind=telemetry.KIND_SERVER) as opened:
            opened.set("http.request.method", "POST")
            opened.set("http.route", "/unknown")
            opened.set("rebrew.request_id", request_id)
            opened.set("http.response.status_code", 503)
            opened.fail("status 503")
            logger.warning(
                "%s refusing connection trace_id=%s: %d already in flight (cap %d)",
                request_id,
                trace_id(),
                active,
                self._max_connections,
            )
            if not isinstance(request, socket.socket):
                return
            lines = [
                "HTTP/1.1 503 Service Unavailable",
                f"Date: {formatdate(usegmt=True)}",
                f"Retry-After: {BUSY_RETRY_AFTER_SECONDS}",
                f"Content-Type: {_JSON_CONTENT_TYPE}",
                f"Content-Length: {len(body)}",
                "Connection: close",
                f"X-Request-Id: {request_id}",
                *[f"{name}: {value}" for name, value in _SECURITY_HEADERS],
                f"Content-Security-Policy: {_CSP}",
            ]
            try:
                # Bound the write: this runs on the accept thread, so a peer
                # that never reads would otherwise freeze every later
                # connection. SOCKET_TIMEOUT_SECONDS is the handler knob.
                request.settimeout(SOCKET_TIMEOUT_SECONDS)
                request.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body)
            except OSError as exc:
                logger.info(
                    "%s client vanished before the refusal reached it trace_id=%s: %s",
                    request_id,
                    trace_id(),
                    exc,
                )

    def request_stop(self) -> None:
        """Refuse every new call 503 and end :meth:`serve_forever`; later calls change nothing.

        Safe from a signal handler: the shutdown runs on its own thread.
        """
        with self._idle:
            if self._draining:
                return
            self._draining = True
        threading.Thread(target=self.shutdown, daemon=True).start()

    def drain(self, timeout: float) -> int:
        """Refuse every new call and wait up to *timeout* seconds for those in flight.

        Returns how many are still in flight, 0 once all have answered.
        """
        with self._idle:
            self._draining = True
            self._idle.wait_for(lambda: self._active == 0, timeout=timeout)
            return self._active

    def _idempotency_claim(self, key: str, fingerprint: bytes) -> _IdempotencyEntry | None:
        """Claim *key* for one run, or return the entry a retry must answer from.

        ``None`` means this request owns the run.  A completed entry with the
        same fingerprint replays; a different fingerprint, or an in-flight
        same-fingerprint duplicate, is refused by the caller (409) rather
        than run twice.  Expired completed replies are dropped first, so the
        ledger cannot grow without bound.
        """
        now = ops_binding("time", time).monotonic()
        with self._idempotency_lock:
            # The heap head is the oldest completion: pop while expired
            # instead of scanning the ledger on every claim.  A row is
            # stale when its entry is no longer the ledger's entry for
            # its key (cap-evicted or abandoned) or carries a later
            # stamp (re-completed); skip those without counting.
            heap = self._idempotency_heap
            while heap and now - heap[0][0] > IDEMPOTENCY_RETENTION_SECONDS:
                when, _seq, stale = heapq.heappop(heap)
                if stale.when != when or self._idempotency.get(stale.key) is not stale:
                    continue
                del self._idempotency[stale.key]
                self._idempotency_completed -= 1
            entry = self._idempotency.get(key)
            if entry is None:
                if self._idempotency_inflight >= IDEMPOTENCY_MAX_INFLIGHT:
                    # Ledger full of running claims: refuse to grow it.
                    # The caller answers 409 in-progress and runs nothing,
                    # so no reply is ever published for this key and a
                    # retry after a slot frees owns a fresh run.  Raise
                    # the sentinel entry's key so the gate can tell a
                    # cap refusal from a replayable duplicate.
                    full = _IdempotencyEntry(fingerprint, "")
                    full.done.set()
                    return full
                entry = _IdempotencyEntry(fingerprint, key)
                self._idempotency[key] = entry
                self._idempotency_inflight += 1
                return None
            return entry

    def _idempotency_complete(
        self, entry: _IdempotencyEntry, status: int, reply: bytes, headers: dict[str, str]
    ) -> None:
        """Publish *entry*'s reply for replay and drop the oldest past the cap."""
        with self._idempotency_lock:
            # A stand-in entry built outside the ledger carries no key:
            # adopt the key it sits under so the heap row can find it.
            if self._idempotency.get(entry.key) is not entry:
                for known, item in self._idempotency.items():
                    if item is entry:
                        entry.key = known
                        break
            was_completed = entry.when is not None
            if not was_completed and self._idempotency.get(entry.key) is entry:
                self._idempotency_inflight -= 1
            entry.status = status
            entry.reply = reply
            entry.headers = dict(headers)
            entry.when = ops_binding("time", time).monotonic()
            entry.done.set()
            heap = self._idempotency_heap
            if not was_completed and self._idempotency.get(entry.key) is entry:
                # Counted once per ledger stay: a re-completion of an entry
                # already counted would inflate the gauge the cap reads.
                self._idempotency_completed += 1
            self._idempotency_seq += 1
            heapq.heappush(heap, (entry.when or 0.0, self._idempotency_seq, entry))
            # The heap head is the oldest completed entry (in-flight rows
            # carry no stamp and never reach the heap), so the cap evicts
            # from the head and pops the popped row with it.  A stale head
            # (abandoned after completion, or already dropped) is skipped.
            while self._idempotency_completed > IDEMPOTENCY_MAX_ENTRIES and heap:
                _when, _seq, oldest = heapq.heappop(heap)
                if self._idempotency.get(oldest.key) is not oldest:
                    continue
                del self._idempotency[oldest.key]
                self._idempotency_completed -= 1
            # Bound the heap itself: rows for entries the cap already
            # dropped linger until the expiry sweep pops them, so a ledger
            # churning at the cap would grow the heap without bound.
            # Rebuilding from the live entries drops every stale row; it
            # runs only once the dead rows outnumber the live ones.
            if len(heap) > 2 * max(1, self._idempotency_completed):
                live = sorted(
                    row
                    for row in heap
                    if row[2].when is not None
                    and self._idempotency.get(row[2].key) is row[2]
                    and row[0] == row[2].when
                )
                rebuilt: list[tuple[float, int, _IdempotencyEntry]] = [
                    (when, seq, item) for seq, (when, _old, item) in enumerate(live)
                ]
                heapq.heapify(rebuilt)
                self._idempotency_heap = rebuilt
                self._idempotency_seq = len(rebuilt)

    def _idempotency_abandon(self, key: str, entry: _IdempotencyEntry) -> None:
        """Drop an entry whose run raised before a reply existed to replay."""
        with self._idempotency_lock:
            if self._idempotency.get(key) is entry:
                del self._idempotency[key]
                if entry.when is not None and self._idempotency_completed > 0:
                    self._idempotency_completed -= 1
                elif entry.when is None and self._idempotency_inflight > 0:
                    self._idempotency_inflight -= 1
            entry.done.set()

    def record_request(
        self,
        code: int,
        elapsed_ms: float,
        op: str = "/unknown",
        *,
        exemplar: tuple[str, str] = ("", ""),
    ) -> None:
        """Record one answered request; bad latencies count as zero."""
        # Bound ``_per_op`` by the op set here, at the choke point: the HTTP
        # path already folds to an op (``/<name>``), ``/health``/``/metrics``
        # or ``/unknown`` (:meth:`OpsHandler._route`), but a direct caller
        # (an embedded engine, a test stand-in) passing a raw path would
        # otherwise mint one unbounded series per distinct label forever.
        valid_routes = getattr(self, "_valid_routes", None)
        if valid_routes is not None and getattr(self, "_valid_routes_ops", None) is self.ops:
            if op not in valid_routes:
                op = "/unknown"
        elif op not in ("/health", "/metrics", "/unknown") and op.removeprefix("/") not in self.ops:
            op = "/unknown"
        # A non-finite or negative latency poisons every aggregate (NaN
        # average is invalid JSON and Prometheus text, ``max`` keeps NaN
        # by argument order, a negative lands in the first bucket): count
        # the request, drop the measurement. Like the dashboard, the 0.0
        # stand-in enters no latency aggregate (measured-only avg/max/
        # buckets); bump ``_unmeasured_latency_count`` so
        # ``metrics_snapshot`` publishes ``latency_figures_decide_nothing``.
        # Type-check before isfinite: ``math.isfinite(10**400)`` raises
        # OverflowError and ``math.isfinite(True)`` is True, so a corrupt
        # huge-int/bool elapsed would crash the answer path or land a
        # phantom measured sample (bool max, first bucket) beside real
        # ones. Non-numeric reads unmeasured like every other lane.
        etype = type(elapsed_ms)
        if etype is float:
            if math.isfinite(elapsed_ms) and elapsed_ms >= 0.0:
                unmeasured = False
            else:
                unmeasured = True
                elapsed_ms = 0.0
        elif etype is int:
            if 0 <= elapsed_ms <= _MAX_FAST_INT_MS:
                unmeasured = False
                elapsed_ms = float(elapsed_ms)
            else:
                unmeasured = True
                elapsed_ms = 0.0
        else:
            unmeasured = (
                isinstance(elapsed_ms, bool)
                or not isinstance(elapsed_ms, (int, float))
                or (isinstance(elapsed_ms, float) and not math.isfinite(elapsed_ms))
                or elapsed_ms < 0
                or (isinstance(elapsed_ms, int) and elapsed_ms > _MAX_FAST_INT_MS)
            )
            if unmeasured:
                elapsed_ms = 0.0
            elif isinstance(elapsed_ms, int):
                elapsed_ms = float(elapsed_ms)
        # Accumulate in integer nanoseconds: a float running sum drifts
        # (each add rounds) on a long-lived server; integer ns sums
        # exactly and the snapshot converts to float ms once.
        if unmeasured or elapsed_ms <= 0.0:
            elapsed_ns = 0
        elif elapsed_ms <= 1e302:
            elapsed_ns = round(elapsed_ms * 1_000_000)
        else:
            elapsed_ns = telemetry.latency_ns_from_ms(elapsed_ms)
        with self._metrics_lock:
            self._request_count += 1
            if unmeasured:
                self._unmeasured_latency_count += 1
            # Integer counters: float ``count += 1`` stops advancing past
            # 2**53 on a long-lived serve, so Prometheus/JSON under-count
            # while the top-level int totals keep growing.
            entry = self._per_op.get(op)
            if entry is None:
                entry = {
                    "count": 0,
                    "server_errors": 0,
                    "client_errors": 0,
                    "latency_ns": 0,
                    "latency_ms_max": 0.0,
                    "slow_requests": 0,
                    "unmeasured_latency": 0,
                }
                self._per_op[op] = entry
            entry["count"] += 1
            if unmeasured:
                entry["unmeasured_latency"] = entry.get("unmeasured_latency", 0) + 1
            else:
                entry["latency_ns"] += elapsed_ns
                entry["latency_ms_max"] = max(entry["latency_ms_max"], elapsed_ms)
                if elapsed_ms >= SLOW_REQUEST_MS:
                    self._slow_requests += 1
                    entry["slow_requests"] += 1
                self._latency_ns_total += elapsed_ns
                if elapsed_ms > self._latency_ms_max:
                    self._slowest_exemplar = exemplar
                    self._latency_ms_max = elapsed_ms
                buckets = self._latency_ms_buckets
                if elapsed_ms <= 100.0:
                    buckets[0] += 1
                elif elapsed_ms <= 1000.0:
                    buckets[1] += 1
                elif elapsed_ms <= 10000.0:
                    buckets[2] += 1
                elif elapsed_ms <= 60000.0:
                    buckets[3] += 1
                else:
                    buckets[4] += 1
            if code >= 400:
                self._error_count += 1
                if code >= 500:
                    entry["server_errors"] += 1
                    self._server_error_count += 1
                else:
                    entry["client_errors"] += 1
                    self._client_error_count += 1

    def record_unhandled(self) -> None:
        """Count a handler fault that escaped before a response was written."""
        with self._metrics_lock:
            self._unhandled_errors += 1

    def record_timeout(self) -> None:
        """Count a handler fault that timed out before a response was written."""
        with self._metrics_lock:
            self._timeouts += 1

    def _auth_throttled(self, peer: str) -> bool:
        """True when *peer* exhausted its bearer-failure burst inside the window."""
        now = ops_binding("time", time).monotonic()
        with self._auth_fail_lock:
            entry = self._auth_fails.get(peer)
            if entry is None:
                return False
            count, stamp = entry
            if now - stamp > _AUTH_FAIL_WINDOW_S:
                del self._auth_fails[peer]
                return False
            return count >= _AUTH_FAIL_BURST

    def _record_auth_failure(self, peer: str) -> None:
        with self._metrics_lock:
            self._auth_failures = getattr(self, "_auth_failures", 0) + 1
        now = ops_binding("time", time).monotonic()
        with self._auth_fail_lock:
            entry = self._auth_fails.get(peer)
            count = 1 if entry is None or now - entry[1] > _AUTH_FAIL_WINDOW_S else entry[0] + 1
            if len(self._auth_fails) >= _AUTH_MAX_PEERS and peer not in self._auth_fails:
                oldest = min(self._auth_fails, key=lambda key: self._auth_fails[key][1])
                del self._auth_fails[oldest]
            self._auth_fails[peer] = (count, now)

    @override
    def handle_error(self, request: Any, client_address: Any) -> None:
        """Log a handler fault with its request id instead of a bare traceback.

        ``socketserver.BaseServer.handle_error`` prints a rule-bracketed
        traceback straight to stderr: no stamp, no level, no correlation id,
        and no counter, so an operator cannot join it to the request that
        raised it and ``/health`` keeps reporting zero errors.  Mirrors the
        dashboard: a peer that went away is INFO with no count, a handler
        timeout is a WARNING counting toward ``timeouts`` (never a status,
        so no other total sees it), and anything else is an ERROR with its
        traceback that counts as an unhandled fault.
        """
        exc = sys.exc_info()[1]
        req_id = request_id()
        if isinstance(exc, ConnectionError):
            logger.info(
                "%s client disconnected trace_id=%s: %s",
                req_id,
                trace_id(),
                type(exc).__name__,
            )
            return
        if isinstance(exc, TimeoutError):
            self.record_timeout()
            logger.warning(
                "%s handler timed out trace_id=%s: %s",
                req_id,
                trace_id(),
                type(exc).__name__,
            )
            return
        self.record_unhandled()
        logger.error(
            "%s unhandled %s trace_id=%s\n%s",
            req_id,
            type(exc).__name__,
            trace_id(),
            escape_log_text(traceback.format_exc().rstrip()),
        )

    def metrics_snapshot(
        self,
    ) -> tuple[dict[str, Any], list[int], dict[str, dict[str, float]]]:
        """Metrics snapshot: counters, connection gauge, per-op latencies."""
        # ``_active`` is written under ``_idle`` by the admission/release
        # paths, not under ``_metrics_lock``; read it under its own lock
        # first (sequentially, never nested) so the gauge is not a torn
        # read against a concurrent admission or release.
        with self._idle:
            active = self._active
            draining = self._draining
        with self._connections_lock:
            connections = self._connections
        with self._metrics_lock:
            # Guarded like every other elapsed read in this module: a
            # non-finite or backwards clock step would otherwise serve
            # inf/NaN uptime to /health (msgspec nulls it) and /metrics
            # (bare ``inf``/``nan`` gauges), reading as unmeasured 0.0.
            # Publish ``uptime_decides_nothing`` so that 0.0 is not read
            # as a just-started server.
            uptime = ops_binding("time", time).monotonic() - self._started_at
            uptime_unreliable = not math.isfinite(uptime) or uptime < 0
            if uptime_unreliable:
                uptime = 0.0
            total_ns = self._latency_ns_total
            latency_ms_total = (
                total_ns / 1_000_000
                if type(total_ns) is int and 0 <= total_ns <= _MAX_FAST_NS
                else telemetry.latency_ms_from_ns(total_ns)
            )
            # Mean over timed samples only, like the dashboard: dividing
            # by _request_count dilutes it with unmeasured 0.0 stand-ins
            # (and timeouts/unhandled never reach record_request).
            measured_samples = sum(self._latency_ms_buckets)
            max_latency = self._latency_ms_max
            max_latency_clean = (
                max_latency
                if type(max_latency) is float and math.isfinite(max_latency) and max_latency >= 0.0
                else _finite_latency_ms(max_latency)
            )
            snapshot: dict[str, Any] = {
                "request_count": self._request_count,
                "error_count": self._error_count,
                "server_error_count": self._server_error_count,
                "client_error_count": self._client_error_count,
                "latency_ms_total": latency_ms_total,
                "latency_ms_max": max_latency_clean,
                "latency_ms_avg": (latency_ms_total / measured_samples)
                if isinstance(measured_samples, int) and measured_samples > 0
                else 0.0,
                "in_flight": active,
                "connections": connections,
                "draining": int(draining),
                "busy_refusals": self._busy_refusals,
                "slow_requests": self._slow_requests,
                "unhandled_errors": self._unhandled_errors,
                "timeouts": self._timeouts,
                "auth_failures": getattr(self, "_auth_failures", 0),
                "auth_throttled": getattr(self, "_auth_throttled_total", 0),
                "uptime_seconds": uptime,
                "latency_exemplar": self._slowest_exemplar,
            }
            if uptime_unreliable:
                snapshot["uptime_decides_nothing"] = 1
            if self._unmeasured_latency_count:
                # Avg/max/buckets mix real samples with 0.0 stand-ins.
                snapshot["latency_figures_decide_nothing"] = 1
                snapshot["unmeasured_latency_count"] = self._unmeasured_latency_count
            if self._timeouts or self._unhandled_errors:
                # Timed-out / crashed requests never reach record_request,
                # so latency avg/max/buckets and request_count exclude the
                # slowest units entirely; naming them keeps a gate from
                # reading the survivors as the whole workload.
                snapshot["latency_figures_decide_nothing"] = 1
                snapshot["unmeasured_latency_count"] = (
                    self._unmeasured_latency_count + self._timeouts + self._unhandled_errors
                )
            buckets_copy = list(self._latency_ms_buckets)
            per_op_out: dict[str, dict[str, float]] = {}
            isfinite = math.isfinite
            max_fast_ns = _MAX_FAST_NS
            for op, entry in self._per_op.items():
                op_copy = entry.copy()
                op_max = op_copy.get("latency_ms_max", 0.0)
                if not (type(op_max) is float and isfinite(op_max) and op_max >= 0.0):
                    op_copy["latency_ms_max"] = _finite_latency_ms(op_max)
                op_ns = op_copy["latency_ns"]
                op_copy["latency_ms"] = (
                    op_ns / 1_000_000
                    if type(op_ns) is int and 0 <= op_ns <= max_fast_ns
                    else telemetry.latency_ms_from_ns(op_ns)
                )
                op_unm = op_copy.get("unmeasured_latency", 0)
                op_copy["latency_figures_decide_nothing"] = (
                    (1 if op_unm > 0 else 0)
                    if type(op_unm) is int
                    else (1 if _finite_count(op_unm) else 0)
                )
                per_op_out[op] = op_copy
            return snapshot, buckets_copy, per_op_out


def accepts_progress(accept: str) -> bool:
    """Whether an ``Accept`` header names :data:`PROGRESS_MEDIA_TYPE` at q>0.

    An explicit ``;q=0`` refusal wins over a wildcard accept, like the
    dashboard's encoding negotiation: a client that refused the progress
    stream gets the plain JSON answer instead of an NDJSON one it cannot
    parse.  An unparsable or out-of-range weight reads as a refusal.
    """
    if not accept:
        return False
    wildcard = 0.0
    for part in accept.split(","):
        media, *parameters = part.split(";")
        media = media.strip().lower()
        if media not in (PROGRESS_MEDIA_TYPE, "*/*"):
            continue
        weight = parse_header_q(parameters)
        if media == PROGRESS_MEDIA_TYPE:
            return weight > 0
        wildcard = weight
    return wildcard > 0


def identity_refused(accept_encoding: str) -> bool:
    """Whether ``Accept-Encoding`` refuses identity, the only coding sent here.

    Per RFC 9110 an explicit ``identity;q=0`` (or ``*;q=0`` with no
    identity entry) refuses the uncompressed form too; serving it anyway
    hands the client bytes it said it cannot accept, so the caller
    answers 406 like the dashboard does.  An unparsable or out-of-range
    weight reads as a refusal, as in :func:`accepts_progress`.
    """
    if not accept_encoding:
        return False
    identity: float | None = None
    wildcard: float | None = None
    for part in accept_encoding.split(","):
        coding, *parameters = part.split(";")
        coding = coding.strip().lower()
        if coding not in ("identity", "*"):
            continue
        weight = parse_header_q(parameters)
        if coding == "identity":
            identity = weight
        else:
            wildcard = weight
    if identity is not None:
        return identity <= 0
    return wildcard is not None and wildcard <= 0


class ProgressStream:
    """A ``serve`` answer as :data:`PROGRESS_MEDIA_TYPE`, started by the call's first count.

    A call that reports no count is answered as plain JSON, as to any other caller.
    """

    def __init__(self, handler: OpsHandler, cancellation: Cancellation) -> None:
        self._handler = handler
        self._cancellation = cancellation
        self.started = False
        # The stream sink can be invoked from worker threads the op spawns
        # (progress relay threads), so the started check-then-set and each
        # frame write need one lock: without it two threads can both start
        # the stream, and their frames can interleave on the socket.
        self._lock = threading.Lock()

    def send(self, done: int, total: int) -> None:
        """Write one count, starting the answer on the first; a caller gone cancels the call."""
        try:
            with self._lock:
                if not self.started:
                    self.started = True
                    self._handler._start_stream()
                self._handler.wfile.write(progress_frame(done, total))
        except OSError:
            self._cancellation.cancel("the caller closed the connection", CALLER_GONE, 499)

    def finish(self, status: int, reply: bytes, headers: Mapping[str, str]) -> None:
        """Write the last line: the call's status, its ``Retry-After`` seconds when named, and its reply."""
        head: dict[str, Any] = {"status": status}
        if (retry := headers.get("Retry-After")) is not None:
            # Writers emit digit strings, but a corrupt or float spelling
            # (``"1.5"``, ``""``) must not raise before the reply is written:
            # ``int(retry)`` would abort finish and leave the idempotency
            # entry unset after the op already answered. Cap like every
            # other Retry-After path so a 20-digit wait cannot park a client.
            text = retry.strip() if isinstance(retry, str) else ""
            if text.isascii() and text.isdecimal():
                significant = text.lstrip("0") or "0"
                if len(significant) <= 20:
                    seconds = int(significant)
                    if seconds > 0:
                        head["retry_after"] = min(seconds, RETRY_AFTER_MAX_SECONDS)
        last = msgspec.json.encode(head)[:-1] + b', "reply": ' + reply + b"}\n"
        with self._lock:
            self._handler._complete_idempotency(status, reply, headers)
            self._handler._free_slot()
            self._handler.wfile.write(last)
            self._handler._record_answer(status)


class OpsHandler(BaseHTTPRequestHandler):
    """One HTTP connection's ops dispatch: admission, auth, idempotency, routing.

    ``OpsServer`` owns the admission slots and metrics; this handler stamps
    the per-request correlation id, claims an idempotency entry where the
    client sent one, and answers through :meth:`_route`'s bounded label so
    the access line never retains a raw request path.
    """

    timeout: typing.ClassVar[float | None] = SOCKET_TIMEOUT_SECONDS
    #: Correlation id of the request in flight; stamped per request in
    #: ``handle_one_request`` so a keep-alive connection never reuses one.
    request_id: str = "-"
    #: Monotonic start of the request in flight, for the access line.
    _request_started: float = 0.0
    #: Elapsed milliseconds measured once by :meth:`_record_answer`, spent
    #: by both the metrics counter and the access line so the two never
    #: disagree across the slow-request threshold. ``None`` until measured.
    _answer_elapsed_ms: float | None = None
    #: True when ``_answer_elapsed_ms`` is a 0.0 stand-in for a bad clock:
    #: the access line prints it, but it must reach ``record_request`` as
    #: unmeasured (NaN) so the figures decide nothing, never as instant.
    _answer_unmeasured: bool = False
    #: This request holds one of ``OpsServer.slots``; see :meth:`_free_slot`.
    #: Mutated only under ``OpsServer._idle`` so the claim/free check-then-clear
    #: cannot double-release the BoundedSemaphore under free-threaded builds.
    _holds_slot: bool = False
    #: The ``(key, entry)`` this request claimed, until its reply publishes it.
    _idempotency_claim: tuple[str, _IdempotencyEntry] | None = None

    @override
    def handle_one_request(self) -> None:  # (http.server API)
        """Stamp a fresh request id and start timing before dispatch."""
        self._request_started = time.perf_counter()
        self._answer_elapsed_ms = None
        self._answer_unmeasured = False
        self.request_id = next_request_id()
        self._idempotency_claim = None
        self._holds_slot = False
        self.path = ""
        stamp_request(self.request_id)
        super().handle_one_request()

    @override
    def log_request(
        self, code: int | str = "-", size: int | str = "-"
    ) -> None:  # (http.server API)
        """One INFO access line per answered request: id, op, status, and time.

        ``send_response`` calls this, so every refusal and reply logs exactly
        once.  The op is the bounded :meth:`_route` label (known op,
        health/metrics, else ``/unknown``): retaining the raw request path
        would keep whatever a caller put in an unknown path in the log.
        The elapsed time is the one number that says the engine, not the
        network, is what a slow call spent its time on.
        """
        elapsed_ms = self._answer_elapsed_ms
        unmeasured = getattr(self, "_answer_unmeasured", False)
        if elapsed_ms is None:
            elapsed_ms = (time.perf_counter() - self._request_started) * 1000.0
            if not math.isfinite(elapsed_ms) or elapsed_ms < 0:
                elapsed_ms = 0.0
                unmeasured = True
        route = self._route() if getattr(self, "server", None) is not None else "/unknown"
        op = escape_log_text(route.removeprefix("/")) or "-"
        logger.info(
            "%s %s %s %s %.1fms trace_id=%s%s",
            self.request_id,
            op,
            code,
            size,
            elapsed_ms,
            trace_id(),
            " [latency unmeasured; figure decides nothing]" if unmeasured else "",
        )
        if elapsed_ms >= SLOW_REQUEST_MS:
            # An outlier or a degraded op, not a fault: the access line
            # already reports status and time, and this WARNING is the one
            # line a grep for WARNING surfaces without reading every INFO
            # access line.  ``record_request`` has already counted it.
            logger.warning(
                "%s slow request %.1fms trace_id=%s: %s %s",
                self.request_id,
                elapsed_ms,
                trace_id(),
                op,
                code,
            )

    @override
    def log_error(self, format: str, *args: Any) -> None:  # (http.server API)
        """One WARNING carrying the request id for a timeout http.server reports.

        ``handle_one_request`` catches a read or write that ran past
        ``timeout`` and calls ``log_error`` before closing the connection.
        The stdlib default routes it through ``log_message`` as an INFO
        access line with no id and no counter, indistinguishable from a
        served request.  Counts toward ``timeouts`` (the request never got
        a response, so it has no status), mirroring the dashboard.
        """
        with contextlib.suppress(AttributeError):
            typing.cast("OpsServer", self.server).record_timeout()
        logger.warning(
            "%s %s trace_id=%s: %s",
            self.request_id,
            escape_log_text(format),
            trace_id(),
            escape_log_text(" ".join(str(arg) for arg in args)),
        )

    @override
    def log_message(self, fmt: str, *args: Any) -> None:  # ty: ignore[lost-keyword-for-regular-parameter] -- stdlib override; positional fmt matches BaseHTTPRequestHandler
        """Drop the stdlib's default access line: ``log_request`` already logs it.

        ``BaseHTTPRequestHandler.log_request`` delegates here, so without
        this the request would appear twice — once on the console in the
        stdlib format, once as the correlated ``logger`` record above.
        """

    @override
    def send_response(self, code: int, message: str | None = None) -> None:
        """Record the answer, then send the status line (no Server banner)."""
        self._record_answer(code)
        self._send_status_line(code, message)

    def _record_answer(self, code: int) -> None:
        """Count, log and trace the answer's status; a progress stream does it when it ends."""
        # One clock read for the metrics counter and the access line:
        # a second read in ``log_request`` could straddle the slow
        # threshold, warning about (or missing) a slow request the
        # counter recorded the other way.
        elapsed_ms = (time.perf_counter() - self._request_started) * 1000.0
        unmeasured = not math.isfinite(elapsed_ms) or elapsed_ms < 0
        if unmeasured:
            # Keep 0.0 for the access line, but record unmeasured: passing
            # the 0.0 stand-in as measured would land an instant sample in
            # the first bucket and dilute every average.
            elapsed_ms = 0.0
        self._answer_elapsed_ms = elapsed_ms
        self._answer_unmeasured = unmeasured
        with contextlib.suppress(AttributeError):
            server = typing.cast("OpsServer", self.server)
            # The span route (_route) names /health and /metrics apart;
            # folding them into /unknown here would lump the probes into the
            # unknown-op bucket and hide a slow or failing probe in it.
            _ctx = telemetry.current_span_context()
            server.record_request(
                code,
                float("nan") if unmeasured else elapsed_ms,
                self._route(),
                exemplar=(
                    (_ctx.get("trace_id", ""), _ctx.get("span_id", "")) if _ctx else ("", "")
                ),
            )
        self.log_request(code, getattr(self, "_response_size", "-"))
        opened = telemetry.current()
        if opened is not None and opened.kind == telemetry.KIND_SERVER:
            opened.set("http.response.status_code", int(code))
            if code >= 500:
                opened.fail(f"status {code}")

    def _send_status_line(self, code: int, message: str | None = None) -> None:
        # No Server banner: BaseHTTPRequestHandler would emit the Python
        # patch level to any caller that can reach the worker.
        self.send_response_only(code, message)
        self.send_header("Date", self.date_time_string())
        self.send_header("X-Request-Id", self.request_id)

    def _start_stream(self) -> None:
        """Send the head of a 200 :data:`PROGRESS_MEDIA_TYPE` answer, which ends when the connection closes."""
        self._send_status_line(200)
        self.send_header("Content-Type", PROGRESS_MEDIA_TYPE)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        for name, value in _SECURITY_HEADERS:
            self.send_header(name, value)
        self.send_header("Content-Security-Policy", _CSP)
        self.end_headers()
        self.close_connection = True

    @override
    def send_error(  # (http.server API)
        self, code: int, message: str | None = None, explain: str | None = None
    ) -> None:
        """Answer stdlib errors with the JSON envelope, never an HTML page."""
        # http.server's own errors (400/414/431/505) must not leak the
        # stdlib HTML page or the request line; answer with the JSON envelope.
        # 501 means a method with no do_* handler (e.g. TRACE): route it
        # through _not_post so a known op answers 405 with Allow and an
        # unknown path 404, matching the GET/HEAD path instead of a 501
        # that no client of an ops endpoint can act on.
        if code == 501 and self.command:  # NOT_IMPLEMENTED
            self._not_post_traced()
            return
        # Parse errors (400/414/431/505) arrive before routing, outside any
        # span: their access/error lines carried trace_id=- and no span
        # existed to pivot to, unlike every routed twin.  Run the refusal
        # under one KIND_SERVER span (/unknown: path untrusted/unparsed) so
        # send_response's status fails it on a 5xx.  Mirrors the dashboard.
        if telemetry.current() is None:
            method = self.command or ((getattr(self, "requestline", "").split() or ["-"])[0])
            with telemetry.span(
                f"{method} /unknown",
                kind=telemetry.KIND_SERVER,
                traceparent=getattr(self, "headers", {}).get("traceparent"),
            ) as opened:
                opened.set("http.request.method", method)
                opened.set("http.route", "/unknown")
                opened.set("rebrew.request_id", self.request_id)
                self._send_error_parsed(code)
            return
        self._send_error_parsed(code)

    def _send_error_parsed(self, code: int) -> None:
        # Bounded like the access line: the raw request line carries the
        # caller's path and query, which a retained log must not keep.
        logger.log(
            logging.ERROR if code >= 500 else logging.WARNING,
            "%s rejected %s %s: code %d trace_id=%s",
            self.request_id,
            escape_log_text(getattr(self, "command", "") or "-"),
            escape_log_text(self._route()) if self.server is not None else "/unknown",
            code,
            trace_id(),
        )
        status = int(code)
        body = self._request_error_body(INVALID_REQUEST, "invalid request", status)
        self._response_size = len(body)
        self.send_response(status)
        self.send_header("Connection", "close")
        self.send_header("Content-Type", _JSON_CONTENT_TYPE)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for _name, _value in _SECURITY_HEADERS:
            self.send_header(_name, _value)
        self.send_header("Content-Security-Policy", _CSP)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send(
        self,
        status: int,
        body: bytes,
        headers: Mapping[str, str] | None = None,
        *,
        content_type: str = _JSON_CONTENT_TYPE,
    ) -> None:
        self._complete_idempotency(status, body, headers)
        self._free_slot()
        self._response_size = len(body)
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for name, value in _SECURITY_HEADERS:
            self.send_header(name, value)
        self.send_header("Content-Security-Policy", _CSP)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _complete_idempotency(
        self, status: int, body: bytes, headers: Mapping[str, str] | None
    ) -> None:
        """Publish this call's reply to its idempotency entry, once.

        A status in :data:`_NOT_REPLAYED` is abandoned, not published, so the
        retry runs the op. The entry stays in flight until the call has
        answered, which is after the op stopped (a supervised child killed
        and its processes swept), so a retry never runs beside it.
        """
        claim = getattr(self, "_idempotency_claim", None)
        if claim is None:
            return
        if status in _NOT_REPLAYED:
            self._abandon_idempotency()
            return
        _key, entry = claim
        server = typing.cast("OpsServer", self.server)
        server._idempotency_complete(entry, status, body, dict(headers or {}))
        self._idempotency_claim = None

    def _abandon_idempotency(self) -> None:
        """Drop this call's idempotency entry when no reply was produced."""
        claim = getattr(self, "_idempotency_claim", None)
        if claim is None:
            return
        key, entry = claim
        typing.cast("OpsServer", self.server)._idempotency_abandon(key, entry)
        self._idempotency_claim = None

    def _url_path(self) -> str:
        """Parsed URL path for ``self.path``, cached for the lifetime of this request."""
        raw = self.path
        if getattr(self, "_cached_path_raw", None) == raw:
            return self._cached_url_path
        parsed = urlsplit(raw).path if ("?" in raw or "#" in raw or ":" in raw) else raw
        self._cached_path_raw = raw
        self._cached_url_path = parsed
        return parsed

    def _request_error_body(self, code: str, detail: str, status: int) -> bytes:
        served = typing.cast("OpsServer", self.server).ops
        name = self._url_path().removeprefix("/")
        if name not in served:
            # A parse refusal (505/400) can arrive before ``http.server``
            # stores the path, leaving it empty: the request line still
            # names the op, so recover the name from there or a compiling
            # op's refusal loses the ``remote_compile`` totals the schema
            # promises on every refusal.  Only an exact served-op match is
            # honoured, so a crafted line cannot mint the member.
            words = getattr(self, "requestline", "").split()
            candidate = urlsplit(words[1]).path.removeprefix("/") if len(words) > 1 else ""
            name = candidate if candidate in served else ""
        return error_body(code, detail, status, op=name if name in served else None)

    def _refuse(
        self, code: str, detail: str, status: int, headers: Mapping[str, str] | None = None
    ) -> None:
        if status == 401:
            headers = {**(headers or {}), "WWW-Authenticate": 'Bearer realm="rebrew-ops"'}
        self._send(status, self._request_error_body(code, detail, status), headers)

    def _check_host(self, server: OpsServer) -> bool:
        if fold_host(self.headers.get("Host", "").strip()) in server.allowed_hosts:
            return True
        logger.warning(
            "%s rejected request with Host %r trace_id=%s",
            self.request_id,
            escape_log_text(self.headers.get("Host", "")) or "-",
            trace_id(),
        )
        self._refuse(
            HOST_NOT_ALLOWED, "request Host not allowed (wrong or missing Host header)", 403
        )
        return False

    def _route(self) -> str:
        """The bounded route label for this request's path (op, health/metrics, /unknown)."""
        name = self._url_path().removeprefix("/")
        if name in typing.cast("OpsServer", self.server).ops:
            return f"/{name}"
        return f"/{name}" if name in ("health", "metrics") else "/unknown"

    def _traced(self, method: str, work: Callable[[], None], *, route: str | None = None) -> None:
        """Run *work* under one KIND_SERVER span, so its access/error lines carry trace_id.

        Without it a non-POST request (health/metrics probes, 404/405/403
        refusals) logs ``trace_id=-`` and exports no span: the probe that
        pages an operator is the one request with no trace to pivot to.
        The span closes only after the response is written, so the access
        line it describes is inside it.
        """
        opened_now = telemetry.current()
        if opened_now is not None and opened_now.kind == telemetry.KIND_SERVER:
            work()
            return
        span_route = self._route() if route is None else route
        with telemetry.span(
            f"{method} {span_route}",
            kind=telemetry.KIND_SERVER,
            traceparent=self.headers.get("traceparent"),
        ) as opened:
            opened.set("http.request.method", method)
            opened.set("http.route", span_route)
            opened.set("rebrew.request_id", self.request_id)
            work()

    def _require_bearer(self, server: OpsServer) -> bool:
        """Answer 429/401 unless the bearer matches; True only when admitted by auth.

        The one gate every routed outcome sits behind (Host 403 aside):
        a POST op, a GET/HEAD probe and a 404/405 refusal answer alike,
        so an anonymous caller learns neither method nor op existence
        from the status.  Authenticated answers keep the statuses and
        envelopes they already carried.
        """

        def _reject_unauth(
            code: str, detail: str, status: int, headers: dict[str, str] | None = None
        ) -> bool:
            logger.warning(
                "%s rejected unauthenticated request trace_id=%s",
                self.request_id,
                trace_id(),
            )
            self._refuse(code, detail, status, headers)
            return False

        peer = str(self.client_address[0])
        if server._auth_throttled(peer):
            with server._metrics_lock:
                server._auth_throttled_total = getattr(server, "_auth_throttled_total", 0) + 1
            ops_binding("time", time).sleep(_AUTH_FAIL_DELAY_S)
            return _reject_unauth(
                AUTH_THROTTLED,
                "too many authentication failures; retry later",
                429,
                {"Retry-After": str(int(_AUTH_FAIL_WINDOW_S))},
            )
        given = self.headers.get("Authorization", "").encode("utf-8", errors="surrogateescape")
        expected = (
            server._bearer_expected
            if getattr(server, "_bearer_token", None) == server.token
            else f"Bearer {server.token}".encode("utf-8", errors="surrogateescape")
        )
        if not hmac.compare_digest(given, expected):
            server._record_auth_failure(peer)
            return _reject_unauth(UNAUTHORIZED, "a valid bearer token is required", 401)
        # A success must not erase the peer's failure count: peer is the
        # source IP, shared by every client behind loopback/a proxy, so
        # clearing would let an unauthenticated guest reset its own
        # guessing budget whenever the legitimate client succeeded.
        # Failures expire by window alone.
        return True

    def do_POST(self) -> None:  # (http.server API)
        """Traced POST dispatch."""
        self._traced("POST", self._post)

    def _post(self) -> None:
        server = typing.cast("OpsServer", self.server)
        if not self._check_host(server):
            return
        # CSRF defense-in-depth: a browser sending a POST carries
        # Origin/Referer; a non-browser client (httpx, curl) does not. The
        # bearer check below is the real auth, but refusing a browser-origin
        # POST outright means a malicious page cannot probe the token with a
        # cross-origin form even if the token were somehow ambient.
        if self._cross_origin_browser_post():
            logger.warning(
                "%s rejected cross-origin browser POST trace_id=%s", self.request_id, trace_id()
            )
            self._refuse(CROSS_ORIGIN, "cross-origin browser POST is not allowed", 403)
            return
        # One bearer gate for every routed outcome (Host 403 aside): a
        # POST to a probe, an op, or an unknown name answers 401 alike
        # until authenticated, matching ``docs/CLI.md`` ("every request
        # needs bearer") and the GET probe below.  Cross-origin refusal
        # stays first, as it was for POST ops.
        if not self._require_bearer(server):
            return
        # Routing before encoding, like the dashboard and this server's own
        # non-POST lane: /health and /metrics are GET/HEAD resources (405 on
        # POST), and a name outside the ops has no resource at all (404).
        # An encoding refusal must not mask either outcome.
        _path = self._url_path()
        if _path in ("/health", "/metrics"):
            self._send(
                405,
                error_body(METHOD_NOT_ALLOWED, "health and metrics are served with GET, HEAD", 405),
                {"Allow": "GET, HEAD"},
            )
            return
        _name = _path.removeprefix("/")
        if _name not in server.ops:
            self._refuse(UNKNOWN_OP, f"unknown op: {bounded(_name)}", 404)
            return
        # Identity refused: this server sends identity only, so a caller
        # that refused it has no representation here (406, like the
        # dashboard).  Checked before admission/dispatch: no slot taken,
        # no op run, no body read.
        if identity_refused(self.headers.get("Accept-Encoding", "")):
            self._refuse(
                NOT_ACCEPTABLE,
                "no acceptable encoding (identity refused)",
                406,
                {"Vary": "Accept-Encoding"},
            )
            return
        with server._idle:
            admitted = not server._draining and server.slots.acquire(blocking=False)
            if admitted:
                server._active += 1
                self._holds_slot = True
        if not admitted:
            with server._metrics_lock:
                server._busy_refusals += 1
            logger.warning("%s worker busy; returning 503 trace_id=%s", self.request_id, trace_id())
            self._refuse(
                WORKER_BUSY,
                "every worker slot is busy; retry later",
                503,
                {"Retry-After": str(BUSY_RETRY_AFTER_SECONDS)},
            )
            return
        try:
            self._answer(server)
        finally:
            # A claim still held here produced no reply (every answered
            # path completes or abandons it): an escape between the claim
            # and the reply (starting or joining the caller watcher)
            # must free the key, or a retry draws in-progress forever.
            self._abandon_idempotency()
            self._free_slot()
            # In flight until the answer is written: drain waits for this, not for the slot.
            with server._idle:
                server._active -= 1
                server._idle.notify_all()

    def _free_slot(self) -> None:
        """Give the worker slot back before the final answer is written, once.

        A caller that has read its answer and calls again at once must find the
        slot free; freed after the write, the next call raced this thread to it.
        """
        server = typing.cast("OpsServer", self.server)
        # Claim/clear under ``_idle`` (same lock as admit): ProgressStream.finish
        # and ``_post``'s finally both free, and an unlocked check-then-clear
        # double-releases the BoundedSemaphore under free-threaded builds.
        with server._idle:
            if not self._holds_slot:
                return
            self._holds_slot = False
        server.slots.release()

    def _cross_origin_browser_post(self) -> bool:
        """Check for nonblank Origin, or nonblank Referer when Origin is absent.

        The guard also covers same-origin requests that carry these headers.
        """
        origin = self.headers.get("Origin")
        if origin is not None:
            return bool(origin.strip())
        referer = self.headers.get("Referer")
        return referer is not None and bool(referer.strip())

    def _idempotency_gate(self, server: OpsServer, name: str, body: bytes) -> bool:
        """Claim the call's ``Idempotency-Key``; replay or refuse a duplicate.

        Returns False when this request is answered here and must not run:
        a completed same-request entry replays its stored reply, a key reused
        with another request is refused, and an in-flight same-request
        duplicate waits for the first call to publish its reply (bounded by
        its timeout budget) and then replays it, so a retry that races the
        original — the lost-response case the key exists for — neither runs
        the op twice nor needs a second attempt that could draw a fresh key.
        Calls without a key run unchanged.
        """
        key = self.headers.get(IDEMPOTENCY_HEADER)
        if not key:
            return True
        fingerprint = hashlib.sha256(
            name.encode("utf-8", errors="surrogateescape") + b"\0" + body
        ).digest()
        deadline: float | None = None
        raw_timeout = self.headers.get(TIMEOUT_HEADER)
        if raw_timeout is not None:
            from rebrew.utils import parse_finite_float

            try:
                budget = parse_finite_float(raw_timeout)
            except ValueError:
                budget = 0.0
            if budget > 0:
                deadline = ops_binding("time", time).monotonic() + budget
        if deadline is None:
            # No caller budget: bound the wait by the handler socket timeout
            # instead of waiting forever on a leader that never publishes.
            deadline = ops_binding("time", time).monotonic() + SOCKET_TIMEOUT_SECONDS
        while True:
            # The claim/abandon churn paths below `continue` without ever
            # waiting on `done`, so the deadline is the only bound on them:
            # a key abandoned and reclaimed under a different fingerprint
            # on every pass would otherwise spin here past the budget (and
            # past the socket timeout) holding a concurrency slot.
            if ops_binding("time", time).monotonic() >= deadline:
                self._refuse(
                    IDEMPOTENCY_KEY_IN_PROGRESS,
                    "the call with this Idempotency-Key is still running",
                    409,
                )
                return False
            existing = server._idempotency_claim(key, fingerprint)
            if existing is None:
                # Re-read under the ledger lock: the claim just inserted
                # this entry, but a racing abandon (the leader's escape
                # path) plus a fresh claim can have replaced it between
                # ``_idempotency_claim`` returning and this store, which
                # would bind this request to the predecessor's dead entry
                # (its reply never publishes here, and its completion
                # never reaches the live entry's waiters).  Loop until the
                # stored entry is the one still in the ledger.
                with server._idempotency_lock:
                    current = server._idempotency.get(key)
                    if current is not None and current.fingerprint == fingerprint:
                        self._idempotency_claim = (key, current)
                        return True
                continue
            if not existing.key:
                # In-flight cap refusal (see ``_idempotency_claim``): the
                # ledger holds no slot for this new key, so nothing runs
                # and no entry is left behind to replay later.
                self._refuse(
                    IDEMPOTENCY_KEY_IN_PROGRESS,
                    "too many idempotent calls are already running",
                    409,
                )
                return False
            if existing.fingerprint != fingerprint:
                self._refuse(
                    IDEMPOTENCY_KEY_REUSED,
                    "the Idempotency-Key was already used for a different request",
                    409,
                )
                return False
            if not existing.done.is_set():
                remaining = max(0.0, deadline - ops_binding("time", time).monotonic())
                if not existing.done.wait(remaining):
                    self._refuse(
                        IDEMPOTENCY_KEY_IN_PROGRESS,
                        "the call with this Idempotency-Key is still running",
                        409,
                    )
                    return False
            if existing.reply is None:
                # The first call was abandoned before a reply existed; loop
                # to claim the key and run the op here instead of replaying
                # nothing.
                continue
            self._send(
                typing.cast("int", existing.status),
                existing.reply,
                existing.headers,
                content_type=_JSON_CONTENT_TYPE,
            )
            return False

    def _answer(self, server: OpsServer) -> None:
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        # CSRF defense-in-depth happens in _post before auth; this guard keeps
        # _answer safe if a future caller reaches it without _post's check.
        # Same nonblank test as ``_cross_origin_browser_post``: a present but
        # blank Origin/Referer is not a browser-shaped POST, so the two gates
        # must not disagree on the same request (one answered 403, the other
        # let it through to dispatch).
        if self._cross_origin_browser_post():
            self._refuse(CROSS_ORIGIN, "cross-origin browser POST is not allowed", 403)
            return
        if content_type != "application/json":
            self._refuse(INVALID_REQUEST, "Content-Type must be application/json", 415)
            return
        # ``get_all`` so a duplicated Content-Length is read as sent: the
        # stdlib's ``get`` joins duplicates, and ``int`` on the join (or a
        # negative) used to fall through to the oversized refusal, telling
        # the caller its well-formed length was too large.  Identical
        # duplicates of one value name the same body, so they stand; any
        # other malformed or disagreeing set is the missing-length refusal.
        lengths = self.headers.get_all("Content-Length", [])
        try:
            if not lengths:
                raise ValueError
            # Strict decimal digits only: bare int() reads "1_0", "+10",
            # or non-ASCII digits as the same length, so a smuggled
            # duplicate spelling varied the body bound while comparing
            # equal. HTTP field values arrive stripped of OWS already.
            parsed_lengths: list[int] = []
            for raw_length in lengths:
                text = raw_length.strip()
                if not text or not text.isascii() or not text.isdigit():
                    raise ValueError
                parsed_lengths.append(int(text))
            length = parsed_lengths[0]
            if any(value != length for value in parsed_lengths[1:]) or length < 0:
                raise ValueError
        except ValueError, IndexError:
            self._refuse(INVALID_REQUEST, "Content-Length is required", 411)
            return
        if length > MAX_REQUEST_BYTES:
            self._refuse(INVALID_REQUEST, f"request exceeds {MAX_REQUEST_BYTES:,} bytes", 413)
            return
        cancellation = Cancellation()
        if (seconds := self.headers.get(TIMEOUT_HEADER)) is not None:
            try:
                # Shared strict lane: bare ``float()`` also accepts
                # underscores ("5_0"), non-ASCII digits ("٥"), and
                # "nan"/"inf" spellings a header timeout never means.
                budget = parse_finite_float(seconds)
            except ValueError:
                budget = 0.0
            if not math.isfinite(budget) or not budget > 0:
                self._refuse(INVALID_REQUEST, f"{TIMEOUT_HEADER} must be positive seconds", 400)
                return
            cancellation.limit(
                ops_binding("time", time).monotonic() + budget,
                f"the call outlived its {TIMEOUT_HEADER}",
            )
        # Read in chunks under the same bound so a stalled or truncated
        # stream cannot leave a half-read buffer queued behind the socket
        # timeout: each chunk is a fresh read, and the total never exceeds
        # the declared length that was already validated above.
        chunks: list[bytes] = []
        remaining = length
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 65536))
            if not chunk:
                self._refuse(INVALID_REQUEST, "request body truncated", 400)
                return
            chunks.append(chunk)
            remaining -= len(chunk)
        body = chunks[0] if len(chunks) == 1 else b"".join(chunks)
        op_name = self._url_path().removeprefix("/")
        if not self._idempotency_gate(server, op_name, body):
            return
        answered = threading.Event()
        watcher = threading.Thread(
            target=self._watch_caller, args=(cancellation, answered), daemon=True
        )
        token = CANCELLATION_VAR.set(cancellation)
        stream = (
            ProgressStream(self, cancellation)
            if accepts_progress(self.headers.get("Accept", ""))
            else None
        )
        progress = PROGRESS_VAR.set(None if stream is None else stream.send)
        headers: dict[str, str] = {}
        replied = REPLY_HEADERS_VAR.set(headers)
        watcher.start()
        try:
            status, reply = server.answer(server.config, op_name, body)
        except _EXITS:
            self._abandon_idempotency()
            raise
        except BaseException:  # no call ends without a reply
            self._abandon_idempotency()
            logger.exception("%s answer failed trace_id=%s", self.request_id, trace_id())
            server.record_unhandled()
            status = 500
            # Through ``_request_error_body`` like every other transport
            # refusal, so a compiling op carries its zero ``remote_compile``
            # totals here too: the schema promises them on every refusal.
            reply = self._request_error_body(
                ENGINE_ERROR, "the engine failed while answering this call", 500
            )
        finally:
            answered.set()
            REPLY_HEADERS_VAR.reset(replied)
            PROGRESS_VAR.reset(progress)
            CANCELLATION_VAR.reset(token)
            # Bounded: the watcher polls ``answered`` every
            # CANCEL_POLL_SECONDS, so it exits promptly once set; an unbounded
            # join here would park the reply (and the handler thread) forever
            # if the watcher ever wedged in ``_caller_gone``.
            watcher.join(timeout=2 * CANCEL_POLL_SECONDS + 1)
        if stream is not None and stream.started:
            stream.finish(status, reply, headers)
        else:
            self._send(status, reply, headers or None)

    def _watch_caller(self, cancellation: Cancellation, answered: threading.Event) -> None:
        """Cancel the call once its caller closes the connection."""
        while not answered.wait(CANCEL_POLL_SECONDS):
            if self._caller_gone():
                cancellation.cancel("the caller closed the connection", CALLER_GONE, 499)
                return

    def _caller_gone(self) -> bool:
        """True when the caller closed (or reset) the connection, read without consuming.

        A caller only waits for the reply, so a readable socket at end of stream
        is a close; pipelined bytes are left for the next request.
        """
        try:
            readable, _, _ = select.select([self.connection], [], [], 0)
            return bool(readable) and self.connection.recv(1, socket.MSG_PEEK) == b""
        except OSError:
            return True

    def _not_post(self) -> None:
        # One span per non-POST request: an existing KIND_SERVER span (from
        # _traced/_not_post_traced or the 501 path) already named it, so
        # opening a second nested KIND_SERVER span exported two traces per
        # probe and ``_record_answer`` failed only the inner one, leaving
        # the outer 5xx probe green.  Reuse it like _traced does.
        server = typing.cast("OpsServer", self.server)
        url_path = self._url_path()
        name = url_path.removeprefix("/")
        route = (
            f"/{name}" if name in server.ops or url_path in ("/health", "/metrics") else "/unknown"
        )
        method = self.command or "GET"
        self._traced(method, lambda: self._not_post_inner(server), route=route)

    def _not_post_inner(self, server: OpsServer) -> None:
        if not self._check_host(server):
            return
        # Same bearer gate as POST, before any method/path outcome: an
        # anonymous GET answers 401 on a probe, an op and an unknown
        # path alike, exactly as an anonymous POST already did.
        if not self._require_bearer(server):
            return
        # Identity refused (406): only /health and /metrics have a GET/HEAD
        # representation; an unknown path keeps its 404 and a wrong method
        # on a served op keeps its 405, like the dashboard's routing.
        path = self._url_path()
        if (
            self.command in ("GET", "HEAD")
            and path in ("/health", "/metrics")
            and identity_refused(self.headers.get("Accept-Encoding", ""))
        ):
            self._refuse(
                NOT_ACCEPTABLE,
                "no acceptable encoding (identity refused)",
                406,
                {"Vary": "Accept-Encoding"},
            )
            return
        if path in ("/health", "/metrics") and self.command in ("GET", "HEAD"):
            snapshot, latency_buckets, per_op = server.metrics_snapshot()
            _export_stats = telemetry.export_stats()
            if path == "/health":
                # Readiness distinct from liveness: a draining server refuses
                # new ops calls 503, so a probe must not keep routing to it
                # on a hardcoded "up" (its in-flight calls still drain).
                payload: dict[str, object] = {
                    "status": "draining" if snapshot.get("draining") else "up",
                    "requests": snapshot["request_count"],
                    "errors": snapshot["error_count"],
                    "server_errors": snapshot["server_error_count"],
                    "client_errors": snapshot["client_error_count"],
                    "latency_ms_total": round(_finite_latency_ms(snapshot["latency_ms_total"]), 3),
                    "latency_ms_avg": round(_finite_latency_ms(snapshot["latency_ms_avg"]), 3),
                    "latency_ms_max": round(_finite_latency_ms(snapshot["latency_ms_max"]), 3),
                    "uptime_seconds": round(_finite_latency_ms(snapshot["uptime_seconds"]), 3),
                    "concurrency": server.concurrency,
                    "connections": snapshot.get("connections", 0),
                    "busy_refusals": snapshot.get("busy_refusals", 0),
                    "slow_requests": snapshot.get("slow_requests", 0),
                    "unhandled_errors": snapshot.get("unhandled_errors", 0),
                    "timeouts": snapshot.get("timeouts", 0),
                    "auth_failures": snapshot.get("auth_failures", 0),
                    "auth_throttled": snapshot.get("auth_throttled", 0),
                    "trace_spans_queued": _export_stats["queued"],
                    "trace_spans_dropped": _export_stats["dropped"],
                    "trace_spans_failed": _export_stats["failed"],
                }
                # Unmeasured stand-ins (bad clock / bad elapsed) keep their
                # numeric zeros for compatibility; these flags say the zeros
                # decide nothing about age or latency.
                if snapshot.get("uptime_decides_nothing"):
                    payload["uptime_decides_nothing"] = True
                if snapshot.get("latency_figures_decide_nothing"):
                    payload["latency_figures_decide_nothing"] = True
                    # Count of units whose latency figures decide nothing:
                    # unmeasured stand-ins plus timed-out/unhandled units
                    # excluded from latency aggregates entirely.
                    payload["unmeasured_latency_count"] = int(
                        snapshot.get("unmeasured_latency_count", 0)
                    )
                # Trace export health, like the dashboard: spans lost since
                # the collector last accepted a batch degrade the probe so
                # an operator does not read "up" while the traces that
                # explain failures never leave the process. Draining wins
                # (readiness already refuses new calls).
                _losing = telemetry.export_losing()
                if _losing and not snapshot.get("draining"):
                    payload["status"] = "degraded"
                body = msgspec.json.encode(payload)
                # Draining answers 503, not 200: probes read the status
                # code, so a 200 would keep routing new calls to a server
                # already refusing them. Degraded (trace loss) likewise
                # answers 503. Body unchanged for debuggers.
                self._send(
                    503 if snapshot.get("draining") or payload["status"] == "degraded" else 200,
                    body,
                )
                return
            _sorted_per_op = sorted(per_op.items())
            _cumulative: list[int] = []
            _running = 0
            for _bucket in latency_buckets:
                _running += _bucket
                _cumulative.append(_running)
            lines = [
                "# HELP rebrew_ops_requests_total Total ops requests answered.",
                "# TYPE rebrew_ops_requests_total counter",
                f"rebrew_ops_requests_total {snapshot['request_count']}",
                "# HELP rebrew_ops_errors_total Total ops requests answered with an error status.",
                "# TYPE rebrew_ops_errors_total counter",
                f"rebrew_ops_errors_total {snapshot['error_count']}",
                "# HELP rebrew_ops_server_errors_total Total ops requests answered with a 5xx status.",
                "# TYPE rebrew_ops_server_errors_total counter",
                f"rebrew_ops_server_errors_total {snapshot['server_error_count']}",
                "# HELP rebrew_ops_client_errors_total Total ops requests answered with a 4xx status.",
                "# TYPE rebrew_ops_client_errors_total counter",
                f"rebrew_ops_client_errors_total {snapshot['client_error_count']}",
                "# HELP rebrew_ops_latency_ms_total Total latency of answered ops requests, in milliseconds.",
                "# TYPE rebrew_ops_latency_ms_total counter",
                f"rebrew_ops_latency_ms_total {_finite_latency_ms(snapshot['latency_ms_total']):.3f}",
                "# HELP rebrew_ops_latency_ms_max Maximum latency of an answered ops request, in milliseconds.",
                "# TYPE rebrew_ops_latency_ms_max gauge",
                f"rebrew_ops_latency_ms_max {_finite_latency_ms(snapshot['latency_ms_max']):.3f}",
                "# HELP rebrew_ops_uptime_seconds Seconds since the server started.",
                "# TYPE rebrew_ops_uptime_seconds gauge",
                f"rebrew_ops_uptime_seconds {_finite_latency_ms(snapshot['uptime_seconds']):.3f}",
                "# HELP rebrew_ops_uptime_decides_nothing 1 when uptime_seconds is an unmeasured stand-in (bad clock) and must not decide server age.",
                "# TYPE rebrew_ops_uptime_decides_nothing gauge",
                f"rebrew_ops_uptime_decides_nothing {int(snapshot.get('uptime_decides_nothing', 0))}",
                "# HELP rebrew_ops_latency_figures_decide_nothing 1 when latency avg/max/buckets include unmeasured 0.0 stand-ins and must not decide latency.",
                "# TYPE rebrew_ops_latency_figures_decide_nothing gauge",
                f"rebrew_ops_latency_figures_decide_nothing {int(snapshot.get('latency_figures_decide_nothing', 0))}",
                "# HELP rebrew_ops_unmeasured_latency_count Requests whose latency decides nothing: answered with non-finite/negative elapsed (0.0 stand-ins), plus timed-out/unhandled requests excluded from latency aggregates.",
                "# TYPE rebrew_ops_unmeasured_latency_count counter",
                f"rebrew_ops_unmeasured_latency_count {int(snapshot.get('unmeasured_latency_count', 0))}",
                "# HELP rebrew_ops_concurrency Configured number of calls answered at once.",
                "# TYPE rebrew_ops_concurrency gauge",
                f"rebrew_ops_concurrency {server.concurrency}",
                "# HELP rebrew_ops_in_flight Calls currently holding a worker slot.",
                "# TYPE rebrew_ops_in_flight gauge",
                f"rebrew_ops_in_flight {snapshot['in_flight']}",
                "# HELP rebrew_ops_connections Connections currently holding a handler thread (saturation toward the connection cap).",
                "# TYPE rebrew_ops_connections gauge",
                f"rebrew_ops_connections {snapshot.get('connections', 0)}",
                "# HELP rebrew_ops_draining 1 while the server refuses new calls during shutdown.",
                "# TYPE rebrew_ops_draining gauge",
                f"rebrew_ops_draining {snapshot.get('draining', 0)}",
                "# HELP rebrew_ops_busy_refusals_total Calls refused with 503 because no worker slot was free.",
                "# TYPE rebrew_ops_busy_refusals_total counter",
                f"rebrew_ops_busy_refusals_total {snapshot.get('busy_refusals', 0)}",
                "# HELP rebrew_ops_slow_requests_total Answered requests at or over the slow threshold.",
                "# TYPE rebrew_ops_slow_requests_total counter",
                f"rebrew_ops_slow_requests_total {snapshot.get('slow_requests', 0)}",
                "# HELP rebrew_ops_unhandled_errors_total Handler faults that escaped before a response was written.",
                "# TYPE rebrew_ops_unhandled_errors_total counter",
                f"rebrew_ops_unhandled_errors_total {snapshot.get('unhandled_errors', 0)}",
                "# HELP rebrew_ops_timeouts_total Handler faults that timed out before a response was written.",
                "# TYPE rebrew_ops_timeouts_total counter",
                f"rebrew_ops_timeouts_total {snapshot.get('timeouts', 0)}",
                "# HELP rebrew_ops_auth_failures_total Requests refused 401 for a missing/wrong bearer token.",
                "# TYPE rebrew_ops_auth_failures_total counter",
                f"rebrew_ops_auth_failures_total {snapshot.get('auth_failures', 0)}",
                "# HELP rebrew_ops_auth_throttled_total Requests refused 429 after the peer exhausted its auth-failure burst.",
                "# TYPE rebrew_ops_auth_throttled_total counter",
                f"rebrew_ops_auth_throttled_total {snapshot.get('auth_throttled', 0)}",
                "# HELP rebrew_ops_trace_spans_dropped_total Finished spans dropped because the export queue was full.",
                "# TYPE rebrew_ops_trace_spans_dropped_total counter",
                f"rebrew_ops_trace_spans_dropped_total {_export_stats['dropped']}",
                "# HELP rebrew_ops_trace_spans_failed_total Finished spans lost to a failed export POST.",
                "# TYPE rebrew_ops_trace_spans_failed_total counter",
                f"rebrew_ops_trace_spans_failed_total {_export_stats['failed']}",
                "# HELP rebrew_ops_trace_spans_queued Finished spans waiting for export.",
                "# TYPE rebrew_ops_trace_spans_queued gauge",
                f"rebrew_ops_trace_spans_queued {_export_stats['queued']}",
                "# HELP rebrew_ops_latency Latency of answered ops requests, in milliseconds.",
                "# TYPE rebrew_ops_latency histogram",
                # Exemplar: the slowest measured request's trace/span ids
                # on the +Inf bucket, so a latency alert pivots to one
                # trace.  Omitted when no spanned request was measured.
                *(
                    f'rebrew_ops_latency_bucket{{le="{"+Inf" if bound == float("inf") else int(bound)}"}} '
                    f"{_cumulative[i] if i < len(_cumulative) else _running}"
                    + (
                        f' # {{trace_id="{snapshot.get("latency_exemplar", ("", ""))[0]}",'
                        f'span_id="{snapshot.get("latency_exemplar", ("", ""))[1]}"}} {snapshot["latency_ms_max"]:.3f}'
                        if bound == float("inf") and snapshot.get("latency_exemplar", ("", ""))[0]
                        else ""
                    )
                    for i, bound in enumerate(LATENCY_BUCKETS_MS)
                ),
                # Histogram _count must equal the +Inf bucket (measured
                # samples only), like the dashboard: an unmeasured stand-in
                # bumps request_count without a bucket, so using it here
                # makes histogram_quantile read a count above every bucket.
                f"rebrew_ops_latency_count {_cumulative[-1] if _cumulative else 0}",
                f"rebrew_ops_latency_sum {_finite_latency_ms(snapshot['latency_ms_total']):.3f}",
                "# HELP rebrew_ops_per_op_requests_total Requests per op (bounded by the op set).",
                "# TYPE rebrew_ops_per_op_requests_total counter",
                *(
                    f'rebrew_ops_per_op_requests_total{{op="{op}"}} {_finite_count(entry["count"])}'
                    for op, entry in _sorted_per_op
                ),
                "# HELP rebrew_ops_per_op_server_errors_total 5xx responses per op.",
                "# TYPE rebrew_ops_per_op_server_errors_total counter",
                *(
                    f'rebrew_ops_per_op_server_errors_total{{op="{op}"}} {_finite_count(entry["server_errors"])}'
                    for op, entry in _sorted_per_op
                ),
                "# HELP rebrew_ops_per_op_client_errors_total 4xx responses per op.",
                "# TYPE rebrew_ops_per_op_client_errors_total counter",
                *(
                    f'rebrew_ops_per_op_client_errors_total{{op="{op}"}} {_finite_count(entry["client_errors"])}'
                    for op, entry in _sorted_per_op
                ),
                "# HELP rebrew_ops_per_op_latency_ms_total Total latency per op, in milliseconds.",
                "# TYPE rebrew_ops_per_op_latency_ms_total counter",
                *(
                    f'rebrew_ops_per_op_latency_ms_total{{op="{op}"}} {_finite_latency_ms(entry["latency_ms"]):.3f}'
                    for op, entry in _sorted_per_op
                ),
                "# HELP rebrew_ops_per_op_latency_ms_max Maximum latency per op, in milliseconds.",
                "# TYPE rebrew_ops_per_op_latency_ms_max gauge",
                *(
                    f'rebrew_ops_per_op_latency_ms_max{{op="{op}"}} {_finite_latency_ms(entry.get("latency_ms_max", 0.0)):.3f}'
                    for op, entry in _sorted_per_op
                ),
                "# HELP rebrew_ops_per_op_slow_requests_total Slow requests per op.",
                "# TYPE rebrew_ops_per_op_slow_requests_total counter",
                *(
                    f'rebrew_ops_per_op_slow_requests_total{{op="{op}"}} {_finite_count(entry.get("slow_requests", 0))}'
                    for op, entry in _sorted_per_op
                ),
                "# HELP rebrew_ops_per_op_unmeasured_latency_count Requests per op whose latency decides nothing (non-finite/negative elapsed stand-ins).",
                "# TYPE rebrew_ops_per_op_unmeasured_latency_count counter",
                *(
                    f'rebrew_ops_per_op_unmeasured_latency_count{{op="{op}"}} {_finite_count(entry.get("unmeasured_latency", 0))}'
                    for op, entry in _sorted_per_op
                ),
                "# HELP rebrew_ops_per_op_latency_figures_decide_nothing 1 when this op's latency figures include unmeasured 0.0 stand-ins and must not decide latency for this op.",
                "# TYPE rebrew_ops_per_op_latency_figures_decide_nothing gauge",
                *(
                    f'rebrew_ops_per_op_latency_figures_decide_nothing{{op="{op}"}} {_finite_count(entry.get("latency_figures_decide_nothing", 0))}'
                    for op, entry in _sorted_per_op
                ),
            ]
            body = ("\n".join(lines) + "\n").encode("utf-8")
            self._send(
                200,
                body,
                content_type="text/plain; version=0.0.4; charset=utf-8",
            )
            return
        # 404 before 405, like the dashboard: a path that names no op has no
        # resource to list methods for.  POST on the same unknown name
        # already answers 404 unknown-op, so a non-POST must too.  The
        # /health and /metrics branches above already answered a non-GET/HEAD
        # on those served resources, so a POST there never reaches here, and
        # any other non-POST here is 405 only for a known op.
        if path in ("/health", "/metrics"):
            self._send(
                405,
                error_body(METHOD_NOT_ALLOWED, "health and metrics are served with GET, HEAD", 405),
                {"Allow": "GET, HEAD"},
            )
            return
        name = path.removeprefix("/")
        if name not in typing.cast("OpsServer", self.server).ops:
            self._refuse(UNKNOWN_OP, f"unknown op: {bounded(name)}", 404)
            return
        self._refuse(
            METHOD_NOT_ALLOWED,
            "ops are called with POST",
            405,
            {"Allow": "POST"},
        )

    def _not_post_traced(self) -> None:
        self._traced(self.command or "GET", self._not_post)

    do_GET = do_HEAD = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _not_post_traced
