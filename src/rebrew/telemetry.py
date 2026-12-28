"""telemetry.py — W3C trace context and OTLP/JSON span export.

A span continues the caller's ``traceparent`` (the relumea backend sends one on every
dispatch call) and finished spans queue for a background thread that posts them to an
OTLP/HTTP collector (``<endpoint>/v1/traces``).  Without :func:`configure` spans still
carry context, so the outgoing ``traceparent`` of a request stays correct, but nothing is
exported.  A full queue drops spans; a request never waits for the collector.

The exporter is deliberately not the OpenTelemetry SDK: the SDK and its OTLP exporter add
protobuf and several packages to a worker that otherwise needs none.
"""

from __future__ import annotations

import contextvars
import logging
import math
import queue
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import override
lazy import os
lazy import re
lazy import sys
lazy import time
lazy from collections.abc import Callable, Generator
lazy from typing import Any
lazy from urllib.parse import urlsplit

lazy import httpx

from rebrew.config import OTLP_ALLOW_HTTP_ENV as ALLOW_HTTP_ENV
from rebrew.config import OTLP_ENDPOINT_ENV as ENDPOINT_ENV
from rebrew.config import is_loopback_host, parse_env_bool
lazy from rebrew.utils import escape_log_text, redact_log_personal_data

logger = logging.getLogger(__name__)

#: Environment variable holding the collector's OTLP/HTTP base URL; unset leaves export off.
#: Alias of :data:`rebrew.config.OTLP_ENDPOINT_ENV` for short call sites.

#: Environment variable that hands the open span to a child process (the W3C trace context variable).
TRACEPARENT_ENV = "TRACEPARENT"

#: Finished spans waiting for the exporter before new ones are dropped.
QUEUE_SIZE = 4096
#: Most spans one export request carries.
BATCH_SIZE = 256
#: Longest a finished span waits for a fuller batch, in seconds.
FLUSH_INTERVAL_SECONDS = 2.0
#: Seconds one export request may take.
EXPORT_TIMEOUT_SECONDS = 3.0
#: Seconds :func:`configure`'s shutdown waits for the queue to drain.
SHUTDOWN_SECONDS = 5.0

#: OTLP ``SpanKind`` and ``StatusCode`` values.
KIND_INTERNAL = 1
KIND_SERVER = 2
KIND_CLIENT = 3
STATUS_ERROR = 2

_TRACEPARENT = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$")
_ZERO_TRACE = "0" * 32
_ZERO_SPAN = "0" * 16

type Attribute = str | int | float | bool

#: Largest finite latency (ms) that still converts to integer ns: past it
#: ``elapsed_ms * 1_000_000`` overflows to inf and ``round`` raises.
#: (``float_info.max / 1e6 * 1e6`` itself rounds up to inf.)
MAX_LATENCY_MS = 1e302
_MAX_LATENCY_NS = round(MAX_LATENCY_MS * 1_000_000)


def latency_ns_from_ms(elapsed_ms: float) -> int:
    """Integer ns for one finite sample, saturating past float-max ns.

    Round, not truncate: ``int(1.005 * 1e6)`` is 1004999, shaving 1ns.
    Callers keep the finite sample itself for buckets/max; only the
    integer-ns contribution saturates at :data:`MAX_LATENCY_MS`.
    Non-finite or negative input reads as 0: ``round(nan * 1e6)`` raises
    ``ValueError`` and ``round(-inf * 1e6)`` raises ``OverflowError``,
    while a negative finite sample would poison the integer-ns total
    (and every mean derived from it) with a negative contribution.
    ``min(inf, MAX)`` alone would invent a saturating sample from a
    clock fault (callers already drop non-finite before this, but the
    converter must not crash or invent on its own). An int past float
    range saturates the same way: ``min(10**400, MAX)`` is ``MAX`` and
    the product converts it to float, so no huge-int intermediate is
    formed from the corrupt value itself.
    """
    if type(elapsed_ms) is float:
        if 0.0 < elapsed_ms < MAX_LATENCY_MS:
            return round(elapsed_ms * 1_000_000)
        if math.isfinite(elapsed_ms) and elapsed_ms >= MAX_LATENCY_MS:
            return _MAX_LATENCY_NS
        return 0
    if isinstance(elapsed_ms, bool):
        return 0
    if isinstance(elapsed_ms, int):
        if elapsed_ms <= 0:
            return 0
        if elapsed_ms >= MAX_LATENCY_MS:
            return _MAX_LATENCY_NS
        return elapsed_ms * 1_000_000
    if not isinstance(elapsed_ms, float) or not math.isfinite(elapsed_ms) or elapsed_ms <= 0:
        return 0
    try:
        return round(min(elapsed_ms, MAX_LATENCY_MS) * 1_000_000)
    except OverflowError:
        return _MAX_LATENCY_NS


def latency_ms_from_ns(ns: float) -> float:
    """Convert a latency sum to milliseconds, clamping corrupt totals to a finite value."""
    # try_parse-free bare ``ns <= 0`` raised TypeError on str/None totals
    # (corrupt metric input), crashing the metrics render instead of
    # reading as unmeasured. Only int/float totals carry a latency.
    if isinstance(ns, bool):
        return 0.0
    if isinstance(ns, int):
        if ns <= 0:
            return 0.0
        try:
            ms = ns / 1_000_000
        except OverflowError:
            return sys.float_info.max
        return ms if math.isfinite(ms) else sys.float_info.max
    if isinstance(ns, float):
        if not math.isfinite(ns):
            return sys.float_info.max if ns > 0 else 0.0
        if ns <= 0.0:
            return 0.0
        ms = ns / 1_000_000
        return ms if math.isfinite(ms) else sys.float_info.max
    return 0.0


# ---------------------------------------------------------------------------
# Spans
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Span:
    """One timed operation; ``traceparent`` is what a child call sends."""

    name: str
    kind: int
    trace_id: str
    span_id: str
    parent_id: str
    start_ns: int
    attributes: dict[str, Attribute] = field(default_factory=dict)
    error: str | None = None
    end_ns: int = 0
    # Monotonic instant at open, for duration only: wall-clock steps must not
    # shrink or stretch the span, while OTLP wire times stay epoch nanos.
    _start_mono_ns: int = 0
    # Guards attributes/error/end_ns against a caller that keeps the yielded
    # Span and mutates it while the exporter thread wires a queued copy.
    _attr_lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    def set(self, key: str, value: Attribute) -> None:
        """Record one attribute."""
        with self._attr_lock:
            self.attributes[key] = value

    def fail(self, message: str) -> None:
        """Mark the span failed; ``message`` must not carry request data."""
        with self._attr_lock:
            self.error = message

    def export_copy(self) -> Span:
        """Frozen copy for the exporter queue; safe if the live Span is mutated later."""
        with self._attr_lock:
            return Span(
                self.name,
                self.kind,
                self.trace_id,
                self.span_id,
                self.parent_id,
                self.start_ns,
                attributes=self.attributes.copy(),
                error=self.error,
                end_ns=self.end_ns,
                _start_mono_ns=self._start_mono_ns,
            )

    @property
    def traceparent(self) -> str:
        """The W3C ``traceparent`` header value naming this span as the parent."""
        return f"00-{self.trace_id}-{self.span_id}-01"


_current: contextvars.ContextVar[Span | None] = contextvars.ContextVar("rebrew_span", default=None)


def current() -> Span | None:
    """The innermost open span of this thread, or ``None``."""
    return _current.get()


def current_trace_id() -> str:
    """Trace id of the open span, or ``"-"`` outside one (the log placeholder)."""
    opened = _current.get()
    return opened.trace_id if opened is not None else "-"


def stamp_log_record(record: logging.LogRecord, request_id_of: Callable[[], str]) -> None:
    """Capture the open span's trace id (and stamped request id) on *record*.

    A supervised child's records are pickled to the worker and re-emitted
    there, where the child's span is closed and its thread-local stamp is
    gone: without the captured ids the re-emitted line joins no trace.
    """
    opened = _current.get()
    if opened is not None:
        record.rebrew_trace_id = opened.trace_id
    stamped = request_id_of()
    if stamped != "-":
        record.rebrew_request_id = stamped


def current_span_context() -> dict[str, str]:
    """Correlation attributes for the open span, or empty outside one.

    ``trace_id``/``span_id``/``traceparent`` join logs, metrics exemplars,
    and child spans: a log line inside a span carries the same ids its
    access line and its exported span carry, so an operator pivots by id
    instead of by timestamp guesswork.
    """
    opened = _current.get()
    if opened is None:
        return {}
    return {
        "trace_id": opened.trace_id,
        "span_id": opened.span_id,
        "traceparent": opened.traceparent,
    }


def valid_traceparent(value: str | None) -> bool:
    """Whether ``value`` is a version-00 ``traceparent`` with non-zero trace and span ids."""
    if not value:
        return False
    match = _TRACEPARENT.match(value)
    return match is not None and match[1] != _ZERO_TRACE and match[2] != _ZERO_SPAN


def child_environment() -> dict[str, str]:
    """The environment a child process needs to continue the open span: empty outside one."""
    opened = _current.get()
    return {} if opened is None else {TRACEPARENT_ENV: opened.traceparent}


@contextmanager
def span(
    name: str, *, kind: int = KIND_INTERNAL, traceparent: str | None = None
) -> Generator[Span]:
    """Open a span beneath a valid inbound ``traceparent`` or the current span.

    Without a valid inbound header, use the active span when present or
    start a new trace. An exception marks the span failed and propagates.
    """
    inbound = _TRACEPARENT.match(traceparent) if traceparent else None
    if inbound is not None and inbound[1] != _ZERO_TRACE and inbound[2] != _ZERO_SPAN:
        trace_id, parent_id = inbound[1], inbound[2]
        span_id = os.urandom(8).hex()
    else:
        parent = _current.get()
        if parent is not None:
            trace_id, parent_id = parent.trace_id, parent.span_id
            span_id = os.urandom(8).hex()
        else:
            raw_ids = os.urandom(24).hex()
            trace_id, span_id, parent_id = raw_ids[:32], raw_ids[32:], ""
    # Correlation ids on every span, not only server spans: without them a
    # child span cannot be joined to its log lines or request id.
    opened = Span(
        name,
        kind,
        trace_id,
        span_id,
        parent_id,
        time.time_ns(),
        attributes={
            "trace_id": trace_id,
            "span_id": span_id,
            "traceparent": f"00-{trace_id}-{span_id}-01",
        },
        _start_mono_ns=time.monotonic_ns(),
    )
    token = _current.set(opened)
    try:
        yield opened
    except BaseException as exc:
        # SystemExit/KeyboardInterrupt are control flow, not failures (every
        # clean CLI exit raises SystemExit(0)). Callers wanting them recorded
        # as failures call fail() themselves.
        if not isinstance(exc, (SystemExit, KeyboardInterrupt)):
            opened.fail(type(exc).__name__)
        raise
    finally:
        _current.reset(token)
        # Wire times are epoch nanos (OTLP); end = start + monotonic elapsed,
        # so a clock step cannot zero or inflate the duration.
        elapsed_ns = max(0, time.monotonic_ns() - opened._start_mono_ns)
        with opened._attr_lock:
            opened.end_ns = opened.start_ns + elapsed_ns
        if _exporter is not None:
            exporter = _current_exporter()
            if exporter is not None:
                exporter.submit(opened)


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------


def _redact_if_needed(text: str) -> str:
    """Redact *text* when it carries any trigger character ``redact_log_personal_data`` scans."""
    # ``redact_log_personal_data`` only transforms strings containing ``://``,
    # ``@``, ``/``, ``\\``, or ``~`` (and ``://`` contains ``/``). Most span
    # attribute keys and correlation/identifier values contain none of them.
    if "/" in text or "@" in text or "\\" in text or "~" in text:
        return redact_log_personal_data(text)
    return text


def _value(value: Attribute) -> dict[str, Any]:
    if isinstance(value, str):
        # A string attribute is exported verbatim to the collector: redact
        # personal data (email, URL query/userinfo, home path) here, the one
        # egress every attribute crosses, as the retained-log path does.
        return {"stringValue": _redact_if_needed(value)}
    if isinstance(value, bool):
        return {"boolValue": value}
    if isinstance(value, int):
        return {"intValue": str(value)}
    # JSON has no NaN/Infinity; one non-finite attribute would fail the
    # whole batch POST, so send it as unmeasured 0.0.
    return {"doubleValue": value if math.isfinite(value) else 0.0}


def _wire(opened: Span) -> dict[str, Any]:
    redact = _redact_if_needed
    val_fn = _value
    wire: dict[str, Any] = {
        "traceId": opened.trace_id,
        "spanId": opened.span_id,
        # Span names are normally bounded (method + route, tool name), but a
        # name built from request-derived text must not carry personal data
        # to the collector either.
        "name": redact(opened.name),
        "kind": opened.kind,
        "startTimeUnixNano": str(opened.start_ns),
        "endTimeUnixNano": str(opened.end_ns),
        # Attribute keys are caller-chosen too: a key built from
        # request-derived text must not carry personal data either.
        "attributes": [
            {"key": redact(k), "value": val_fn(v)} for k, v in opened.attributes.items()
        ],
    }
    if opened.parent_id:
        wire["parentSpanId"] = opened.parent_id
    if opened.error is not None:
        wire["status"] = {
            "code": STATUS_ERROR,
            "message": redact(opened.error),
        }
    return wire


class _Exporter:
    def __init__(self, endpoint: str, service: str, version: str) -> None:
        self._closed = threading.Event()
        self._url = f"{endpoint}/v1/traces"
        # Resource attributes cross the same egress as span attributes:
        # redact personal data here too, so a caller-supplied service or
        # version string carrying an email or home path cannot ride the
        # batch POST verbatim.
        self._resource = {
            "attributes": [
                {
                    "key": "service.name",
                    "value": {"stringValue": redact_log_personal_data(service)},
                },
                {
                    "key": "service.version",
                    "value": {"stringValue": redact_log_personal_data(version)},
                },
            ]
        }
        self._queue: queue.Queue[Span | None] = queue.Queue(QUEUE_SIZE)
        self._lock = threading.Lock()
        self._close_lock = threading.Lock()
        # Serializes pooled-client create/use (exporter thread) against close:
        # a join timing out mid-POST must not close the client under the
        # request, nor race the lazy assignment in ``_post``.
        self._client_lock = threading.Lock()
        self._dropped = 0
        self._export_failed = 0
        # Spans lost (dropped or failed) since the collector last accepted a
        # batch: the current state health reports, unlike the lifetime totals.
        self._losing = False
        # One pooled client per exporter (created lazily in _post), not a
        # fresh TCP/TLS connection per flush.
        self._client: Any = None
        # Set after join returns (including timeout): drain batches must still
        # POST while the thread is being joined; only then is export abandoned.
        self._client_abandoned = False
        self._thread = threading.Thread(target=self._run, name="rebrew-otlp", daemon=True)
        self._thread.start()

    def submit(self, opened: Span) -> None:
        # A full queue drops the span (requests never wait for the collector),
        # counted in dropped_spans and logged once per exporter so a saturated
        # collector cannot spam the log yet lost traces stay visible.
        # Check-and-enqueue under ``_lock``: ``close`` sets ``_closed`` under
        # it before its sentinel, so no span lands behind the sentinel unread
        # and uncounted.
        # Count under ``_lock``, then log outside it: a logging handler that
        # opens a span (or otherwise re-enters submit) must not deadlock on
        # the same non-reentrant lock. ``_post`` already logs export failures
        # after releasing ``_lock`` for the same reason.
        # Enqueue an export_copy: ``span()`` yields the live Span, and a
        # caller that keeps the reference can mutate ``attributes`` /
        # ``error`` / ``end_ns`` after the context exits while the exporter
        # thread is still wiring the queued object.
        if self._closed.is_set():
            return
        snapshot = opened.export_copy()
        first_drop = False
        with self._lock:
            if self._closed.is_set():
                return
            try:
                self._queue.put_nowait(snapshot)
            except queue.Full:
                self._dropped += 1
                # Re-arm the log per loss episode: ``_losing`` clears on the
                # next accepted batch, so a later saturation is a new
                # incident, not the lifetime first drop. ``getattr``: unit
                # tests build ``__new__`` exporters without ``__init__``.
                first_drop = not getattr(self, "_losing", False)
                self._losing = True
        if first_drop:
            logger.warning(
                "trace queue full (%d); spans dropped until it drains trace_id=%s span_id=%s",
                QUEUE_SIZE,
                opened.trace_id,
                opened.span_id,
            )

    @property
    def queued_spans(self) -> int:
        """Finished spans waiting for export right now; ``qsize`` is approximate."""
        return self._queue.qsize()

    @property
    def dropped_spans(self) -> int:
        """How many finished spans were dropped because the queue was full."""
        with self._lock:
            return self._dropped

    @property
    def export_failed_spans(self) -> int:
        """How many finished spans were lost to a failed export POST."""
        with self._lock:
            return self._export_failed

    @property
    def losing_spans(self) -> bool:
        """True when spans were dropped or failed since the last accepted export."""
        with self._lock:
            return self._losing

    def close(self) -> None:
        # Serialized: concurrent closers (reconfigure racing shutdown) would
        # both pass ``is_set``, enqueue two sentinels, and double-close the
        # pooled client, which ``_post`` may still be assigning.
        with self._close_lock:
            if not self._closed.is_set():
                with self._lock:
                    self._closed.set()
                # Blocking put: a dropped sentinel would leave the thread parked
                # on get() and join() timing out. Bounded slices while the
                # thread lives: if it died (unhandled BaseException in
                # _run/_post) with a full queue, an unbounded put hangs forever.
                while self._thread.is_alive():
                    try:
                        self._queue.put(None, timeout=0.5)
                        break
                    except queue.Full:
                        continue
            self._thread.join(SHUTDOWN_SECONDS)
            if self._thread.is_alive():
                # Daemon thread: a wedged exporter outlives the process only
                # until interpreter exit; say its spans are lost rather than
                # letting shutdown look clean.
                logger.warning(
                    "trace exporter thread did not exit within %s s; queued spans lost",
                    SHUTDOWN_SECONDS,
                )
            with self._client_lock:
                # Abandon before nulling so a late _post that lost the race for
                # ``_client_lock`` sees the flag and does not open a replacement.
                self._client_abandoned = True
                client = getattr(self, "_client", None)
                if client is not None:
                    try:
                        client.close()
                    except Exception as exc:
                        logger.warning("trace export client close failed: %s", exc)
                    self._client = None

    def _run(self) -> None:
        done = False
        while not done:
            batch: list[Span] = []
            try:
                item = self._queue.get(timeout=FLUSH_INTERVAL_SECONDS)
            except queue.Empty:
                continue
            while True:
                if item is None:
                    done = True
                    break
                batch.append(item)
                if len(batch) >= BATCH_SIZE:
                    break
                try:
                    item = self._queue.get_nowait()
                except queue.Empty:
                    break
            if batch:
                self._post(batch)

    def _post(self, batch: list[Span]) -> None:
        try:
            payload = {
                "resourceSpans": [
                    {
                        "resource": self._resource,
                        "scopeSpans": [
                            {"scope": {"name": "rebrew"}, "spans": [_wire(s) for s in batch]}
                        ],
                    }
                ]
            }
            # trust_env=False: ambient `*_proxy` / `SSL_CERT_FILE` must not
            # reroute the POST. Lazy so instances built without __init__
            # (tests) still export.
            # ``close`` sets ``_closed`` before the sentinel so submit stops,
            # then joins while this thread drains. Drain batches must still
            # POST. After join, close sets ``_client_abandoned`` and nulls the
            # client; a late batch must not open a replacement that nothing
            # joins or closes. Count the loss after releasing ``_client_lock``
            # so this path never nests ``_lock`` under it (close takes them
            # the other way around across the join). getattr: unit tests use
            # ``__new__``.
            late_after_close = False
            resp: Any = None
            with self._client_lock:
                if getattr(self, "_client_abandoned", False):
                    late_after_close = True
                else:
                    client = getattr(self, "_client", None)
                    if client is None:
                        client = httpx.Client(timeout=EXPORT_TIMEOUT_SECONDS, trust_env=False)
                        self._client = client
                    resp = client.post(self._url, json=payload)
            if late_after_close:
                with self._lock:
                    self._export_failed += len(batch)
                    self._losing = True
                return
            try:
                raise_for_status = getattr(resp, "raise_for_status", None)
                if raise_for_status is not None:
                    raise_for_status()
            finally:
                # Close (and drain) so an unread body does not pin the pooled
                # connection; getattr because stand-ins may lack close().
                close = getattr(resp, "close", None)
                if close is not None:
                    try:
                        close()
                    except Exception as exc:
                        logger.warning("trace export response close failed: %s", exc)
            with self._lock:
                self._losing = False
        except Exception as exc:
            # A protocol-level HTTP error counts the batch as lost instead of
            # killing the long-lived worker and silently filling the queue.
            with self._lock:
                self._export_failed += len(batch)
                first_failure = not getattr(self, "_losing", False)
                self._losing = True
                total_failed = self._export_failed
            # Logged once per loss episode, like the queue-full drop, so a
            # dead collector does not bury request lines; the /health +
            # /metrics counter still moves per batch. ``_losing`` clears on
            # the next accepted batch, so a later outage logs again instead
            # of staying silent for the process lifetime. The first lost
            # span's ids are the pivot back to the trace that never left.
            if first_failure and batch:
                logger.warning(
                    "trace export failed (%d spans, %d lost so far): %s "
                    "trace_id=%s span_id=%s first_span=%s",
                    len(batch),
                    total_failed,
                    type(exc).__name__,
                    batch[0].trace_id,
                    batch[0].span_id,
                    redact_log_personal_data(batch[0].name),
                )


_exporter: _Exporter | None = None
_exporter_lock = threading.Lock()


def _current_exporter() -> _Exporter | None:
    with _exporter_lock:
        return _exporter


def export_stats() -> dict[str, int]:
    """Spans the exporter has queued or lost, or zeroes when export is off.

    ``queued`` is the spans waiting for export right now, a gauge, and the
    saturation signal that precedes ``dropped``: a queue filling toward
    ``QUEUE_SIZE`` means the collector is losing the race before spans are
    dropped.  ``dropped`` is the queue-full count and ``failed`` the count
    lost to a failed export POST.  A request path reports success and
    latency on its own; neither number says whether the traces that should
    explain it ever left the process, so the servers' health and metrics
    surfaces carry these.
    """
    exporter = _current_exporter()
    if exporter is None:
        return {"queued": 0, "dropped": 0, "failed": 0}
    return {
        "queued": exporter.queued_spans,
        "dropped": exporter.dropped_spans,
        "failed": exporter.export_failed_spans,
    }


def export_losing() -> bool:
    """True while spans dropped or failed since the collector last accepted a batch."""
    exporter = _current_exporter()
    return exporter is not None and exporter.losing_spans


def configure(endpoint: str, service: str, version: str) -> Callable[[], None]:
    """Start exporting to the OTLP/HTTP collector at ``endpoint``; returns the shutdown.

    Raises :class:`ValueError` for an endpoint that is not an ``http(s)`` URL
    with a host, or that carries userinfo credentials, or that is plain
    ``http://`` to a non-loopback host while :data:`ALLOW_HTTP_ENV` is unset.
    When the opt-in lets such an
    endpoint through, one warning naming it is logged.
    """
    return _configure(endpoint, service, version, warn=True)


def _configure(endpoint: str, service: str, version: str, *, warn: bool) -> Callable[[], None]:
    parts = urlsplit(endpoint)
    if (
        parts.scheme not in ("http", "https")
        or not parts.hostname
        or parts.username
        or parts.password
    ):
        raise ValueError(f"{ENDPOINT_ENV} must be an http or https URL without credentials")
    if parts.scheme == "http" and not is_loopback_host(parts.hostname):
        # Spans carry op names, sizes and trace ids; like the LLM and recompile
        # gates, plain http is allowed only to loopback or when opted in.
        if not parse_env_bool(ALLOW_HTTP_ENV, os.environ.get(ALLOW_HTTP_ENV, ""), default=False):
            raise ValueError(
                f"{ENDPOINT_ENV} must use https for a non-loopback host "
                f"(got http://{parts.hostname}); plain http is refused unless "
                f"{ALLOW_HTTP_ENV}=1"
            )
        if warn:
            logger.warning(
                "OTLP endpoint %s is plain http: spans travel unencrypted (allowed by %s)",
                redact_log_personal_data(endpoint),
                ALLOW_HTTP_ENV,
            )
    exporter = _Exporter(endpoint.rstrip("/"), service, version)
    old: _Exporter | None
    with _exporter_lock:
        global _exporter
        old = _exporter
        _exporter = exporter
    if old is not None:
        # Close the previous exporter, else its thread posts forever and its
        # queue fills and drops silently.
        old.close()

    def shutdown() -> None:
        global _exporter
        with _exporter_lock:
            if _exporter is exporter:
                _exporter = None
        exporter.close()

    return shutdown


def configure_from_env(service: str, version: str, *, warn: bool = True) -> Callable[[], None]:
    """:func:`configure` from :data:`ENDPOINT_ENV`; a no-op shutdown when it is unset.

    ``warn`` false skips the opt-in warning (a supervised child, whose worker
    warned at start).
    """
    endpoint = os.environ.get(ENDPOINT_ENV, "").strip()
    if not endpoint:
        return lambda: None
    return _configure(endpoint, service, version, warn=warn)


# ---------------------------------------------------------------------------
# Server log handlers
# ---------------------------------------------------------------------------

#: Level column, padded to the width of the longest name we emit (CRITICAL).
SERVER_LOG_LEVEL_FORMAT = "%(levelname)-8s"
#: UTC stamp both server log streams share, so one grep orders the output.
#: The date is part of it (like ``rebrew.cli.LOG_DATE_FORMAT``): a time-only
#: stamp wraps at midnight, so a retained log spanning days misorders.
SERVER_LOG_TIME_FORMAT = "%Y-%m-%d %H:%M:%S UTC"

#: Serializes server-log handler attach and dispose across callers (ops and
#: dashboard reconfigure racing each other or atexit). Per-attach locks alone
#: cannot order two attaches that both mutate the shared ``Logger.handlers``.
_SERVER_LOG_HANDLER_LOCK = threading.RLock()


class EscapingFormatter(logging.Formatter):
    """A formatter that escapes the rendered line: no forged second log line.

    A record whose remote-controlled part a call site did not escape must
    not newline-forge an access line or leak a home path / query token into
    the retained log. A backslash in text a call site already escaped is
    doubled by the second pass; the escapes themselves survive, so nothing
    reopens.
    """

    @override
    def format(self, record: logging.LogRecord) -> str:
        """Escape newlines/home paths so one record stays on one log line."""
        return escape_log_text(logging.Formatter.format(self, record))


def make_correlated_formatter(request_id_of: Callable[[], str]) -> type[EscapingFormatter]:
    """An :class:`EscapingFormatter` prefixing stamped request/trace ids.

    *request_id_of* reads the transport's thread-local stamp (``"-"`` off
    transport): the ops server and the dashboard each keep their own stamp,
    so the prefix logic lives once here and each transport supplies its read.
    Off request the record renders as the plain escaped line.
    """
    current_get = _current.get

    class CorrelatedFormatter(EscapingFormatter):
        """Prefix the stamped request id (and trace id, when open).

        A record replayed from a supervised child carries the ids its
        emit captured (:meth:`stamp_log_record`): the worker re-emitting
        it has no open span of its own to read, so the captured trace id
        is the only pivot to the child's span.
        """

        @override
        def format(self, record: logging.LogRecord) -> str:
            req_id = getattr(record, "rebrew_request_id", None) or request_id_of()
            line = EscapingFormatter.format(self, record)
            if req_id == "-":
                return line
            tr_id = getattr(record, "rebrew_trace_id", None)
            if not tr_id:
                opened = current_get()
                tr_id = opened.trace_id if opened is not None else "-"
            return f"{req_id} {tr_id} {line}" if tr_id != "-" else f"{req_id} {line}"

    return CorrelatedFormatter


def utc_formatter(
    fmt: str, *, cls: type[logging.Formatter] = EscapingFormatter
) -> logging.Formatter:
    """A *cls* formatter in the shared server-log shape: UTC, level column."""
    formatter = cls(f"%(asctime)s {SERVER_LOG_LEVEL_FORMAT} %(message)s", fmt)
    formatter.converter = time.gmtime
    return formatter


def attach_server_log_handler(
    log: logging.Logger,
    *,
    stream: Any,
    handler_name: str,
    package_handler_name: str,
    own_formatter: logging.Formatter,
    package_formatter: logging.Formatter,
) -> Callable[[], None]:
    """Route *log* and the ``rebrew`` package logger to *stream* in one format.

    Without a handler, records fall back to ``lastResort`` or to the root
    handler ``configure_logging`` installed, in a different format with no
    request id, so library warnings raised inside a request cannot be
    pivoted to by id. *log* gets *own_formatter* and an INFO level, the
    package logger gets *package_formatter*, both stamped in UTC with a
    level column and both escaping the rendered line. Returns an idempotent disposer restoring
    both loggers.
    """
    handler = logging.StreamHandler(stream)
    handler.setFormatter(own_formatter)
    handler.set_name(handler_name)
    package_log = logging.getLogger(__name__.partition(".")[0])
    package_handler = logging.StreamHandler(stream)
    package_handler.setFormatter(package_formatter)
    package_handler.set_name(package_handler_name)

    own_swapped = False
    package_swapped = False
    disposed = False
    replaced: list[logging.Handler] = []
    package_replaced: list[logging.Handler] = []
    previous_level = logging.NOTSET
    previous_propagate = True
    package_previous_propagate = True

    def restore() -> None:
        from rebrew.utils import remove_identity

        nonlocal disposed, own_swapped, package_swapped
        # Module RLock: serialize against a peer attach and allow restore
        # from the attach ``except`` path that already holds the lock.
        with _SERVER_LOG_HANDLER_LOCK:
            if disposed:
                return
            disposed = True
            if own_swapped:
                remove_identity(log.handlers, handler)
                for existing in replaced:
                    log.addHandler(existing)
                log.setLevel(previous_level)
                log.propagate = previous_propagate
                own_swapped = False
            if package_swapped:
                remove_identity(package_log.handlers, package_handler)
                for existing in package_replaced:
                    package_log.addHandler(existing)
                package_log.propagate = package_previous_propagate
                package_swapped = False

    try:
        with _SERVER_LOG_HANDLER_LOCK:
            replaced = [
                existing for existing in log.handlers if existing.get_name() == handler.get_name()
            ]
            previous_level = log.level
            previous_propagate = log.propagate
            package_replaced = [
                existing
                for existing in package_log.handlers
                if existing.get_name() == package_handler.get_name()
            ]
            package_previous_propagate = package_log.propagate
            for existing in replaced:
                log.removeHandler(existing)
            own_swapped = True
            log.addHandler(handler)
            log.setLevel(logging.INFO)
            log.propagate = False
            for existing in package_replaced:
                package_log.removeHandler(existing)
            package_swapped = True
            package_log.addHandler(package_handler)
            package_log.propagate = False
    except BaseException:
        restore()
        raise
    return restore
