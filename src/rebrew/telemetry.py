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
from contextlib import contextmanager, suppress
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
from rebrew.config import parse_env_bool
lazy from rebrew.utils import escape_log_text

logger = logging.getLogger(__name__)

#: Environment variable holding the collector's OTLP/HTTP base URL; unset leaves export off.
#: Single source is :data:`rebrew.config.OTLP_ENDPOINT_ENV`; this alias keeps
#: the telemetry module's call sites short.

#: Environment variable that hands the open span to a child process (the W3C trace context variable).
TRACEPARENT_ENV = "TRACEPARENT"

#: Hosts a plain ``http://`` endpoint may name without :data:`ALLOW_HTTP_ENV`.
_LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "::1")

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


def latency_ms_from_ns(ns: float) -> float:
    """Convert a latency sum to milliseconds, clamping corrupt totals to a finite value."""
    if isinstance(ns, bool):
        return 0.0
    if isinstance(ns, float) and not math.isfinite(ns):
        return sys.float_info.max if ns > 0 else 0.0
    try:
        if ns <= 0:
            return 0.0
        return ns / 1_000_000
    except OverflowError:
        return sys.float_info.max if ns > 0 else 0.0


# ---------------------------------------------------------------------------
# Spans
# ---------------------------------------------------------------------------


@dataclass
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

    def set(self, key: str, value: Attribute) -> None:
        """Record one attribute."""
        self.attributes[key] = value

    def fail(self, message: str) -> None:
        """Mark the span failed; ``message`` must not carry request data."""
        self.error = message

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
    opened = current()
    return opened.trace_id if opened is not None else "-"


def current_span_context() -> dict[str, str]:
    """Correlation attributes for the open span, or empty outside one.

    ``trace_id``/``span_id``/``traceparent`` join logs, metrics exemplars,
    and child spans: a log line inside a span carries the same ids its
    access line and its exported span carry, so an operator pivots by id
    instead of by timestamp guesswork.
    """
    opened = current()
    if opened is None:
        return {}
    return {
        "trace_id": opened.trace_id,
        "span_id": opened.span_id,
        "traceparent": opened.traceparent,
    }


def valid_traceparent(value: str | None) -> bool:
    """Whether ``value`` is a version-00 ``traceparent`` with non-zero trace and span ids."""
    match = _TRACEPARENT.match(value or "")
    return match is not None and match[1] != _ZERO_TRACE and match[2] != _ZERO_SPAN


def child_environment() -> dict[str, str]:
    """The environment a child process needs to continue the open span: empty outside one."""
    opened = current()
    return {} if opened is None else {TRACEPARENT_ENV: opened.traceparent}


@contextmanager
def span(
    name: str, *, kind: int = KIND_INTERNAL, traceparent: str | None = None
) -> Generator[Span]:
    """Open a span beneath a valid inbound ``traceparent`` or the current span.

    Without a valid inbound header, use the active span when present or
    start a new trace. An exception marks the span failed and propagates.
    """
    parent = current()
    inbound = _TRACEPARENT.match(traceparent or "")
    if inbound is not None and valid_traceparent(traceparent):
        trace_id, parent_id = inbound[1], inbound[2]
    elif parent is not None:
        trace_id, parent_id = parent.trace_id, parent.span_id
    else:
        trace_id, parent_id = os.urandom(16).hex(), ""
    opened = Span(
        name,
        kind,
        trace_id,
        os.urandom(8).hex(),
        parent_id,
        time.time_ns(),
        _start_mono_ns=time.monotonic_ns(),
    )
    # Correlation ids on every span, not only server spans that set them:
    # a child (internal/client) span exported without them cannot be
    # joined to the log lines or the request id that explain it.
    opened.set("trace_id", opened.trace_id)
    opened.set("span_id", opened.span_id)
    opened.set("traceparent", opened.traceparent)
    token = _current.set(opened)
    try:
        yield opened
    except BaseException as exc:
        # SystemExit/KeyboardInterrupt are control flow, not failures: a CLI
        # span over a successful command sees SystemExit(0) on every clean
        # exit, and marking it ERROR painted every good trace red. A caller
        # that wants those recorded as failures calls fail() itself.
        if not isinstance(exc, (SystemExit, KeyboardInterrupt)):
            opened.fail(type(exc).__name__)
        raise
    finally:
        _current.reset(token)
        # OTLP requires epoch nanos, so wire times stay wall-clock; duration
        # comes from the monotonic clock so an NTP/manual step during the
        # span cannot zero or inflate it. Anchor end at start + elapsed.
        elapsed_ns = max(0, time.monotonic_ns() - opened._start_mono_ns)
        opened.end_ns = opened.start_ns + elapsed_ns
        exporter = _current_exporter()
        if exporter is not None:
            exporter.submit(opened)


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------


def _value(value: Attribute) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"boolValue": value}
    if isinstance(value, int):
        return {"intValue": str(value)}
    if isinstance(value, float):
        # JSON cannot represent NaN/Infinity: httpx's json= encodes with
        # allow_nan=False semantics downstream, so a non-finite attribute
        # would fail the whole batch POST. Read it as unmeasured 0.0.
        return {"doubleValue": value if math.isfinite(value) else 0.0}
    return {"stringValue": value}


def _wire(opened: Span) -> dict[str, Any]:
    wire: dict[str, Any] = {
        "traceId": opened.trace_id,
        "spanId": opened.span_id,
        "name": opened.name,
        "kind": opened.kind,
        "startTimeUnixNano": str(opened.start_ns),
        "endTimeUnixNano": str(opened.end_ns),
        "attributes": [{"key": k, "value": _value(v)} for k, v in opened.attributes.items()],
    }
    if opened.parent_id:
        wire["parentSpanId"] = opened.parent_id
    if opened.error is not None:
        wire["status"] = {"code": STATUS_ERROR, "message": opened.error}
    return wire


class _Exporter:
    def __init__(self, endpoint: str, service: str, version: str) -> None:
        self._closed = threading.Event()
        self._url = f"{endpoint}/v1/traces"
        self._resource = {
            "attributes": [
                {"key": "service.name", "value": {"stringValue": service}},
                {"key": "service.version", "value": {"stringValue": version}},
            ]
        }
        self._queue: queue.Queue[Span | None] = queue.Queue(QUEUE_SIZE)
        self._lock = threading.Lock()
        self._close_lock = threading.Lock()
        # Serializes pooled-client create/use (exporter thread) against
        # close's teardown: a join that times out mid-POST must not close
        # the client under the in-flight request, nor race the lazy
        # assignment in ``_post``.
        self._client_lock = threading.Lock()
        self._dropped = 0
        self._export_failed = 0
        # Spans lost (dropped or failed) since the collector last accepted a
        # batch: the current state health reports, unlike the lifetime totals.
        self._losing = False
        # One pooled client for the exporter's lifetime (created lazily in
        # _post): httpx.post per batch opened a fresh TCP/TLS connection
        # (and left TIME_WAIT) every flush.
        self._client: Any = None
        self._thread = threading.Thread(target=self._run, name="rebrew-otlp", daemon=True)
        self._thread.start()

    def submit(self, opened: Span) -> None:
        # A full queue drops the span: a request never waits for the collector.
        # The drop is counted and logged once per exporter (not per span, so a
        # saturated collector cannot spam the log): an operator whose traces
        # silently vanish has no way to know the pipeline, not the service, is
        # the blind spot.  See dropped_spans for the count.
        # Check-and-enqueue under ``_lock``: ``close`` sets ``_closed``
        # under the same lock before its sentinel, so a span can never
        # land behind the sentinel (where the exited thread would never
        # read it and the loss would go uncounted).
        with self._lock:
            if self._closed.is_set():
                return
            try:
                self._queue.put_nowait(opened)
            except queue.Full:
                self._dropped += 1
                self._losing = True
                if self._dropped == 1:
                    logger.warning(
                        "trace queue full (%d); spans dropped until it drains", QUEUE_SIZE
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
        # Serialized: two concurrent closers (a reconfigure racing a
        # shutdown) would both pass the ``is_set`` check, both enqueue a
        # sentinel, and both close the pooled client -- the second
        # ``client.close()`` on an already-closed client, and a client
        # the export thread may still be assigning in ``_post``.
        with self._close_lock:
            if not self._closed.is_set():
                with self._lock:
                    self._closed.set()
                # Blocking put: a full queue at shutdown would silently drop the
                # drain batch's sentinel and leave the thread parked on get(),
                # so join() below would time out while the thread was still alive.
                # Bounded slices while the thread lives: an unbounded put
                # hangs close() forever if the thread already died (an
                # unhandled BaseException in _run/_post) with a full queue,
                # because no consumer will ever free a slot.
                while self._thread.is_alive():
                    try:
                        self._queue.put(None, timeout=0.5)
                        break
                    except queue.Full:
                        continue
            self._thread.join(SHUTDOWN_SECONDS)
            with self._client_lock:
                client = getattr(self, "_client", None)
                if client is not None:
                    with suppress(Exception):
                        client.close()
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
            # trust_env=False on the pooled client (see __init__): ambient
            # `*_proxy` / `SSL_CERT_FILE` must not reroute the span POST.
            # Lazily created so instances built without __init__ (tests)
            # still export through a client closed on the next _post.
            with self._client_lock:
                client = getattr(self, "_client", None)
                if client is None:
                    client = httpx.Client(timeout=EXPORT_TIMEOUT_SECONDS, trust_env=False)
                    self._client = client
                resp = client.post(self._url, json=payload)
            try:
                raise_for_status = getattr(resp, "raise_for_status", None)
                if raise_for_status is not None:
                    raise_for_status()
            finally:
                # Close (and drain) so the pooled connection is reusable
                # rather than pinned by an unread body; stand-ins may
                # lack close(), hence getattr.
                close = getattr(resp, "close", None)
                if close is not None:
                    with suppress(Exception):
                        close()
            with self._lock:
                self._losing = False
        except Exception as exc:
            # The exporter is a long-lived worker. A protocol-level HTTP error
            # must count this batch as lost, not kill the thread and silently
            # fill the queue on every later span.
            with self._lock:
                self._export_failed += len(batch)
                self._losing = True
                first_failure = self._export_failed == len(batch)
                total_failed = self._export_failed
            # Once per exporter like the queue-full drop above: a dead
            # collector would otherwise warn per batch (every flush) for the
            # life of the process, burying the request lines the lost traces
            # were supposed to explain.  The counter on /health + /metrics
            # still moves per batch.
            if first_failure:
                logger.warning(
                    "trace export failed (%d spans, %d lost so far): %s",
                    len(batch),
                    total_failed,
                    type(exc).__name__,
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
    ``http://`` to a non-loopback host while :data:`ALLOW_HTTP_ENV` is unset
    (``ConfigError`` when it is malformed).  When the opt-in lets such an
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
        raise ValueError(f"{ENDPOINT_ENV} must be an http(s) URL without credentials")
    if parts.scheme == "http" and parts.hostname not in _LOOPBACK_HOSTS:
        # Spans carry op names, sizes and trace ids; plaintext to a remote
        # collector exposes them on the wire. Refuse, like the LLM and
        # recompile endpoint gates: loopback http stays allowed (local dev
        # collector), anything else must be https or opted in.
        if not parse_env_bool(ALLOW_HTTP_ENV, os.environ.get(ALLOW_HTTP_ENV, ""), default=False):
            raise ValueError(
                f"{ENDPOINT_ENV} must use https for a non-loopback host "
                f"(got http://{parts.hostname}); plain http is refused unless "
                f"{ALLOW_HTTP_ENV}=1"
            )
        if warn:
            logger.warning(
                "OTLP endpoint %s is plain http: spans travel unencrypted (allowed by %s)",
                endpoint,
                ALLOW_HTTP_ENV,
            )
    exporter = _Exporter(endpoint.rstrip("/"), service, version)
    old: _Exporter | None
    with _exporter_lock:
        global _exporter
        old = _exporter
        _exporter = exporter
    if old is not None:
        # Orphan the previous exporter: its thread would otherwise keep
        # posting spans forever, and its queue would fill and drop silently.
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
SERVER_LOG_TIME_FORMAT = "%H:%M:%S UTC"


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
        return escape_log_text(super().format(record))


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
    set_level_info: bool = True,
) -> Callable[[], None]:
    """Route *log* and the ``rebrew`` package logger to *stream* in one format.

    Without a handler, records fall back to ``lastResort`` or to the root
    handler ``configure_logging`` installed, in a different format with no
    request id, so library warnings raised inside a request cannot be
    pivoted to by id. *log* gets *own_formatter* (and an INFO level unless
    *set_level_info* is false), the package logger gets
    *package_formatter*, both stamped in UTC with a level column and both
    escaping the rendered line. Returns an idempotent disposer restoring
    both loggers.
    """
    handler = logging.StreamHandler(stream)
    handler.setFormatter(own_formatter)
    handler.set_name(handler_name)
    replaced = [existing for existing in log.handlers if existing.get_name() == handler.get_name()]
    previous_level = log.level
    previous_propagate = log.propagate

    package_log = logging.getLogger(__name__.partition(".")[0])
    package_handler = logging.StreamHandler(stream)
    package_handler.setFormatter(package_formatter)
    package_handler.set_name(package_handler_name)
    package_replaced = [
        existing
        for existing in package_log.handlers
        if existing.get_name() == package_handler.get_name()
    ]
    package_previous_propagate = package_log.propagate

    own_swapped = False
    package_swapped = False
    disposed = False

    def restore() -> None:
        from rebrew.utils import remove_identity

        nonlocal disposed, own_swapped, package_swapped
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
        for existing in replaced:
            log.removeHandler(existing)
        own_swapped = True
        log.addHandler(handler)
        if set_level_info:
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
