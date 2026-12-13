"""Tests for the telemetry exporter's dropped-span self-monitoring.

A saturated exporter must not lose traces silently: drops are counted and
logged once, not per span (which would spam the log while the collector struggles).
"""

from __future__ import annotations

import logging
import queue as queue_module
import threading
from typing import Any, cast

import httpx
import pytest

from rebrew import telemetry


def test_full_queue_counts_dropped_spans_and_logs_once(caplog: pytest.LogCaptureFixture) -> None:
    exporter = telemetry._Exporter.__new__(telemetry._Exporter)
    exporter._closed = threading.Event()
    exporter._queue = queue_module.Queue(2)
    exporter._lock = threading.Lock()
    exporter._dropped = 0
    spans = [
        telemetry.Span("s", telemetry.KIND_INTERNAL, "a" * 32, "b" * 16, "", 0) for _ in range(3)
    ]
    with caplog.at_level(logging.WARNING, logger="rebrew.telemetry"):
        exporter.submit(spans[0])
        exporter.submit(spans[1])
        exporter.submit(spans[2])
        exporter.submit(spans[2])
    assert exporter.dropped_spans == 2
    warnings = [r for r in caplog.records if "trace queue full" in r.getMessage()]
    assert len(warnings) == 1


def test_failed_export_counts_per_batch_and_logs_once(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    exporter = telemetry._Exporter.__new__(telemetry._Exporter)
    exporter._lock = threading.Lock()
    exporter._export_failed = 0
    exporter._url = "http://collector.invalid/v1/traces"
    exporter._resource = {}
    exporter._client = None
    exporter._client_lock = threading.Lock()
    batch = [telemetry.Span("s", telemetry.KIND_INTERNAL, "a" * 32, "b" * 16, "", 0)]

    class _DeadClient:
        def post(self, *_args: object, **_kwargs: object) -> object:
            raise httpx.ConnectError("collector down")

    monkeypatch.setattr(httpx, "Client", lambda **_kwargs: _DeadClient())
    with caplog.at_level(logging.WARNING, logger="rebrew.telemetry"):
        exporter._post(batch)
        exporter._post(batch)
    assert exporter.export_failed_spans == 2
    warnings = [r for r in caplog.records if "trace export failed" in r.getMessage()]
    assert len(warnings) == 1


def test_export_failure_relogs_after_recovery_and_names_first_span(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A second outage after the collector accepts a batch logs again, with ids.

    The lifetime-once gate went silent for the rest of the process after the
    first failure, so a recovered-then-dead collector lost traces with no
    log line while ``/health`` degraded on a counter nobody was paging on.
    """
    exporter = telemetry._Exporter.__new__(telemetry._Exporter)
    exporter._lock = threading.Lock()
    exporter._export_failed = 0
    exporter._losing = False
    exporter._url = "http://collector.invalid/v1/traces"
    exporter._resource = {}
    exporter._client_lock = threading.Lock()
    batch = [telemetry.Span("POST /verify", telemetry.KIND_INTERNAL, "a" * 32, "b" * 16, "", 0)]

    class _Collector:
        up = False

        def post(self, *_args: object, **_kwargs: object) -> object:
            if not self.up:
                raise httpx.ConnectError("collector down")
            return httpx.Response(200, request=httpx.Request("POST", exporter._url))

    collector = _Collector()
    exporter._client = collector
    with caplog.at_level(logging.WARNING, logger="rebrew.telemetry"):
        exporter._post(batch)
        exporter._post(batch)
        collector.up = True
        exporter._post(batch)
        collector.up = False
        exporter._post(batch)
    assert exporter.export_failed_spans == 3
    warnings = [r for r in caplog.records if "trace export failed" in r.getMessage()]
    assert len(warnings) == 2
    for warning in warnings:
        assert "a" * 32 in warning.getMessage()
        assert "b" * 16 in warning.getMessage()
        assert "POST /verify" in warning.getMessage()


def test_close_waits_for_in_flight_post_before_closing_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A close whose join times out mid-POST must not close the pooled client
    # under the request: the exporter thread owns create/use, the closer
    # teardown, serialized by ``_client_lock``.
    started = threading.Event()
    release = threading.Event()
    closed_during_post: list[bool] = []

    class _Resp:
        def raise_for_status(self) -> None:
            pass

        def close(self) -> None:
            pass

    class _BlockingClient:
        closed = False

        def post(self, *_args: object, **_kwargs: object) -> _Resp:
            started.set()
            release.wait(10)
            closed_during_post.append(self.closed)
            return _Resp()

        def close(self) -> None:
            self.closed = True

    monkeypatch.setattr(httpx, "Client", lambda **_kwargs: _BlockingClient())
    monkeypatch.setattr(telemetry, "SHUTDOWN_SECONDS", 0.2)
    exporter = telemetry._Exporter("http://localhost:4318", "svc", "1")
    try:
        exporter.submit(telemetry.Span("s", telemetry.KIND_INTERNAL, "a" * 32, "b" * 16, "", 0))
        assert started.wait(5)
        closer = threading.Thread(target=exporter.close, daemon=True)
        closer.start()
        # The join times out (0.2s) mid-POST; the closer waits on the client lock.
        closer.join(2)
        assert closer.is_alive()
        release.set()
        closer.join(5)
        assert not closer.is_alive()
        assert closed_during_post == [False]
    finally:
        release.set()
        exporter._thread.join(5)


def test_close_does_not_hang_when_thread_dead_and_queue_full() -> None:
    # A dead exporter with a full queue frees no slot; the sentinel put must
    # not block close() forever.
    exporter = telemetry._Exporter.__new__(telemetry._Exporter)
    exporter._closed = threading.Event()
    exporter._queue = queue_module.Queue(2)
    exporter._lock = threading.Lock()
    exporter._close_lock = threading.Lock()
    exporter._client_lock = threading.Lock()
    exporter._client = None
    exporter._dropped = 0
    exporter._export_failed = 0
    exporter._thread = threading.Thread(target=lambda: None)
    exporter._thread.start()
    exporter._thread.join(timeout=5)
    assert not exporter._thread.is_alive()
    exporter._queue.put(cast("Any", object()))
    exporter._queue.put(cast("Any", object()))
    closer = threading.Thread(target=exporter.close, daemon=True)
    closer.start()
    closer.join(5)
    assert not closer.is_alive()
