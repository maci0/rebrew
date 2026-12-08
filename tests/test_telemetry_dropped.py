"""Tests for the telemetry exporter's dropped-span self-monitoring.

A saturated trace exporter must not silently lose traces: the drop is
counted and logged once, not once per dropped span, which would spam the
log exactly when the collector is already struggling.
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


def test_close_waits_for_in_flight_post_before_closing_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A close whose join times out mid-POST must not close the pooled
    # client under the request: the exporter thread owns create/use, the
    # closer owns teardown, and ``_client_lock`` serializes the two.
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
        # The join times out (0.2s) while the POST is still blocked; the
        # closer must then wait on the client lock, not close under it.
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
    # An exporter thread that died with a full queue leaves no consumer to
    # free a slot: the sentinel put must not block close() forever.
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
