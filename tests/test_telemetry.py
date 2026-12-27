"""Tests for rebrew.telemetry: trace context and OTLP/JSON export, to a collector the test runs."""

from __future__ import annotations

import http.client
import http.server
import json
import os
import sys
import threading
import time
from contextlib import contextmanager
from typing import Any, Self, cast, override
lazy import subprocess
lazy from collections.abc import Generator, Iterator
lazy from pathlib import Path

import httpx
import pytest
from test_ops import TOKEN, WAIT_SECONDS, _rebrew, _start_ops_serve, _worker_dirs

from rebrew import telemetry
from rebrew.compiler.recompile_client import compile_source

TRACE_ID = "4bf92f3577b34da6a3ce929d0e0e4736"
PARENT_ID = "00f067aa0ba902b7"
INBOUND = f"00-{TRACE_ID}-{PARENT_ID}-01"


class _Collector:
    """An OTLP/HTTP collector: keeps every span posted to /v1/traces."""

    def __init__(self) -> None:
        self.spans: list[dict[str, Any]] = []
        #: Handler threads (``ThreadingHTTPServer``) extend; tests clear and
        #: scan. Without this lock a free-threaded or heavily loaded run can
        #: tear the list between ``extend`` and ``named`` / ``clear``.
        self._lock = threading.Lock()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                with outer._lock:
                    for resource in body["resourceSpans"]:
                        for scope in resource["scopeSpans"]:
                            outer.spans.extend(scope["spans"])
                assert self.path == "/v1/traces"
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            @override
            def log_message(self, *_args: Any, **_kwargs: Any) -> None:
                return

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self._thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        self._thread.start()

    def clear_spans(self) -> None:
        """Drop recorded spans under the same lock handlers use to extend."""
        with self._lock:
            self.spans.clear()

    def span_names(self) -> list[str]:
        """Snapshot of span names; safe against concurrent handler extends."""
        with self._lock:
            return [span["name"] for span in self.spans]

    def close(self) -> None:
        """Stop ``serve_forever`` and join before releasing the socket."""
        self.server.shutdown()
        self._thread.join(timeout=WAIT_SECONDS)
        self.server.server_close()

    def named(self, name: str) -> dict[str, Any]:
        deadline = time.monotonic() + WAIT_SECONDS
        names: list[str] = []
        while time.monotonic() < deadline:
            with self._lock:
                for found in self.spans:
                    if found["name"] == name:
                        return found
                names = [span["name"] for span in self.spans]
            time.sleep(0.005)
        raise AssertionError(f"no span {name!r}; saw {names}")


@pytest.fixture
def collector() -> Iterator[_Collector]:
    sink = _Collector()
    yield sink
    sink.close()


def _attributes(wire: dict[str, Any]) -> dict[str, Any]:
    return {a["key"]: next(iter(a["value"].values())) for a in wire["attributes"]}


def test_collector_clear_and_scan_survive_concurrent_posts(collector: _Collector) -> None:
    """Handler threads extend ``spans`` while tests clear and scan it.

    Without the collector lock, free-threaded or heavily loaded runs can tear
    the list between ``extend`` and ``clear_spans`` / ``span_names``.
    """
    from thread_util import join_all

    payload = json.dumps(
        {
            "resourceSpans": [
                {
                    "scopeSpans": [
                        {
                            "spans": [
                                {
                                    "name": "race",
                                    "traceId": TRACE_ID,
                                    "spanId": "00f067aa0ba902b7",
                                    "parentSpanId": "",
                                    "kind": 1,
                                    "attributes": [],
                                }
                            ]
                        }
                    ]
                }
            ]
        }
    ).encode()
    errors: list[BaseException] = []
    errors_lock = threading.Lock()
    stop = threading.Event()

    def _post() -> None:
        try:
            while not stop.is_set():
                conn = http.client.HTTPConnection(
                    "127.0.0.1", collector.server.server_port, timeout=2
                )
                try:
                    conn.request(
                        "POST", "/v1/traces", payload, {"Content-Type": "application/json"}
                    )
                    assert conn.getresponse().status == 200
                finally:
                    conn.close()
        except BaseException as exc:
            with errors_lock:
                errors.append(exc)

    def _clear_and_scan() -> None:
        try:
            for _ in range(200):
                collector.clear_spans()
                # Snapshot under the lock must not raise on a concurrent extend.
                names = collector.span_names()
                assert all(isinstance(name, str) for name in names)
        except BaseException as exc:
            with errors_lock:
                errors.append(exc)

    posters = [threading.Thread(target=_post) for _ in range(4)]
    scanners = [threading.Thread(target=_clear_and_scan) for _ in range(2)]
    for thread in (*posters, *scanners):
        thread.start()
    join_all(scanners, timeout=10)
    stop.set()
    join_all(posters, timeout=10)
    assert errors == []


def test_span_continues_the_inbound_traceparent(collector: _Collector) -> None:
    stop = telemetry.configure(collector.url, "relumea-rebrew", "1.2.3")
    with telemetry.span("POST /op", kind=telemetry.KIND_SERVER, traceparent=INBOUND) as outer:
        outer.set("http.response.status_code", 200)
        with telemetry.span("child") as inner:
            assert inner.traceparent.startswith(f"00-{TRACE_ID}-")
    stop()
    server = collector.named("POST /op")
    child = collector.named("child")
    assert (server["traceId"], server["parentSpanId"], server["kind"]) == (TRACE_ID, PARENT_ID, 2)
    assert (child["traceId"], child["parentSpanId"]) == (TRACE_ID, server["spanId"])
    assert _attributes(server) == {
        "trace_id": TRACE_ID,
        "span_id": server["spanId"],
        "traceparent": f"00-{TRACE_ID}-{server['spanId']}-01",
        "http.response.status_code": "200",
    }


def test_span_duration_survives_a_wall_clock_step(monkeypatch: pytest.MonkeyPatch) -> None:
    """Duration is monotonic elapsed, not wall difference.

    An NTP/manual step back during a span clamped the wall-clock end to the
    start (zero duration); a step forward inflated it. The wire stamps stay
    epoch nanos, anchored at start plus monotonic elapsed.
    """
    wall = [1_000_000_000_000]
    mono = [0]

    class _FakeTime:
        @staticmethod
        def time_ns() -> int:
            return wall[0]

        @staticmethod
        def monotonic_ns() -> int:
            return mono[0]

    monkeypatch.setattr(telemetry, "time", _FakeTime)
    with telemetry.span("op") as opened:
        mono[0] = 2_000_000_000
        wall[0] = wall[0] - 5_000_000_000 + 2_000_000_000
    assert opened.end_ns - opened.start_ns == 2_000_000_000


def test_invalid_traceparent_starts_a_new_trace_and_failure_is_an_error(
    collector: _Collector,
) -> None:
    stop = telemetry.configure(collector.url, "relumea-rebrew", "1.2.3")
    zero = f"00-{'0' * 32}-{PARENT_ID}-01"
    with pytest.raises(RuntimeError), telemetry.span("boom", traceparent=zero):
        raise RuntimeError("secret detail")
    stop()
    wire = collector.named("boom")
    assert wire["traceId"] != "0" * 32 and "parentSpanId" not in wire
    assert wire["status"] == {"code": 2, "message": "RuntimeError"}


def test_export_ignores_ambient_proxy_env(
    collector: _Collector, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The collector is operator-configured: a dead `*_proxy` must not reroute
    # the span POST (cf. `trust_env=False`).
    monkeypatch.setenv("https_proxy", "http://127.0.0.1:9")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    stop = telemetry.configure(collector.url, "relumea-rebrew", "1.2.3")
    with telemetry.span("proxy-bypass"):
        pass
    stop()
    # `named` fails on a missing span; also require this process's trace
    # context, so a stray span cannot prove the proxy was bypassed.
    wire = collector.named("proxy-bypass")
    assert wire["name"] == "proxy-bypass" and wire.get("traceId") not in (None, "0" * 32)


def test_configure_refuses_a_bad_endpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("REBREW_OTLP_ALLOW_HTTP", raising=False)
    for bad in (
        "file:///x",
        "collector:4318",
        "http://user:pw@host:4318",
        "http://:pw@host:4318",
        # Plain http to a remote collector sends spans unencrypted.
        "http://collector.example.com:4318",
    ):
        with pytest.raises(ValueError, match="REBREW_OTLP_ENDPOINT"):
            telemetry.configure(bad, "s", "v")


def test_configure_takes_plain_http_to_a_remote_collector_on_opt_in(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """An engine calling configure directly (recoverage) honours the same opt-in."""
    monkeypatch.setenv("REBREW_OTLP_ALLOW_HTTP", "1")
    with caplog.at_level("WARNING", logger="rebrew.telemetry"):
        stop = telemetry.configure("http://otelcol.invalid:4318", "s", "v")
    stop()
    assert [r.getMessage() for r in caplog.records] == [
        "OTLP endpoint http://otelcol.invalid:4318 is plain http: spans travel unencrypted "
        "(allowed by REBREW_OTLP_ALLOW_HTTP)"
    ]
    # The retained warning redacts personal data in the endpoint itself
    # (URL query or a home-directory path), like every other log egress.
    caplog.clear()
    with caplog.at_level("WARNING", logger="rebrew.telemetry"):
        stop = telemetry.configure(
            "http://otelcol.invalid:4318/home/alice/traces?token=secret", "s", "v"
        )
    stop()
    warned = caplog.records[-1].getMessage()
    assert "alice" not in warned
    assert "token=secret" not in warned
    monkeypatch.setenv("REBREW_OTLP_ALLOW_HTTP", "maybe")
    with pytest.raises(ValueError, match="REBREW_OTLP_ALLOW_HTTP"):
        telemetry.configure("http://otelcol.invalid:4318", "s", "v")


def test_export_worker_survives_http_protocol_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    posted = threading.Event()
    calls = 0
    closed: list[bool] = []

    class _OkResp:
        def raise_for_status(self) -> None:
            return

        def close(self) -> None:
            closed.append(True)

    class _FakeClient:
        def __init__(self, **kwargs: Any) -> None:
            self._kwargs = kwargs

        def post(self, *args: Any, **kwargs: Any) -> _OkResp:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise httpx.RemoteProtocolError("malformed collector response")
            posted.set()
            return _OkResp()

        def close(self) -> None:
            return

    monkeypatch.setattr(httpx, "Client", _FakeClient)
    stop = telemetry.configure("https://collector.invalid", "relumea-rebrew", "1.2.3")
    exporter = telemetry._current_exporter()
    assert exporter is not None
    try:
        with telemetry.span("first"):
            pass
        deadline = time.monotonic() + 2
        while exporter.export_failed_spans == 0 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert exporter.export_failed_spans == 1
        assert exporter._thread.is_alive()
        with telemetry.span("second"):
            pass
        assert posted.wait(2)
        assert closed == [True]
    finally:
        stop()


def test_concurrent_close_closes_pooled_client_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    closes = 0
    lock = threading.Lock()

    class _CountingClient:
        def __init__(self, **kwargs: Any) -> None:
            pass

        def post(self, *args: Any, **kwargs: Any) -> _OkResp2:
            return _OkResp2()

        def close(self) -> None:
            nonlocal closes
            with lock:
                closes += 1

    class _OkResp2:
        def raise_for_status(self) -> None:
            return

        def close(self) -> None:
            return

    monkeypatch.setattr(httpx, "Client", _CountingClient)
    stop = telemetry.configure("https://collector.invalid", "relumea-rebrew", "1.2.3")
    exporter = telemetry._current_exporter()
    assert exporter is not None
    with telemetry.span("only"):
        pass
    # Deadline-bounded: export thread creates client lazily on first post.
    deadline = time.monotonic() + 2
    while getattr(exporter, "_client", None) is None and time.monotonic() < deadline:
        time.sleep(0.01)
    from thread_util import join_all

    threads = [threading.Thread(target=stop) for _ in range(4)]
    for thread in threads:
        thread.start()
    join_all(threads, timeout=10)
    assert closes == 1
    assert not exporter._thread.is_alive()


class _Resp:
    status_code = 200
    content = b"OBJ"
    text = ""

    def __init__(self, body: Any) -> None:
        self._body = body
        self.headers: dict[str, str] = {}

    def json(self) -> Any:
        return self._body

    def close(self) -> None:
        return


def test_compile_request_carries_a_child_traceparent(
    collector: _Collector, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent: list[dict[str, str]] = []

    class Client:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def post(self, url: str, json: Any = None, headers: Any = None, **_: Any) -> _Resp:
            sent.append(dict(headers or {}))
            return _Resp({"status": "ok", "artifact_url": "/api/v1/artifacts/x.obj"})

        def get(self, url: str, **_: Any) -> _Resp:
            return _Resp(None)

    real_client = httpx.Client

    def _client_factory(**kwargs: Any) -> Any:
        # The exporter's pooled client is created lazily in _post and must
        # reach the real collector; only compile_source's client is faked.
        # Telemetry posts carry no headers, so record only headered calls.
        return Client()

    monkeypatch.setattr(httpx, "Client", _client_factory)
    stop = telemetry.configure(collector.url, "relumea-rebrew", "1.2.3")
    exporter = telemetry._current_exporter()
    assert exporter is not None
    exporter._client = real_client(timeout=3.0, trust_env=False)
    with telemetry.span("POST /rebrew.verify.cli", kind=telemetry.KIND_SERVER, traceparent=INBOUND):
        assert compile_source("http://svc", "msvc-6.0", "int f(void){}", ["/c"]).ok
    stop()
    client_span = collector.named("recompile.compile")
    assert sent[0]["traceparent"] == f"00-{TRACE_ID}-{client_span['spanId']}-01"
    assert client_span["kind"] == 3
    assert client_span["parentSpanId"] == collector.named("POST /rebrew.verify.cli")["spanId"]
    assert _attributes(client_span) == {
        "trace_id": TRACE_ID,
        "span_id": client_span["spanId"],
        "traceparent": sent[0]["traceparent"],
        "rebrew.compiler": "msvc-6.0",
        "http.response.status_code": "200",
    }


@contextmanager
def _serving(tmp_path: Path, endpoint: str) -> Generator[int]:
    filestore, workspace = _worker_dirs(tmp_path)
    process, port = _start_ops_serve(
        _rebrew("ops"),
        env={**os.environ, "REBREW_OPS_TOKEN": TOKEN, "REBREW_OTLP_ENDPOINT": endpoint},
        extra_args=("--filestore", str(filestore), "--workspace", str(workspace)),
    )
    try:
        yield port
    finally:
        process.terminate()
        process.wait(timeout=WAIT_SECONDS)


@pytest.fixture(scope="module")
def shared_ops_server(
    tmp_path_factory: pytest.TempPathFactory,
) -> Generator[tuple[int, _Collector]]:
    """One ``rebrew ops serve`` subprocess + collector shared by ops-span tests."""
    sink = _Collector()
    root = tmp_path_factory.mktemp("telemetry-ops-serve")
    try:
        with _serving(root, sink.url) as port:
            yield port, sink
    finally:
        sink.close()


def test_ops_request_is_a_span_in_the_callers_trace(
    shared_ops_server: tuple[int, _Collector],
) -> None:
    port, collector = shared_ops_server
    collector.clear_spans()
    body = json.dumps({"code": "ww==", "va": 4096, "arch": "x86_64"})
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
    connection.request(
        "POST",
        "/rebrew.disassemble_bytes",
        body,
        {
            "Authorization": f"Bearer {TOKEN}",
            "Content-Type": "application/json",
            "traceparent": INBOUND,
        },
    )
    assert connection.getresponse().status == 200
    connection.close()
    wire = collector.named("POST /rebrew.disassemble_bytes")
    assert (wire["traceId"], wire["parentSpanId"], wire["kind"]) == (TRACE_ID, PARENT_ID, 2)
    assert _attributes(wire)["http.route"] == "/rebrew.disassemble_bytes"
    assert _attributes(wire)["http.response.status_code"] == "200"


def test_serve_refuses_an_invalid_endpoint_at_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from typer.testing import CliRunner

    from rebrew.ops import app as ops_app

    filestore, workspace = _worker_dirs(tmp_path)
    monkeypatch.setenv("REBREW_OPS_TOKEN", TOKEN)
    monkeypatch.setenv("REBREW_OTLP_ENDPOINT", "collector:4318")
    result = CliRunner().invoke(
        ops_app,
        [
            "serve",
            "--port",
            "0",
            "--filestore",
            str(filestore),
            "--workspace",
            str(workspace),
        ],
    )
    assert result.exit_code == 2, result.output
    assert "REBREW_OTLP_ENDPOINT must be an http or https URL" in result.output


class TestServePlainHttpCollector:
    """An in-cluster collector on plain http (``http://otelcol:4318``) needs an explicit opt-in."""

    ENDPOINT = "http://otelcol.invalid:4318"

    def _serve(self, tmp_path: Path, extra: dict[str, str]) -> tuple[subprocess.Popen[str], int]:
        filestore, workspace = _worker_dirs(tmp_path)
        return _start_ops_serve(
            _rebrew("ops"),
            env={
                **os.environ,
                "REBREW_OPS_TOKEN": TOKEN,
                "REBREW_OTLP_ENDPOINT": self.ENDPOINT,
                **extra,
            },
            extra_args=("--filestore", str(filestore), "--workspace", str(workspace)),
        )

    def test_refused_without_the_opt_in(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.ops import app as ops_app

        filestore, workspace = _worker_dirs(tmp_path)
        monkeypatch.setenv("REBREW_OPS_TOKEN", TOKEN)
        monkeypatch.setenv("REBREW_OTLP_ENDPOINT", self.ENDPOINT)
        monkeypatch.delenv("REBREW_OTLP_ALLOW_HTTP", raising=False)
        result = CliRunner().invoke(
            ops_app,
            [
                "serve",
                "--port",
                "0",
                "--filestore",
                str(filestore),
                "--workspace",
                str(workspace),
            ],
        )
        assert result.exit_code == 2
        assert "plain http is refused" in result.output
        assert "REBREW_OTLP_ALLOW_HTTP=1" in result.output

    def test_served_with_the_opt_in_and_one_warning(self, tmp_path: Path) -> None:
        process, port = self._serve(tmp_path, {"REBREW_OTLP_ALLOW_HTTP": "1"})
        try:
            deadline = time.monotonic() + WAIT_SECONDS
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
            while True:
                assert process.poll() is None, "rebrew ops serve exited"
                assert time.monotonic() < deadline, "rebrew ops serve did not start"
                try:
                    connection.connect()
                    break
                except OSError:
                    time.sleep(0.005)
            connection.request("GET", "/health", headers={"Authorization": f"Bearer {TOKEN}"})
            assert connection.getresponse().status == 200
            connection.close()
        finally:
            process.terminate()
            _, stderr = process.communicate(timeout=WAIT_SECONDS)
        # Startup lines consumed while _start_ops_serve waited for the port.
        stderr = getattr(process, "stderr_prefix", "") + stderr
        assert stderr.count(self.ENDPOINT) == 1, stderr
        assert "unencrypted" in stderr


def _run_main_in_process(
    args: list[str],
    env: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> tuple[int, str, str]:
    from rebrew.app.main import main

    for key, value in env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(sys, "argv", ["rebrew", *args])
    with pytest.raises(SystemExit) as exited:
        main()
    captured = capsys.readouterr()
    code = exited.value.code if isinstance(exited.value.code, int) else 0
    return code, captured.out, captured.err


def test_a_command_continues_the_traceparent_it_was_handed(
    collector: _Collector,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, _out, err = _run_main_in_process(
        ["schema"],
        {"TRACEPARENT": INBOUND, "REBREW_OTLP_ENDPOINT": collector.url},
        monkeypatch,
        capsys,
    )
    assert code == 0, err
    wire = collector.named("rebrew schema")
    assert (wire["traceId"], wire["parentSpanId"]) == (TRACE_ID, PARENT_ID)
    assert wire["kind"] == 1
    # A clean exit is not a failure: the span carries the exit code and no
    # error status, so a parent trace stays green for a successful command.
    assert _attributes(wire)["rebrew.exit_code"] == "0"
    assert "status" not in wire


def test_a_failing_command_fails_its_span_with_the_exit_code(
    collector: _Collector,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, _out, err = _run_main_in_process(
        ["bogus-command"],
        {"TRACEPARENT": INBOUND, "REBREW_OTLP_ENDPOINT": collector.url},
        monkeypatch,
        capsys,
    )
    assert code == 2, err
    wire = collector.named("rebrew unknown")
    assert wire["status"] == {"code": 2, "message": "exit 2"}
    assert _attributes(wire)["rebrew.exit_code"] == "2"


def test_exported_span_redacts_personal_data(collector: _Collector) -> None:
    # The OTLP exporter is the one egress every span crosses: a name, string
    # attribute, or failure message built from request-derived text must not
    # carry an email, URL query/userinfo, or home path to the collector.
    stop = telemetry.configure(collector.url, "relumea-rebrew", "1.2.3")
    try:
        with telemetry.span(
            "ghidra.mcp.tool_for_jane.doe@example.com", kind=telemetry.KIND_CLIENT
        ) as opened:
            opened.set("ghidra.tool", "x john@example.com")
            opened.set("user:alice@example.com", "bob@example.com")
            opened.set("http.route", "/home/alice/x?token=secret")
            opened.set("rebrew.exit_code", 0)
            opened.fail("failed for john@example.com /home/alice https://user:p@h/p?token=x")
    finally:
        stop()
    wire = collector.spans[-1]
    assert "jane.doe" not in wire["name"]
    assert "example.com" not in wire["name"]
    attrs = _attributes(wire)
    # Attribute keys are caller-chosen too: a key built from
    # request-derived text must not carry personal data to the collector.
    assert "user:[redacted-email]" in attrs
    assert attrs["ghidra.tool"] == "x [redacted-email]"
    assert "alice" not in attrs["http.route"]
    assert attrs["rebrew.exit_code"] == "0"
    message = wire["status"]["message"]
    assert "john@example.com" not in message
    assert "/home/alice" not in message
    assert "token=x" not in message
    assert "user:p@" not in message


def test_resource_attributes_redact_personal_data() -> None:
    # The resource attributes ride the same batch POST as every span:
    # a caller-supplied service or version carrying personal data must
    # not cross to the collector verbatim either.
    started: list[Any] = []

    class _Thread:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def start(self) -> None:
            started.append(True)

    original = telemetry.threading.Thread
    telemetry.threading.Thread = _Thread  # ty: ignore[invalid-assignment]
    try:
        built = telemetry._Exporter(
            "https://collector.example", "svc john@example.com", "v1 /home/alice/x"
        )
    finally:
        telemetry.threading.Thread = original
    attrs = {
        a["key"]: a["value"]["stringValue"]
        for a in cast("list[dict[str, Any]]", built._resource["attributes"])
    }
    assert "john@example.com" not in attrs["service.name"]
    assert "alice" not in attrs["service.version"]
    assert started == [True]


def test_span_name_excludes_positional_operands() -> None:
    from rebrew.app.main import _span_name

    assert _span_name(["schema"]) == "rebrew schema"
    # A positional operand is operator-supplied text (a home-directory path,
    # a VA, a name); it must never reach an exported span name.
    assert _span_name(["test", "/home/jane.doe/secret.c"]) == "rebrew test"
    assert _span_name(["skeleton", "0x401000"]) == "rebrew skeleton"
    assert _span_name(["source", "rename", "0x401000"]) == "rebrew source rename"
    assert _span_name(["bogus", "x"]) == "rebrew unknown"


def test_a_command_without_a_traceparent_exports_nothing(
    collector: _Collector,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, _out, err = _run_main_in_process(
        ["schema"],
        {"REBREW_OTLP_ENDPOINT": collector.url, "TRACEPARENT": ""},
        monkeypatch,
        capsys,
    )
    assert code == 0, err
    assert collector.span_names() == []


def test_run_rebrew_hands_its_open_span_to_the_child(
    tmp_path: Path, collector: _Collector, monkeypatch: pytest.MonkeyPatch
) -> None:
    from rebrew import ops

    monkeypatch.setenv("REBREW_OTLP_ENDPOINT", collector.url)
    stop = telemetry.configure(collector.url, "relumea-rebrew", "1.2.3")
    with telemetry.span("POST /rebrew.verify.cli", kind=telemetry.KIND_SERVER, traceparent=INBOUND):
        ops.run_rebrew(["schema"], tmp_path, WAIT_SECONDS)
    stop()
    server = collector.named("POST /rebrew.verify.cli")
    child = collector.named("rebrew schema")
    assert (child["traceId"], child["parentSpanId"]) == (TRACE_ID, server["spanId"])


def _child_run(config: Any, request: Any) -> dict[str, Any]:
    return {"ok": True}


def _child_answer(config: Any, name: str, run: Any, request: Any) -> dict[str, Any]:
    result: dict[str, Any] = run(config, request)
    return result


def test_supervised_child_exports_its_span_under_the_calls_trace(
    tmp_path: Path, collector: _Collector, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A ceilings op runs in a forked child: its span must still leave the worker.

    The child scrubs its environment to CHILD_ENVIRONMENT, so without the
    OTLP endpoint and the call's traceparent handed to it explicitly its
    spans (a compiling child's recompile client span) never export, while
    the server span claims a trace that then has a hole where the child ran.
    Driven through _child_main directly: supervision itself (ceilings
    proved on this host) is test_ops' subject, not telemetry's.  It runs in
    a child process because it sets RLIMIT_CPU/RLIMIT_AS and clears
    os.environ in the calling process: in the pytest worker that kills a
    worker past 30 CPU seconds and leaks into later tests. Spawn, not
    forkserver: starting the shared fork server here, without the supervised
    ops preload, fails every later supervised op on this worker.
    """
    import multiprocessing

    from rebrew.ops import supervise

    monkeypatch.setenv("REBREW_OTLP_ENDPOINT", collector.url)
    filestore, workspace = _worker_dirs(tmp_path)
    from rebrew.ops.core import WorkerConfig

    (tmp_path / "call").mkdir()
    config = WorkerConfig(filestore, workspace, scratch=tmp_path / "call")
    stop = telemetry.configure(collector.url, "relumea-rebrew", "1.2.3")
    with telemetry.span(
        "POST /rebrew.rename_identifier", kind=telemetry.KIND_SERVER, traceparent=INBOUND
    ):
        handed = telemetry.child_environment()
        server_span = telemetry.current()
        assert server_span is not None
        server_span_id = server_span.span_id
    stop()

    context = multiprocessing.get_context("spawn")
    receiver, sender = context.Pipe(duplex=False)
    ceilings = supervise.Ceilings(cpu_seconds=30, address_space_bytes=536870912)
    environment = {"REBREW_OTLP_ENDPOINT": collector.url, **handed}
    process = context.Process(
        target=supervise._child_main,
        args=(
            sender,
            config,
            "rebrew.rename_identifier",
            _child_run,
            ceilings,
            {},
            _child_answer,
            None,
            20,
            None,
            environment,
            False,
        ),
    )
    process.start()
    sender.close()
    try:
        assert receiver.poll(WAIT_SECONDS), "the child sent no answer"
        message = receiver.recv()
    finally:
        process.join(WAIT_SECONDS)
        if process.exitcode is None:
            process.kill()
            process.join(WAIT_SECONDS)
        assert process.exitcode is not None, "child process still running after kill"
    assert process.exitcode == 0
    assert message[0] == "reply"
    child = collector.named("rebrew.rename_identifier")
    assert child["traceId"] == TRACE_ID
    assert child["parentSpanId"] == server_span_id


def test_non_post_request_is_a_server_span(tmp_path: Path, collector: _Collector) -> None:
    """A health probe carries a trace like a POST: its access line names it.

    Before this, GET /health (and every 404/405 refusal) logged
    ``trace_id=-`` and exported nothing, so the probe an operator pivots
    from was the one request with no span to open.
    """
    import threading

    import httpx

    from rebrew.ops import OpsServer, WorkerConfig

    stop = telemetry.configure(collector.url, "relumea-rebrew", "1.2.3")
    try:
        with OpsServer(("127.0.0.1", 0), WorkerConfig(), "t" * 32, 1) as server:
            thread = threading.Thread(
                target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
            )
            thread.start()
            try:
                resp = httpx.get(
                    f"http://127.0.0.1:{server.server_address[1]}/health",
                    headers={"traceparent": INBOUND, "Authorization": "Bearer " + "t" * 32},
                    timeout=5,
                )
            finally:
                server.shutdown()
                thread.join(timeout=5)
    finally:
        stop()
    assert resp.status_code == 200
    server_span = collector.named("GET /health")
    assert server_span["traceId"] == TRACE_ID
    assert server_span["parentSpanId"] == INBOUND.split("-")[2]
    attrs = {a["key"]: a["value"].get("stringValue") for a in server_span["attributes"]}
    assert attrs["http.route"] == "/health"


def test_non_finite_float_attribute_reads_as_zero() -> None:
    """JSON cannot represent NaN/Infinity, so OTLP doubleValue sanitizes them.

    A span attribute set to ``float("nan")`` used to reach ``doubleValue``
    verbatim; the exporter POST then failed JSON encoding for the whole
    batch, losing every span in it.
    """
    for bad in (float("nan"), float("inf"), float("-inf")):
        assert telemetry._value(bad) == {"doubleValue": 0.0}
    assert telemetry._value(1.5) == {"doubleValue": 1.5}
    dumped = json.dumps(telemetry._value(float("nan")), allow_nan=False)
    assert json.loads(dumped) == {"doubleValue": 0.0}


def test_child_environment_is_empty_outside_a_span() -> None:
    assert telemetry.child_environment() == {}
    with telemetry.span("x", traceparent=INBOUND) as opened:
        assert telemetry.child_environment() == {"TRACEPARENT": opened.traceparent}


def test_compile_reads_export_client_spans_under_the_caller(
    collector: _Collector, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The artifact GET and the discovery reads export client spans.

    Only the compile POST was spanned, so a remote call that failed in its
    second half (the artifact download after a billed 200, or the feature
    probe gating the POST) left a trace with a hole where the dependency
    failed.  The reads join the caller's trace by context and send the
    client span's traceparent, like the compile POST, so the service
    joins the trace on the download and discovery legs too.
    """
    sent: list[dict[str, Any]] = []

    class _Resp:
        status_code = 200
        content = b"OBJ"
        text = ""

        def __init__(self, body: Any) -> None:
            self._body = body
            self.headers: dict[str, str] = {}

        def json(self) -> Any:
            return self._body

        def close(self) -> None:
            return

    class Client:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def post(self, url: str, json: Any = None, headers: Any = None, **_: Any) -> _Resp:
            return _Resp({"status": "ok", "artifact_url": "/api/v1/artifacts/x.obj"})

        def get(self, url: str, headers: Any = None, **_: Any) -> _Resp:
            sent.append({"url": url, "headers": headers})
            if url.endswith("/api/v1/features"):
                return _Resp({"features": ["include-bundles"]})
            return _Resp(None)

    # The exporter's pooled client must reach the real collector; compile_source's must not.
    real_client = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kwargs: Client())
    stop = telemetry.configure(collector.url, "relumea-rebrew", "1.2.3")
    exporter = telemetry._current_exporter()
    assert exporter is not None
    exporter._client = real_client(timeout=3.0, trust_env=False)
    import rebrew.compiler.recompile_client as recompile_client

    recompile_client._feature_services.pop("http://svc", None)
    with telemetry.span("POST /rebrew.verify.cli", kind=telemetry.KIND_SERVER, traceparent=INBOUND):
        assert compile_source(
            "http://svc",
            "msvc-6.0",
            "int f(void){}",
            ["/c"],
            includes={"x.h": "int x;"},
        ).ok
    stop()
    artifact = collector.named("recompile.artifact")
    features = collector.named("recompile.features")
    server_span = collector.named("POST /rebrew.verify.cli")
    assert artifact["kind"] == features["kind"] == 3
    assert artifact["parentSpanId"] == server_span["spanId"]
    assert features["parentSpanId"] == server_span["spanId"]
    assert _attributes(artifact)["http.route"] == "/api/v1/artifacts"
    for entry in sent:
        sent_parent = (entry["headers"] or {}).get("traceparent", "")
        assert sent_parent.startswith(f"00-{TRACE_ID}-") and sent_parent.endswith("-01")


def test_ops_health_request_is_a_span_in_the_callers_trace(
    shared_ops_server: tuple[int, _Collector],
) -> None:
    # GET /health took the spanless _not_post path: access line trace_id=-,
    # and a caller's traceparent link was lost, unlike POST.
    port, collector = shared_ops_server
    collector.clear_spans()
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
    connection.request(
        "GET",
        "/health",
        headers={"Authorization": f"Bearer {TOKEN}", "traceparent": INBOUND},
    )
    assert connection.getresponse().status == 200
    connection.close()
    wire = collector.named("GET /health")
    assert (wire["traceId"], wire["parentSpanId"], wire["kind"]) == (TRACE_ID, PARENT_ID, 2)
    assert _attributes(wire)["http.route"] == "/health"
    assert _attributes(wire)["http.response.status_code"] == "200"

    # _not_post_traced wrapped _not_post's own span: two KIND_SERVER spans
    # exported per probe, indistinguishable by name.
    assert collector.span_names() == ["GET /health"]


def test_ops_draining_health_is_not_up() -> None:
    """A draining server refuses new calls, so /health must not read "up".

    The status code carries it too: probes read HTTP status, not the body,
    so a draining server answering 200 keeps receiving routed calls.
    """
    from rebrew.ops import OpsServer, WorkerConfig

    with OpsServer(("127.0.0.1", 0), WorkerConfig(), TOKEN, 1) as server:
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        thread.start()
        port = server.server_address[1]
        auth = {"Authorization": f"Bearer {TOKEN}"}
        try:
            # request_stop() also ends serve_forever, so no probe could be
            # answered; set its drain flag to test the accepted-probe path.
            server.request_stop()
            thread.join(timeout=WAIT_SECONDS)
            assert not thread.is_alive()
            server._draining = True
            serving = threading.Thread(
                target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
            )
            serving.start()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
            conn.request("GET", "/health", headers=auth)
            resp = conn.getresponse()
            status = resp.status
            payload = json.loads(resp.read())
            conn.close()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
            conn.request("GET", "/metrics", headers=auth)
            metrics = conn.getresponse().read().decode()
            conn.close()
            server.shutdown()
            serving.join(timeout=WAIT_SECONDS)
        finally:
            server.shutdown()
            thread.join(timeout=WAIT_SECONDS)
    assert status == 503
    assert payload["status"] == "draining"
    assert "rebrew_ops_draining 1" in metrics


def test_latency_ns_from_ms_rejects_nonfinite_and_negative() -> None:
    """NaN raised in round(), inf saturated, negatives inverted the sum."""
    assert telemetry.latency_ns_from_ms(float("nan")) == 0
    assert telemetry.latency_ns_from_ms(float("inf")) == 0
    assert telemetry.latency_ns_from_ms(float("-inf")) == 0
    assert telemetry.latency_ns_from_ms(-1.5) == 0
    # Huge int past float range saturates; bool is not 1ms.
    assert telemetry.latency_ns_from_ms(10**400) == round(telemetry.MAX_LATENCY_MS * 1_000_000)
    assert telemetry.latency_ns_from_ms(True) == 0
    assert telemetry.latency_ns_from_ms(1.005) == 1_005_000


def test_replayed_child_record_keeps_its_trace_id() -> None:
    """A supervised child's record re-emitted by the worker pivots to its span.

    The child captures ids at emit (:func:`telemetry.stamp_log_record`);
    the worker replays the record after the child's span closed, so the
    correlated formatter must prefer the captured ids over its (empty)
    live context, and fall back to live context for unstamped records.
    """
    import logging

    from rebrew.ops.core import CorrelatedFormatter, stamp_request

    records: list[logging.LogRecord] = []

    class _Capture(logging.Handler):
        @override
        def emit(self, record: logging.LogRecord) -> None:
            telemetry.stamp_log_record(record, lambda: "-")
            records.append(record)

    handler = _Capture()
    demo = logging.getLogger("rebrew.demo_replay")
    demo.handlers = [handler]
    demo.setLevel(logging.WARNING)
    demo.propagate = False
    try:
        with telemetry.span("demo.op", kind=telemetry.KIND_INTERNAL) as opened:
            trace_id = opened.trace_id
            demo.warning("compile cache unavailable, compiling uncached")
    finally:
        demo.handlers = []
        demo.propagate = True
    assert records
    # Worker context: stamped request, no open span.
    stamp_request("r42")
    try:
        fmt = telemetry.utc_formatter(telemetry.SERVER_LOG_TIME_FORMAT, cls=CorrelatedFormatter)
        line = fmt.format(records[0])
    finally:
        stamp_request("-")
    assert f"r42 {trace_id} " in line
    assert "compile cache unavailable" in line
