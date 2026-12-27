"""Tests for ghidra/client.py: SSE parsing and MCP tool calls."""

import contextlib
import json
import logging
from types import SimpleNamespace
from typing import Any, ClassVar, Self

import httpx
import pytest

from rebrew.ghidra.client import _call_mcp_tool, _parse_sse_response


class TestParseSseResponse:
    def test_valid_data_line(self) -> None:
        payload = {"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}
        resp = _parse_sse_response(f"event: message\ndata: {json.dumps(payload)}\n\n")
        assert resp is not None
        assert resp.result == {"ok": True}

    def test_no_space_data_line(self) -> None:
        payload = {"jsonrpc": "2.0", "id": 2, "result": {}}
        resp = _parse_sse_response(f"data:{json.dumps(payload)}\n")
        assert resp is not None
        assert resp.id == 2

    def test_invalid_json_skipped(self) -> None:
        resp = _parse_sse_response("data: {not json\n")
        assert resp is None

    @pytest.mark.parametrize("invalid", [[], {}, 1.5, True])
    def test_malformed_response_fields_are_normalized(self, invalid: Any) -> None:
        """Untrusted JSON cannot put containers or bools in scalar response fields."""
        payload = {"id": invalid, "result": [], "error": {"code": invalid}}
        resp = _parse_sse_response(f"data: {json.dumps(payload)}")
        assert resp is not None
        assert resp.id is None
        assert resp.result is None
        assert resp.error is not None
        assert resp.error.code == -1

    def test_non_integral_error_code_degrades_to_minus_one(self) -> None:
        """``int(12.9)`` must not invent JSON-RPC code 12 from corrupt MCP JSON."""
        payload = {"id": 1, "error": {"code": 12.9, "message": "boom"}}
        resp = _parse_sse_response(f"data: {json.dumps(payload)}")
        assert resp is not None
        assert resp.error is not None
        assert resp.error.code == -1
        assert resp.error.message == "boom"

    def test_no_data_lines(self) -> None:
        assert _parse_sse_response("event: ping\n\n") is None


def _mock_client(status_code: int = 200, text: str = "", content_type: str = "application/json"):
    def _raise_for_status() -> None:
        if status_code >= 400:
            raise httpx.HTTPStatusError(
                f"HTTP {status_code}",
                request=None,
                response=None,  # type: ignore[arg-type]
            )

    resp = SimpleNamespace(
        status_code=status_code,
        text=text,
        headers={"content-type": content_type},
        json=lambda: json.loads(text),
        raise_for_status=_raise_for_status,
        closed=False,
    )

    def _close() -> None:
        resp.closed = True

    resp.close = _close
    resp.iter_bytes = lambda: iter([resp.text.encode("utf-8", errors="surrogatepass")])
    client = SimpleNamespace(post=lambda *a, **k: resp, stream=_streaming(lambda: resp))
    return client, resp


def _streaming(reply: Any) -> Any:
    """A ``client.stream`` stand-in: a context manager yielding ``reply()``, closed on exit."""

    @contextlib.contextmanager
    def stream(*_a: object, **_k: object) -> Any:
        resp = reply()
        try:
            yield resp
        finally:
            close = getattr(resp, "close", None)
            if close is not None:
                close()

    return stream


def _poster(post: Any) -> Any:
    """A client whose ``stream`` answers what *post* returns, streaming its ``text``."""

    def reply(url: str, kwargs: dict[str, Any]) -> Any:
        resp = post(url, **kwargs)
        if not hasattr(resp, "iter_bytes"):
            resp.iter_bytes = lambda: iter([resp.text.encode("utf-8", errors="surrogatepass")])
        return resp

    return SimpleNamespace(
        post=post,
        stream=lambda _method, url, **kwargs: _streaming(lambda: reply(url, kwargs))(),
    )


class TestCallMcpTool:
    @pytest.mark.parametrize("payload", [None, [], True, 4, "bad"])
    def test_non_object_json_is_rejected(self, payload: Any) -> None:
        client, response = _mock_client(text=json.dumps(payload))
        assert _call_mcp_tool(client, "http://x", "get-functions", {}, 1, "") is None
        assert response.closed is True

    @pytest.mark.parametrize("content", [None, True, 4, "bad", {}])
    def test_non_list_content_is_rejected(self, content: Any) -> None:
        client, response = _mock_client(text=json.dumps({"result": {"content": content}}))
        assert _call_mcp_tool(client, "http://x", "get-functions", {}, 1, "") is None
        assert response.closed is True

    def test_json_response(self) -> None:
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"content": [{"type": "text", "text": "ok"}]},
        }
        client, resp = _mock_client(text=json.dumps(payload))
        result = _call_mcp_tool(client, "http://x", "get-functions", {}, 1, "")
        assert result is not None
        assert result.isError is False
        assert [(c.type, c.text) for c in result.content] == [("text", "ok")]
        assert resp.closed is True

    def test_sse_response(self) -> None:
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"content": [{"type": "text", "text": "ok"}]},
        }
        client, _ = _mock_client(
            text=f"data: {json.dumps(payload)}\n\n", content_type="text/event-stream"
        )
        result = _call_mcp_tool(client, "http://x", "get-functions", {}, 1, "")
        assert result is not None
        assert result.isError is False
        assert [(c.type, c.text) for c in result.content] == [("text", "ok")]

    def test_non_200_returns_none(self) -> None:
        client, _ = _mock_client(status_code=500, text="boom")
        assert _call_mcp_tool(client, "http://x", "t", {}, 1, "") is None

    def test_invalid_json_returns_none(self) -> None:
        client, _ = _mock_client(text="{not json")
        assert _call_mcp_tool(client, "http://x", "t", {}, 1, "") is None

    def test_empty_body_returns_none(self) -> None:
        client, _ = _mock_client(text="")
        assert _call_mcp_tool(client, "http://x", "t", {}, 1, "") is None

    def test_jsonrpc_error_returns_none(self) -> None:
        client, _ = _mock_client(
            text=json.dumps({"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "e"}})
        )
        assert _call_mcp_tool(client, "http://x", "t", {}, 1, "") is None


class TestCallMcpToolBranches:
    """Remaining _call_mcp_tool branches: SSE misses, isError, missing content."""

    def test_session_id_header(self) -> None:
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"content": [{"type": "text", "text": "ok"}]},
        }
        captured: dict[str, dict] = {}

        def _post(*a: object, **kw: object) -> object:
            captured["headers"] = kw.get("headers", {})  # type: ignore[assignment]
            return SimpleNamespace(
                status_code=200,
                text=json.dumps(payload),
                headers={"content-type": "application/json"},
                json=lambda: json.loads(json.dumps(payload)),
            )

        client = _poster(_post)
        result = _call_mcp_tool(client, "http://x", "t", {}, 1, "abc123")
        assert result is not None
        assert captured["headers"]["Mcp-Session-Id"] == "abc123"

    @pytest.mark.parametrize("bad_id", ["a\r\nX-Injected: 1", "a\nb", "a b", "é", "a\x7fb"])
    def test_crlf_session_id_is_never_emitted(self, bad_id: str) -> None:
        """A server-supplied id with controls must not become a header."""
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"content": [{"type": "text", "text": "ok"}]},
        }
        captured: dict[str, Any] = {}

        def _post(*a: object, **kw: object) -> object:
            captured["headers"] = kw.get("headers", {})
            return SimpleNamespace(
                status_code=200,
                text=json.dumps(payload),
                headers={"content-type": "application/json"},
                json=lambda: json.loads(json.dumps(payload)),
            )

        client = _poster(_post)
        result = _call_mcp_tool(client, "http://x", "t", {}, 1, bad_id)
        assert result is not None
        assert "Mcp-Session-Id" not in captured["headers"]

    def test_streamed_oversize_body_is_refused_without_full_read(self) -> None:
        """A streamed reply past the cap stops early, not after buffering."""
        import contextlib

        from rebrew.ghidra.client import MAX_MCP_RESPONSE_BYTES

        pulled = 0

        def _gen() -> Any:
            nonlocal pulled
            chunk = b"x" * 65536
            for _ in range(64):  # 4 MiB offered, cap is 1 MiB
                pulled += 1
                yield chunk

        class _StreamResp:
            status_code = 200
            headers: ClassVar[dict[str, str]] = {"content-type": "application/json"}

            def raise_for_status(self) -> None:
                return None

            def iter_bytes(self) -> Any:
                return _gen()

            def close(self) -> None:
                return None

        @contextlib.contextmanager
        def _stream(*a: object, **kw: object) -> Any:
            yield _StreamResp()

        client = SimpleNamespace(stream=_stream, post=lambda *a, **k: None)
        assert _call_mcp_tool(client, "http://x", "t", {}, 1, "") is None
        # 1 MiB cap at 64 KiB chunks: at most 17 pulls, never all 64.
        assert pulled <= MAX_MCP_RESPONSE_BYTES // 65536 + 1

    def test_midstream_read_failure_discards_partial_body(self, caplog: Any) -> None:
        # A dropped connection mid-stream must fail the call, not fall back
        # to the buffered ``content``/``text`` a failed stream may expose.
        import contextlib

        def _gen() -> Any:
            yield b'{"partial": '
            raise ConnectionError("dropped mid-stream")

        class _StreamResp:
            status_code = 200
            headers: ClassVar[dict[str, str]] = {"content-type": "application/json"}
            content = b'{"stale": "buffered"}'
            text = '{"stale": "buffered"}'

            def raise_for_status(self) -> None:
                return None

            def iter_bytes(self) -> Any:
                return _gen()

            def close(self) -> None:
                return None

        @contextlib.contextmanager
        def _stream(*a: object, **kw: object) -> Any:
            yield _StreamResp()

        client = SimpleNamespace(stream=_stream, post=lambda *a, **k: None)
        with caplog.at_level(logging.WARNING, logger="rebrew.ghidra.client"):
            assert _call_mcp_tool(client, "http://x", "t", {}, 1, "") is None
        assert "streamed body read failed" in caplog.text

    def test_init_session_drops_crlf_id(self) -> None:
        from rebrew.ghidra.client import init_mcp_session

        resp = SimpleNamespace(
            headers={"Mcp-Session-Id": "ok\r\nX-Injected: 1"},
            raise_for_status=lambda: None,
        )
        client = _poster(lambda *a, **k: resp)
        assert init_mcp_session(client, "http://x") == ""  # type: ignore[arg-type]

    def test_sse_unparseable_returns_none(self) -> None:
        client, _ = _mock_client(
            text="event: message\ndata: {not json\n\n", content_type="text/event-stream"
        )
        assert _call_mcp_tool(client, "http://x", "t", {}, 1, "") is None

    def test_result_without_content_returns_none(self) -> None:
        client, _ = _mock_client(
            text=json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"ok": True}})
        )
        assert _call_mcp_tool(client, "http://x", "t", {}, 1, "") is None

    def test_iserror_tool_result_returns_none(self) -> None:
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "isError": True,
                "content": [{"type": "text", "text": "symbol not found"}],
            },
        }
        client, _ = _mock_client(text=json.dumps(payload))
        assert _call_mcp_tool(client, "http://x", "t", {}, 1, "") is None

    def test_iserror_without_content_returns_none(self) -> None:
        payload = {"jsonrpc": "2.0", "id": 1, "result": {"isError": True, "content": []}}
        client, _ = _mock_client(text=json.dumps(payload))
        assert _call_mcp_tool(client, "http://x", "t", {}, 1, "") is None

    def test_span_error_redacts_personal_data(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The exported span status must not carry email/URL/home path verbatim."""
        from rebrew import telemetry
        from rebrew.ghidra.client import _post_mcp_tool

        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "isError": True,
                "content": [
                    {
                        "type": "text",
                        "text": (
                            "failed for john.smith@example.com at /home/alice/proj "
                            "via https://user:pass@h/mcp?token=secret"
                        ),
                    }
                ],
            },
        }
        client, _ = _mock_client(text=json.dumps(payload))
        submitted: list[Any] = []

        class _CaptureExporter:
            def submit(self, opened: Any) -> None:
                submitted.append(opened)

        monkeypatch.setattr(telemetry, "_exporter", _CaptureExporter())
        result, _err = _post_mcp_tool(client, "http://x", "t", {}, 1, "")
        assert result is None
        assert len(submitted) == 1
        error = submitted[0].error or ""
        assert "john.smith@example.com" not in error
        assert "/home/alice" not in error
        assert "token=secret" not in error
        assert "user:pass@" not in error


class TestMcpSessionSpans:
    """Session legs are spanned like tools/call: init decides proceed-or-not."""

    def _capture(self, monkeypatch: pytest.MonkeyPatch) -> list[Any]:
        from rebrew import telemetry

        submitted: list[Any] = []

        class _CaptureExporter:
            def submit(self, opened: Any) -> None:
                submitted.append(opened)

        monkeypatch.setattr(telemetry, "_exporter", _CaptureExporter())
        return submitted

    def test_init_success_span(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.ghidra.client import init_mcp_session

        submitted = self._capture(monkeypatch)
        resp = SimpleNamespace(
            status_code=200,
            text="",
            headers={"Mcp-Session-Id": "sess-1"},
            raise_for_status=lambda: None,
        )
        assert init_mcp_session(_poster(lambda *a, **k: resp), "http://x") == "sess-1"
        assert [s.name for s in submitted] == ["ghidra.mcp.initialize"]
        assert submitted[0].error is None
        assert submitted[0].attributes["http.response.status_code"] == 200

    def test_init_failure_span(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import httpx

        from rebrew.ghidra.client import McpError, init_mcp_session

        submitted = self._capture(monkeypatch)

        def _post(*_a: object, **_k: object) -> object:
            raise httpx.ConnectError("conn refused")

        with pytest.raises(McpError):
            init_mcp_session(_poster(_post), "http://x")  # type: ignore[arg-type]
        assert [s.name for s in submitted] == ["ghidra.mcp.initialize"]
        assert submitted[0].error is not None

    def test_end_session_span(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.ghidra.client import end_mcp_session

        submitted = self._capture(monkeypatch)
        fake = _FakeClient([])
        end_mcp_session(fake, "http://x", "sess-9")  # type: ignore[arg-type]
        assert [s.name for s in submitted] == ["ghidra.mcp.session_end"]
        assert submitted[0].error is None


class TestMcpResponseSizeLimit:
    """A tool result is untrusted text rebrew parses into source, so an
    oversized body is refused, not parsed and embedded."""

    def test_declared_content_length_over_limit(self) -> None:
        from rebrew.ghidra.client import MAX_MCP_RESPONSE_BYTES

        payload = {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text"}]}}
        client, _ = _mock_client(text=json.dumps(payload))
        client.post("http://x").headers["content-length"] = str(MAX_MCP_RESPONSE_BYTES + 1)
        assert _call_mcp_tool(client, "http://x", "t", {}, 1, "") is None

    def test_oversized_body_without_declared_length(self) -> None:
        from rebrew.ghidra.client import MAX_MCP_RESPONSE_BYTES, fetch_mcp_tool_raw

        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"content": [{"type": "text", "text": "x" * (MAX_MCP_RESPONSE_BYTES + 1)}]},
        }
        client, _ = _mock_client(text=json.dumps(payload))
        assert fetch_mcp_tool_raw(client, "http://x", "t", {}, 1) is None

    def test_multibyte_body_is_measured_in_utf8_bytes(self) -> None:
        """One code point can be two or three UTF-8 bytes, and the ceiling is bytes."""
        from rebrew.ghidra.client import MAX_MCP_RESPONSE_BYTES, fetch_mcp_tool_raw

        # U+00E9 is two bytes; just over half the limit in characters is over it in bytes.
        text = "é" * (MAX_MCP_RESPONSE_BYTES // 2 + 1)
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"content": [{"type": "text", "text": text}]},
        }
        body = json.dumps(payload, ensure_ascii=False)
        assert len(body) <= MAX_MCP_RESPONSE_BYTES
        client, _ = _mock_client(text=body)
        assert fetch_mcp_tool_raw(client, "http://x", "t", {}, 1) is None

    def test_body_at_limit_is_returned(self) -> None:
        from rebrew.ghidra.client import fetch_mcp_tool_raw

        client = _poster(
            lambda *a, **k: SimpleNamespace(
                status_code=200,
                text=json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {"content": [{"type": "text", "text": '{"x": 1}'}]},
                    }
                ),
                headers={"content-type": "application/json"},
                json=lambda: json.loads(
                    '{"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "{\\"x\\": 1}"}]}}'
                ),
            )
        )
        assert fetch_mcp_tool_raw(client, "http://x", "t", {}, 1) == {"x": 1}


class TestMcpRequestEnvelope:
    """The bytes rebrew puts on the wire against a ReVa MCP server.

    Every other MCP test returns a canned response, so a typo in the
    outgoing tool name, the JSON-RPC method, or the argument keys would
    pass the whole suite and fail only against a live Ghidra.
    """

    @staticmethod
    def _recording_client() -> tuple[Any, list[tuple[Any, ...]], list[dict[str, Any]]]:
        """A client that records every ``post`` (args, kwargs) it receives."""
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"content": [{"type": "text", "text": "x"}]},
        }
        resp = SimpleNamespace(
            status_code=200,
            text=json.dumps(payload),
            headers={"content-type": "application/json"},
            json=lambda: payload,
            closed=False,
        )
        resp.close = lambda: None
        calls: list[tuple[Any, ...]] = []
        sent: list[dict[str, Any]] = []

        def _post(*args: Any, **kwargs: Any) -> Any:
            calls.append((args, kwargs))
            sent.append(kwargs["json"])
            return resp

        return _poster(_post), calls, sent

    def test_envelope_carries_tool_name_arguments_and_id(self) -> None:
        from rebrew.ghidra.client import MCP_REQUEST_TIMEOUT_S

        client, calls, sent = self._recording_client()
        _call_mcp_tool(
            client,
            "http://g:8080/mcp/message",
            "get-decompilation",
            {"programPath": "/t.exe", "functionNameOrAddress": "0x00001000"},
            7,
            "",
        )
        assert len(calls) == 1
        (args, kwargs) = calls[0]
        assert args == ("http://g:8080/mcp/message",)
        assert sent == [
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "get-decompilation",
                    "arguments": {
                        "programPath": "/t.exe",
                        "functionNameOrAddress": "0x00001000",
                    },
                },
            }
        ]
        assert kwargs["timeout"] == MCP_REQUEST_TIMEOUT_S
        assert kwargs["headers"]["Accept"] == "application/json, text/event-stream"
        assert kwargs["headers"]["Content-Type"] == "application/json"

    def test_session_id_header_present_only_when_given(self) -> None:
        client, calls, _ = self._recording_client()
        _call_mcp_tool(client, "http://x", "t", {}, 1, "sess-1")
        _call_mcp_tool(client, "http://x", "t", {}, 2, "")
        with_session, without_session = (kwargs["headers"] for _, kwargs in calls)
        assert with_session["Mcp-Session-Id"] == "sess-1"
        assert "Mcp-Session-Id" not in without_session


class TestFetchMcpTool:
    """fetch_mcp_tool shape handling: single/multi text items, JSON failures."""

    def _client(self, content: list[dict]) -> tuple[SimpleNamespace, SimpleNamespace]:
        payload = {"jsonrpc": "2.0", "id": 1, "result": {"content": content}}
        resp = SimpleNamespace(
            status_code=200,
            text=json.dumps(payload),
            headers={"content-type": "application/json"},
            json=lambda: json.loads(json.dumps(payload)),
        )
        return _poster(lambda *a, **k: resp), resp

    @pytest.mark.parametrize(
        ("content", "expected"),
        [
            ([{"type": "text", "text": '[{"a": 1}]'}], [{"a": 1}]),
            ([{"type": "text", "text": '{"a": 1}'}], [{"a": 1}]),
            (
                [{"type": "text", "text": '{"a": 1}'}, {"type": "text", "text": '{"b": 2}'}],
                [{"a": 1}, {"b": 2}],
            ),
            ([{"type": "text", "text": "oops"}, {"type": "text", "text": "nope"}], []),
            ([{"type": "text", "text": "not json"}], []),
            ([{"type": "image", "text": "x"}], []),
        ],
    )
    def test_text_items_shape(self, content: list[dict], expected: list) -> None:
        from rebrew.ghidra.client import fetch_mcp_tool

        client, _ = self._client(content)
        assert fetch_mcp_tool(client, "http://x", "t", {}, 1) == expected

    def test_call_failure_returns_empty(self) -> None:
        from rebrew.ghidra.client import fetch_mcp_tool

        client, _ = _mock_client(status_code=500, text="boom")
        assert fetch_mcp_tool(client, "http://x", "t", {}, 1) == []


class TestFetchMcpToolRaw:
    """fetch_mcp_tool_raw returns the raw parsed value, not a list wrapper."""

    def _client(self, content: list[dict]) -> SimpleNamespace:
        payload = {"jsonrpc": "2.0", "id": 1, "result": {"content": content}}
        resp = SimpleNamespace(
            status_code=200,
            text=json.dumps(payload),
            headers={"content-type": "application/json"},
            json=lambda: json.loads(json.dumps(payload)),
        )
        return _poster(lambda *a, **k: resp)

    @pytest.mark.parametrize(
        ("content", "expected"),
        [
            ([{"type": "text", "text": '{"x": 1}'}], {"x": 1}),
            ([{"type": "text", "text": "plain text"}], "plain text"),
            (
                [{"type": "text", "text": '{"a": 1}'}, {"type": "text", "text": "2"}],
                [{"a": 1}, 2],
            ),
            ([{"type": "text", "text": "a"}, {"type": "text", "text": "b"}], None),
            ([{"type": "image", "text": "x"}], None),
        ],
    )
    def test_text_items_shape(self, content: list[dict], expected: Any) -> None:
        from rebrew.ghidra.client import fetch_mcp_tool_raw

        client = self._client(content)
        result = fetch_mcp_tool_raw(client, "http://x", "t", {}, 1)
        assert result is expected if expected is None else result == expected

    def test_call_failure_none(self) -> None:
        from rebrew.ghidra.client import fetch_mcp_tool_raw

        client, _ = _mock_client(status_code=500, text="boom")
        assert fetch_mcp_tool_raw(client, "http://x", "t", {}, 1) is None


class TestInitMcpSession:
    def test_returns_session_header(self) -> None:
        from rebrew.ghidra.client import init_mcp_session

        resp = SimpleNamespace(
            status_code=200,
            text="",
            headers={"Mcp-Session-Id": "sess-1"},
            raise_for_status=lambda: None,
        )
        client = _poster(lambda *a, **k: resp)
        assert init_mcp_session(client, "http://x") == "sess-1"

    def test_missing_header_empty(self) -> None:
        from rebrew.ghidra.client import init_mcp_session

        resp = SimpleNamespace(status_code=200, text="", headers={}, raise_for_status=lambda: None)
        client = _poster(lambda *a, **k: resp)
        assert init_mcp_session(client, "http://x") == ""

    def test_connect_error_is_retryable_mcp_error(self) -> None:
        import httpx

        from rebrew.ghidra.client import McpError, init_mcp_session

        def _post(*_a: object, **_k: object) -> object:
            raise httpx.ConnectError("conn refused")

        client = _poster(_post)
        with pytest.raises(McpError, match="Failed to initialize MCP session") as ei:
            init_mcp_session(client, "http://x")  # type: ignore[arg-type]
        assert ei.value.kind == "network"
        assert ei.value.retryable is True
        assert ei.value.status_code is None
        assert isinstance(ei.value.__cause__, httpx.ConnectError)

    def test_http_status_is_mcp_error(self) -> None:
        import httpx

        from rebrew.ghidra.client import McpError, init_mcp_session

        request = httpx.Request("POST", "http://x")
        response = httpx.Response(503, request=request)
        closed = {"n": 0}

        def _raise_for_status() -> None:
            raise httpx.HTTPStatusError("err", request=request, response=response)

        def _close() -> None:
            closed["n"] += 1

        resp = SimpleNamespace(
            status_code=503,
            text="",
            headers={},
            raise_for_status=_raise_for_status,
            close=_close,
        )
        client = _poster(lambda *_a, **_k: resp)
        with pytest.raises(McpError, match="HTTP 503") as ei:
            init_mcp_session(client, "http://x")  # type: ignore[arg-type]
        assert ei.value.kind == "http"
        assert ei.value.status_code == 503
        assert ei.value.retryable is True
        assert closed["n"] == 1


class TestFetchAllPaginated:
    """Pagination drivers fetch_all_symbols / fetch_all_functions."""

    def test_symbols_single_page(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.ghidra.client import fetch_all_symbols

        monkeypatch.setattr(
            "rebrew.ghidra.client.fetch_mcp_tool",
            lambda client, ep, tool, args, rid, session_id="": [
                {"totalCount": 2, "nextStartIndex": 2},
                {"address": "0x1000", "name": "sym_a"},
                {"address": "0x1001", "name": "sym_b"},
            ],
        )
        syms = fetch_all_symbols(None, "http://x", "/prog", "s")  # type: ignore[arg-type]
        assert len(syms) == 2
        assert syms[0]["name"] == "sym_a"

    def test_symbols_multiple_pages(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.ghidra.client import fetch_all_symbols

        pages = [
            [{"totalCount": 4, "nextStartIndex": 2}, {"address": "0x1000", "name": "a"}],
            [{"totalCount": 4, "nextStartIndex": 4}, {"address": "0x1001", "name": "b"}],
        ]

        def _fake(*_a: object, **_k: object) -> list:
            return pages.pop(0) if pages else []

        monkeypatch.setattr("rebrew.ghidra.client.fetch_mcp_tool", _fake)
        syms = fetch_all_symbols(None, "http://x", "/prog", "s", batch_size=1)  # type: ignore[arg-type]
        assert syms == [
            {"address": "0x1000", "name": "a"},
            {"address": "0x1001", "name": "b"},
        ]
        assert pages == []

    def test_symbols_no_metadata_stops(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.ghidra.client import fetch_all_symbols

        monkeypatch.setattr(
            "rebrew.ghidra.client.fetch_mcp_tool",
            lambda client, ep, tool, args, rid, session_id="": [{"address": "0x1000", "name": "a"}],
        )
        assert fetch_all_symbols(None, "http://x", "/prog", "s") == [  # type: ignore[arg-type]
            {"address": "0x1000", "name": "a"}
        ]

    def test_functions_normalizes_fields(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.ghidra.client import fetch_all_functions

        monkeypatch.setattr(
            "rebrew.ghidra.client.fetch_mcp_tool",
            lambda client, ep, tool, args, rid, session_id="": [
                {"totalCount": 1, "nextStartIndex": 1},
                {"address": "0x2000", "name": "func_a", "sizeInBytes": 42},
            ],
        )
        funcs = fetch_all_functions(None, "http://x", "/prog", "s")  # type: ignore[arg-type]
        assert funcs == [{"va": "0x2000", "tool_name": "func_a", "size": 42}]

    def test_functions_non_dict_items_skipped(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.ghidra.client import fetch_all_functions

        monkeypatch.setattr(
            "rebrew.ghidra.client.fetch_mcp_tool",
            lambda client, ep, tool, args, rid, session_id="": [
                "junk",
                {"totalCount": 1},
                {"address": "0x2000", "name": "func_a"},
            ],
        )
        funcs = fetch_all_functions(None, "http://x", "/prog", "s")  # type: ignore[arg-type]
        assert funcs == [{"va": "0x2000", "tool_name": "func_a", "size": 0}]

    def test_sse_data_no_space_invalid_json_skipped(self) -> None:
        """A 'data:' (no space) line with invalid JSON is skipped, later lines parsed."""
        resp = _parse_sse_response('event: x\ndata:{bad json\ndata: {"jsonrpc":"2.0","id":3}\n')
        assert resp is not None
        assert resp.id == 3

    def test_symbols_metadata_without_page_stops(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.ghidra.client import fetch_all_symbols

        monkeypatch.setattr(
            "rebrew.ghidra.client.fetch_mcp_tool",
            lambda client, ep, tool, args, rid, session_id="": [{"totalCount": 5}],
        )
        assert fetch_all_symbols(None, "http://x", "/prog", "s") == []  # type: ignore[arg-type]

    def test_symbols_name_only_entry_collected(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A symbol dict with only 'name' (no 'address') still enters page_syms."""
        from rebrew.ghidra.client import fetch_all_symbols

        monkeypatch.setattr(
            "rebrew.ghidra.client.fetch_mcp_tool",
            lambda client, ep, tool, args, rid, session_id="": [
                "junk",  # non-dict item skipped
                {"totalCount": 1, "nextStartIndex": 1},
                {"name": "sym_only"},
            ],
        )
        syms = fetch_all_symbols(None, "http://x", "/prog", "s")  # type: ignore[arg-type]
        assert syms == [{"name": "sym_only"}]

    def test_functions_metadata_without_page_stops(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.ghidra.client import fetch_all_functions

        monkeypatch.setattr(
            "rebrew.ghidra.client.fetch_mcp_tool",
            lambda client, ep, tool, args, rid, session_id="": [{"totalCount": 5}],
        )
        assert fetch_all_functions(None, "http://x", "/prog", "s") == []  # type: ignore[arg-type]

    def test_item_cap_stops_a_server_without_total_count(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A full page whose metadata omits totalCount pages on, capped by MAX_MCP_ITEMS.

        A missing total leaves the count check unable to stop the walk, so
        without an item bound the list grows to MAX_MCP_PAGES * batch_size
        entries.
        """
        import rebrew.ghidra.client as client

        monkeypatch.setattr(client, "MAX_MCP_ITEMS", 3)
        seen: list[int] = []

        def _fake(_c: object, _ep: object, _tool: object, args: dict, *_a: object, **_k: object):
            start = int(args["startIndex"])
            seen.append(start)
            return [
                {"nextStartIndex": start + 2},
                {"address": f"0x{start:04x}", "name": f"s{start}"},
                {"address": f"0x{start + 1:04x}", "name": f"s{start + 1}"},
            ]

        monkeypatch.setattr(client, "fetch_mcp_tool", _fake)
        syms = client.fetch_all_symbols(None, "http://x", "/prog", "s", batch_size=2)  # type: ignore[arg-type]
        assert len(syms) == 4  # second page reaches the 3-item cap
        assert seen == [0, 2]

    def test_pages_past_a_first_page_without_total_count(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A server that reports no total is walked until a page comes back empty."""
        import rebrew.ghidra.client as client

        pages = [
            [{"nextStartIndex": 2}, {"address": "0x1000", "name": "a"}],
            [{"nextStartIndex": 4}, {"address": "0x1001", "name": "b"}],
        ]
        monkeypatch.setattr(
            client,
            "fetch_mcp_tool",
            lambda *a, **k: pages.pop(0) if pages else [],
        )
        syms = client.fetch_all_symbols(  # type: ignore[arg-type]
            None, "http://x", "/prog", "s", batch_size=2
        )
        assert [s["name"] for s in syms] == ["a", "b"]

    def test_complete_pull_logs_pages_items_and_duration(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """One INFO record closes a walk that ran to the end, with its counts."""
        import rebrew.ghidra.client as client

        pages = [
            [{"nextStartIndex": 2, "totalCount": 4}, {"address": "0x1000", "name": "a"}],
            [{"nextStartIndex": 4, "totalCount": 4}, {"address": "0x1001", "name": "b"}],
        ]
        monkeypatch.setattr(client, "fetch_mcp_tool", lambda *a, **k: pages.pop(0) if pages else [])
        with caplog.at_level(logging.INFO, logger="rebrew.ghidra.client"):
            syms = client.fetch_all_symbols(  # type: ignore[arg-type]
                None, "http://x", "/prog", "s", batch_size=2
            )
        assert len(syms) == 2
        close = [r for r in caplog.records if "pull of /prog" in r.getMessage()]
        assert len(close) == 1
        assert close[0].levelno == logging.INFO
        message = close[0].getMessage()
        assert "get-symbols" in message
        assert "complete" in message
        assert "2 pages" in message
        assert "2 items" in message

    def test_capped_pull_logs_a_warning_not_a_completion(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A walk stopped by a cap reports the cap at WARNING, not as complete."""
        import rebrew.ghidra.client as client

        monkeypatch.setattr(client, "MAX_MCP_ITEMS", 3)
        monkeypatch.setattr(
            client,
            "fetch_mcp_tool",
            lambda _c, _e, _t, args, *_a, **_k: [
                {"nextStartIndex": int(args["startIndex"]) + 2},
                {"address": "0x1", "name": "a"},
                {"address": "0x2", "name": "b"},
            ],
        )
        with caplog.at_level(logging.INFO, logger="rebrew.ghidra.client"):
            client.fetch_all_symbols(  # type: ignore[arg-type]
                None, "http://x", "/prog", "s", batch_size=2
            )
        close = [r for r in caplog.records if "pull of /prog" in r.getMessage()]
        assert len(close) == 1
        assert close[0].levelno == logging.WARNING
        assert "3-item cap" in close[0].getMessage()

    def test_page_cap_and_stalled_server_are_reported(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Every truncated walk names its reason instead of reading as complete."""
        import rebrew.ghidra.client as client

        monkeypatch.setattr(client, "MAX_MCP_PAGES", 2)
        monkeypatch.setattr(
            client,
            "fetch_mcp_tool",
            lambda _c, _e, _t, args, *_a, **_k: [
                {"nextStartIndex": int(args["startIndex"]) + 1},
                {"address": "0x1", "name": "a"},
            ],
        )
        with caplog.at_level(logging.INFO, logger="rebrew.ghidra.client"):
            client.fetch_all_symbols(  # type: ignore[arg-type]
                None, "http://x", "/prog", "s", batch_size=1
            )
        assert any(
            "2-page cap" in r.getMessage()
            for r in caplog.records
            if "pull of /prog" in r.getMessage()
        )

        caplog.clear()
        monkeypatch.setattr(
            client,
            "fetch_mcp_tool",
            lambda _c, _e, _t, _args, *_a, **_k: [
                {"nextStartIndex": 0},
                {"address": "0x1", "name": "a"},
            ],
        )
        with caplog.at_level(logging.INFO, logger="rebrew.ghidra.client"):
            client.fetch_all_symbols(  # type: ignore[arg-type]
                None, "http://x", "/prog", "s", batch_size=1
            )
        stalled = [r for r in caplog.records if "pull of /prog" in r.getMessage()]
        assert len(stalled) == 1
        assert stalled[0].levelno == logging.WARNING
        assert "did not advance nextStartIndex" in stalled[0].getMessage()

    def test_a_pull_that_never_got_a_page_is_not_reported_complete(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """An empty first page is a failed walk, not a completed pull of nothing.

        ``fetch_mcp_tool`` answers ``[]`` for both a finished walk and a
        failure it already logged, so the pagination loop has to say which one
        it saw or an unreachable endpoint reads as an empty program.
        """
        import rebrew.ghidra.client as client

        monkeypatch.setattr(client, "fetch_mcp_tool", lambda *a, **k: [])
        with caplog.at_level(logging.INFO, logger="rebrew.ghidra.client"):
            assert (
                client.fetch_all_symbols(  # type: ignore[arg-type]
                    None, "http://x", "/prog", "s"
                )
                == []
            )
        close = [r for r in caplog.records if "pull of /prog" in r.getMessage()]
        assert len(close) == 1
        assert close[0].levelno == logging.WARNING
        assert "first page" in close[0].getMessage()
        assert "0 items" in close[0].getMessage()

    def test_an_empty_program_is_a_complete_pull(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """``totalCount: 0`` with no rows is a server that answered, not a fault.

        The record above keys on the missing metadata row precisely so this
        case stays INFO: warning on it would page an operator for every empty
        program in a workspace, which is the alert fatigue this record must not
        introduce.
        """
        import rebrew.ghidra.client as client

        monkeypatch.setattr(
            client, "fetch_mcp_tool", lambda *a, **k: [{"totalCount": 0, "nextStartIndex": 0}]
        )
        with caplog.at_level(logging.INFO, logger="rebrew.ghidra.client"):
            assert (
                client.fetch_all_symbols(  # type: ignore[arg-type]
                    None, "http://x", "/prog", "s"
                )
                == []
            )
        close = [r for r in caplog.records if "pull of /prog" in r.getMessage()]
        assert len(close) == 1
        assert close[0].levelno == logging.INFO
        assert "complete" in close[0].getMessage()

    def test_non_positive_batch_size_is_validation_error(self) -> None:
        from rebrew.ghidra.client import McpError, fetch_all_functions, fetch_all_symbols

        for fetch in (fetch_all_symbols, fetch_all_functions):
            with pytest.raises(McpError, match="batch_size must be positive") as ei:
                fetch(None, "http://x", "/prog", "s", batch_size=0)  # type: ignore[arg-type]
            assert ei.value.kind == "validation"
            assert ei.value.retryable is False


class _FakeResp:
    """Scripted HTTP response for apply_commands_via_mcp tests."""

    def __init__(
        self,
        text: str = "",
        *,
        headers: dict | None = None,
        status: int = 200,
    ) -> None:
        self.text = text
        self.headers = headers or {"content-type": "application/json"}
        self.status_code = status
        self.closed = False

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise httpx.HTTPStatusError(
                "err",
                request=None,
                response=None,  # type: ignore[arg-type]
            )

    def json(self) -> Any:
        return json.loads(self.text)

    def iter_bytes(self) -> Any:
        return iter([self.text.encode()])

    def close(self) -> None:
        self.closed = True


class _FakeClient:
    """httpx.Client stand-in: pops scripted responses in order."""

    def __init__(self, script: list[object]) -> None:
        self._script = list(script)
        #: ``Mcp-Session-Id`` of every DELETE (session termination).
        self.deleted: list[str] = []

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> bool:
        return False

    def post(self, *_a: object, **_k: object) -> object:
        item = self._script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def stream(self, *a: object, **k: object) -> Any:
        return _streaming(lambda: self.post(*a, **k))()

    def delete(self, *_a: object, headers: dict[str, str], **_k: object) -> _FakeResp:
        self.deleted.append(headers["Mcp-Session-Id"])
        return _FakeResp(text="")


def _ok_rpc() -> _FakeResp:
    return _FakeResp(text=json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"content": []}}))


def _err_rpc(message: str = "boom", *, is_error: bool = False) -> _FakeResp:
    if is_error:
        return _FakeResp(
            text=json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {"isError": True, "content": [{"type": "text", "text": message}]},
                }
            )
        )
    return _FakeResp(
        text=json.dumps({"jsonrpc": "2.0", "id": 1, "error": {"code": -1, "message": message}})
    )


class TestApplyCommandsViaMcp:
    """Scripted-client coverage for apply_commands_via_mcp."""

    def _cmd(self, tool: str, **args: object) -> dict:
        return {"tool": tool, "args": args}

    def test_session_init_failure_raises(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import httpx

        from rebrew.ghidra.client import McpError, apply_commands_via_mcp

        script: list[object] = [httpx.ConnectError("conn refused")]
        monkeypatch.setattr("httpx.Client", lambda **kw: _FakeClient(script))
        with pytest.raises(McpError, match="Failed to initialize MCP session") as ei:
            apply_commands_via_mcp([self._cmd("create-function", address="0x1000")])
        assert ei.value.kind == "network"
        assert ei.value.retryable is True
        assert ei.value.status_code is None

    def test_no_session_id_warns_and_succeeds(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.ghidra.client import apply_commands_via_mcp

        script: list[object] = [
            _FakeResp(headers={"content-type": "application/json"}),  # init, no session id
            _ok_rpc(),  # initialized notification
            _ok_rpc(),  # the one command
        ]
        monkeypatch.setattr("httpx.Client", lambda **kw: _FakeClient(script))
        success, errors = apply_commands_via_mcp([self._cmd("create-function", address="0x1000")])
        assert (success, errors) == (1, 0)

    def test_success_flow_with_progress_and_rate_limit(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.ghidra.client import apply_commands_via_mcp

        script: list[object] = [
            _FakeResp(headers={"Mcp-Session-Id": "s1"}),  # init
            _ok_rpc(),  # initialized
        ] + [_ok_rpc()] * 100  # 100 create-function commands
        fake = _FakeClient(script)
        monkeypatch.setattr("httpx.Client", lambda **kw: fake)
        cmds = [self._cmd("create-function", address=f"0x{i:x}") for i in range(100)]
        success, errors = apply_commands_via_mcp(cmds)
        assert (success, errors) == (100, 0)
        # The server-side session is terminated, not left to accumulate.
        assert fake.deleted == ["s1"]

    def test_injected_sleep_drives_rate_limit_pause(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The rate-limit pause reads the injected *sleep* seam, not the clock.

        100 commands pause once; a replay passes a stepper so the pause
        advances virtual time instead of waiting it out, and the sequence
        of pauses is the observable record.
        """
        from rebrew.ghidra.client import apply_commands_via_mcp

        script: list[object] = [
            _FakeResp(headers={"Mcp-Session-Id": "s1"}),  # init
            _ok_rpc(),  # initialized
        ] + [_ok_rpc()] * 100
        monkeypatch.setattr("httpx.Client", lambda **kw: _FakeClient(script))
        pauses: list[float] = []
        cmds = [self._cmd("create-function", address=f"0x{i:x}") for i in range(100)]
        success, errors = apply_commands_via_mcp(cmds, sleep=pauses.append)
        assert (success, errors) == (100, 0)
        assert pauses == [0.1]

    def test_phase_transition_and_tool_error_suppression(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.ghidra.client import apply_commands_via_mcp

        script: list[object] = [
            _FakeResp(headers={"Mcp-Session-Id": "s1"}),
            _ok_rpc(),
        ] + [_err_rpc()] * 31  # 31 failing commands of two tools
        monkeypatch.setattr("httpx.Client", lambda **kw: _FakeClient(script))
        cmds = [self._cmd("create-function", address="0x1")] * 30 + [
            self._cmd("create-label", address="0x2")
        ]
        success, errors = apply_commands_via_mcp(cmds)
        assert (success, errors) == (0, 31)

    def test_already_exists_counts_as_success(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.ghidra.client import apply_commands_via_mcp

        script: list[object] = [
            _FakeResp(headers={"Mcp-Session-Id": "s1"}),
            _ok_rpc(),
            _err_rpc("Label already exists", is_error=True),
        ]
        monkeypatch.setattr("httpx.Client", lambda **kw: _FakeClient(script))
        success, errors = apply_commands_via_mcp([self._cmd("create-label", address="0x1000")])
        assert (success, errors) == (1, 0)

    @pytest.mark.parametrize("content", [None, True, 4, "bad", {}])
    def test_non_list_content_is_not_applied(
        self, monkeypatch: pytest.MonkeyPatch, content: Any
    ) -> None:
        from rebrew.ghidra.client import apply_commands_via_mcp

        response = _FakeResp(text=json.dumps({"result": {"content": content}}))
        fake = _FakeClient([_FakeResp(headers={"Mcp-Session-Id": "s1"}), _ok_rpc(), response])
        monkeypatch.setattr("httpx.Client", lambda **kw: fake)
        assert apply_commands_via_mcp([self._cmd("create-function", address="0x1000")]) == (0, 1)
        assert response.closed is True
        assert fake.deleted == ["s1"]

    def test_result_without_content_is_not_applied(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A JSON-RPC success with no tool-result content cannot confirm the op
        landed; it counts as an error rather than as applied."""
        from rebrew.ghidra.client import apply_commands_via_mcp

        no_content = _FakeResp(text=json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}}))
        script: list[object] = [
            _FakeResp(headers={"Mcp-Session-Id": "s1"}),
            _ok_rpc(),
            no_content,
        ]
        monkeypatch.setattr("httpx.Client", lambda **kw: _FakeClient(script))
        success, errors = apply_commands_via_mcp([self._cmd("create-function", address="0x1000")])
        assert (success, errors) == (0, 1)

    def test_struct_failure_retried_and_resolved(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.ghidra.client import apply_commands_via_mcp

        script: list[object] = [
            _FakeResp(headers={"Mcp-Session-Id": "s1"}),
            _ok_rpc(),
            _err_rpc("parse error", is_error=True),  # first attempt fails
            _ok_rpc(),  # retry succeeds
        ]
        monkeypatch.setattr("httpx.Client", lambda **kw: _FakeClient(script))
        cmd = self._cmd("parse-c-structure", address="0x1000", cDefinition="struct A { int x; };")
        success, errors = apply_commands_via_mcp([cmd])
        assert (success, errors) == (1, 0)

    def test_struct_permanent_failure(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Two structs resolve on successive retries. The remaining struct fails permanently."""
        from rebrew.ghidra.client import apply_commands_via_mcp

        script: list[object] = [
            _FakeResp(headers={"Mcp-Session-Id": "s1"}),
            _ok_rpc(),
            # cmd loop: A, B, C all fail
            _err_rpc("no such struct"),
            _err_rpc("no such struct"),
            _err_rpc("no such struct"),
            # retry 0: A, B fail; C resolves → still_failing=[A, B]
            _err_rpc("no such struct"),
            _err_rpc("no such struct"),
            _ok_rpc(),
            # retry 1: A fails; B resolves → still_failing=[A]
            _err_rpc("no such struct"),
            _ok_rpc(),
            # retry 2 (last): A fails → PERMANENT FAIL
            _err_rpc("no such struct"),
        ]
        monkeypatch.setattr("httpx.Client", lambda **kw: _FakeClient(script))
        cmds = [
            self._cmd("parse-c-structure", address="0x1", cDefinition="struct A { int x; };"),
            self._cmd("parse-c-structure", address="0x2", cDefinition="struct B { int y; };"),
            self._cmd("parse-c-structure", address="0x3", cDefinition="struct C { int z; };"),
        ]
        success, errors = apply_commands_via_mcp(cmds)
        # B and C resolve on retry passes; A permanently fails.
        assert (success, errors) == (2, 1)

    def test_permanent_fail_definition_is_literal_not_markup(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # A cDefinition is built from struct names, which a binary or PDB can
        # supply: ``[bold]`` in one must print literally, as the remote error
        # beside it already does, not restyle the terminal.
        from rebrew.ghidra.client import apply_commands_via_mcp

        markup_defn = "struct [bold red]Evil[/bold red] { int x; };"
        script: list[object] = [
            _FakeResp(headers={"Mcp-Session-Id": "s1"}),
            _ok_rpc(),
            # pass 0: all three fail
            _err_rpc("bad struct"),
            _err_rpc("bad struct"),
            _err_rpc("bad struct"),
            # retry pass 1: B resolves (keeps the loop alive)
            _err_rpc("bad struct"),
            _ok_rpc(),
            _err_rpc("bad struct"),
            # retry pass 2: C resolves
            _err_rpc("bad struct"),
            _ok_rpc(),
            # retry pass 3 (last): markup struct fails → PERMANENT FAIL
            _err_rpc("bad struct"),
        ]
        monkeypatch.setattr("httpx.Client", lambda **kw: _FakeClient(script))
        cmds = [
            self._cmd("parse-c-structure", address="0x1", cDefinition=markup_defn),
            self._cmd("parse-c-structure", address="0x2", cDefinition="struct B { int y; };"),
            self._cmd("parse-c-structure", address="0x3", cDefinition="struct C { int z; };"),
        ]
        result = apply_commands_via_mcp(cmds)
        assert (result.success, result.errors) == (2, 1)
        captured = capsys.readouterr()
        out = captured.out + captured.err
        assert "PERMANENT FAIL" in out
        assert "[bold red]Evil[/bold red]" in out

    def test_metadata_next_start_fallback(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """No nextStartIndex in metadata → advances by batch_size and stops at total."""
        from rebrew.ghidra.client import fetch_all_symbols

        pages = [
            [{"totalCount": 2}, {"address": "0x1000", "name": "a"}],
            [{"totalCount": 2}, {"address": "0x1001", "name": "b"}],
            [],  # should not be reached
        ]

        def _fake(*_a: object, **_k: object) -> list:
            return pages.pop(0)

        monkeypatch.setattr("rebrew.ghidra.client.fetch_mcp_tool", _fake)
        syms = fetch_all_symbols(None, "http://x", "/prog", "s", batch_size=1)  # type: ignore[arg-type]
        assert syms == [
            {"address": "0x1000", "name": "a"},
            {"address": "0x1001", "name": "b"},
        ]
        # Walk stopped at totalCount: the empty sentinel page was not consumed.
        assert pages == [[]]

    def test_missing_sse_response_is_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.ghidra.client import apply_commands_via_mcp

        script: list[object] = [
            _FakeResp(headers={"Mcp-Session-Id": "s1"}),
            _ok_rpc(),
            _FakeResp(
                text="event: x\ndata: {bad\n\n", headers={"content-type": "text/event-stream"}
            ),
        ]
        monkeypatch.setattr("httpx.Client", lambda **kw: _FakeClient(script))
        success, errors = apply_commands_via_mcp([self._cmd("create-function", address="0x1")])
        assert (success, errors) == (0, 1)

    def test_iserror_without_content_uses_result(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.ghidra.client import apply_commands_via_mcp

        script: list[object] = [
            _FakeResp(headers={"Mcp-Session-Id": "s1"}),
            _ok_rpc(),
            _FakeResp(
                text=json.dumps(
                    {"jsonrpc": "2.0", "id": 1, "result": {"isError": True, "content": []}}
                )
            ),
        ]
        monkeypatch.setattr("httpx.Client", lambda **kw: _FakeClient(script))
        success, errors = apply_commands_via_mcp([self._cmd("create-function", address="0x1")])
        assert (success, errors) == (0, 1)

    def test_http_error_on_struct_command(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import httpx

        from rebrew.ghidra.client import apply_commands_via_mcp

        script: list[object] = [
            _FakeResp(headers={"Mcp-Session-Id": "s1"}),
            _ok_rpc(),
            httpx.ConnectError("socket closed"),  # cmd loop
            httpx.ConnectError("socket closed"),  # retry 0 → no resolve → break
        ]
        monkeypatch.setattr("httpx.Client", lambda **kw: _FakeClient(script))
        success, errors = apply_commands_via_mcp(
            [self._cmd("parse-c-structure", address="0x1", cDefinition="struct A { int x; };")]
        )
        assert (success, errors) == (0, 1)

    def test_struct_ambiguous_transport_loss_not_retried(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import httpx

        from rebrew.ghidra.client import apply_commands_via_mcp

        # A read timeout may mean the struct landed and the reply was lost;
        # re-POSTing could create it twice, so no retry pass runs.
        script: list[object] = [
            _FakeResp(headers={"Mcp-Session-Id": "s1"}),
            _ok_rpc(),
            httpx.ReadTimeout("reply lost"),
        ]
        fake = _FakeClient(script)
        monkeypatch.setattr("httpx.Client", lambda **kw: fake)
        success, errors = apply_commands_via_mcp(
            [self._cmd("parse-c-structure", address="0x1", cDefinition="struct A { int x; };")]
        )
        assert (success, errors) == (0, 1)
        assert fake._script == []

    def test_http_error_suppression_threshold(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import httpx

        from rebrew.ghidra.client import apply_commands_via_mcp

        script: list[object] = [
            _FakeResp(headers={"Mcp-Session-Id": "s1"}),
            _ok_rpc(),
        ] + [httpx.ConnectError("socket closed")] * 31
        monkeypatch.setattr("httpx.Client", lambda **kw: _FakeClient(script))
        cmds = [self._cmd("set-bookmark", address=f"0x{i:x}") for i in range(31)]
        success, errors = apply_commands_via_mcp(cmds)
        assert (success, errors) == (0, 31)

    def test_empty_body_and_invalid_json_errors(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.ghidra.client import apply_commands_via_mcp

        script: list[object] = [
            _FakeResp(headers={"Mcp-Session-Id": "s1"}),
            _ok_rpc(),
            _FakeResp(text=""),  # empty body
            _FakeResp(text="not json"),  # invalid JSON
        ]
        monkeypatch.setattr("httpx.Client", lambda **kw: _FakeClient(script))
        cmds = [
            self._cmd("create-function", address="0x1"),
            self._cmd("create-function", address="0x2"),
        ]
        success, errors = apply_commands_via_mcp(cmds)
        assert (success, errors) == (0, 2)

    def test_sse_response_and_http_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import httpx

        from rebrew.ghidra.client import McpApplyAborted, apply_commands_via_mcp

        sse_ok = _FakeResp(
            text='data: {"jsonrpc":"2.0","id":1,"result":{"content":[]}}\n\n',
            headers={"content-type": "text/event-stream"},
        )
        script: list[object] = [
            _FakeResp(headers={"Mcp-Session-Id": "s1"}),
            _ok_rpc(),
            sse_ok,  # command ok via SSE body
            httpx.ConnectError("socket closed"),  # command raises HTTPError
        ]
        monkeypatch.setattr("httpx.Client", lambda **kw: _FakeClient(script))
        cmds = [
            self._cmd("set-comment", address="0x1"),
            self._cmd("set-comment", address="0x2"),
        ]
        # The first op landed before the transport died: abort with progress
        # instead of returning counts a fallback would re-apply.
        with pytest.raises(McpApplyAborted) as excinfo:
            apply_commands_via_mcp(cmds)
        assert excinfo.value.applied == 2
        assert excinfo.value.errors == 1


class TestIdempotentSuccess:
    """is_idempotent_success pins the error to the op: same noun/address,
    never a substring match on unrelated errors."""

    def test_label_noun_match_counts(self) -> None:
        from rebrew.ghidra.client import is_idempotent_success

        op = {"tool": "create-label", "args": {"addressOrSymbol": "0x1000"}}
        assert is_idempotent_success(op, "Label already exists") is True

    def test_op_plus_address_match_counts(self) -> None:
        from rebrew.ghidra.client import is_idempotent_success

        op = {"tool": "create-function", "args": {"address": "0x1000"}}
        assert is_idempotent_success(op, "create-function 0x1000: already exists") is True

    def test_different_address_rejected(self) -> None:
        from rebrew.ghidra.client import is_idempotent_success

        op = {"tool": "create-label", "args": {"addressOrSymbol": "0x1000"}}
        assert is_idempotent_success(op, "create-label 0x2000 already exists") is False

    def test_different_operation_rejected(self) -> None:
        from rebrew.ghidra.client import is_idempotent_success

        op = {"tool": "create-label", "args": {"addressOrSymbol": "0x1000"}}
        assert is_idempotent_success(op, "create-function 0x1000 already exists") is False

    def test_different_operation_space_form_rejected(self) -> None:
        """The other op spelled with a space is rejected too (formerly only the
        hyphenated slug matched)."""
        from rebrew.ghidra.client import is_idempotent_success

        op = {"tool": "create-label", "args": {"addressOrSymbol": "0x1000"}}
        assert is_idempotent_success(op, "create function 0x1000 already exists") is False
        assert is_idempotent_success(op, "create_function 0x1000: duplicate") is False

    def test_different_operation_bare_noun_rejected(self) -> None:
        """The server may name the other op without its slug."""
        from rebrew.ghidra.client import is_idempotent_success

        op = {"tool": "create-label", "args": {"addressOrSymbol": "0x1000"}}
        assert is_idempotent_success(op, "function 0x1000 already exists") is False

    def test_padded_address_is_the_same_address(self) -> None:
        """Addresses compare numerically: an op carrying 0x00001000 matches a
        server payload echoing 0x1000."""
        from rebrew.ghidra.client import is_idempotent_success

        op = {"tool": "create-function", "args": {"address": "0x00001000"}}
        assert is_idempotent_success(op, "create-function 0x1000 already exists") is True

    def test_unrelated_error_with_substring_rejected(self) -> None:
        from rebrew.ghidra.client import is_idempotent_success

        op = {"tool": "set-comment", "args": {"addressOrSymbol": "0x1000"}}
        assert is_idempotent_success(op, "failed: output file already exists on disk") is False

    def test_no_marker_rejected(self) -> None:
        from rebrew.ghidra.client import is_idempotent_success

        op = {"tool": "create-label", "args": {"addressOrSymbol": "0x1000"}}
        assert is_idempotent_success(op, "connection reset") is False

    def test_parse_c_structure_duplicate_name_counts(self) -> None:
        """A sync re-push / dependency retry that hits Ghidra's typed
        DuplicateNameException must count as success (type already present)."""
        from rebrew.ghidra.client import is_idempotent_success

        op = {
            "tool": "parse-c-structure",
            "args": {"cDefinition": "struct A { int x; };"},
        }
        assert is_idempotent_success(op, "DuplicateNameException: already exists") is True

    def test_parse_c_structure_structure_noun_counts(self) -> None:
        from rebrew.ghidra.client import is_idempotent_success

        op = {
            "tool": "parse-c-structure",
            "args": {"cDefinition": "struct A { int x; };"},
        }
        assert is_idempotent_success(op, "structure A already exists") is True

    def test_set_comment_noun_counts(self) -> None:
        from rebrew.ghidra.client import is_idempotent_success

        op = {"tool": "set-comment", "args": {"addressOrSymbol": "0x1000"}}
        assert is_idempotent_success(op, "comment already exists at 0x1000") is True

    def test_set_bookmark_noun_counts(self) -> None:
        from rebrew.ghidra.client import is_idempotent_success

        op = {"tool": "set-bookmark", "args": {"addressOrSymbol": "0x1000"}}
        assert is_idempotent_success(op, "bookmark already exists") is True

    def test_prototype_does_not_false_reject_create_function(self) -> None:
        """``set-function-prototype`` shares ``function`` with ``create-function``;
        a valid create-function re-apply still counts."""
        from rebrew.ghidra.client import is_idempotent_success

        op = {"tool": "create-function", "args": {"address": "0x1000"}}
        assert is_idempotent_success(op, "function 0x1000 already exists") is True


class TestApplyAbort:
    """A transport failure after ops landed raises McpApplyAborted (partial
    progress) rather than returning counts the caller would re-apply."""

    def _cmd(self, tool: str, **args: object) -> dict:
        return {"tool": tool, "args": args}

    def test_abort_after_partial_application(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import httpx

        from rebrew.ghidra.client import McpApplyAborted, apply_commands_via_mcp

        script: list[object] = [
            _FakeResp(headers={"Mcp-Session-Id": "s1"}),
            _ok_rpc(),
            _ok_rpc(),  # first op lands
            httpx.ConnectError("conn reset"),  # transport dies on the second
        ]
        monkeypatch.setattr("httpx.Client", lambda **kw: _FakeClient(script))
        cmds = [
            self._cmd("create-function", address="0x1000"),
            self._cmd("create-function", address="0x2000"),
        ]
        with pytest.raises(McpApplyAborted) as excinfo:
            apply_commands_via_mcp(cmds)
        assert excinfo.value.applied == 2  # 1 success + 1 transport error
        assert excinfo.value.errors == 1

    def test_first_op_failure_still_returns_counts(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Nothing applied before the failure: plain (0, 1) counts so the
        caller may fall back safely."""
        import httpx

        from rebrew.ghidra.client import apply_commands_via_mcp

        script: list[object] = [
            _FakeResp(headers={"Mcp-Session-Id": "s1"}),
            _ok_rpc(),
            httpx.ConnectError("conn refused"),  # first op, nothing applied
        ]
        monkeypatch.setattr("httpx.Client", lambda **kw: _FakeClient(script))
        success, errors = apply_commands_via_mcp([self._cmd("create-function", address="0x1000")])
        assert (success, errors) == (0, 1)


class TestEndMcpSession:
    """``end_mcp_session`` releases the server-side session, best-effort."""

    def test_sends_delete_with_session_id(self) -> None:
        from rebrew.ghidra.client import end_mcp_session

        fake = _FakeClient([])
        end_mcp_session(fake, "http://x", "sess-9")  # type: ignore[arg-type]
        assert fake.deleted == ["sess-9"]

    def test_empty_session_id_is_noop(self) -> None:
        from rebrew.ghidra.client import end_mcp_session

        fake = _FakeClient([])
        end_mcp_session(fake, "http://x", "")  # type: ignore[arg-type]
        assert fake.deleted == []

    def test_transport_error_is_swallowed(self) -> None:
        import httpx

        from rebrew.ghidra.client import end_mcp_session

        class _Down:
            calls = 0

            def delete(self, *_a: object, **_k: object) -> None:
                self.calls += 1
                raise httpx.ConnectError("refused")

        down = _Down()
        end_mcp_session(down, "http://x", "sess-9")  # type: ignore[arg-type]
        assert down.calls == 1


class TestEndMcpSessionVisibility:
    """A swallowed termination failure is the only symptom of a leaked session."""

    def test_failure_is_visible_without_a_debug_handler(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """It must not be DEBUG: Python drops those when no handler claims them.

        The failure changes nothing about the caller's result by design, so at
        DEBUG the server-side session is never released and nothing says so.
        """
        import httpx

        from rebrew.ghidra.client import end_mcp_session

        class _Down:
            def delete(self, *_a: object, **_k: object) -> None:
                raise httpx.ConnectError("refused")

        with caplog.at_level(logging.INFO, logger="rebrew.ghidra.client"):
            end_mcp_session(_Down(), "http://x", "sess-9")  # type: ignore[arg-type]
        warned = [r for r in caplog.records if "termination failed" in r.getMessage()]
        assert len(warned) == 1
        assert warned[0].levelno == logging.WARNING
        assert "sess-9" in warned[0].getMessage()


class TestApplyRunSummary:
    """One log record per apply run: volume, duration, and the failure class.

    The console stream stops printing after the first failures, so without
    these records a bulk failure leaves the operator with no way to say what
    broke or how long the run took.
    """

    def _cmd(self, tool: str, **args: object) -> dict:
        return {"tool": tool, "args": args}

    def test_failed_run_logs_counts_duration_and_suppressed_reasons(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        from rebrew.ghidra.client import apply_commands_via_mcp

        caplog.set_level(logging.ERROR, logger="rebrew.ghidra.client")
        script: list[object] = [
            _FakeResp(headers={"Mcp-Session-Id": "s1"}),
            _ok_rpc(),
        ] + [_err_rpc()] * 40
        monkeypatch.setattr("httpx.Client", lambda **kw: _FakeClient(script))
        cmds = [self._cmd("create-function", address=f"0x{i:x}") for i in range(40)]
        success, errors = apply_commands_via_mcp(cmds)
        assert (success, errors) == (0, 40)

        summary = [r for r in caplog.records if "40 of 40 operations failed" in r.getMessage()]
        assert len(summary) == 1
        assert summary[0].levelno == logging.ERROR
        # The console stops printing after 30; the record counts the whole class.
        grouped = [
            r.getMessage() for r in caplog.records if "operations failed: " in r.getMessage()
        ]
        assert len(grouped) == 1
        assert "40 operations failed: create-function: boom" in grouped[0]

    def test_successful_run_logs_duration(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        from rebrew.ghidra.client import apply_commands_via_mcp

        with caplog.at_level(logging.INFO, logger="rebrew.ghidra.client"):
            script: list[object] = [
                _FakeResp(headers={"Mcp-Session-Id": "s1"}),
                _ok_rpc(),
                _ok_rpc(),
            ]
            monkeypatch.setattr("httpx.Client", lambda **kw: _FakeClient(script))
            apply_commands_via_mcp([self._cmd("create-function", address="0x1")])
        assert any("1 operation applied in " in r.getMessage() for r in caplog.records)


class TestMcpNumericLimits:
    _BAD_JSON = '{"value":' + "9" * 5000 + "}"

    def test_sse_skips_oversized_integer_and_reaches_the_response(self) -> None:
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"content": [{"type": "text", "text": "ok"}]},
        }
        body = "data: " + self._BAD_JSON + "\ndata: " + json.dumps(payload) + "\n"
        client, response = _mock_client(text=body, content_type="text/event-stream")
        result = _call_mcp_tool(client, "http://x", "get-functions", {}, 1, "")
        assert result is not None
        assert result.content[0].text == "ok"
        assert response.closed is True

    @pytest.mark.parametrize("raw", [False, True])
    @pytest.mark.parametrize("multiple", [False, True])
    def test_tool_text_uses_existing_malformed_json_fallbacks(
        self, raw: bool, multiple: bool
    ) -> None:
        from rebrew.ghidra import fetch_mcp_tool, fetch_mcp_tool_raw

        content = [{"type": "text", "text": self._BAD_JSON}]
        if multiple:
            content.append({"type": "text", "text": '{"ok":true}'})
        payload = {"jsonrpc": "2.0", "id": 1, "result": {"content": content}}
        client, response = _mock_client(text=json.dumps(payload))
        fetch = fetch_mcp_tool_raw if raw else fetch_mcp_tool
        result = fetch(client, "http://x", "get-functions", {}, 1)
        if multiple:
            assert result == [{"ok": True}]
        elif raw:
            assert result == self._BAD_JSON
        else:
            assert result == []
        assert response.closed is True


def test_mcp_tool_call_sends_traceparent_in_its_client_span() -> None:
    """A tools/call POST carries its span's traceparent, like recompile/LLM legs.

    Without it the ReVa server's spans (if any) start a new trace, so an
    operator pivoting metric -> ghidra.mcp span -> server log hits a dead
    end at the endpoint even though the client span names the failure.
    """
    from contextlib import contextmanager

    from rebrew import telemetry
    from rebrew.ghidra.client import _post_mcp_tool

    captured: dict[str, object] = {}
    spans: list[telemetry.Span] = []
    real_span = telemetry.span

    @contextmanager
    def capturing_span(name: str, **kwargs: object):  # type: ignore[no-untyped-def]
        with real_span(name, **kwargs) as opened:  # type: ignore[arg-type]
            spans.append(opened)
            yield opened

    class _Resp:
        status_code = 200
        headers: ClassVar[dict[str, str]] = {"content-type": "application/json"}

        def iter_bytes(self) -> object:
            return [b'{"result": {"content": [{"type": "text", "text": "ok"}]}}']

    class _Client:
        @contextmanager
        def stream(self, method: str, url: str, **kwargs: object):  # type: ignore[no-untyped-def]
            captured["headers"] = dict(kwargs.get("headers") or {})  # type: ignore[arg-type]
            yield _Resp()

    import rebrew.ghidra.client as ghidra_client

    original = ghidra_client.telemetry.span
    ghidra_client.telemetry.span = capturing_span  # type: ignore[misc]
    try:
        with telemetry.span("test.parent"):
            result = _post_mcp_tool(_Client(), "http://x/mcp", "get-decompilation", {}, 1, "")
    finally:
        ghidra_client.telemetry.span = original  # type: ignore[misc]
    assert result[0] is not None
    client_span = next(s for s in spans if s.name == "ghidra.mcp.get-decompilation")
    assert captured["headers"]["traceparent"] == client_span.traceparent  # type: ignore[index]
