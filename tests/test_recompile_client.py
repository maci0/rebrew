"""Tests for rebrew.compiler.recompile_client and the recompile backend selection."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Self
lazy from collections.abc import Generator

import httpx
import pytest

import rebrew.compiler.compile as compile_mod
from rebrew.compiler.compile import _compile_via_recompile, recompile_url
from rebrew.compiler.recompile_client import (
    _ANSWERS,
    _ANY_CODE,
    RecompileError,
    _AnswerRule,
    _same_origin_artifact_url,
    compile_source,
)
from rebrew.config import DEFAULT_RECOMPILE_CONCURRENCY, DEFAULT_RECOMPILE_RETRIES


def test_unknown_recompile_error_kind_is_rejected() -> None:
    with pytest.raises(ValueError, match="RecompileError kind"):
        RecompileError("boom", kind="bogus")  # type: ignore[arg-type]


def test_every_recompile_error_kind_is_constructible() -> None:
    from typing import get_args

    from rebrew.compiler.recompile_client import RECOMPILE_ERROR_KINDS, RecompileErrorKind

    assert frozenset(get_args(RecompileErrorKind)) == RECOMPILE_ERROR_KINDS
    for kind in RECOMPILE_ERROR_KINDS:
        assert RecompileError("boom", kind=kind).kind == kind  # type: ignore[arg-type]


class _Resp:
    def __init__(
        self,
        status_code: int,
        *,
        json_body: Any = None,
        content: bytes = b"",
        text: str = "",
        headers: Any = None,
    ) -> None:
        self.status_code = status_code
        self._json = json_body
        self.content = content
        self.text = text
        self.headers = dict(headers or {})
        self.closed = False

    def json(self) -> Any:
        if self._json is None:
            raise ValueError("not json")
        return self._json

    def close(self) -> None:
        self.closed = True


class TestHttpProtocols:
    """The reply contract a consumer's test double has to satisfy."""

    def test_reply_without_content_is_rejected(self) -> None:
        """``obj_bytes`` comes off ``.content``; a stand-in without it is a bug.

        Typing the reply is what surfaces this at check time instead of
        handing a consumer a ``RecompileResult.obj_bytes`` holding whatever
        stand-in attribute happened to share the name.
        """
        from rebrew.compiler.recompile_client import HttpResponse

        class _NoContent:
            status_code = 200
            text = ""

            def json(self) -> Any:
                return {"status": "ok"}

        assert not isinstance(_NoContent(), HttpResponse)


def _no_listing(url: str) -> _Resp | None:
    """A service without ``GET /api/v1/compilers`` (404): nothing is held back."""
    return (
        _Resp(404, json_body={"detail": "Not Found"}) if url.endswith("/api/v1/compilers") else None
    )


class _FakeClient:
    """Stand-in for ``httpx.Client``; records calls, replays canned replies.

    It has no compiler listing, as recompile before the route; those reads are not recorded.
    """

    def __init__(self, post: Any, get: Any = None) -> None:
        self._post = post
        self._get = get
        self.calls: list[tuple[str, str]] = []

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> bool:
        return False

    def post(
        self,
        url: str,
        json: Any = None,
        headers: Any = None,
        follow_redirects: bool = False,
    ) -> Any:
        self.calls.append(("post", url))
        if isinstance(self._post, Exception):
            raise self._post
        return self._post

    def get(self, url: str, headers: Any = None, follow_redirects: bool = False) -> Any:
        if (listing := _no_listing(url)) is not None:
            return listing
        self.calls.append(("get", url))
        if isinstance(self._get, Exception):
            raise self._get
        return self._get


def _patch(monkeypatch: pytest.MonkeyPatch, post: Any, get: Any = None) -> _FakeClient:
    client = _FakeClient(post, get)
    monkeypatch.setattr(httpx, "Client", lambda **kwargs: client)
    return client


def _sequence_client(
    monkeypatch: pytest.MonkeyPatch, posts: list[_Resp], gets: list[_Resp] | None = None
) -> _FakeClient:
    """Install a client replaying *posts* and *gets* in order."""
    replies = gets or []

    class _SeqClient(_FakeClient):
        def post(
            self,
            url: str,
            json: Any = None,
            headers: Any = None,
            follow_redirects: bool = False,
        ) -> Any:
            self.calls.append(("post", url))
            return posts.pop(0)

        def get(self, url: str, headers: Any = None, follow_redirects: bool = False) -> Any:
            if (listing := _no_listing(url)) is not None:
                return listing
            self.calls.append(("get", url))
            return replies.pop(0)

    client = _SeqClient(None)
    monkeypatch.setattr(httpx, "Client", lambda **kwargs: client)
    return client


class TestCompileSource:
    @pytest.mark.parametrize("status", ["ok", "error"])
    def test_contradictory_reply_cannot_establish_a_verdict(self, status: str) -> None:
        body = {"status": status, "error_code": "toolchain_failure", "artifact_url": "/out.obj"}
        client = _FakeClient(_Resp(200, json_body=body), _Resp(200, content=b"OBJ"))
        with pytest.raises(RecompileError) as caught:
            compile_source(
                "https://compiler.invalid",
                "msvc-6.0",
                "int f(void){}",
                [],
                client=client,
                retries=0,
            )
        assert caught.value.kind == "protocol"
        assert caught.value.cost == "unknown"
        assert [method for method, _url in client.calls] == ["post"]

    def test_ok_downloads_the_artifact(self, monkeypatch: pytest.MonkeyPatch) -> None:
        body = {
            "status": "ok",
            "artifact_url": "/api/v1/artifacts/x.obj",
            "compiler_version": "12.0",
        }
        post = _Resp(200, json_body=body)
        get = _Resp(200, content=b"OBJ")
        client = _patch(monkeypatch, post, get)

        res = compile_source("http://svc/", "msvc-6.0", "int f(void){}", ["/c"])

        assert res.ok and res.obj_bytes == b"OBJ"
        assert res.compiler_version == "12.0"
        assert post.closed and get.closed
        # relative artifact_url is joined onto the base, trailing slash stripped
        assert client.calls == [
            ("post", "http://svc/api/v1/compile"),
            ("get", "http://svc/api/v1/artifacts/x.obj"),
        ]

    def test_execution_provenance_is_carried_verbatim_or_absent(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        execution = {"status": "admitted", "kind": "image", "digest": "sha256:abc"}
        body = {"status": "ok", "artifact_url": "/api/v1/artifacts/x.obj", "execution": execution}
        _patch(monkeypatch, _Resp(200, json_body=body), _Resp(200, content=b"OBJ"))
        assert (
            compile_source("http://svc/", "msvc-6.0", "int f(void){}", ["/c"]).execution
            == execution
        )
        body = {"status": "ok", "artifact_url": "/api/v1/artifacts/x.obj"}
        _patch(monkeypatch, _Resp(200, json_body=body), _Resp(200, content=b"OBJ"))
        assert compile_source("http://svc/", "msvc-6.0", "int f(void){}", ["/c"]).execution is None

    def test_toolchain_failure_is_not_ok(self, monkeypatch: pytest.MonkeyPatch) -> None:
        body = {"status": "error", "error_code": "toolchain_failure", "log": "syntax error"}
        _patch(monkeypatch, _Resp(200, json_body=body))
        res = compile_source("http://svc", "msvc-6.0", "bad", [])
        assert res.ok is False
        assert res.log == "syntax error"
        assert res.obj_bytes is None
        assert res.execution is None
        assert res.to_dict() == {
            "ok": False,
            "log": "syntax error",
            "compiler_version": None,
        }

    @pytest.mark.parametrize(
        "code",
        ["capacity", "timeout", "runner_unavailable", "publish_failed", "provenance_unavailable"],
    )
    def test_infrastructure_failure_is_a_service_error(
        self, monkeypatch: pytest.MonkeyPatch, code: str
    ) -> None:
        """recompile answers its own failures with HTTP 200 and an ``error_code``.

        They were read as the compiler rejecting the source, so verify recorded
        COMPILE_ERROR over the function and nothing retried.  recompile's client
        rules (rule 5) retry capacity, runner_unavailable and publish_failed; a
        timeout or an unadmitted pin is final.
        """
        body = {"status": "error", "error_code": code, "log": "server at capacity (max 4)"}
        _patch(monkeypatch, _Resp(200, json_body=body))
        with pytest.raises(RecompileError, match=f"could not compile \\({code}\\)") as ei:
            # capacity and runner_unavailable are waited out first; the waits are not real.
            compile_source("http://svc", "msvc-6.0", "int f(void){}", [], sleep=[].append)
        assert ei.value.kind == "service"
        assert ei.value.error_code == code
        assert ei.value.retryable is (code in {"capacity", "runner_unavailable", "publish_failed"})
        assert ei.value.cost == "free"
        assert ei.value.to_dict()["error_code"] == code

    @pytest.mark.parametrize("code", ["missing_artifact", "replay_rejected"])
    def test_store_failure_is_a_service_error_that_is_not_retried(
        self, monkeypatch: pytest.MonkeyPatch, code: str
    ) -> None:
        body = {"status": "error", "error_code": code, "log": "job id is already associated"}
        client = _patch(monkeypatch, _Resp(200, json_body=body))
        sleeps: list[float] = []
        with pytest.raises(RecompileError) as ei:
            compile_source("http://svc", "msvc-6.0", "x", [], retries=2, sleep=sleeps.append)
        assert (ei.value.kind, ei.value.error_code, ei.value.retryable) == ("service", code, False)
        assert len(client.calls) == 1 and sleeps == []

    @pytest.mark.parametrize("code", [None, "", "new_kind", ["capacity"], {"a": 1}])
    def test_failure_without_a_known_code_is_a_protocol_error(
        self, monkeypatch: pytest.MonkeyPatch, code: Any
    ) -> None:
        """Without a known code the reply cannot say whose failure it was, nor whether
        it was billed: an unreadable reply, resent under the same key."""
        body: dict[str, Any] = {"status": "error", "log": "x"}
        if code is not None:
            body["error_code"] = code
        _patch(monkeypatch, _Resp(200, json_body=body))
        with pytest.raises(RecompileError, match="error_code") as ei:
            compile_source("http://svc", "msvc-6.0", "x", [])
        assert (ei.value.kind, ei.value.retryable) == ("protocol", True)
        assert ei.value.cost == "unknown"

    def test_infrastructure_failure_is_retried_as_a_new_attempt(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The refused attempt is over: the retry sends a new key.

        A hosted recompile keeps a capacity refusal under its key, so a retry
        with the same key would read the refusal back.
        """
        keys: list[str] = []
        refusal = {"status": "error", "error_code": "capacity", "log": "server at capacity"}
        replies = [
            _Resp(200, json_body=refusal),
            _Resp(200, json_body={"status": "ok", "artifact_url": "/api/v1/artifacts/x.obj"}),
        ]

        class _Keyed(_FakeClient):
            def post(self, url: str, json: Any = None, headers: Any = None, **_: Any) -> Any:
                keys.append(headers["Idempotency-Key"])
                return replies.pop(0)

        client = _Keyed(None, _Resp(200, content=b"OBJ"))
        sleeps: list[float] = []
        res = compile_source(
            "http://svc", "msvc-6.0", "x", [], client=client, retries=1, sleep=sleeps.append
        )
        assert res.ok and res.obj_bytes == b"OBJ"
        assert len(keys) == 2 and keys[0] != keys[1]
        assert sleeps == [0.25]

    @pytest.mark.parametrize(("code", "retryable"), [("capacity", True), ("timeout", False)])
    def test_emit_assembly_retries_only_a_compile_that_never_ran(
        self, monkeypatch: pytest.MonkeyPatch, code: str, retryable: bool
    ) -> None:
        """Same rule as the HTTP statuses: an older service may have kept the listing."""
        body = {"status": "error", "error_code": code, "log": "x"}
        _patch(monkeypatch, _Resp(200, json_body=body))
        with pytest.raises(RecompileError) as ei:
            compile_source("http://svc", "msvc-6.0", "x", [], emit_assembly=True, sleep=[].append)
        assert ei.value.retryable is retryable

    def test_http_error_raises(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _patch(monkeypatch, _Resp(500, text="boom"))
        with pytest.raises(RecompileError, match="HTTP 500") as ei:
            compile_source("http://svc", "msvc-6.0", "int f(void){}", [])
        assert ei.value.kind == "http"
        assert ei.value.status_code == 500
        assert ei.value.retryable is True

    def test_remote_body_personal_data_is_redacted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # The reply body is third-party text reaching a retained error and
        # the re-raised exception: an email, a home path, or a URL query in
        # it must not survive verbatim (key redaction alone left them).
        _patch(
            monkeypatch,
            _Resp(
                500,
                text="failed for john.smith@example.com at /home/alice/f.c "
                "https://h/p?token=secret",
            ),
        )
        with pytest.raises(RecompileError, match="HTTP 500") as ei:
            compile_source("http://svc", "msvc-6.0", "int f(void){}", [])
        message = str(ei.value)
        assert "john.smith" not in message
        assert "/home/alice" not in message
        assert "token=secret" not in message
        # A failed compile's log field is the same egress.
        body = {
            "status": "error",
            "error_code": "toolchain_failure",
            "log": "see john.smith@example.com /home/alice/f.c",
        }
        _patch(monkeypatch, _Resp(200, json_body=body))
        res = compile_source("http://svc", "msvc-6.0", "bad", [])
        assert res.ok is False
        assert "john.smith" not in res.log
        assert "/home/alice" not in res.log

    def test_http_4xx_is_not_retryable(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _patch(monkeypatch, _Resp(422, text="bad flags"))
        with pytest.raises(RecompileError) as ei:
            compile_source("http://svc", "msvc-6.0", "int f(void){}", [])
        assert ei.value.kind == "http"
        assert ei.value.status_code == 422
        assert ei.value.retryable is False

    def test_unreachable_raises(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _patch(monkeypatch, httpx.ConnectError("refused"))
        with pytest.raises(RecompileError, match="unreachable") as ei:
            compile_source("http://svc", "msvc-6.0", "int f(void){}", [])
        assert ei.value.kind == "network"
        assert ei.value.status_code is None
        assert ei.value.retryable is True

    def test_configured_url_personal_data_is_redacted(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The configured base URL is operator-supplied text the validation
        # and unreachable errors carry to callers and retained errors:
        # userinfo, a URL query, and a home path in it must not survive.
        bad_url = "https://user:pass@svc/home/alice/x?token=secret"
        with pytest.raises(RecompileError, match="recompile base URL") as ei:
            compile_source("not a url " + bad_url, "msvc-6.0", "int f(void){}", [])
        message = str(ei.value)
        assert "alice" not in message
        assert "token=secret" not in message
        assert "user:pass@" not in message
        _patch(monkeypatch, httpx.ConnectError("refused"))
        with pytest.raises(RecompileError, match="unreachable") as ei2:
            compile_source(bad_url, "msvc-6.0", "int f(void){}", [])
        message2 = str(ei2.value)
        assert "alice" not in message2
        assert "token=secret" not in message2

    def test_flag_caps_are_enforced(self, monkeypatch: pytest.MonkeyPatch) -> None:
        with pytest.raises(RecompileError, match="too many flags") as ei:
            compile_source("http://svc", "msvc-6.0", "x", ["/c"] * 65)
        assert ei.value.kind == "validation"
        assert ei.value.retryable is False
        with pytest.raises(RecompileError, match="flag too long") as ei2:
            compile_source("http://svc", "msvc-6.0", "x", ["/" + "a" * 300])
        assert ei2.value.kind == "validation"
        # The service caps the NFC form's UTF-8 bytes, not Python characters.
        # The slash plus 200 two-byte code points is 401 bytes: counting
        # characters posted it and the service answered 422.
        with pytest.raises(RecompileError, match="401 > 256 UTF-8 bytes") as ei3:
            compile_source("http://svc", "msvc-6.0", "x", ["/" + "é" * 200])
        assert ei3.value.kind == "validation"
        # A decomposed spelling whose composed form fits is sent composed, the
        # form the service fingerprints, so the posted flag is under the cap.
        sent: dict[str, Any] = {}

        class _Recording(_FakeClient):
            def post(self, url: str, json: Any = None, headers: Any = None, **_: Any) -> Any:
                sent["flags"] = json["flags"]
                return _Resp(422, text="stop before the artifact")

        monkeypatch.setattr(httpx, "Client", lambda **kwargs: _Recording(None))
        decomposed = "/" + "e\u0301" * 100
        assert len(decomposed.encode("utf-8")) > 256
        with pytest.raises(RecompileError, match="HTTP 422"):
            compile_source("http://svc", "msvc-6.0", "x", [decomposed])
        assert sent["flags"] == ["/" + "é" * 100]

    def test_invalid_base_url_fails_fast(self) -> None:
        with pytest.raises(RecompileError, match="http\\(s\\)") as ei:
            compile_source("ftp://svc", "msvc-6.0", "x", [])
        assert ei.value.kind == "validation"
        assert ei.value.retryable is False

    @pytest.mark.parametrize(
        ("source", "flags", "named"),
        [
            # A cp1252 comment read with surrogateescape, as compile_to_obj reads it.
            (
                b"/* caf\xe9 */ int f(void){return 0;}".decode("utf-8", "surrogateescape"),
                [],
                "source",
            ),
            ("int f(void){return 0;}", ["/D" + b"\xe9".decode("utf-8", "surrogateescape")], "flag"),
        ],
    )
    def test_text_that_is_not_utf8_is_refused_before_any_request(
        self, monkeypatch: pytest.MonkeyPatch, source: str, flags: list[str], named: str
    ) -> None:
        """The service compiles UTF-8 text only, so the request could never be sent.

        httpx raised ``UnicodeEncodeError`` while encoding the body, which the
        client reported as an unreachable service and retried.
        """
        client = _patch(monkeypatch, _Resp(200, json_body={"status": "ok"}))
        sleeps: list[float] = []
        with pytest.raises(RecompileError, match=f"{named} is not UTF-8") as ei:
            compile_source("http://svc", "msvc-6.0", source, flags, retries=2, sleep=sleeps.append)
        assert ei.value.kind == "validation"
        assert ei.value.retryable is False
        assert client.calls == [] and sleeps == []

    def test_retries_retryable_http_then_succeeds(self, monkeypatch: pytest.MonkeyPatch) -> None:
        body = {
            "status": "ok",
            "artifact_url": "/api/v1/artifacts/x.obj",
            "compiler_version": "12.0",
        }
        client = _sequence_client(
            monkeypatch,
            [_Resp(503, text="busy"), _Resp(200, json_body=body)],
            [_Resp(200, content=b"OBJ")],
        )
        sleeps: list[float] = []
        monkeypatch.setattr(
            "rebrew.compiler.recompile_client.time.sleep", lambda s: sleeps.append(s)
        )
        res = compile_source("http://svc/", "msvc-6.0", "int f(void){}", ["/c"], retries=1)
        assert res.ok and res.obj_bytes == b"OBJ"
        assert len([c for c in client.calls if c[0] == "post"]) == 2
        assert sleeps == [0.25]  # first retry: base * 2**0

    def test_injected_sleep_carries_the_retry_backoff(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The backoff goes through the injected clock, so a replay needs no real wait."""
        body = {
            "status": "ok",
            "artifact_url": "/api/v1/artifacts/x.obj",
            "compiler_version": "12.0",
        }
        _sequence_client(
            monkeypatch,
            [_Resp(503, text="busy"), _Resp(200, json_body=body)],
            [_Resp(200, content=b"OBJ")],
        )
        naps: list[float] = []
        res = compile_source(
            "http://svc/", "msvc-6.0", "int f(void){}", ["/c"], retries=1, sleep=naps.append
        )
        assert res.ok and res.obj_bytes == b"OBJ"
        assert naps == [0.25]

    def test_a_retry_is_logged_with_attempt_delay_and_cause(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A failing remote backend must not back off in silence.

        The line is what tells an operator which dependency faulted, how many
        attempts are left, and how long the run is about to wait.  A 502 spends
        the retries; a 503 is a wait (TestCapacityWaits).
        """
        posts = [_Resp(502, text="bad gateway") for _ in range(3)]
        _sequence_client(monkeypatch, posts)
        with (
            caplog.at_level(logging.WARNING, logger="rebrew.compiler.recompile_client"),
            pytest.raises(RecompileError),
        ):
            compile_source(
                "http://svc/",
                "msvc-6.0",
                "int f(void){}",
                ["/c"],
                retries=2,
                sleep=lambda _s: None,
            )
        lines = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
        assert len(lines) == 3
        assert "http://svc" in lines[0]
        assert "attempt 1/3" in lines[0] and "attempt 2/3" in lines[1]
        assert "http 502" in lines[0]
        assert "retrying in 0.25 s" in lines[0] and "retrying in 0.50 s" in lines[1]
        # The exhausted run closes with its own record; otherwise a run that
        # gave up looks like one still waiting for the announced retry.
        assert "gave up after 3 attempts" in lines[2]
        assert "http 502" in lines[2]

    def test_a_terminal_failure_is_logged_without_any_retry(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """``retries=0`` (the batch default) must still leave a record.

        The retry lines only exist between attempts, so a single-shot call
        against a backend that is down logged nothing: the caller turned the
        raise into a per-source compile error and the log stream — the one a
        batch or GA run is read through — could not name the faulting
        dependency.
        """
        client = _FakeClient(_Resp(500, text="down"))
        monkeypatch.setattr(httpx, "Client", lambda **kwargs: client)
        with (
            caplog.at_level(logging.WARNING, logger="rebrew.compiler.recompile_client"),
            pytest.raises(RecompileError),
        ):
            compile_source("http://svc/", "msvc-6.0", "int f(void){}", ["/c"])
        lines = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
        assert len(lines) == 1
        assert "gave up after 1 attempt" in lines[0]
        assert "http://svc" in lines[0]
        assert "http 500" in lines[0]

    def test_retries_artifact_get_without_repost(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """After a successful compile POST, retries must not re-POST.

        ``emit_assembly=True`` appends a train.jsonl row per successful
        compile; a lost artifact GET must only re-download.
        """
        body = {
            "status": "ok",
            "artifact_url": "/api/v1/artifacts/x.obj",
            "compiler_version": "12.0",
            "log": "",
        }
        posts = [_Resp(200, json_body=body)]
        gets = [_Resp(503, text="busy"), _Resp(200, content=b"OBJ")]

        class _SeqClient(_FakeClient):
            def post(
                self,
                url: str,
                json: Any = None,
                headers: Any = None,
                follow_redirects: bool = False,
            ) -> Any:
                self.calls.append(("post", url))
                assert json.get("emit_assembly") is True
                return posts.pop(0)

            def get(self, url: str, headers: Any = None, follow_redirects: bool = False) -> Any:
                self.calls.append(("get", url))
                return gets.pop(0)

        client = _SeqClient(None)
        monkeypatch.setattr(httpx, "Client", lambda **kwargs: client)
        sleeps: list[float] = []
        monkeypatch.setattr(
            "rebrew.compiler.recompile_client.time.sleep", lambda s: sleeps.append(s)
        )
        res = compile_source(
            "http://svc/",
            "msvc-6.0",
            "int f(void){}",
            ["/c"],
            emit_assembly=True,
            retries=1,
        )
        assert res.ok and res.obj_bytes == b"OBJ"
        assert [c[0] for c in client.calls] == ["post", "get", "get"]
        assert sleeps == [0.25]

    @pytest.mark.parametrize(
        "first",
        [_Resp(502, text="bad gateway"), httpx.ReadTimeout("lost reply")],
        ids=["http-502", "read-timeout"],
    )
    def test_emit_assembly_resends_the_same_key_after_a_lost_reply(
        self, monkeypatch: pytest.MonkeyPatch, first: Any
    ) -> None:
        """A 5xx or lost reply may follow a billed compile: the same key asks the
        service for that compile's outcome (recompile's client rules, rule 3), and
        a key no answer settled is unsettled."""

        class _SeqClient(_FakeClient):
            def post(
                self,
                url: str,
                json: Any = None,
                headers: Any = None,
                follow_redirects: bool = False,
            ) -> Any:
                self.calls.append(("post", url))
                if isinstance(first, Exception):
                    raise first
                return first

        client = _SeqClient(None)
        monkeypatch.setattr(httpx, "Client", lambda **kwargs: client)
        monkeypatch.setattr("rebrew.compiler.recompile_client.time.sleep", lambda s: None)
        with pytest.raises(RecompileError) as ei:
            compile_source("http://svc/", "msvc-6.0", "x", ["/c"], emit_assembly=True, retries=2)
        assert ei.value.retryable is True and ei.value.cost == "unknown"
        assert [c[0] for c in client.calls] == ["post"] * 3

    @pytest.mark.parametrize(
        "first",
        [_Resp(503, text="busy"), httpx.ConnectError("refused")],
        ids=["http-503", "connect-error"],
    )
    def test_emit_assembly_reposts_when_never_processed(
        self, monkeypatch: pytest.MonkeyPatch, first: Any
    ) -> None:
        body = {"status": "ok", "artifact_url": "/api/v1/artifacts/x.obj"}
        posts: list[Any] = [first, _Resp(200, json_body=body)]

        class _SeqClient(_FakeClient):
            def post(
                self,
                url: str,
                json: Any = None,
                headers: Any = None,
                follow_redirects: bool = False,
            ) -> Any:
                self.calls.append(("post", url))
                nxt = posts.pop(0)
                if isinstance(nxt, Exception):
                    raise nxt
                return nxt

            def get(self, url: str, headers: Any = None, follow_redirects: bool = False) -> Any:
                self.calls.append(("get", url))
                return _Resp(200, content=b"OBJ")

        client = _SeqClient(None)
        monkeypatch.setattr(httpx, "Client", lambda **kwargs: client)
        monkeypatch.setattr("rebrew.compiler.recompile_client.time.sleep", lambda s: None)
        res = compile_source("http://svc/", "msvc-6.0", "x", ["/c"], emit_assembly=True, retries=1)
        assert res.ok and res.obj_bytes == b"OBJ"
        assert [c[0] for c in client.calls] == ["post", "post", "get"]

    def test_retries_do_not_retry_validation(self) -> None:
        with pytest.raises(RecompileError, match="too many flags") as ei:
            compile_source("http://svc", "msvc-6.0", "x", ["/c"] * 65, retries=3)
        assert ei.value.kind == "validation"

    def test_injected_client_is_reused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        body = {
            "status": "ok",
            "artifact_url": "/api/v1/artifacts/x.obj",
            "compiler_version": "12.0",
        }
        client = _FakeClient(_Resp(200, json_body=body), _Resp(200, content=b"OBJ"))
        # Must not construct a fresh httpx.Client when one is supplied.
        monkeypatch.setattr(
            httpx, "Client", lambda **kwargs: (_ for _ in ()).throw(AssertionError("no Client"))
        )
        res = compile_source("http://svc/", "msvc-6.0", "int f(void){}", ["/c"], client=client)
        assert res.ok and res.obj_bytes == b"OBJ"
        assert client.calls == [
            ("post", "http://svc/api/v1/compile"),
            ("get", "http://svc/api/v1/artifacts/x.obj"),
        ]

    def test_off_origin_artifact_url_is_rejected(self, monkeypatch: pytest.MonkeyPatch) -> None:
        body = {
            "status": "ok",
            "artifact_url": "http://169.254.169.254/latest/meta-data/",
        }
        client = _patch(monkeypatch, _Resp(200, json_body=body), _Resp(200, content=b"NO"))
        with pytest.raises(RecompileError, match="same-origin"):
            compile_source("http://svc", "msvc-6.0", "int f(void){}", ["/c"])
        assert client.calls == [("post", "http://svc/api/v1/compile")]

    def test_protocol_relative_artifact_url_is_rejected(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        body = {"status": "ok", "artifact_url": "//evil.example/steal"}
        client = _patch(monkeypatch, _Resp(200, json_body=body), _Resp(200, content=b"NO"))
        with pytest.raises(RecompileError, match="same-origin"):
            compile_source("http://svc", "msvc-6.0", "int f(void){}", ["/c"])
        assert client.calls == [("post", "http://svc/api/v1/compile")]

    def test_absolute_same_origin_artifact_url_is_accepted(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        body = {
            "status": "ok",
            "artifact_url": "http://svc/api/v1/artifacts/x.obj",
        }
        client = _patch(monkeypatch, _Resp(200, json_body=body), _Resp(200, content=b"OBJ"))
        res = compile_source("http://svc", "msvc-6.0", "int f(void){}", ["/c"])
        assert res.ok and res.obj_bytes == b"OBJ"
        assert client.calls == [
            ("post", "http://svc/api/v1/compile"),
            ("get", "http://svc/api/v1/artifacts/x.obj"),
        ]

    @pytest.mark.parametrize(
        "artifact", ["//[", "//[]", "//[]0", "//][", "http://[", "http://svc\uff0f/x"]
    )
    def test_malformed_artifact_url_is_rejected_before_fetch(
        self, monkeypatch: pytest.MonkeyPatch, artifact: str
    ) -> None:
        body = {"status": "ok", "artifact_url": artifact}
        client = _patch(monkeypatch, _Resp(200, json_body=body), _Resp(200, content=b"NO"))
        with pytest.raises(RecompileError) as ei:
            compile_source("http://svc", "msvc-6.0", "int f(void){}", ["/c"], retries=2)
        assert ei.value.kind == "protocol"
        assert not ei.value.retryable
        assert client.calls == [("post", "http://svc/api/v1/compile")]

    @pytest.mark.parametrize("base", ["http://[", "http://[]", "http://svc\uff0f"])
    def test_malformed_base_url_is_rejected_before_request(
        self, monkeypatch: pytest.MonkeyPatch, base: str
    ) -> None:
        client = _patch(monkeypatch, _Resp(200, json_body={}), _Resp(200, content=b"NO"))
        with pytest.raises(RecompileError) as ei:
            compile_source(base, "msvc-6.0", "int f(void){}", ["/c"])
        assert ei.value.kind == "validation"
        assert client.calls == []


class TestArtifactRedirects:
    @pytest.mark.parametrize("authenticated", [False, True])
    @pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
    def test_artifact_fetch_refuses_redirects_with_redirecting_client(
        self, monkeypatch: pytest.MonkeyPatch, authenticated: bool, status: int
    ) -> None:
        monkeypatch.delenv("REBREW_RECOMPILE_API_KEY", raising=False)
        if authenticated:
            monkeypatch.setenv("REBREW_RECOMPILE_API_KEY", "fixture-key")
        requested = []

        def respond(request: httpx.Request) -> httpx.Response:
            requested.append(str(request.url))
            if request.method == "POST":
                return httpx.Response(200, json={"status": "ok", "artifact_url": "/object.obj"})
            if request.url.host == "compiler.invalid":
                return httpx.Response(status, headers={"Location": "https://foreign.invalid/data"})
            return httpx.Response(200, content=b"foreign payload")

        with (
            httpx.Client(transport=httpx.MockTransport(respond), follow_redirects=True) as client,
            pytest.raises(RecompileError) as error,
        ):
            compile_source(
                "https://compiler.invalid", "msvc-6.0", "int f(void){}", ["/c"], client=client
            )
        assert error.value.kind == "http"
        assert error.value.status_code == status
        assert requested == [
            "https://compiler.invalid/api/v1/compile",
            "https://compiler.invalid/object.obj",
        ]


class TestArtifactLength:
    @pytest.mark.parametrize(
        ("declared", "refused"),
        [
            ("²", True),
            ("9" * 5000, True),
            ("33554433", True),
            ("3", False),
            ("n/a", False),
            ("", False),
        ],
        ids=["nondecimal-digit", "integer-limit", "oversize", "valid", "nonnumeric", "missing"],
    )
    def test_content_length_cannot_escape_the_protocol_error_path(
        self, monkeypatch: pytest.MonkeyPatch, declared: str, refused: bool
    ) -> None:
        post = _Resp(200, json_body={"status": "ok", "artifact_url": "/object.obj"})
        artifact = _Resp(200, content=b"OBJ", headers={"content-length": declared})
        client = _FakeClient(post, artifact)
        monkeypatch.delenv("REBREW_RECOMPILE_API_KEY", raising=False)
        if refused:
            with pytest.raises(RecompileError) as error:
                compile_source(
                    "https://compiler.invalid", "msvc-6.0", "int f(void){}", [], client=client
                )
            assert error.value.kind == "protocol"
            assert not error.value.retryable
        else:
            result = compile_source(
                "https://compiler.invalid", "msvc-6.0", "int f(void){}", [], client=client
            )
            assert result.ok and result.obj_bytes == b"OBJ"
        assert post.closed and artifact.closed

    @pytest.mark.parametrize("oversized", [False, True], ids=["at-limit", "oversize-body"])
    def test_artifact_at_the_service_limit(
        self, monkeypatch: pytest.MonkeyPatch, oversized: bool
    ) -> None:
        monkeypatch.delenv("REBREW_RECOMPILE_API_KEY", raising=False)
        limit = 32 * 1024**2
        obj = b"x" * (limit + oversized)
        post = _Resp(200, json_body={"status": "ok", "artifact_url": "/object.obj"})
        artifact = _Resp(200, content=obj, headers={"content-length": str(limit)})
        client = _FakeClient(post, artifact)
        if oversized:
            with pytest.raises(RecompileError, match=f"exceeds {limit:,} bytes") as error:
                compile_source(
                    "https://compiler.invalid", "msvc-6.0", "int f(void){}", [], client=client
                )
            assert error.value.kind == "protocol"
            assert not error.value.retryable
        else:
            result = compile_source(
                "https://compiler.invalid", "msvc-6.0", "int f(void){}", [], client=client
            )
            assert result.ok and result.obj_bytes == obj
        assert post.closed and artifact.closed


class TestStreamingCaps:
    """A real httpx client streams: receipt stops at the cap, not after it."""

    @staticmethod
    def _counting_body(total: int, counter: list[int]) -> Any:
        chunk = b"x" * 65536
        remaining = total
        while remaining > 0:
            piece = chunk[: min(remaining, len(chunk))]
            counter[0] += len(piece)
            yield piece
            remaining -= len(piece)

    def test_oversized_artifact_read_stops_at_the_cap(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("REBREW_RECOMPILE_API_KEY", raising=False)
        pulled = [0]

        def respond(request: httpx.Request) -> httpx.Response:
            if request.method == "POST":
                return httpx.Response(200, json={"status": "ok", "artifact_url": "/object.obj"})
            return httpx.Response(200, content=self._counting_body(48 * 1024**2, pulled))

        with (
            httpx.Client(transport=httpx.MockTransport(respond)) as client,
            pytest.raises(RecompileError, match="exceeds") as error,
        ):
            compile_source(
                "https://compiler.invalid", "msvc-6.0", "int f(void){}", ["/c"], client=client
            )
        assert error.value.kind == "protocol"
        assert pulled[0] <= 32 * 1024**2 + 65536

    def test_oversized_compile_reply_read_stops_at_the_cap(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("REBREW_RECOMPILE_API_KEY", raising=False)
        pulled = [0]

        def respond(request: httpx.Request) -> httpx.Response:
            if request.method == "POST":
                return httpx.Response(200, content=self._counting_body(48 * 1024**2, pulled))
            return httpx.Response(404, json={"detail": "no"})

        with (
            httpx.Client(transport=httpx.MockTransport(respond)) as client,
            pytest.raises(RecompileError, match="exceeds") as error,
        ):
            compile_source(
                "https://compiler.invalid", "msvc-6.0", "int f(void){}", ["/c"], client=client
            )
        assert error.value.kind == "protocol"
        assert pulled[0] <= 16 * 1024**2 + 65536


class TestSameOriginArtifactUrl:
    @pytest.mark.parametrize("base", ["http://[", "http://[]", "http://svc\uff0f"])
    def test_malformed_base_is_a_validation_error(self, base: str) -> None:
        with pytest.raises(RecompileError) as ei:
            _same_origin_artifact_url(base, "/x.obj")
        assert ei.value.kind == "validation"

    def test_relative_path(self) -> None:
        assert (
            _same_origin_artifact_url("http://svc", "/api/v1/artifacts/x.obj")
            == "http://svc/api/v1/artifacts/x.obj"
        )

    def test_rejects_cross_host(self) -> None:
        with pytest.raises(RecompileError, match="same-origin"):
            _same_origin_artifact_url("http://svc", "https://svc/api/x")


class TestRecompileUrl:
    def test_env_wins_over_config(self, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg = SimpleNamespace(recompile_url="http://cfg")
        monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://env")
        assert recompile_url(cfg) == "http://env"
        monkeypatch.delenv("REBREW_RECOMPILE_URL")
        assert recompile_url(cfg) == "http://cfg"

    def test_empty_env_forces_local_over_toml(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Present-but-empty REBREW_RECOMPILE_URL disables a TOML remote URL."""
        monkeypatch.setenv("REBREW_RECOMPILE_URL", "")
        assert recompile_url(SimpleNamespace(recompile_url="http://cfg")) is None

    def test_empty_means_local_backend(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        assert recompile_url(SimpleNamespace(recompile_url="")) is None
        assert recompile_url(SimpleNamespace(recompile_url="   ")) is None

    @pytest.mark.parametrize("url", ["http://:8000", "http://localhost:99999", "http://[::1"])
    @pytest.mark.parametrize("from_env", [False, True])
    def test_invalid_authority_raises(
        self, monkeypatch: pytest.MonkeyPatch, url: str, from_env: bool
    ) -> None:
        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        cfg = SimpleNamespace(recompile_url=url)
        label = r"compiler\.recompile_url"
        if from_env:
            monkeypatch.setenv("REBREW_RECOMPILE_URL", url)
            cfg.recompile_url = "http://cfg"
            label = "REBREW_RECOMPILE_URL"
        with pytest.raises(ValueError, match=rf"{label} must be an http or https URL"):
            recompile_url(cfg)

    def test_invalid_url_raises(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        with pytest.raises(
            ValueError, match=r"compiler\.recompile_url must be an http or https URL"
        ):
            recompile_url(SimpleNamespace(recompile_url="not-a-url"))
        monkeypatch.setenv("REBREW_RECOMPILE_URL", "ftp://evil")
        with pytest.raises(ValueError, match=r"REBREW_RECOMPILE_URL must be an http or https URL"):
            recompile_url(SimpleNamespace(recompile_url="http://cfg"))


def _remote_cfg(tmp_path: Path, **overrides: Any) -> SimpleNamespace:
    fields: dict[str, Any] = {
        "root": tmp_path,
        "recompile_url": "http://svc",
        "recompile_emit_assembly": False,
        "compile_timeout": 30,
        "compiler_profile": "msvc-6.0",
        "compiler_command": "",
        "base_cflags": "",
        "compiler_includes": tmp_path,
        "compiler_runner": "",
    }
    fields.update(overrides)
    return SimpleNamespace(**fields)


class TestCompileViaRecompile:
    def test_shutdown_closes_other_clients_after_one_failure(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        closed: list[str] = []

        class _Client:
            def __init__(self, name: str, fails: bool = False) -> None:
                self.name = name
                self.fails = fails

            def close(self) -> None:
                closed.append(self.name)
                if self.fails:
                    raise RuntimeError("close failed")

        monkeypatch.setattr(compile_mod, "_recompile_clients", {10.0: _Client("first")})
        monkeypatch.setattr(compile_mod, "_recompile_retired", [_Client("retired", fails=True)])
        with pytest.raises(RuntimeError, match="close failed"):
            compile_mod._close_recompile_client()
        assert closed == ["retired", "first"]
        assert compile_mod._recompile_clients == {} and compile_mod._recompile_retired == []
        compile_mod._close_recompile_client()
        assert closed == ["retired", "first"]

    def _cfg(self, url: str = "http://svc") -> SimpleNamespace:
        return SimpleNamespace(recompile_url=url, compile_timeout=60, recompile_emit_assembly=True)

    def test_job_transport_retries_through_the_gate_with_the_job_capability(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The mediator keys each attempt, so a job's compile retries and waits
        the service's Retry-After like any other."""
        import rebrew.compiler.recompile_client as rc

        seen: dict[str, Any] = {}
        original_read = Path.read_text

        def read_cap(path: Path, *args: Any, **kwargs: Any) -> str:
            if str(path) == "/run/rebrew-job/capability":
                return "a" * 64
            return original_read(path, *args, **kwargs)

        def client(**kwargs: Any) -> Any:
            seen.update(kwargs)
            return SimpleNamespace(close=lambda: None)

        def fake(url: str, **kwargs: Any) -> Any:
            seen["url"] = url
            seen["retries"] = kwargs["retries"]
            seen["gate"] = kwargs["gate"]
            return rc.RecompileResult(ok=True, obj_bytes=b"object")

        monkeypatch.setattr(compile_mod, "_service_gates", {})
        monkeypatch.setenv("REBREW_JOB_COMPILE_SOCKET", "/run/rebrew-job/owner.sock")
        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        monkeypatch.setattr(Path, "read_text", read_cap)
        monkeypatch.setattr(httpx, "Client", client)
        monkeypatch.setattr(rc, "compile_source", fake)
        out, err = _compile_via_recompile(
            self._cfg("http://rebrew-job"),
            tmp_path / "f.c",
            [],
            tmp_path,
            "f.obj",
            "msvc-6.0",
            False,
            source_text="int f;",
        )
        assert not err and out is not None and Path(out).read_bytes() == b"object"
        assert seen["retries"] == DEFAULT_RECOMPILE_RETRIES and seen["trust_env"] is False
        assert (
            seen["gate"]
            is compile_mod._service_gates[("http://rebrew-job", DEFAULT_RECOMPILE_CONCURRENCY)]
        )
        assert seen["headers"]["X-Rebrew-Job-Capability"] == "a" * 64
        assert len(seen["headers"]["X-Rebrew-Compile-Intent"]) == 64

    def test_writes_the_returned_artifact(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.compiler.recompile_client as rc

        seen: dict[str, Any] = {}

        def fake(url: str, **kwargs: Any) -> Any:
            seen["url"] = url
            seen.update(kwargs)
            return rc.RecompileResult(ok=True, obj_bytes=b"\x01\x02")

        monkeypatch.setattr(rc, "compile_source", fake)
        src = tmp_path / "f.c"
        src.write_text("int f(void) { return 0; }")

        out, err = _compile_via_recompile(
            self._cfg(), src, ["/c"], tmp_path, "f.obj", "msvc-6.0", True
        )

        assert err == ""
        assert out is not None and Path(out).read_bytes() == b"\x01\x02"
        assert seen["compiler"] == "msvc-6.0"
        assert seen["emit_assembly"] is True
        assert seen["filename"] == "f.c"
        assert seen["retries"] == 2

    def test_retry_count_comes_from_the_config(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``[compiler] recompile_retries`` is the retry count, 0 included."""
        import rebrew.compiler.recompile_client as rc

        seen: dict[str, Any] = {}

        def fake(url: str, **kwargs: Any) -> Any:
            seen.update(kwargs)
            return rc.RecompileResult(ok=True, obj_bytes=b"\x01")

        monkeypatch.setattr(rc, "compile_source", fake)
        src = tmp_path / "f.c"
        src.write_text("int f(void) { return 0; }")

        cfg = self._cfg()
        cfg.recompile_retries = 0
        _compile_via_recompile(cfg, src, ["/c"], tmp_path, "f.obj", "msvc-6.0", False)
        assert seen["retries"] == 0

        cfg.recompile_retries = 4
        _compile_via_recompile(cfg, src, ["/c"], tmp_path, "g.obj", "msvc-6.0", False)
        assert seen["retries"] == 4

    def test_retry_count_falls_back_without_the_config_key(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A config object predating the field keeps the documented default."""
        import rebrew.compiler.recompile_client as rc

        seen: dict[str, Any] = {}

        def fake(url: str, **kwargs: Any) -> Any:
            seen.update(kwargs)
            return rc.RecompileResult(ok=True, obj_bytes=b"\x01")

        monkeypatch.setattr(rc, "compile_source", fake)
        src = tmp_path / "f.c"
        src.write_text("int f(void) { return 0; }")
        _compile_via_recompile(self._cfg(), src, ["/c"], tmp_path, "f.obj", "msvc-6.0", False)
        assert seen["retries"] == DEFAULT_RECOMPILE_RETRIES

    def test_compiles_share_one_http_client(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """One pooled client serves every compile; a per-compile client
        leaves a TIME_WAIT socket behind per GA candidate."""
        body = {"status": "ok", "artifact_url": "/api/v1/artifacts/x.obj"}
        made: list[_FakeClient] = []

        def factory(**kwargs: Any) -> _FakeClient:
            client = _FakeClient(
                httpx.Response(200, json=body), httpx.Response(200, content=b"OBJ")
            )
            made.append(client)
            return client

        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        monkeypatch.setattr(compile_mod, "_recompile_clients", {})
        monkeypatch.setattr(httpx, "Client", factory)
        for name in ("a.obj", "b.obj"):
            out, err = _compile_via_recompile(
                self._cfg(),
                tmp_path / "f.c",
                [],
                tmp_path,
                name,
                "msvc-6.0",
                False,
                source_text="int f(void) { return 0; }",
            )
            assert err == "" and out is not None
            assert Path(out).read_bytes() == b"OBJ"
        assert len(made) == 1
        assert [c for c, _ in made[0].calls] == ["post", "get", "post", "get"]

    def test_timeout_change_keeps_the_in_use_client_open(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A second timeout gets its own client; closing the first would fail
        a request another thread still has in flight on it."""
        closed: list[float] = []

        class _Closable:
            def __init__(self, timeout: float) -> None:
                self.timeout = timeout

            def close(self) -> None:
                closed.append(self.timeout)

        monkeypatch.setattr(compile_mod, "_recompile_clients", {})
        monkeypatch.setattr(httpx, "Client", lambda timeout, trust_env=True: _Closable(timeout))
        first = compile_mod._shared_recompile_client(10.0)
        second = compile_mod._shared_recompile_client(20.0)
        assert first is not second
        assert compile_mod._shared_recompile_client(10.0) is first
        assert closed == []
        compile_mod._close_recompile_client()
        assert sorted(closed) == [10.0, 20.0]

    def test_client_pool_is_bounded_by_lru_cap(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A process walking many project roots must not keep a connection
        pool per distinct ``compile_timeout`` — the socket exhaustion the
        shared client exists to prevent.  The evicted pool is closed, so its
        keep-alive sockets do not linger either."""
        import httpx

        closed: list[float] = []

        class _Closable:
            def __init__(self, timeout: float) -> None:
                self.timeout = timeout

            def close(self) -> None:
                closed.append(self.timeout)

        monkeypatch.setattr(compile_mod, "_RECOMPILE_CLIENTS_MAX", 2)
        monkeypatch.setattr(compile_mod, "_recompile_clients", {})
        monkeypatch.setattr(compile_mod, "_recompile_retired", [])
        monkeypatch.setattr(compile_mod, "_recompile_inflight", {})
        monkeypatch.setattr(httpx, "Client", lambda timeout, trust_env=True: _Closable(timeout))
        first = compile_mod._shared_recompile_client(10.0)
        second = compile_mod._shared_recompile_client(20.0)
        # Refresh the first so the *second* is the eviction victim.
        assert compile_mod._shared_recompile_client(10.0) is first
        third = compile_mod._shared_recompile_client(30.0)
        assert sorted(compile_mod._recompile_clients) == [10.0, 30.0]
        # Acquisition retains, so the victim is still held by this test and
        # eviction defers its close until the last release.
        assert closed == []
        assert compile_mod._recompile_retired == [second]
        compile_mod._recompile_release(second)
        assert closed == [20.0]
        assert compile_mod._shared_recompile_client(20.0) is not second
        assert compile_mod._shared_recompile_client(30.0) is third
        compile_mod._recompile_release(first)
        compile_mod._recompile_release(third)

    def test_evicted_client_in_use_is_closed_on_release(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An eviction that lands on a client another thread still holds must
        not close it out from under that request; the last release closes it."""
        import httpx

        closed: list[float] = []

        class _Closable:
            def __init__(self, timeout: float) -> None:
                self.timeout = timeout

            def close(self) -> None:
                closed.append(self.timeout)

        monkeypatch.setattr(compile_mod, "_RECOMPILE_CLIENTS_MAX", 1)
        monkeypatch.setattr(compile_mod, "_recompile_clients", {})
        monkeypatch.setattr(compile_mod, "_recompile_retired", [])
        monkeypatch.setattr(compile_mod, "_recompile_inflight", {})
        monkeypatch.setattr(httpx, "Client", lambda timeout, trust_env=True: _Closable(timeout))
        held = compile_mod._shared_recompile_client(10.0)
        compile_mod._shared_recompile_client(20.0)
        assert closed == []
        compile_mod._recompile_release(held)
        assert closed == [10.0]
        assert compile_mod._recompile_retired == []
        compile_mod._close_recompile_client()
        assert sorted(closed) == [10.0, 20.0]

    def test_retired_clients_are_capped(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A held client is never closed under its holder past the cap.

        The cap is soft while holders are in flight (like the service
        gates): each release closes its own client, so retention stays
        bounded by concurrent compiles instead of process lifetime."""
        closed: list[float] = []

        class _Closable:
            def __init__(self, timeout: float) -> None:
                self.timeout = timeout

            def close(self) -> None:
                closed.append(self.timeout)

        monkeypatch.setattr(compile_mod, "_RECOMPILE_CLIENTS_MAX", 1)
        monkeypatch.setattr(compile_mod, "_RECOMPILE_RETIRED_MAX", 2)
        monkeypatch.setattr(compile_mod, "_recompile_clients", {})
        monkeypatch.setattr(compile_mod, "_recompile_retired", [])
        monkeypatch.setattr(compile_mod, "_recompile_inflight", {})
        monkeypatch.setattr(httpx, "Client", lambda timeout, trust_env=True: _Closable(timeout))
        held = [compile_mod._shared_recompile_client(float(step)) for step in range(6)]
        # All five evicted clients are still held: none closes under its
        # holder, so the retired list exceeds the soft cap until releases.
        assert closed == []
        for client in held[:-1]:
            compile_mod._recompile_release(client)
        assert sorted(closed) == [0.0, 1.0, 2.0, 3.0, 4.0]
        compile_mod._close_recompile_client()
        assert sorted(closed) == [0.0, 1.0, 2.0, 3.0, 4.0, 5.0]

    def test_acquisition_retains_so_no_interleaving_can_close_a_handed_out_client(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Retention must happen in the same critical section as the handout.

        When it was a separate lock acquisition, a thread that had just been
        given a client but had not yet retained it could be raced by an
        eviction that read a zero inflight count and closed the client out
        from under the request that was about to use it.
        """
        import httpx

        closed: list[float] = []

        class _Closable:
            def __init__(self, timeout: float) -> None:
                self.timeout = timeout

            def close(self) -> None:
                closed.append(self.timeout)

        monkeypatch.setattr(compile_mod, "_RECOMPILE_CLIENTS_MAX", 1)
        monkeypatch.setattr(compile_mod, "_recompile_clients", {})
        monkeypatch.setattr(compile_mod, "_recompile_retired", [])
        monkeypatch.setattr(compile_mod, "_recompile_inflight", {})
        monkeypatch.setattr(httpx, "Client", lambda timeout, trust_env=True: _Closable(timeout))
        # No retain call: the handout alone must make the client unevictable.
        held = compile_mod._shared_recompile_client(10.0)
        assert compile_mod._recompile_inflight[id(held)] == 1
        compile_mod._shared_recompile_client(20.0)
        assert closed == []
        compile_mod._recompile_release(held)
        assert closed == [10.0]

    def test_service_failure_returns_the_log(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.compiler.recompile_client as rc

        monkeypatch.setattr(
            rc, "compile_source", lambda *a, **k: rc.RecompileResult(ok=False, log="error C2065")
        )
        src = tmp_path / "f.c"
        src.write_text("bad")
        out, err = _compile_via_recompile(
            self._cfg(), src, [], tmp_path, "f.obj", "msvc-6.0", False
        )
        assert out is None
        assert err == "error C2065"
        assert not (tmp_path / "f.obj").exists()

    @pytest.mark.parametrize(
        ("response", "message"),
        [
            (b'{"status":', "non-JSON"),
            (b"[]", "JSON object"),
            (b"null", "JSON object"),
            (b'"unavailable"', "JSON object"),
            (b"{}", "status"),
            (b'{"status": "pending"}', "status"),
            (b'{"status": "ok"}', "artifact_url"),
            (b'{"status": "ok", "artifact_url": 123}', "artifact_url"),
        ],
    )
    def test_malformed_response_returns_service_error(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        response: bytes,
        message: str,
    ) -> None:
        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        monkeypatch.setattr(compile_mod, "_recompile_clients", {})
        client = _patch(monkeypatch, httpx.Response(200, content=response))

        waits: list[float] = []
        monkeypatch.setattr("rebrew.compiler.recompile_client.time.sleep", waits.append)
        out, err = _compile_via_recompile(
            self._cfg(),
            tmp_path / "f.c",
            [],
            tmp_path,
            "f.obj",
            "msvc-6.0",
            False,
            source_text="int f(void) { return 0; }",
        )

        assert out is None
        assert err.startswith("recompile service error:")
        assert message in err
        assert not (tmp_path / "f.obj").exists()
        # An unreadable reply is resent under the same key, the default two times.
        assert waits == [0.25, 0.5]
        assert client.calls == [("post", "http://svc/api/v1/compile")] * 3

    def test_missing_url_is_a_bug(self, tmp_path: Path) -> None:
        src = tmp_path / "f.c"
        src.write_text("int f(void) {}")
        with pytest.raises(AssertionError, match="recompile backend selected without a URL"):
            _compile_via_recompile(self._cfg(""), src, [], tmp_path, "f.obj", "msvc-6.0", False)

    def test_service_error_is_recorded_for_the_caller(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The structured error reaches the caller, not just the message."""
        import rebrew.compiler.recompile_client as rc

        def fake(*a: Any, **k: Any) -> Any:
            raise RecompileError("503 from svc", kind="http", status_code=503, retryable=True)

        monkeypatch.setattr(rc, "compile_source", fake)
        errors: list[BaseException] = []
        out, err = _compile_via_recompile(
            self._cfg(),
            tmp_path / "f.c",
            [],
            tmp_path,
            "f.obj",
            "msvc-6.0",
            False,
            source_text="int f(void) { return 0; }",
            backend_errors=errors,
        )

        assert out is None and err.startswith("recompile service error:")
        assert [type(e) for e in errors] == [RecompileError]
        assert errors[0].kind == "http"  # type: ignore[attr-defined]
        assert errors[0].status_code == 503  # type: ignore[attr-defined]
        assert errors[0].retryable is True

    def test_compare_result_carries_the_service_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A consumer of compile_and_compare branches on result.error, not
        on message substrings."""
        import rebrew.compiler.recompile_client as rc
        from rebrew.compiler.compile import compile_and_compare

        def fake(*a: Any, **k: Any) -> Any:
            raise RecompileError("connection refused", kind="network", retryable=True)

        monkeypatch.setattr(rc, "compile_source", fake)
        monkeypatch.setattr(compile_mod, "_recompile_clients", {})
        src = tmp_path / "f.c"
        src.write_text("int f(void) { return 0; }")
        cfg = _remote_cfg(tmp_path)

        result = compile_and_compare(
            cfg,
            src,
            "_f",
            b"\x55\x8b\xec",
            [],
            use_cache=False,
        )

        # An unreachable service gave no verdict: not run, not a compile error.
        assert not result.matched
        assert isinstance(result.error, RecompileError)
        assert result.error.kind == "network"
        assert result.error.retryable is True

    @pytest.mark.parametrize("retries", [0, 1])
    def test_service_capacity_reply_is_waited_out_whatever_the_retries(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, retries: int
    ) -> None:
        """A capacity reply is the service's failure, waited out without spending a retry.

        It used to come back as a compiler verdict with ``result.error`` None,
        then, with ``recompile_retries = 0``, as NOT_RUN.
        """
        from rebrew.compiler.compile import compile_and_compare

        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        monkeypatch.setattr(compile_mod, "_recompile_clients", {})
        refusal = {"status": "error", "error_code": "capacity", "log": "server at capacity"}
        ok = {"status": "ok", "artifact_url": "/api/v1/artifacts/x.obj"}
        client = _sequence_client(
            monkeypatch,
            [_Resp(200, json_body=refusal), _Resp(200, json_body=ok)],
            [_Resp(200, content=b"not an object file")],
        )
        monkeypatch.setattr("rebrew.compiler.recompile_client.time.sleep", lambda _s: None)
        src = tmp_path / "f.c"
        src.write_text("int f(void) { return 0; }")
        cfg = _remote_cfg(tmp_path, recompile_retries=retries)

        result = compile_and_compare(cfg, src, "_f", b"\x55\x8b\xec", [], use_cache=False)

        posts = [call for call in client.calls if call[0] == "post"]
        # The artifact arrived: whatever extraction decides, no compile error.
        assert len(posts) == 2
        assert result.status not in ("COMPILE_ERROR", "NOT_RUN") and result.error is None

    @pytest.mark.parametrize(
        "reply",
        [
            _Resp(200, json_body={"status": "error", "error_code": "timeout", "log": ""}),
            _Resp(200, json_body={"status": "error", "error_code": "runner_unavailable"}),
        ],
        ids=["timeout", "runner_unavailable"],
    )
    def test_an_assembly_compile_not_resent_is_still_not_run(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reply: _Resp
    ) -> None:
        """An ``emit_assembly`` request is not sent again under a new key after these,
        and the answer is still no verdict on the source: it read as COMPILE_ERROR."""
        from rebrew.compiler.compile import compile_and_compare

        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        monkeypatch.setattr(compile_mod, "_recompile_clients", {})
        monkeypatch.setattr(compile_mod, "_service_gates", {})
        client = _sequence_client(monkeypatch, [reply])
        src = tmp_path / "f.c"
        src.write_text("int f(void) { return 0; }")
        cfg = _remote_cfg(tmp_path, recompile_emit_assembly=True, recompile_retries=2)

        result = compile_and_compare(cfg, src, "_f", b"\x55\x8b\xec", [], use_cache=False)

        assert [call for call, _url in client.calls] == ["post"]
        assert result.status == "NOT_RUN" and not result.matched
        assert isinstance(result.error, RecompileError) and result.error.retryable is False


class TestCallDeadline:
    def test_remaining_companion_anchors_to_the_monotonic_clock(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Seconds-remaining wins over the Unix spelling: a wall step between
        the parent's compute and this read cannot shift the budget."""
        import os
        import time

        from rebrew.compiler.compile import (
            CALL_DEADLINE_ENV,
            CALL_REMAINING_ENV,
            call_deadline,
        )
        from rebrew.errors import ConfigError

        saved = {name: os.environ.get(name) for name in (CALL_DEADLINE_ENV, CALL_REMAINING_ENV)}
        try:
            # Unix spelling an hour in the past (a +1h step after the parent
            # computed it); the companion still grants the intended budget.
            os.environ[CALL_DEADLINE_ENV] = repr(time.time() - 3600)
            # Freeze monotonic: exact budget, no >1s-scheduling flake.
            frozen = 1_000_000.0
            import time as _time_mod

            monkeypatch.setattr(_time_mod, "monotonic", lambda: frozen)
            os.environ[CALL_REMAINING_ENV] = "270"
            deadline = call_deadline()
            assert deadline == frozen + 270.0
            os.environ[CALL_REMAINING_ENV] = "inf"
            with pytest.raises(ConfigError, match="REBREW_CALL_REMAINING"):
                call_deadline()
            os.environ[CALL_REMAINING_ENV] = "2_70"
            with pytest.raises(ConfigError, match="REBREW_CALL_REMAINING"):
                call_deadline()
            os.environ[CALL_REMAINING_ENV] = "٢٧٠"
            with pytest.raises(ConfigError, match="REBREW_CALL_REMAINING"):
                call_deadline()
            os.environ[CALL_REMAINING_ENV] = "-3600"
            with pytest.raises(ConfigError, match="REBREW_CALL_REMAINING"):
                call_deadline()
        finally:
            for name, value in saved.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value

    def test_a_remote_compile_past_the_call_deadline_is_not_sent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A child command of ``rebrew ops`` sends nothing the op's deadline cannot wait for."""
        import time

        from rebrew.compiler.compile import CALL_DEADLINE_ENV, compile_and_compare

        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        monkeypatch.setattr(compile_mod, "_recompile_clients", {})
        monkeypatch.setattr(compile_mod, "_service_gates", {})
        monkeypatch.setenv(CALL_DEADLINE_ENV, str(time.time() + 60))
        client = _sequence_client(
            monkeypatch, [_Resp(200, json_body={"status": "ok", "artifact_url": "/a.obj"})]
        )
        src = tmp_path / "f.c"
        src.write_text("int f(void) { return 0; }")
        cfg = SimpleNamespace(
            root=tmp_path,
            recompile_url="http://svc",
            recompile_emit_assembly=False,
            compile_timeout=30,
            compiler_profile="msvc-6.0",
            compiler_command="",
            base_cflags="",
            compiler_includes=tmp_path,
            compiler_runner="",
        )

        # 60 s left, and one request may take compile_timeout + 120 s: no attempt starts.
        result = compile_and_compare(cfg, src, "_f", b"\x55\x8b\xec", [], use_cache=False)

        assert client.calls == []
        assert not result.matched
        assert isinstance(result.error, RecompileError) and result.error.kind == "deadline"


#: A compile reply the service ran: its artifact is the client's to fetch.
_COMPILED = {"status": "ok", "artifact_url": "/api/v1/artifacts/x.obj"}


class TestServicePacing:
    """Retries honor the call deadline and share service limits within the process.

    A 316-function server.dll verification encountered capacity,
    runner_unavailable, 503 and then 429 replies.
    """

    @staticmethod
    def _client(replies: list[_Resp]) -> _FakeClient:
        class _Replay(_FakeClient):
            def post(self, url: str, json: Any = None, headers: Any = None, **_: Any) -> Any:
                self.calls.append(("post", url))
                return replies.pop(0)

        return _Replay(None, _Resp(200, content=b"OBJ"))

    def test_invalid_retry_after_preserves_ambiguous_http_result(self) -> None:
        import time

        client = _FakeClient(_Resp(503, headers={"Retry-After": "²"}))
        with pytest.raises(RecompileError) as caught:
            compile_source(
                "http://svc",
                "msvc-6.0",
                "x",
                [],
                client=client,
                deadline=time.monotonic() + 5,
                sleep=lambda _: None,
            )
        assert caught.value.status_code == 503
        assert caught.value.retry_after is None
        assert caught.value.cost == "unknown"

    def test_retry_after_constructor_caps_and_drops_nonfinite(self) -> None:
        """Direct construction (from_dict replay) cannot park the gate.

        1e308 caps at MAX_RETRY_AFTER_SECONDS; inf/nan/negative drop to
        None so allow_nan=False JSON stays valid and the gate never sleeps
        on a NaN comparison that is always False.
        """
        import json

        from rebrew.compiler.recompile_client import MAX_RETRY_AFTER_SECONDS, RecompileError

        cap = float(MAX_RETRY_AFTER_SECONDS)
        assert RecompileError("x", retry_after=1e308).retry_after == cap
        assert RecompileError("x", retry_after=10**400).retry_after == cap
        for bad in (float("inf"), float("nan"), -5.0, True):
            err = RecompileError("x", retry_after=bad)  # type: ignore[arg-type]
            assert err.retry_after is None
            assert json.dumps(err.to_dict(), allow_nan=False)
        assert RecompileError("x", retry_after=30.0).retry_after == 30.0

    def test_retry_after_http_date_unknown_zone_reads_as_gmt(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``-0000`` parses naive; an HTTP-date is GMT, so the wait stands."""
        from datetime import UTC, datetime

        # Freeze the client's time.time(): the date is 120s ahead, so the wait
        # is exactly 120.0 for every zone spelling. A real-clock bound cannot
        # tell a GMT-reading bug (off by the local offset) from scheduling delay.
        import rebrew.compiler.recompile_client as rc
        from rebrew.compiler.recompile_client import _retry_after

        fixed_now = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC).timestamp()
        monkeypatch.setattr(rc.time, "time", lambda: fixed_now)
        when = (datetime.fromtimestamp(fixed_now + 120, UTC)).strftime("%a, %d %b %Y %H:%M:%S")
        for zone in ("-0000", "GMT", "+0000"):
            wait = _retry_after(f"{when} {zone}")
            assert wait == 120.0, zone

    def test_retry_after_http_date_anchors_to_response_date(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A skewed local wall clock must not shrink or stretch the holdoff.

        The server's ``Date`` and its date-form ``Retry-After`` share one
        clock, so their difference is the interval the server named. The old
        local-clock subtraction read a 60s holdoff as 0 for a client an hour
        ahead (retrying into the throttle) and capped it for one behind.
        """
        from datetime import UTC, datetime

        import rebrew.compiler.recompile_client as rc
        from rebrew.compiler.recompile_client import _retry_after

        fixed_now = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC).timestamp()
        monkeypatch.setattr(rc.time, "time", lambda: fixed_now)
        fmt = "%a, %d %b %Y %H:%M:%S GMT"
        server_now = datetime.fromtimestamp(fixed_now - 3600, UTC)
        retry_at = datetime.fromtimestamp(fixed_now - 3600 + 60, UTC)
        assert _retry_after(retry_at.strftime(fmt), date_value=server_now.strftime(fmt)) == 60.0
        # An unparseable ``Date`` keeps the local-clock reading (120s here).
        assert (
            _retry_after(
                datetime.fromtimestamp(fixed_now + 120, UTC).strftime(fmt),
                date_value="not a date",
            )
            == 120.0
        )

    def test_holdoff_applies_to_an_attempt_already_queued(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import threading
        import time
        from concurrent.futures import ThreadPoolExecutor

        from rebrew.compiler.recompile_client import ServiceGate

        gate = ServiceGate(1)
        first_post, queued = threading.Event(), threading.Event()
        acquire = gate._slots.acquire
        next_client = self._client([_Resp(200, json_body=_COMPILED)])

        def observe_acquire(*args: Any, **kwargs: Any) -> bool:
            if first_post.is_set():
                queued.set()
            return acquire(*args, **kwargs)

        class _Throttled(_FakeClient):
            def post(self, *_args: Any, **_kwargs: Any) -> _Resp:
                first_post.set()
                assert queued.wait(30)
                return _Resp(429, headers={"Retry-After": "60"})

        def next_attempt() -> str:
            assert first_post.wait(30)
            try:
                compile_source(
                    "http://svc",
                    "msvc-6.0",
                    "next",
                    [],
                    client=next_client,
                    gate=gate,
                    deadline=time.monotonic() + 30,
                )
            except RecompileError as exc:
                return exc.kind
            return "sent"

        monkeypatch.setattr(gate._slots, "acquire", observe_acquire)
        with ThreadPoolExecutor(max_workers=1) as pool:
            waiting = pool.submit(next_attempt)
            with pytest.raises(RecompileError) as refused:
                compile_source(
                    "http://svc",
                    "msvc-6.0",
                    "first",
                    [],
                    client=_Throttled(None),
                    gate=gate,
                    deadline=time.monotonic() + 30,
                )
            assert refused.value.status_code == 429
            assert waiting.result(timeout=30) == "deadline"
        assert next_client.calls == []

    @pytest.mark.parametrize(
        "refusal",
        [
            _Resp(429, text="throttled", headers={"Retry-After": "7"}),
            _Resp(
                200,
                json_body={"status": "error", "error_code": "capacity", "log": ""},
                headers={"Retry-After": "7"},
            ),
        ],
        ids=["429", "capacity"],
    )
    def test_a_retry_waits_the_retry_after_the_service_names(self, refusal: _Resp) -> None:
        sleeps: list[float] = []
        client = self._client([refusal, _Resp(200, json_body=_COMPILED)])
        res = compile_source(
            "http://svc", "msvc-6.0", "x", [], client=client, retries=1, sleep=sleeps.append
        )
        assert res.ok and res.obj_bytes == b"OBJ"
        assert sleeps == [7.0]

    def test_no_retry_wait_runs_past_the_deadline(self) -> None:
        import time

        sleeps: list[float] = []
        client = self._client([_Resp(503, text="down", headers={"Retry-After": "30"})] * 4)
        with pytest.raises(RecompileError) as gave_up:
            compile_source(
                "http://svc",
                "msvc-6.0",
                "x",
                [],
                client=client,
                retries=3,
                sleep=sleeps.append,
                deadline=time.monotonic() + 5,
            )
        assert gave_up.value.status_code == 503 and gave_up.value.retry_after == 30.0
        assert sleeps == [] and len(client.calls) == 1

    def test_a_throttle_holds_back_the_other_compiles_of_the_process(self) -> None:
        from rebrew.compiler.recompile_client import ServiceGate

        gate = ServiceGate(2)
        first: list[float] = []
        throttled = _Resp(429, text="throttled", headers={"Retry-After": "5"})
        compile_source(
            "http://svc",
            "msvc-6.0",
            "x",
            [],
            client=self._client([throttled, _Resp(200, json_body=_COMPILED)]),
            retries=1,
            sleep=first.append,
            gate=gate,
        )
        second: list[float] = []
        compile_source(
            "http://svc",
            "msvc-6.0",
            "y",
            [],
            client=self._client([_Resp(200, json_body=_COMPILED)]),
            sleep=second.append,
            gate=gate,
        )
        # The throttled compile's backoff, then the hold-off it set, waited in the gate.
        assert first[0] == 0.25 and 4.0 < first[1] <= 5.0
        [held] = second
        assert 4.0 < held <= 5.0

    def test_a_compile_that_gives_up_still_holds_back_the_next(self) -> None:
        """A compile's last refused attempt left the gate open, so the next compile
        of the process sent at once."""
        import time

        from rebrew.compiler.recompile_client import ServiceGate

        gate = ServiceGate(2)
        capacity = _Resp(
            200,
            json_body={"status": "error", "error_code": "capacity", "log": ""},
            headers={"Retry-After": "5"},
        )
        with pytest.raises(RecompileError) as refused:
            # The Retry-After runs past the deadline, so the compile gives up at once.
            compile_source(
                "http://svc",
                "msvc-6.0",
                "x",
                [],
                client=self._client([capacity]),
                sleep=[].append,
                gate=gate,
                deadline=time.monotonic() + 1,
            )
        assert refused.value.error_code == "capacity"
        waited: list[float] = []
        res = compile_source(
            "http://svc",
            "msvc-6.0",
            "y",
            [],
            client=self._client([_Resp(200, json_body=_COMPILED)]),
            sleep=waited.append,
            gate=gate,
        )
        assert res.ok
        [held] = waited
        assert 4.0 < held <= 5.0

    def test_a_compile_that_gets_no_slot_before_the_deadline_is_not_sent(self) -> None:
        import threading
        import time

        from rebrew.compiler.recompile_client import ServiceGate

        gate = ServiceGate(1)
        holding, release = threading.Event(), threading.Event()

        def hold() -> None:
            with gate.attempt(None, time.sleep):
                holding.set()
                release.wait(30)

        holder = threading.Thread(target=hold)
        holder.start()
        try:
            assert holding.wait(30)
            client = self._client([_Resp(200, json_body=_COMPILED)])
            with pytest.raises(RecompileError) as refused:
                compile_source(
                    "http://svc",
                    "msvc-6.0",
                    "x",
                    [],
                    client=client,
                    gate=gate,
                    deadline=time.monotonic() + 0.2,
                )
            assert refused.value.kind == "deadline" and client.calls == []
        finally:
            release.set()
            holder.join(30)

    def test_waits_spend_no_retry_and_key_each_attempt_as_recompile_requires(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """capacity, runner_unavailable, 503 and 429 are waits, so ``retries=0`` waits
        out all four.  A refusal the service keeps under its key draws a new key; a
        503 or 429 resends the key.  The first wait is logged, the rest are not."""
        keys: list[str] = []
        replies = [
            _Resp(200, json_body={"status": "error", "error_code": "capacity", "log": ""}),
            _Resp(200, json_body={"status": "error", "error_code": "runner_unavailable"}),
            _Resp(503, text="runtime unavailable"),
            _Resp(429, text="throttled", headers={"Retry-After": "5"}),
            _Resp(200, json_body=_COMPILED),
        ]

        class _Keyed(_FakeClient):
            def post(self, url: str, json: Any = None, headers: Any = None, **_: Any) -> Any:
                keys.append(headers["Idempotency-Key"])
                return replies.pop(0)

        slept: list[float] = []
        with caplog.at_level(logging.WARNING, logger="rebrew.compiler.recompile_client"):
            res = compile_source(
                "http://svc",
                "msvc-6.0",
                "x",
                [],
                client=_Keyed(None, _Resp(200, content=b"OBJ")),
                sleep=slept.append,
            )
        assert res.ok and res.obj_bytes == b"OBJ"
        assert len(set(keys[:3])) == 3 and keys[2] == keys[3] == keys[4]
        assert slept == [0.25, 0.5, 1.0, 5.0]
        lines = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
        assert len(lines) == 1 and "waiting" in lines[0] and "(service)" in lines[0]


#: The target ``TestCapacityWaits`` compiles, a whole COFF word long:
#: push ebp; mov ebp, esp; xor eax, eax; inc eax; pop ebp; ret.
_WAIT_TARGET = b"\x55\x8b\xec\x33\xc0\x40\x5d\xc3"

#: ``compile_timeout`` of the ``TestCapacityWaits`` project, and the seconds one of its
#: remote compile requests may take: ``_compile_via_recompile`` adds 120 s.
_WAIT_COMPILE_TIMEOUT = 30
_WAIT_REQUEST_SECONDS = _WAIT_COMPILE_TIMEOUT + 120

_CAPACITY = {
    "status": "error",
    "error_code": "capacity",
    "log": "managed engine at physical capacity",
}
_RUNNER_UNAVAILABLE = {"status": "error", "error_code": "runner_unavailable", "log": ""}


class _FakeClock:
    """Fake time for the waits: ``sleep`` advances ``monotonic`` instead of waiting."""

    def __init__(self, start: float) -> None:
        self.start = start
        self.slept: list[float] = []

    def monotonic(self) -> float:
        return self.start + sum(self.slept)

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)

    def elapsed(self) -> float:
        return sum(self.slept)


class TestCapacityWaits:
    """A remote compile waits out the service's capacity and throttle refusals until
    its call's deadline, not for ``recompile_retries`` attempts.

    A server.dll verification lost 46 of 316 functions to "managed engine at physical
    capacity" while a target build ran in the same deployment account: each function
    gave up after three attempts, though the capacity came free within seconds.
    """

    @staticmethod
    def _busy_service(
        monkeypatch: pytest.MonkeyPatch, refusal: dict[str, str] | int, outage: float
    ) -> tuple[_FakeClock, list[str]]:
        """Compile through a stand-in recompile that refuses every compile for *outage* seconds.

        A refusal is a retained 200 reply with *refusal* as its body, or HTTP status
        *refusal*, with ``Retry-After: 5``; past the outage the stand-in compiles
        ``_f`` to :data:`_WAIT_TARGET`.  Time is a :class:`_FakeClock`, so the outage
        costs no wall-clock time.  Returns the clock and the ``Idempotency-Key`` of
        every compile the stand-in was sent.
        """
        import time

        from bin_util import make_coff_obj

        clock = _FakeClock(time.monotonic())
        keys: list[str] = []
        obj = make_coff_obj(_WAIT_TARGET, func_symbol="_f")

        def handle(request: httpx.Request) -> httpx.Response:
            if request.method == "GET":
                return httpx.Response(200, content=obj)
            keys.append(request.headers["Idempotency-Key"])
            if clock.elapsed() >= outage:
                return httpx.Response(200, json=_COMPILED)
            busy = {"Retry-After": "5"}
            if isinstance(refusal, int):
                return httpx.Response(refusal, headers=busy, json={"detail": "busy"})
            return httpx.Response(200, headers=busy, json=refusal)

        client = httpx.Client(transport=httpx.MockTransport(handle))
        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        monkeypatch.delenv("REBREW_JOB_COMPILE_SOCKET", raising=False)
        monkeypatch.setattr(compile_mod, "_shared_recompile_client", lambda _timeout: client)
        monkeypatch.setattr(compile_mod, "_recompile_release", lambda _client: None)
        monkeypatch.setattr(compile_mod, "_service_gates", {})
        monkeypatch.setattr("rebrew.compiler.recompile_client.time.monotonic", clock.monotonic)
        monkeypatch.setattr("rebrew.compiler.recompile_client.time.sleep", clock.sleep)
        return clock, keys

    @staticmethod
    def _call_deadline(monkeypatch: pytest.MonkeyPatch, window: float | None) -> None:
        """Give the compile *window* seconds to start attempts in, or no call deadline."""
        import time

        from rebrew.compiler.compile import CALL_DEADLINE_ENV

        if window is None:
            monkeypatch.delenv(CALL_DEADLINE_ENV, raising=False)
        else:
            # An attempt starts only while a whole request fits before the call's deadline.
            monkeypatch.setenv(
                CALL_DEADLINE_ENV, repr(time.time() + _WAIT_REQUEST_SECONDS + window)
            )

    @staticmethod
    def _compile(tmp_path: Path) -> Any:
        from rebrew.compiler.compile import compile_and_compare

        src = tmp_path / "f.c"
        src.write_text("int f(void) { return 0; }")
        cfg = _remote_cfg(tmp_path, recompile_retries=2, compile_timeout=_WAIT_COMPILE_TIMEOUT)
        return compile_and_compare(cfg, src, "_f", _WAIT_TARGET, [], use_cache=False)

    @pytest.mark.parametrize(
        "refusal",
        [_CAPACITY, _RUNNER_UNAVAILABLE, 429, 503],
        ids=["capacity", "runner_unavailable", "429", "503"],
    )
    def test_an_outage_the_deadline_covers_is_waited_out(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, refusal: dict[str, str] | int
    ) -> None:
        """Three attempts gave up 10 s into a 20 s outage; the compile now waits it out."""
        clock, keys = self._busy_service(monkeypatch, refusal, outage=20)
        self._call_deadline(monkeypatch, 60)

        result = self._compile(tmp_path)

        assert (result.status, result.error) == ("EXACT", None), result.message
        assert len(keys) > 3 and 20 <= clock.elapsed() <= 60
        # A refusal kept under its key draws a new key; a 429 or a 503 resends it.
        assert len(set(keys)) == (1 if isinstance(refusal, int) else len(keys))

    @pytest.mark.parametrize("window", [60.0, None], ids=["call-deadline", "no-deadline"])
    def test_an_outage_past_the_deadline_is_not_run_at_the_deadline(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, window: float | None
    ) -> None:
        """The deadline, not a count, ends the wait, and the source reads NOT_RUN.  A
        compile without a call deadline (a CLI run) waits ``NO_DEADLINE_WAIT_SECONDS``."""
        from rebrew.compiler.recompile_client import NO_DEADLINE_WAIT_SECONDS

        clock, keys = self._busy_service(monkeypatch, _CAPACITY, outage=float("inf"))
        self._call_deadline(monkeypatch, window)
        bound = NO_DEADLINE_WAIT_SECONDS if window is None else window

        result = self._compile(tmp_path)

        assert result.status == "NOT_RUN" and not result.matched
        assert result.message.startswith("not run (service unavailable): ")
        assert isinstance(result.error, RecompileError)
        assert (result.error.kind, result.error.error_code) == ("service", "capacity")
        assert len(keys) > 3 and bound / 2 < clock.elapsed() <= bound

    def test_a_failure_that_is_no_wait_still_spends_the_retries(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A 502 may follow a compile that ran: ``recompile_retries`` still bounds it."""
        clock, keys = self._busy_service(monkeypatch, 502, outage=float("inf"))
        self._call_deadline(monkeypatch, 600)

        result = self._compile(tmp_path)

        assert not result.matched
        assert isinstance(result.error, RecompileError) and result.error.status_code == 502
        assert len(keys) == 3 and clock.elapsed() < 600


class TestASpentJobBudgetIsNotRun:
    """The jobs owner refuses a compile past the job's budget with 403
    (``relumea/rebrew-jobs``). That is no verdict on the source: the
    functions the budget leaves read NOT_RUN, never COMPILE_ERROR."""

    def test_the_functions_after_the_budget_are_not_run(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compiler.compile import compile_and_compare

        original_read = Path.read_text

        def read_cap(path: Path, *args: Any, **kwargs: Any) -> str:
            if str(path) == "/run/rebrew-job/capability":
                return "a" * 64
            return original_read(path, *args, **kwargs)

        monkeypatch.setenv("REBREW_JOB_COMPILE_SOCKET", "/run/rebrew-job/owner.sock")
        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        monkeypatch.setattr(Path, "read_text", read_cap)
        monkeypatch.setattr(compile_mod, "_service_gates", {})
        spent = _Resp(403, text='{"error":"compile budget exhausted","code":"403"}')
        client = _sequence_client(
            monkeypatch,
            [_Resp(200, json_body=_COMPILED), spent, spent],
            [_Resp(200, content=b"not an object file")],
        )
        monkeypatch.setattr(client, "close", lambda: None, raising=False)
        cfg = _remote_cfg(tmp_path, recompile_url="http://rebrew-job")
        results = []
        for name in ("f", "g", "h"):
            src = tmp_path / f"{name}.c"
            src.write_text(f"int {name}(void) {{ return 0; }}", encoding="utf-8")
            results.append(
                compile_and_compare(cfg, src, f"_{name}", b"\x55\x8b\xec", [], use_cache=False)
            )

        assert [call for call, _url in client.calls] == ["post", "get", "post", "post"]
        assert results[0].status not in ("NOT_RUN", "COMPILE_ERROR")
        for result in results[1:]:
            assert result.status == "NOT_RUN" and not result.matched
            assert result.message.startswith("not run (service unavailable): ")
            assert isinstance(result.error, RecompileError)
            assert (result.error.kind, result.error.status_code) == ("http", 403)


class TestRecompileElevenCodes:
    """Recompile 11 sends ``{"detail", "code"}`` on every error. The client branches
    on ``code``: a key that can never yield a result compiles again under a new key
    within the retry budget, ``settlement_pending`` resends the same key, and any
    other refusal is final; all of them are NOT_RUN once the budget is spent."""

    @staticmethod
    def _keys(replies: list[_Resp]) -> tuple[_FakeClient, list[str]]:
        keys: list[str] = []

        class _Keyed(_FakeClient):
            def post(self, url: str, json: Any = None, headers: Any = None, **_: Any) -> Any:
                self.calls.append(("post", url))
                keys.append(headers["Idempotency-Key"])
                return replies.pop(0)

        return _Keyed(None, _Resp(200, content=b"OBJ")), keys

    @staticmethod
    def _refusal(status: int, code: str, retry_after: str | None = None) -> _Resp:
        return _Resp(
            status,
            json_body={"detail": "refused", "code": code},
            text=f'{{"detail":"refused","code":"{code}"}}',
            headers={"Retry-After": retry_after} if retry_after else None,
        )

    @pytest.mark.parametrize(
        ("status", "code"),
        [
            (409, "admission_abandoned"),
            (409, "admission_expired"),
        ],
    )
    @pytest.mark.parametrize("emit_assembly", [False, True])
    def test_a_spent_key_compiles_again_under_a_new_key(
        self, status: int, code: str, emit_assembly: bool
    ) -> None:
        client, keys = self._keys([self._refusal(status, code), _Resp(200, json_body=_COMPILED)])
        res = compile_source(
            "http://svc",
            "msvc-6.0",
            "x",
            [],
            client=client,
            retries=1,
            sleep=[].append,
            emit_assembly=emit_assembly,
        )
        assert res.ok and res.obj_bytes == b"OBJ"
        assert len(keys) == 2 and keys[0] != keys[1]

    @pytest.mark.parametrize(
        ("status", "code"),
        [(503, "settlement_pending"), (503, "runtime_unavailable"), (429, "failure_throttle")],
    )
    def test_an_unfinished_answer_resends_the_same_key(self, status: int, code: str) -> None:
        waited: list[float] = []
        client, keys = self._keys(
            [self._refusal(status, code, "5"), _Resp(200, json_body=_COMPILED)]
        )
        res = compile_source(
            "http://svc", "msvc-6.0", "x", [], client=client, retries=1, sleep=waited.append
        )
        assert res.ok and keys[0] == keys[1] and waited == [5.0]

    def test_a_503_waited_out_to_the_deadline_leaves_its_key_unsettled(self) -> None:
        """settlement_pending may follow a billed compile; no answer under the key said."""
        import time

        client, keys = self._keys(
            [self._refusal(503, "settlement_pending", "5") for _ in range(10)]
        )
        with pytest.raises(RecompileError) as refused:
            compile_source(
                "http://svc",
                "msvc-6.0",
                "x",
                [],
                client=client,
                sleep=[].append,
                deadline=time.monotonic() + 12,
            )
        assert len(keys) == 3 and len(set(keys)) == 1
        assert refused.value.cost == "unknown"

    def test_a_key_only_the_credit_ledger_refused_is_settled_free(self) -> None:
        """credit_ledger_unavailable: nothing was admitted or billed under the key."""
        import time

        client, keys = self._keys(
            [self._refusal(503, "credit_ledger_unavailable", "5") for _ in range(10)]
        )
        with pytest.raises(RecompileError) as refused:
            compile_source(
                "http://svc",
                "msvc-6.0",
                "x",
                [],
                client=client,
                sleep=[].append,
                deadline=time.monotonic() + 12,
            )
        assert len(keys) == 3 and len(set(keys)) == 1
        assert refused.value.cost == "free"

    @pytest.mark.parametrize(
        ("status", "code", "cost"),
        [
            # Billed, and its published bytes are gone (rule 4).
            (409, "retained_output_unavailable", "billed"),
            # This service lost the key's record: Platform may have billed it.
            (409, "admission_unrecoverable", "unknown"),
            # recompile 12.0.0 relays a refused credential after the compile, which its
            # maintenance pass then bills: unknown even on the key's first attempt.
            (403, "forbidden", "unknown"),
            (403, "delivery_denied", "unknown"),
            (409, "result_unavailable", "unknown"),
        ],
    )
    def test_another_refusal_is_final(self, status: int, code: str, cost: str) -> None:
        client, keys = self._keys([self._refusal(status, code)])
        with pytest.raises(RecompileError) as refused:
            compile_source("http://svc", "msvc-6.0", "x", [], client=client, retries=2)
        assert len(keys) == 1
        assert (refused.value.status_code, refused.value.error_code) == (status, code)
        assert refused.value.retryable is False
        assert refused.value.cost == cost

    def test_a_spent_key_past_the_retry_budget_is_not_run(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compiler.compile import compile_and_compare

        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        monkeypatch.delenv("REBREW_JOB_COMPILE_SOCKET", raising=False)
        monkeypatch.setattr(compile_mod, "_recompile_clients", {})
        monkeypatch.setattr(compile_mod, "_service_gates", {})
        monkeypatch.setattr("rebrew.compiler.recompile_client.time.sleep", lambda _s: None)
        client = _sequence_client(
            monkeypatch,
            [self._refusal(409, "admission_expired"), self._refusal(409, "admission_abandoned")],
        )
        src = tmp_path / "f.c"
        src.write_text("int f(void) { return 0; }")
        cfg = _remote_cfg(tmp_path, recompile_retries=1)

        result = compile_and_compare(cfg, src, "_f", b"\x55\x8b\xec", [], use_cache=False)

        assert [call for call, _url in client.calls] == ["post", "post"]
        assert result.status == "NOT_RUN" and not result.matched
        assert isinstance(result.error, RecompileError)
        assert (result.error.status_code, result.error.error_code) == (409, "admission_abandoned")


class TestCountedOnlyWhenStored:
    """A compile counts as billed with a verdict only once its object is written."""

    def test_an_object_that_cannot_be_written_is_billed_without_a_verdict(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compiler.compile import (
            RemoteCompiles,
            compile_and_compare,
            counting_remote_compiles,
        )

        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        monkeypatch.delenv("REBREW_JOB_COMPILE_SOCKET", raising=False)
        monkeypatch.setattr(compile_mod, "_recompile_clients", {})
        monkeypatch.setattr(compile_mod, "_service_gates", {})
        _sequence_client(
            monkeypatch,
            [_Resp(200, json_body=_COMPILED)],
            [_Resp(200, content=b"OBJ")],
        )
        write_bytes = Path.write_bytes

        def full_disk(path: Path, data: bytes) -> int:
            if path.suffix == ".obj":
                raise OSError(28, "No space left on device")
            return write_bytes(path, data)

        monkeypatch.setattr(Path, "write_bytes", full_disk)
        src = tmp_path / "f.c"
        src.write_text("int f(void) { return 0; }")
        cfg = _remote_cfg(tmp_path, recompile_retries=0)
        ledger = tmp_path / "ledger"
        ledger.touch()
        with counting_remote_compiles(RemoteCompiles(ledger)) as remote:
            result = compile_and_compare(cfg, src, "_f", b"\x55\x8b\xec", [], use_cache=False)
        assert not result.matched
        totals = remote.totals()
        assert (totals["count"], totals["billed_undelivered"], totals["unsettled"]) == (0, 1, 0)

    def test_a_failed_record_still_releases_the_shared_client(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A ledger record failure must not strand the client's in-flight slot."""
        from rebrew.compiler.compile import RemoteCompiles, counting_remote_compiles

        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        monkeypatch.delenv("REBREW_JOB_COMPILE_SOCKET", raising=False)
        monkeypatch.setattr(compile_mod, "_recompile_clients", {})
        monkeypatch.setattr(compile_mod, "_service_gates", {})
        _sequence_client(
            monkeypatch,
            [_Resp(200, json_body=_COMPILED)],
            [_Resp(200, content=b"OBJ")],
        )
        released: list[Any] = []
        monkeypatch.setattr(
            compile_mod, "_recompile_release", lambda client: released.append(client)
        )

        class _FailingRemote(RemoteCompiles):
            def record(self, *args: Any, **kwargs: Any) -> None:
                raise OSError("ledger unavailable")

        ledger = tmp_path / "ledger"
        ledger.touch()
        src = tmp_path / "f.c"
        src.write_text("int f(void) { return 0; }")
        cfg = SimpleNamespace(
            recompile_url="http://svc", compile_timeout=60, recompile_emit_assembly=True
        )
        with (
            counting_remote_compiles(_FailingRemote(ledger)),
            pytest.raises(OSError, match="ledger unavailable"),
        ):
            _compile_via_recompile(cfg, src, ["/c"], tmp_path, "f.obj", "msvc-6.0", False)
        assert len(released) == 1

    def test_close_waits_for_an_inflight_record(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Close must not rename the ledger under a record mid-check.

        ``record`` holds the append locks across its already-ended check
        and append; ``close`` taking the same locks means the rename waits
        until that line has landed, so the billed call is in the totals
        instead of being written into the renamed inode after they were
        read (or lost when the path vanished).
        """
        import contextlib
        import threading

        from rebrew.compiler.compile import RemoteCompiles

        ledger = tmp_path / "ledger"
        ledger.touch()
        remote = RemoteCompiles(ledger)
        call = remote.begin()

        # Set when the closer reaches either append lock or, lock-free, reads the totals.
        closer_arrived = threading.Event()

        def note_closer() -> None:
            if threading.current_thread().name == "closer":
                closer_arrived.set()

        real_lock = compile_mod._REMOTE_LEDGER_LOCK
        real_append_lock = compile_mod._ledger_append_lock
        real_totals = compile_mod._ledger_totals

        class SignallingLock:
            def __enter__(self) -> bool:
                note_closer()
                return real_lock.__enter__()

            def __exit__(self, *exc: object) -> None:
                real_lock.__exit__(*exc)

        @contextlib.contextmanager
        def signalling_append_lock(path: Path) -> Generator[None]:
            note_closer()
            with real_append_lock(path):
                yield

        def signalling_totals(text: str) -> dict[str, int]:
            note_closer()
            return real_totals(text)

        monkeypatch.setattr(compile_mod, "_REMOTE_LEDGER_LOCK", SignallingLock())
        monkeypatch.setattr(compile_mod, "_ledger_append_lock", signalling_append_lock)
        monkeypatch.setattr(compile_mod, "_ledger_totals", signalling_totals)

        paused = threading.Event()
        release = threading.Event()
        real_has_end = compile_mod._ledger_has_end

        def slow_has_end(path: Path, call_id: str) -> bool:
            paused.set()
            assert release.wait(5)
            return real_has_end(path, call_id)

        monkeypatch.setattr(compile_mod, "_ledger_has_end", slow_has_end)
        recorder = threading.Thread(
            target=lambda: remote.record(call, outcome="verdict", wait_ms=7)
        )
        recorder.start()
        assert paused.wait(5)

        closed: list[dict[str, int]] = []
        closer = threading.Thread(target=lambda: closed.append(remote.close()), name="closer")
        closer.start()
        # Released only once the closer is at a lock or reading: a lock-free close
        # has then read totals without the recorder's line.
        assert closer_arrived.wait(5)
        assert closed == []

        release.set()
        recorder.join(5)
        closer.join(5)
        assert not recorder.is_alive() and not closer.is_alive()
        assert closed == [{"count": 1, "billed_undelivered": 0, "unsettled": 0, "wait_ms": 7}]

    def test_close_replay_returns_same_totals(self, tmp_path: Path) -> None:
        from rebrew.compiler.compile import RemoteCompiles

        ledger = tmp_path / "ledger"
        ledger.touch()
        remote = RemoteCompiles(ledger)
        remote.begin()
        first = remote.close()
        assert remote.close() == first
        with pytest.raises(FileNotFoundError):
            remote.begin()

    def test_close_after_recreate_replaces_closed_ledger(self, tmp_path: Path) -> None:
        """Windows ``Path.rename`` refuses an existing destination.

        A ledger recreated at the same path and closed again must
        replace the earlier ``.closed`` file on every host, not raise
        ``FileExistsError`` (Windows) or silently discard it (POSIX
        rename replaces; the totals must be the new ledger's either way).
        """
        from rebrew.compiler.compile import RemoteCompiles

        ledger = tmp_path / "ledger"
        ledger.touch()
        remote = RemoteCompiles(ledger)
        remote.begin()
        remote.close()
        ledger.write_text("+ 0123456789abcdef\n", encoding="ascii")
        assert remote.close()["unsettled"] == 1

    def test_duplicate_record_counts_the_call_once(self, tmp_path: Path) -> None:
        from rebrew.compiler.compile import RemoteCompiles, _ledger_totals

        ledger = tmp_path / "ledger"
        ledger.touch()
        remote = RemoteCompiles(ledger)
        call = remote.begin()
        remote.record(call, outcome="verdict", wait_ms=5)
        remote.record(call, outcome="verdict", wait_ms=5)
        assert ledger.read_text(encoding="ascii").count("\n") == 2
        totals = remote.totals()
        assert (totals["count"], totals["billed_undelivered"], totals["unsettled"]) == (1, 0, 0)
        assert totals["wait_ms"] == 5
        # A ledger that already carries a duplicated end line (a crash before
        # the dedup, a replayed write) still counts the call once.
        text = f"+ {call}\n1 5 {call}\n1 5 {call}\n"
        assert _ledger_totals(text)["count"] == 1
        assert _ledger_totals(text)["wait_ms"] == 5
        # An end line with no begin still counts once, never as unsettled too.
        orphan = _ledger_totals(f"1 5 {call}\n1 5 {call}\n")
        assert (orphan["count"], orphan["unsettled"], orphan["wait_ms"]) == (1, 0, 5)

    def test_torn_tail_does_not_fuse_the_next_line(self, tmp_path: Path) -> None:
        """A full-disk partial write leaves no trailing newline; the next
        append must terminate it, or the end line fuses onto the fragment
        and a billed call reads as unsettled."""
        from rebrew.compiler.compile import RemoteCompiles

        ledger = tmp_path / "ledger"
        call = "b" * 16
        ledger.write_bytes(b"+ " + b"a" * 16 + b"\n+ " + b"b" * 13)
        remote = RemoteCompiles(ledger)
        remote.record(call, outcome="verdict", wait_ms=10)
        totals = remote.totals()
        assert (totals["count"], totals["wait_ms"]) == (1, 10)
        remote.record(call, outcome="verdict", wait_ms=10)
        assert remote.totals() == totals

    def test_corrupt_non_ascii_byte_does_not_crash_totals(self, tmp_path: Path) -> None:
        """A non-ASCII byte in one ledger line reads as a corrupt line, not a crash."""
        from rebrew.compiler.compile import RemoteCompiles

        ledger = tmp_path / "ledger"
        ledger.write_bytes(b"+ 0123456789abcdef\n\xffbad\n1 5 0123456789abcdef\n")
        remote = RemoteCompiles(ledger)
        assert remote.totals()["count"] == 1

    def test_ledger_append_fsyncs_before_return(
        self, tmp_path: Path, monkeypatch: Any, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A begin/end line must reach disk before the call it names is sent.

        ``begin`` precedes the billed remote call and ``record`` settles it;
        without an fsync a power loss after the send drops both lines and the
        billed call reads as never begun. Pin one fsync per append, and that
        a refused fsync warns but neither fails the append nor drops the line
        (the call was already sent; the totals still count it).
        """
        import logging as _logging
        import os as _os

        from rebrew.compiler.compile import RemoteCompiles

        ledger = tmp_path / "ledger"
        ledger.touch()
        remote = RemoteCompiles(ledger)
        real_fsync = _os.fsync
        syncs: list[int] = []

        def counting_fsync(fd: int) -> None:
            syncs.append(fd)
            real_fsync(fd)

        monkeypatch.setattr(_os, "fsync", counting_fsync)
        call = remote.begin()
        remote.record(call, outcome="verdict", wait_ms=3)
        assert len(syncs) == 2
        assert remote.totals()["count"] == 1

        def refusing_fsync(fd: int) -> None:
            raise OSError(22, "Invalid argument")

        monkeypatch.setattr(_os, "fsync", refusing_fsync)
        with caplog.at_level(_logging.WARNING, logger="rebrew.compiler.compile"):
            call2 = remote.begin()
            remote.record(call2, outcome="verdict", wait_ms=4)
        assert remote.totals()["count"] == 2
        lines = [r.getMessage() for r in caplog.records if r.levelno == _logging.WARNING]
        assert any("may not be durable" in line for line in lines)

    def test_unusable_wait_ms_still_counts_the_call(self, tmp_path: Path) -> None:
        from rebrew.compiler.compile import RemoteCompiles

        ledger = tmp_path / "ledger"
        ledger.touch()
        remote = RemoteCompiles(ledger)
        for bad in (-5, 1.9, True):  # type: ignore[arg-type]
            call = remote.begin()
            remote.record(call, outcome="verdict", wait_ms=bad)  # type: ignore[arg-type]
        totals = remote.totals()
        assert (totals["count"], totals["wait_ms"]) == (3, 0)


class TestBundleServiceCache:
    def test_positive_feature_memo_is_bounded(self) -> None:
        import rebrew.compiler.recompile_client as rc

        class Client:
            def get(self, url: str, **_kwargs: Any) -> _Resp:
                return _Resp(200, json_body={"features": [rc.INCLUDE_BUNDLES_FEATURE]})

        rc._feature_services.clear()
        for index in range(rc._FEATURE_SERVICES_MAX + 2):
            assert rc.accepts_include_bundles(f"http://service-{index}", client=Client())
        assert len(rc._feature_services) <= rc._FEATURE_SERVICES_MAX
        assert "http://service-0" not in rc._feature_services
        assert f"http://service-{rc._FEATURE_SERVICES_MAX + 1}" in rc._feature_services
        rc._feature_services.clear()

    def test_feature_answer_expires_with_its_window(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.compiler.recompile_client as rc

        monkeypatch.setattr(rc, "_feature_services", rc._new_feature_services_cache())
        monkeypatch.setattr(rc, "_feature_inflight", {})
        now = [1000.0]
        monkeypatch.setattr("rebrew.compiler.recompile_client.time.monotonic", lambda: now[0])
        advertised: list[Any] = [[rc.INCLUDE_BUNDLES_FEATURE]]
        calls = 0

        class Client:
            def get(self, url: str, **_kwargs: Any) -> _Resp:
                nonlocal calls
                calls += 1
                return _Resp(200, json_body={"features": advertised[0]})

        client = Client()
        assert rc.accepts_include_bundles("http://svc", client=client)
        now[0] += 29.0
        # Downgraded inside the window: still the cached answer, no new probe.
        advertised[0] = []
        assert rc.accepts_include_bundles("http://svc", client=client)
        assert calls == 1
        now[0] += 2.0
        # Past the window the downgrade is seen.
        assert not rc.accepts_include_bundles("http://svc", client=client)
        assert calls == 2

    def test_concurrent_first_probes_send_one_request(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import threading

        from thread_util import join_all

        import rebrew.compiler.recompile_client as rc

        monkeypatch.setattr(rc, "_feature_services", rc._new_feature_services_cache())
        monkeypatch.setattr(rc, "_feature_inflight", {})
        calls = 0
        calls_lock = threading.Lock()
        started = threading.Event()
        release = threading.Event()

        class Client:
            def get(self, url: str, **_kwargs: Any) -> _Resp:
                nonlocal calls
                with calls_lock:
                    calls += 1
                started.set()
                release.wait(timeout=10)
                return _Resp(200, json_body={"features": [rc.INCLUDE_BUNDLES_FEATURE]})

        client = Client()
        results: list[bool] = []
        results_lock = threading.Lock()

        def probe() -> None:
            accepted = rc.accepts_include_bundles("http://svc", client=client)
            with results_lock:
                results.append(accepted)

        threads = [threading.Thread(target=probe) for _ in range(4)]
        for thread in threads:
            thread.start()
        assert started.wait(timeout=10)
        release.set()
        join_all(threads)
        assert results == [True] * 4
        assert calls == 1

    def test_failed_probe_is_negative_cached_for_one_window(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import threading

        from thread_util import join_all

        import rebrew.compiler.recompile_client as rc

        monkeypatch.setattr(rc, "_feature_services", rc._new_feature_services_cache())
        monkeypatch.setattr(rc, "_feature_failures", rc._new_feature_failures_cache())
        monkeypatch.setattr(rc, "_feature_inflight", {})
        calls = 0
        calls_lock = threading.Lock()

        class Client:
            def get(self, url: str, **_kwargs: Any) -> _Resp:
                nonlocal calls
                with calls_lock:
                    calls += 1
                raise OSError("service down")

        client = Client()
        failures: list[rc.RecompileError] = []

        def probe() -> None:
            try:
                rc.accepts_include_bundles("http://svc", client=client)
            except rc.RecompileError as exc:
                failures.append(exc)

        threads = [threading.Thread(target=probe) for _ in range(4)]
        for thread in threads:
            thread.start()
        join_all(threads)
        assert len(failures) == 4
        assert all(exc.retryable for exc in failures)
        assert calls == 1
        with pytest.raises(rc.RecompileError, match="unreachable"):
            rc.accepts_include_bundles("http://svc", client=client)
        assert calls == 1


@pytest.mark.parametrize(
    "features, confirmed", [([], None), (["pe-runner"], "wine"), (["pe-runner"], "zine")]
)
def test_remote_pe_runner_requires_feature_and_result_confirmation(
    monkeypatch: pytest.MonkeyPatch, features: list[str], confirmed: str | None
) -> None:
    monkeypatch.setattr("rebrew.compiler.recompile_client._feature_services", {})
    requests: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(request.url.path)
        if request.url.path == "/api/v1/features":
            return httpx.Response(200, json={"features": features})
        if request.url.path == "/api/v1/compile":
            assert json.loads(request.content)["pe_runner"] == "zine"
            return httpx.Response(
                200,
                json={
                    "status": "ok",
                    "artifact_url": "/api/v1/artifacts/probe.obj",
                    "execution": {"pe_runner": confirmed},
                },
            )
        return httpx.Response(200, content=b"OBJ")

    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        if confirmed == "zine":
            result = compile_source(
                "http://svc", "msvc-6.0", "int x;", [], pe_runner="zine", client=client
            )
            assert result.obj_bytes == b"OBJ"
        else:
            with pytest.raises(RecompileError, match="PE runner"):
                compile_source(
                    "http://svc", "msvc-6.0", "int x;", [], pe_runner="zine", client=client
                )
    expected = ["/api/v1/features"]
    if features:
        expected.append("/api/v1/compile")
    if confirmed == "zine":
        expected.append("/api/v1/artifacts/probe.obj")
    assert requests == expected


class TestCompilerListing:
    """``installed_compilers`` reads recompile 13's ``execution_status`` per listed compiler."""

    @staticmethod
    def _client(monkeypatch: pytest.MonkeyPatch, rows: Any) -> tuple[httpx.Client, list[str]]:
        from rebrew.compiler import recompile_client as rc

        monkeypatch.setattr(rc, "_compilers_cache", rc._new_compilers_cache())
        monkeypatch.setattr("rebrew.compiler.recompile_client._compilers_inflight", {})
        seen: list[str] = []

        def handle(request: httpx.Request) -> httpx.Response:
            seen.append(request.url.path)
            return httpx.Response(200, json=rows)

        return httpx.Client(transport=httpx.MockTransport(handle)), seen

    def test_the_listing_is_kept_for_its_window(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.compiler import recompile_client as rc

        rows = [
            {"id": "msvc-6.0", "execution_status": "admitted"},
            {"id": "msvc-7.1", "execution_status": "unavailable"},
        ]
        http, seen = self._client(monkeypatch, rows)
        now = [1000.0]
        monkeypatch.setattr("rebrew.compiler.recompile_client.time.monotonic", lambda: now[0])
        assert rc.installed_compilers("http://svc", client=http) == {"msvc-6.0"}
        now[0] += 29.0
        assert rc.installed_compilers("http://svc/", client=http) == {"msvc-6.0"}
        assert len(seen) == 1
        now[0] += 2.0
        rc.installed_compilers("http://svc", client=http)
        assert seen == ["/api/v1/compilers"] * 2

    def test_concurrent_refresh_sends_one_listing_request(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import threading

        from thread_util import join_all

        from rebrew.compiler import recompile_client as rc

        rows = [{"id": "msvc-6.0", "execution_status": "admitted"}]
        http, seen = self._client(monkeypatch, rows)
        started = threading.Event()
        release = threading.Event()
        waiter_lookups = threading.Semaphore(0)

        class ObservedInflight(dict):
            def get(self, key, default=None):  # type: ignore[no-untyped-def]
                event = super().get(key, default)
                if event is not None:
                    waiter_lookups.release()
                return event

        monkeypatch.setattr(rc, "_compilers_inflight", ObservedInflight())

        def handle(request: httpx.Request) -> httpx.Response:
            seen.append(request.url.path)
            started.set()
            assert release.wait(timeout=3)
            return httpx.Response(200, json=rows)

        http.close()
        http = httpx.Client(transport=httpx.MockTransport(handle))
        results: list[frozenset[str] | None] = []
        errors: list[BaseException] = []
        observed_lock = threading.Lock()

        def _call() -> None:
            try:
                compilers = rc.installed_compilers("http://svc", client=http)
                with observed_lock:
                    results.append(compilers)
            except BaseException as exc:  # collect; fail outside threads
                with observed_lock:
                    errors.append(exc)

        workers = 8
        threads = [threading.Thread(target=_call, daemon=True) for _ in range(workers)]
        try:
            for thread in threads:
                thread.start()
            assert started.wait(timeout=3)
            for _ in range(workers - 1):
                assert waiter_lookups.acquire(timeout=3)
        finally:
            release.set()
            join_all(threads)
            http.close()
        assert errors == []
        assert results == [frozenset({"msvc-6.0"})] * workers
        assert seen == ["/api/v1/compilers"]

    @pytest.mark.parametrize(
        "rows",
        [
            {"id": "msvc-6.0"},
            [{"name": "msvc-6.0"}],
            ["msvc-6.0"],
            [{"id": "", "execution_status": "admitted"}],
        ],
    )
    def test_a_reply_that_is_not_a_compiler_list_is_a_protocol_error(
        self, monkeypatch: pytest.MonkeyPatch, rows: Any
    ) -> None:
        from rebrew.compiler import recompile_client as rc

        http, _seen = self._client(monkeypatch, rows)
        with pytest.raises(RecompileError) as raised:
            rc.installed_compilers("http://svc", client=http)
        assert raised.value.kind == "protocol"

    def test_discovery_gets_carry_a_request_timeout(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.compiler import recompile_client as rc

        seen_timeouts: list[Any] = []

        class Client:
            def get(self, url: str, **kwargs: Any) -> _Resp:
                seen_timeouts.append(kwargs.get("timeout"))
                if url.endswith(rc._FEATURES_PATH):
                    return _Resp(200, json_body={"features": []})
                return _Resp(200, json_body=[{"id": "msvc-6.0", "execution_status": "admitted"}])

        monkeypatch.setattr(rc, "_compilers_cache", rc._new_compilers_cache())
        monkeypatch.setattr(rc, "_compilers_inflight", {})
        client = Client()
        assert rc.accepts_include_bundles("http://svc", client=client) is False
        assert rc.installed_compilers("http://svc", client=client) == {"msvc-6.0"}
        assert seen_timeouts == [rc._DISCOVERY_TIMEOUT_SECONDS] * 2

    def test_compilers_cache_is_bounded_ttl_cache(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.compiler import recompile_client as rc

        rows = [{"id": "msvc-6.0", "execution_status": "admitted"}]
        http, seen = self._client(monkeypatch, rows)
        now = [1000.0]
        monkeypatch.setattr("rebrew.compiler.recompile_client.time.monotonic", lambda: now[0])
        for i in range(rc._COMPILERS_CACHE_MAX + 2):
            now[0] += 0.1
            assert rc.installed_compilers(f"http://svc-{i}", client=http) == {"msvc-6.0"}
        assert len(rc._compilers_cache) == rc._COMPILERS_CACHE_MAX
        assert len(seen) == rc._COMPILERS_CACHE_MAX + 2


class TestJobCompilerListing:
    """A job asks the jobs owner's mediator which of its compilers recompile has installed."""

    def test_a_job_compile_of_a_compiler_not_installed_is_refused_unsent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        capability = tmp_path / "capability"
        capability.write_text("a" * 64, encoding="ascii")
        seen: list[tuple[str, str, str]] = []

        def handle(request: httpx.Request) -> httpx.Response:
            seen.append(
                (request.method, request.url.path, request.headers["X-Rebrew-Job-Capability"])
            )
            if request.url.path == "/api/v1/compilers":
                rows = [
                    {"id": "msvc-6.0", "execution_status": "unavailable"},
                    {"id": "msvc-7.1", "execution_status": "admitted"},
                ]
                return httpx.Response(200, json=rows)
            return httpx.Response(200, json={"status": "error", "error_code": "toolchain_failure"})

        monkeypatch.setenv("REBREW_JOB_COMPILE_SOCKET", "/run/rebrew-job/owner.sock")
        monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://rebrew-job")
        monkeypatch.setattr(compile_mod, "_JOB_CAPABILITY_FILE", capability)
        from rebrew.compiler import recompile_client as rc

        monkeypatch.setattr(rc, "_compilers_cache", rc._new_compilers_cache())
        monkeypatch.setattr(httpx, "HTTPTransport", lambda **_kwargs: httpx.MockTransport(handle))
        from rebrew.compiler.compile import compile_to_obj

        cfg = SimpleNamespace(
            root=tmp_path, recompile_url="", compile_timeout=30, compiler_profile="msvc-6.0"
        )
        out, err = compile_to_obj(cfg, tmp_path / "f.c", [], tmp_path)
        assert out is None and "has not installed compiler 'msvc-6.0'" in err
        # Only the listing was read, with the job's capability; nothing was compiled.
        assert seen == [("GET", "/api/v1/compilers", "a" * 64)]


class TestBadJobCompileSocket:
    """A misspelled ``REBREW_JOB_COMPILE_SOCKET`` refuses with its own name.

    ``cfg effective`` accepts only ``/run/rebrew-job/owner.sock``; the
    consumers must refuse the same spelling instead of treating any truthy
    value as the job socket (which stripped the API key and went over TCP,
    or silently fell back to a local compile).
    """

    def _cfg(self, tmp_path: Path) -> Any:
        return SimpleNamespace(
            root=tmp_path,
            recompile_url="http://rebrew-job",
            recompile_url_from_project=True,
            compile_timeout=30,
            compiler_profile="msvc-6.0",
            recompile_concurrency=1,
        )

    def test_key_gate_refuses_a_bad_socket_spelling(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compiler.compile import _check_recompile_key_destination
        from rebrew.config import ConfigError

        monkeypatch.setenv("REBREW_JOB_COMPILE_SOCKET", "relative/sock")
        monkeypatch.setenv("REBREW_RECOMPILE_API_KEY", "k" * 40)
        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        with pytest.raises(ConfigError, match="must be /run/rebrew-job/owner.sock"):
            _check_recompile_key_destination(self._cfg(tmp_path), "http://evil.example")

    def test_client_keeps_the_https_gate_for_a_bad_socket(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REBREW_JOB_COMPILE_SOCKET", "relative/sock")
        monkeypatch.setenv("REBREW_RECOMPILE_API_KEY", "k" * 40)
        with pytest.raises(RecompileError, match="requires HTTPS"):
            compile_source(
                "http://rebrew-job",
                compiler="msvc-6.0",
                source="int f;",
                flags="",
                filename="f.c",
                timeout=1,
            )

    def test_remote_listing_refuses_a_bad_socket_spelling(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compiler.compile import remote_installed_compilers
        from rebrew.config import ConfigError

        monkeypatch.setenv("REBREW_JOB_COMPILE_SOCKET", "relative/sock")
        monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://rebrew-job")
        with pytest.raises(ConfigError, match="must be /run/rebrew-job/owner.sock"):
            remote_installed_compilers(self._cfg(tmp_path))

    def test_exact_socket_still_exempts_the_key_gate_and_client(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Pair assertion: the gate refuses the same destination without the
        exact socket, passes with it, and the client strips the key only for
        the exact spelling — a near-miss (`owner.so`) keeps the HTTPS gate.
        Completing without raising alone would also pass if the gate were
        deleted outright, so the refusal half is what pins the exemption."""
        from rebrew.compiler.compile import _check_recompile_key_destination
        from rebrew.config import ConfigError

        monkeypatch.setenv("REBREW_RECOMPILE_API_KEY", "k" * 40)
        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        monkeypatch.delenv("REBREW_JOB_COMPILE_SOCKET", raising=False)
        with pytest.raises(ConfigError, match="may not receive REBREW_RECOMPILE_API_KEY"):
            _check_recompile_key_destination(self._cfg(tmp_path), "http://evil.example")

        monkeypatch.setenv("REBREW_JOB_COMPILE_SOCKET", "/run/rebrew-job/owner.sock")
        _check_recompile_key_destination(self._cfg(tmp_path), "http://evil.example")

        sent: list[dict[str, str]] = []
        client = _FakeClient(
            httpx.Response(200, json={"status": "ok", "artifact_url": "/api/v1/artifacts/x.obj"}),
            httpx.Response(200, content=b"OBJ"),
        )

        def _record(method: Any) -> Any:
            def _wrapped(url: str, headers: Any = None, **kwargs: Any) -> Any:
                sent.append(dict(headers or {}))
                return method(url, headers=headers, **kwargs)

            return _wrapped

        client.post = _record(client.post)  # type: ignore[method-assign]
        client.get = _record(client.get)  # type: ignore[method-assign]
        result = compile_source(
            "http://rebrew-job",
            "msvc-6.0",
            "int f;",
            [],
            filename="f.c",
            timeout=1,
            client=client,
            from_project=True,
        )
        assert result.ok and result.obj_bytes == b"OBJ"
        assert sent and all("Authorization" not in headers for headers in sent)

        monkeypatch.setenv("REBREW_JOB_COMPILE_SOCKET", "/run/rebrew-job/owner.so")
        with pytest.raises(RecompileError, match="requires HTTPS"):
            compile_source(
                "http://rebrew-job",
                "msvc-6.0",
                "int f;",
                [],
                filename="f.c",
                timeout=1,
                client=client,
                from_project=True,
            )


class TestClientRulesTable:
    """One table reads every answer of recompile's compile and artifact routes
    (recompile API doc in the sibling checkout, "Client rules"); the client follows each row."""

    #: Rule 4's costs as recompile 14.0.1 publishes them, where every release from
    #: 12.0.0 on agrees.
    PUBLISHED = (
        (200, "toolchain_failure", "billed"),
        (403, "billed_not_delivered", "billed"),
        (410, "artifact_expired", "billed"),
        (409, "retained_output_unavailable", "billed"),
        (409, "admission_abandoned", "free"),
        (409, "admission_expired", "free"),
        (409, "admission_unrecoverable", "unknown"),
        (400, "invalid_idempotency_key", "free"),
        (400, "invalid_attribution", "free"),
        (400, "malformed_request", "free"),
        (413, "body_too_large", "free"),
        (415, "unsupported_media_type", "free"),
        (422, "validation_failed", "free"),
        (200, "capacity", "free"),
        (200, "timeout", "free"),
        (200, "runner_unavailable", "free"),
        (200, "publish_failed", "free"),
        (200, "provenance_unavailable", "free"),
        (200, "missing_artifact", "free"),
        (503, "credit_ledger_unavailable", "free"),
    )

    @pytest.mark.parametrize(("status", "code", "cost"), PUBLISHED)
    def test_the_table_bills_what_rule_4_says(self, status: int, code: str, cost: str) -> None:
        assert _ANSWERS["compile", status, code].cost == cost

    #: Answers 14.0.1 calls unbilled that an earlier release a deployment may run
    #: answers after a billed compile (recompile 12.0.0 in production; 14.0.0).
    MAY_FOLLOW_A_BILLED_COMPILE = (
        (403, "delivery_denied"),  # 12.0.0: raised after Platform settled the compile
        (401, "unauthenticated"),  # 12.0.0: relayed after the compile, billed later
        (403, "forbidden"),  # 12.0.0: the same
        (423, "account_under_review"),  # 12.0.0: the same
        (409, "result_unavailable"),  # 12.0.0: for an admission settled billed
        (402, "workbench_plan_required"),  # 14.0.0 with Platform 0.29.0: plan removed
    )

    @pytest.mark.parametrize(("status", "code"), MAY_FOLLOW_A_BILLED_COMPILE)
    def test_an_answer_an_earlier_release_sends_after_billing_is_unknown_and_final(
        self, status: int, code: str
    ) -> None:
        assert _ANSWERS["compile", status, code] == _AnswerRule("unknown", "final")

    #: Answers that say nothing of the key: rule 4's "for this request", or a refusal a
    #: known key may get before Platform looks it up in a release before 14.0.1.
    SILENT = (
        (429, "rate_limited"),
        (429, "concurrency_limit"),
        (429, "failure_throttle"),
        (429, "request_budget"),
        (409, "admission_conflict"),
        (402, "model_credits_exhausted"),
        (402, "allowance_exhausted"),
        (400, "compiler_not_installed"),
        (400, "compiler_unavailable"),
        (400, "compiler_withdrawn"),
        (400, "bundles_unsupported"),
        (413, "source_too_large"),
    )

    @pytest.mark.parametrize(("status", "code"), SILENT)
    def test_an_answer_for_this_request_only_says_nothing_of_the_key(
        self, status: int, code: str
    ) -> None:
        assert _ANSWERS["compile", status, code].cost is None

    @staticmethod
    def _answer(status: int, code: str | None) -> _Resp:
        if status == 200:
            return _Resp(200, json_body={"status": "error", "error_code": code, "log": ""})
        return _Resp(status, json_body={"detail": "refused", "code": code})

    @pytest.mark.parametrize(
        ("status", "code"),
        [
            (status, code)
            for route, status, code in _ANSWERS
            if route == "compile" and (status, code) != (200, None) and code != "toolchain_failure"
        ],
    )
    def test_every_compile_answer_after_a_lost_reply_ends_as_its_row_says(
        self, status: int, code: str
    ) -> None:
        """A lost reply leaves the key unknown; the answer under the same key then
        settles it as its row says, or leaves it unknown when the row says nothing."""
        rule = _ANSWERS["compile", status, code]
        sent = code if code != _ANY_CODE else None
        keys: list[str] = []

        class _Lost(_FakeClient):
            def post(self, url: str, json: Any = None, headers: Any = None, **_: Any) -> Any:
                keys.append(headers["Idempotency-Key"])
                if len(keys) == 1:
                    raise httpx.ReadTimeout("lost")
                return TestClientRulesTable._answer(status, sent)

        with pytest.raises(RecompileError) as refused:
            compile_source(
                "http://svc", "msvc-6.0", "x", [], client=_Lost(None), retries=1, sleep=[].append
            )
        assert refused.value.cost == (rule.cost or "unknown")
        assert refused.value.retryable is (rule.then != "final")
        assert refused.value.status_code == (None if status == 200 else status)
        # The answer under the lost reply's key came on the second POST; a waited
        # answer is sent again until the waits end, a new-key one under a new key.
        assert keys[0] == keys[1]
        if rule.then in ("final", "retry", "new_key"):
            assert len(keys) == 2
        elif rule.then == "wait":
            assert len(set(keys)) == 1 and len(keys) > 2
        else:
            assert rule.then == "new_key_wait"
            assert len(set(keys[1:])) == len(keys) - 1 > 1


class TestEdgeTimeout:
    """The edge answers 524 when a compile runs past its 100 s: a lost reply, waited
    out under the same key until the call's deadline (recompile's client rules, rule 3)."""

    @pytest.mark.parametrize("edge", [520, 521, 522, 523, 524])
    def test_an_edge_answer_is_sent_again_under_the_same_key(self, edge: int) -> None:
        """The edge's own 52x answers are lost replies, 524 its compile timeout."""
        keys: list[str] = []
        replies = [
            _Resp(edge, text="timeout"),
            _Resp(edge, text="timeout"),
            _Resp(200, json_body=_COMPILED),
        ]

        class _Edge(_FakeClient):
            def post(self, url: str, json: Any = None, headers: Any = None, **_: Any) -> Any:
                keys.append(headers["Idempotency-Key"])
                return replies.pop(0)

        slept: list[float] = []
        res = compile_source(
            "http://svc",
            "msvc-6.0",
            "x",
            [],
            client=_Edge(None, _Resp(200, content=b"OBJ")),
            sleep=slept.append,
        )
        # retries=0: the waits spend no retry.
        assert res.ok and res.obj_bytes == b"OBJ"
        assert len(keys) == 3 and len(set(keys)) == 1
        assert len(slept) == 2

    def test_a_524_until_the_deadline_leaves_its_key_unsettled(self) -> None:
        import time

        class _Edge(_FakeClient):
            def post(self, url: str, json: Any = None, headers: Any = None, **_: Any) -> Any:
                return _Resp(524, text="timeout")

        with pytest.raises(RecompileError) as refused:
            compile_source(
                "http://svc",
                "msvc-6.0",
                "x",
                [],
                client=_Edge(None),
                sleep=[].append,
                deadline=time.monotonic() + 12,
            )
        assert (refused.value.status_code, refused.value.cost) == (524, "unknown")


class TestDownloadWaits:
    """A download 503 comes with ``Retry-After`` while a dependency does not answer
    (recompile's client rules, rule 7): it is waited out until the call's deadline."""

    @staticmethod
    def _unavailable() -> _Resp:
        return _Resp(
            503,
            json_body={"detail": "unavailable", "code": "platform_unavailable"},
            text='{"detail":"unavailable","code":"platform_unavailable"}',
            headers={"Retry-After": "5"},
        )

    def test_a_download_503_waits_its_retry_after_and_gets_the_object(self) -> None:
        gets = [self._unavailable() for _ in range(3)] + [_Resp(200, content=b"OBJ")]

        class _Store(_FakeClient):
            def get(self, url: str, headers: Any = None, follow_redirects: bool = False) -> Any:
                if (listing := _no_listing(url)) is not None:
                    return listing
                self.calls.append(("get", url))
                return gets.pop(0)

        client = _Store(_Resp(200, json_body=_COMPILED))
        slept: list[float] = []
        res = compile_source("http://svc", "msvc-6.0", "x", [], client=client, sleep=slept.append)
        assert res.ok and res.obj_bytes == b"OBJ"
        assert [call for call, _url in client.calls] == ["post"] + ["get"] * 4
        assert slept == [5.0, 5.0, 5.0]

    def test_a_download_503_past_the_deadline_is_billed_without_a_verdict(self) -> None:
        import time

        class _Store(_FakeClient):
            def get(self, url: str, headers: Any = None, follow_redirects: bool = False) -> Any:
                if (listing := _no_listing(url)) is not None:
                    return listing
                return TestDownloadWaits._unavailable()

        with pytest.raises(RecompileError) as refused:
            compile_source(
                "http://svc",
                "msvc-6.0",
                "x",
                [],
                client=_Store(_Resp(200, json_body=_COMPILED)),
                sleep=[].append,
                deadline=time.monotonic() + 12,
            )
        assert (refused.value.status_code, refused.value.error_code) == (
            503,
            "platform_unavailable",
        )
        assert refused.value.retry_after == 5.0
        assert refused.value.cost == "billed"


class TestCompilerListingFailures:
    """A listing that cannot be read is asked once per window, within the call's
    deadline and through the service gate, not once more per compile."""

    @staticmethod
    def _service(monkeypatch: pytest.MonkeyPatch, answer: _Resp) -> list[str]:
        from rebrew.compiler import recompile_client as rc

        monkeypatch.setattr(rc, "_compilers_cache", rc._new_compilers_cache())
        monkeypatch.setattr(compile_mod, "_recompile_clients", {})
        monkeypatch.setattr(compile_mod, "_service_gates", {})
        monkeypatch.delenv("REBREW_JOB_COMPILE_SOCKET", raising=False)
        monkeypatch.delenv(compile_mod.CALL_DEADLINE_ENV, raising=False)
        asked: list[str] = []

        class _Listing(_FakeClient):
            def get(self, url: str, headers: Any = None, follow_redirects: bool = False) -> Any:
                asked.append(url)
                return answer

            def close(self) -> None:
                return None

        monkeypatch.setattr(httpx, "Client", lambda **kwargs: _Listing(None))
        return asked

    @staticmethod
    def _cfg(tmp_path: Path) -> SimpleNamespace:
        return SimpleNamespace(
            root=tmp_path,
            recompile_url="http://svc",
            compile_timeout=60,
            recompile_concurrency=2,
        )

    def test_a_failed_listing_is_asked_once_per_window(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        asked = self._service(monkeypatch, _Resp(503, text="unavailable"))
        monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://svc")
        now = [1000.0]
        monkeypatch.setattr("rebrew.compiler.recompile_client.time.monotonic", lambda: now[0])
        cfg = self._cfg(tmp_path)
        for _ in range(10):
            assert compile_mod.remote_installed_compilers(cfg) is None
        assert len(asked) == 1
        now[0] += 31.0
        compile_mod.remote_installed_compilers(cfg)
        assert len(asked) == 2

    def test_a_listing_that_cannot_finish_before_the_deadline_is_not_sent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import time

        asked = self._service(monkeypatch, _Resp(200, json_body=[]))
        monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://svc")
        monkeypatch.setenv(
            compile_mod.CALL_DEADLINE_ENV,
            str(time.time() + compile_mod.LISTING_TIMEOUT_SECONDS / 2),
        )
        assert compile_mod.remote_installed_compilers(self._cfg(tmp_path)) is None
        assert asked == []

    def test_service_gate_registry_is_bounded_without_evicting_active_gates(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(compile_mod, "_service_gates", {})
        monkeypatch.setattr(compile_mod, "_service_gate_users", {}, raising=False)
        monkeypatch.setattr(compile_mod, "_SERVICE_GATES_MAX", 2, raising=False)

        for index in range(3):
            with compile_mod._service_gate_scope(f"http://service-{index}", 1):
                pass
        assert len(compile_mod._service_gates) == 2

        with compile_mod._service_gate_scope("http://active", 1) as active:
            for index in range(3):
                with compile_mod._service_gate_scope(f"http://other-{index}", 1):
                    pass
            with compile_mod._service_gate_scope("http://active", 1) as again:
                assert again is active
        assert len(compile_mod._service_gates) <= 2
        assert compile_mod._service_gate_users == {}

    def test_a_listing_waits_for_the_gate_the_compiles_share(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A Retry-After that holds the compiles back holds the listing back too."""
        import time

        asked = self._service(monkeypatch, _Resp(200, json_body=[]))
        monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://svc")
        monkeypatch.setenv(compile_mod.CALL_DEADLINE_ENV, str(time.time() + 60))
        cfg = self._cfg(tmp_path)
        with compile_mod._service_gate_scope("http://svc", 2) as gate:
            gate.hold_off(120)
        assert compile_mod.remote_installed_compilers(cfg) is None
        assert asked == []


class TestRemoteBundleDigest:
    def test_digest_hashes_surrogateescape_header_name(self) -> None:
        """A header named with non-UTF-8 bytes (surrogateescape from the
        disk walk) digests over its on-disk bytes instead of crashing
        before the bundle validation that refuses such a name."""
        from rebrew.compiler.compile import RemoteBundle

        bundle = RemoteBundle(source_dir="src", includes={"caf\udce9.h": "int x;\n"}, flags=[])
        same = RemoteBundle(source_dir="src", includes={"caf\udce9.h": "int x;\n"}, flags=[])
        other = RemoteBundle(source_dir="src", includes={"cafe.h": "int x;\n"}, flags=[])
        assert bundle.digest == same.digest
        assert bundle.digest != other.digest
