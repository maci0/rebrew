"""Tests for decompme.py, the decomp.me scratch uploader."""

import json
import logging
import os
import struct
from types import SimpleNamespace
lazy from pathlib import Path
lazy from typing import Any

import pytest
from cli_json import cli_payload
from source_util import write_source
from typer.testing import CliRunner

import rebrew.decompme as decompme
from rebrew.utils import retry_backoff_delay

runner = CliRunner()


class TestHttpProtocols:
    """The reply contract a consumer's test double has to satisfy."""

    def test_reply_without_close_is_rejected(self) -> None:
        """The module-``httpx`` reply owns a connection the transport releases.

        Typing the reply is what surfaces a stand-in missing ``close()`` at
        check time instead of as an ``AttributeError`` on the first upload.
        """

        class _NoClose:
            status_code = 200
            text = "{}"

            def json(self) -> Any:
                return {}

        assert not isinstance(_NoClose(), decompme.HttpResponse)

    def test_httpx_client_satisfies_http_client(self) -> None:
        import httpx

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"ok": request.method})

        transport = httpx.MockTransport(handler)
        with httpx.Client(transport=transport) as client:
            assert isinstance(client, decompme.HttpClient)
            # isinstance on a runtime-checkable protocol only proves the
            # method names exist; a post/get returning None would pass it
            # and crash upload_scratch on ``reply.status_code``. Exercise
            # both verbs and pin the reply surface the callers touch.
            for reply in (
                client.post("https://example.invalid/x"),
                client.get("https://example.invalid/x"),
            ):
                assert isinstance(reply, decompme.HttpResponse)
                assert reply.status_code == 200
                assert reply.text
                assert isinstance(reply.json(), dict)
                reply.close()

    def test_client_without_get_is_rejected(self) -> None:
        class _PostOnly:
            def post(self, url: str, **kwargs: Any) -> Any:
                return None

        assert not isinstance(_PostOnly(), decompme.HttpClient)


def _ann(va: int = 0x401000, size: int = 16, name: str = "func_a", symbol: str = "_func_a"):
    from rebrew.metadata.bindings import SourceBinding

    return SourceBinding(
        va=va,
        size=size,
        name=name,
        symbol=symbol,
        kind="FUNCTION",
        module="GAME",
        toolchain="msvc-6.0",
        cflags="/O2",
        filepath="func_a.c",
    )


def _cfg(tmp_path: Path) -> SimpleNamespace:
    return SimpleNamespace(
        target_binary=tmp_path / "x.dll",
        reversed_dir=tmp_path / "src",
        root=tmp_path,
        target_name="T",
        metadata_dir=tmp_path,
        compiler_profile="msvc-6.0",
        binary_format="pe",
        source_ext=".c",
        module="T",
        cflags="/O2 /Gd",
    )


class TestMappings:
    def test_compiler_map(self) -> None:
        assert decompme.map_compiler("msvc-6.0") == "msvc6.0"
        assert decompme.map_compiler("msvc-6.0-sp6") == "msvc6.0"
        assert decompme.map_compiler("msvc-7.1") == "msvc7.1"  # canonical VC 7.1
        assert decompme.map_compiler("msvc-7.0") == "msvc7.0"  # VC 7.0 RTM, like msvc-7.0-rtm
        assert decompme.map_compiler("msvc-7.0-rtm") == "msvc7.0"  # the genuine VC 7.0
        assert decompme.map_compiler("msvc-10.0") == "msvc10.0"
        assert decompme.map_compiler("msvc-11.0") == "msvc11.0"
        assert decompme.map_compiler("mingw-16.2.0") is None  # must be explicit
        assert decompme.map_compiler(None) is None

    def test_platform_map(self) -> None:
        assert decompme.map_platform("PE") == "win32"
        assert decompme.map_platform("mz") == "msdos"
        assert decompme.map_platform("ne") == "msdos"
        assert decompme.map_platform("elf") is None


class TestResolveApi:
    """Which decomp.me host an upload goes to.

    The server issues the claim token, so the destination is worth pinning in
    the environment rather than retyping per invocation; an empty variable must
    read as unset instead of breaking every upload.
    """

    def test_explicit_flag_wins_over_the_env(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("REBREW_DECOMPME_API", "https://dmp.example.test")
        assert decompme.resolve_api("https://decomp.me") == "https://decomp.me"
        assert decompme.resolve_api(None) == "https://dmp.example.test"

    def test_flag_applies_when_the_env_is_unset_or_empty(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("REBREW_DECOMPME_API", raising=False)
        assert decompme.resolve_api("https://flag.example.test") == "https://flag.example.test"
        monkeypatch.setenv("REBREW_DECOMPME_API", "  ")
        assert decompme.resolve_api("https://flag.example.test") == "https://flag.example.test"
        assert decompme.resolve_api(None) == "https://decomp.me"

    def test_a_malformed_value_names_its_source(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("REBREW_DECOMPME_API", "decomp,me")
        with pytest.raises(ValueError, match="REBREW_DECOMPME_API must be an http"):
            decompme.resolve_api(None)
        monkeypatch.delenv("REBREW_DECOMPME_API")
        with pytest.raises(ValueError, match="--api must be an http"):
            decompme.resolve_api("decomp,me")
        with pytest.raises(ValueError, match="--api must be an http"):
            decompme.resolve_api("")


class TestBuildPayload:
    def test_payload_shape(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg = _cfg(tmp_path)
        (cfg.reversed_dir).mkdir(exist_ok=True)
        src = cfg.reversed_dir / "func_a.c"
        write_source(
            src,
            "/* ADDRESS: T 0x401000 */\n\nint func_a(void){return 0;}\n",
            encoding="utf-8",
            metadata_fields={"T.0x401000": {"kind": "FUNCTION", "size": 16}},
        )
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes",
            lambda p, va, size: b"\x55\x8b\xec\x5d\xc3" * 3,
        )
        payload = decompme.build_scratch_payload(
            cfg,
            src,
            va=0x401000,
            size=16,
            symbol="_func_a",
            name="func_a",
            compiler="msvc6.0",
            platform="win32",
            compiler_flags="/O1",
            context="struct Vec { int x; };\n",
        )
        data = payload["data"]
        assert data["compiler"] == "msvc6.0"
        assert data["platform"] == "win32"
        assert data["compiler_flags"] == "/O1"
        assert data["diff_label"] == "_func_a"
        assert json.loads(data["diff_flags"]) == ["--disassemble=_func_a"]
        assert "struct Vec" in data["context"]
        assert "func_a" in data["source_code"]
        assert data["name"] == "func_a"
        fname, fbytes, ftype = payload["files"]["target_obj"]
        assert fname.endswith(".o")
        assert ftype == "application/octet-stream"
        # The uploaded object is a valid i386 COFF.
        assert struct.unpack_from("<H", fbytes, 0)[0] == 0x014C

    def test_legacy_encoding_decoded_not_replaced(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A non-UTF-8 source must not upload U+FFFD for its legacy bytes."""
        cfg = _cfg(tmp_path)
        cfg.reversed_dir.mkdir(exist_ok=True)
        src = cfg.reversed_dir / "func_a.c"
        src.write_bytes(b"// FUNCTION: T 0x401000\n// \xa9 note\nint func_a(void){return 0;}\n")
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes",
            lambda p, va, size: b"\x55\x8b\xec\x5d\xc3",
        )
        payload = decompme.build_scratch_payload(
            cfg,
            src,
            va=0x401000,
            size=5,
            symbol="_func_a",
            name="func_a",
            compiler="msvc6.0",
            platform="win32",
            compiler_flags="/O1",
            context="",
        )
        assert "\ufffd" not in payload["data"]["source_code"]

    def test_non_utf8_filename_yields_encodable_object_name(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A filename is bytes on disk, not Unicode.

        ``caf\\xe9.c`` (one raw cp1252 byte) decodes to a lone surrogate, and
        both the multipart form field and the ledger digest encode the object
        name as UTF-8, so an unsanitized stem raised UnicodeEncodeError on the
        first upload of a legal file.
        """
        cfg = _cfg(tmp_path)
        cfg.reversed_dir.mkdir(exist_ok=True)
        src = cfg.reversed_dir / os.fsdecode(b"caf\xe9.c")
        src.write_text("int func_a(void){return 0;}\n", encoding="utf-8")
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes",
            lambda p, va, size: b"\x55\x8b\xec\x5d\xc3",
        )
        payload = decompme.build_scratch_payload(
            cfg,
            src,
            va=0x401000,
            size=5,
            symbol="_func_a",
            name="func_a",
            compiler="msvc6.0",
            platform="win32",
            compiler_flags="/O1",
            context="",
        )
        fname = payload["files"]["target_obj"][0]
        assert fname == "caf.o"
        fname.encode("utf-8")
        # And the digest the ledger keys on computes instead of raising.
        assert decompme.scratch_digest(payload, "https://decomp.me")

    def test_missing_target_bytes_raises(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _cfg(tmp_path)
        src = tmp_path / "f.c"
        src.write_text("int f(void){return 0;}\n", encoding="utf-8")
        monkeypatch.setattr("rebrew.formats.binary_loader.extract_raw_bytes", lambda *a, **k: b"")
        with pytest.raises(ValueError, match="failed to extract"):
            decompme.build_scratch_payload(
                cfg,
                src,
                va=0x1000,
                size=8,
                symbol="f",
                name="f",
                compiler="msvc6.0",
                platform="win32",
                compiler_flags="",
                context="",
            )


class TestFunctionIsolation:
    """The scratch uploads the selected function (+ preamble), not the file."""

    def test_extracts_selected_function_with_preamble(self) -> None:
        from rebrew.decompme import extract_function_text

        text = (
            '#include "types.h"\n'
            "typedef int myint;\n"
            "\n"
            "int func_a(void){return 0;}\n"
            "\n"
            "int func_b(void){return 1;}\n"
        )
        chunk = extract_function_text(text, "func_b")
        assert chunk is not None
        assert "func_b" in chunk
        assert "func_a" not in chunk.replace("func_b", "")
        assert '#include "types.h"' in chunk
        assert "typedef int myint;" in chunk

    def test_first_function_gets_no_preamble_duplication(self) -> None:
        from rebrew.decompme import extract_function_text

        text = '#include "types.h"\n\nint func_a(void){return 0;}\n\nint func_b(void){return 1;}\n'
        chunk = extract_function_text(text, "func_a")
        assert chunk is not None
        assert "func_b" not in chunk
        assert '#include "types.h"' in chunk

    def test_unknown_name_returns_none(self) -> None:
        from rebrew.decompme import extract_function_text

        text = "int func_a(void){return 0;}\n\nint func_b(void){return 1;}\n"
        assert extract_function_text(text, "missing") is None

    def test_payload_uploads_only_selected_function(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _cfg(tmp_path)
        cfg.reversed_dir.mkdir(exist_ok=True)
        src = cfg.reversed_dir / "two.c"
        src.write_text(
            '#include "types.h"\n\nint func_a(void){return 0;}\n\nint func_b(void){return 1;}\n',
            encoding="utf-8",
        )
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes", lambda p, va, size: b"\x90" * 16
        )
        payload = decompme.build_scratch_payload(
            cfg,
            src,
            va=0x401000,
            size=16,
            symbol="_func_b",
            name="func_b",
            compiler="msvc6.0",
            platform="win32",
            compiler_flags="/O1",
            context="",
        )
        code = payload["data"]["source_code"]
        assert "func_b" in code
        assert "func_a" not in code.replace("func_b", "")
        assert '#include "types.h"' in code

    def test_decorated_symbol_isolates_the_c_function(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An empty C name still isolates the function, not the decoration.

        ``lstrip("_")`` searched for ``hook@@12`` and ``@keeps@4``, so a
        file with a second function uploaded both. ``__foo`` searched for
        ``foo``. The disassembly label stays the linker symbol. A cdecl
        ``_foo`` still isolates ``foo``.
        """
        cfg = _cfg(tmp_path)
        cfg.reversed_dir.mkdir(exist_ok=True)
        src = cfg.reversed_dir / "two.c"
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes", lambda p, va, size: b"\x90" * 16
        )
        cases = (
            (
                "int other(void){return 1;}\n\n"
                "int __vectorcall hook(int a, int b, int c){return 0;}\n",
                "hook@@12",
                "hook",
                "other",
            ),
            (
                "int other(void){return 1;}\n\nint __fastcall keeps(int a){return a;}\n",
                "@keeps@4",
                "keeps",
                "other",
            ),
            (
                "int foo(void){return 1;}\n\nint _foo(void){return 0;}\n",
                "__foo",
                "_foo",
                "foo",
            ),
            (
                "int other(void){return 1;}\n\nint foo(void){return 0;}\n",
                "_foo",
                "foo",
                "other",
            ),
        )
        for text, symbol, want, other in cases:
            src.write_text(text, encoding="utf-8")
            payload = decompme.build_scratch_payload(
                cfg,
                src,
                va=0x401000,
                size=16,
                symbol=symbol,
                name="",
                compiler="msvc6.0",
                platform="win32",
                compiler_flags="/O1",
                context="",
            )
            code = payload["data"]["source_code"]
            assert want in code, symbol
            if want == "_foo":
                assert "int foo" not in code, symbol
            else:
                assert other not in code, symbol
            assert payload["data"]["diff_label"] == symbol


class TestUpload:
    def test_success(self, monkeypatch: pytest.MonkeyPatch) -> None:
        calls: dict = {}
        closed: list[bool] = []

        def _fake_post(url, **kwargs):
            calls["url"] = url
            calls["data"] = kwargs.get("data")
            calls["files"] = kwargs.get("files")
            return SimpleNamespace(
                status_code=201,
                json=lambda: {"slug": "abc123", "claim_token": "tok"},
                close=lambda: closed.append(True),
            )

        monkeypatch.setattr("httpx.post", _fake_post)
        result = decompme.upload_scratch(
            {"data": {"compiler": "x"}, "files": {"target_obj": ("a.o", b"\x00", "x")}}
        )
        assert result == {"slug": "abc123", "claim_token": "tok"}
        assert calls["url"] == "https://decomp.me/api/scratch"
        assert calls["data"] == {"compiler": "x"}
        assert closed == [True]

    def test_upload_span(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A successful upload exports one client span with its status."""
        from rebrew import telemetry

        submitted: list = []

        class _CaptureExporter:
            def submit(self, opened) -> None:
                submitted.append(opened)

        monkeypatch.setattr(telemetry, "_exporter", _CaptureExporter())
        monkeypatch.setattr(
            "httpx.post",
            lambda url, **kw: SimpleNamespace(
                status_code=201,
                json=lambda: {"slug": "abc123", "claim_token": "tok"},
                close=lambda: None,
            ),
        )
        decompme.upload_scratch({"data": {}, "files": {}})
        assert [s.name for s in submitted] == ["decompme.scratch"]
        assert submitted[0].error is None
        assert submitted[0].attributes["http.response.status_code"] == 201

    def test_upload_failure_span(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A refused upload fails its span; a green span must not hide it."""
        from rebrew import telemetry

        submitted: list = []

        class _CaptureExporter:
            def submit(self, opened) -> None:
                submitted.append(opened)

        monkeypatch.setattr(telemetry, "_exporter", _CaptureExporter())
        monkeypatch.setattr(
            "httpx.post",
            lambda url, **kw: SimpleNamespace(status_code=503, text="down", close=lambda: None),
        )
        with pytest.raises(RuntimeError, match="503"):
            decompme.upload_scratch({"data": {}, "files": {}})
        assert [s.name for s in submitted] == ["decompme.scratch"]
        assert submitted[0].error is not None

    def test_http_error_surfaced(self, monkeypatch: pytest.MonkeyPatch) -> None:
        closed: list[bool] = []

        def _fake_post(url, **kwargs):
            return SimpleNamespace(
                status_code=400,
                text="Unknown compiler: nope",
                close=lambda: closed.append(True),
            )

        monkeypatch.setattr("httpx.post", _fake_post)
        with pytest.raises(RuntimeError, match="Unknown compiler"):
            decompme.upload_scratch({"data": {}, "files": {}})
        assert closed == [True]

    def test_transport_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import httpx

        def _fake_post(url, **kwargs):
            raise httpx.ConnectError("boom")

        monkeypatch.setattr("httpx.post", _fake_post)
        with pytest.raises(RuntimeError, match="boom"):
            decompme.upload_scratch({"data": {}, "files": {}})

    @pytest.mark.parametrize(
        "body",
        [
            ["abc"],
            {"claim_token": "tok"},
            {"slug": "abc/../x", "claim_token": "tok"},
            {"slug": "abc", "claim_token": "tok&next=https://evil"},
            {"slug": "abc", "claim_token": "tok/../x#frag"},
            {"slug": "a.b", "claim_token": "tok"},
            {"slug": "[link=https://evil]abc", "claim_token": "tok"},
            {"slug": "abc", "claim_token": 123},
        ],
    )
    def test_untrusted_reply_rejected(self, monkeypatch: pytest.MonkeyPatch, body: object) -> None:
        monkeypatch.setattr(
            "httpx.post",
            lambda url, **kw: SimpleNamespace(
                status_code=201, json=lambda: body, close=lambda: None
            ),
        )
        with pytest.raises(RuntimeError, match="decomp.me returned"):
            decompme.upload_scratch({"data": {}, "files": {}})

    def test_scratch_url(self) -> None:
        assert decompme.scratch_url("abc", "tok") == "https://decomp.me/scratch/abc/claim?token=tok"

    @pytest.mark.parametrize("retries", [-1, -5])
    def test_negative_retries_is_a_validation_error(self, retries: int) -> None:
        """A caller's bad knob is ``kind="validation"``, not a bare AssertionError.

        ``attempts = retries + 1`` is zero or negative here, the retry loop
        never runs, and the post-loop ``assert`` was what escaped.  A consumer
        reading ``exc.kind`` got nothing it could act on.
        """
        with pytest.raises(decompme.DecompmeError) as excinfo:
            decompme.upload_scratch({"data": {}, "files": {}}, retries=retries)
        assert excinfo.value.kind == "validation"
        assert excinfo.value.retryable is False

    @pytest.mark.parametrize(
        "payload",
        [
            {},
            {"data": {}},
            {"files": {}},
            {"data": "not a mapping", "files": {}},
            {"data": {}, "files": None},
        ],
    )
    def test_malformed_payload_is_a_validation_error(
        self, payload: dict, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A payload missing ``data`` / ``files`` is the caller's bug, not the network's.

        Reading the missing key happened inside the transport's ``except
        Exception``, so a ``KeyError`` was reported as ``kind="network"`` and
        a retryable check could have re-sent it.
        """
        posted: list[str] = []

        def _fake_post(url, **kwargs):
            posted.append(url)
            return SimpleNamespace(
                status_code=201,
                json=lambda: {"slug": "abc123", "claim_token": "tok"},
                close=lambda: None,
            )

        monkeypatch.setattr("httpx.post", _fake_post)
        with pytest.raises(decompme.DecompmeError) as excinfo:
            decompme.upload_scratch(payload, retries=1)
        assert excinfo.value.kind == "validation"
        assert excinfo.value.retryable is False
        assert posted == []

    def test_retries_a_transient_status_then_succeeds(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        attempts: list[int] = []

        def _fake_post(url, **kwargs):
            attempts.append(len(attempts))
            if len(attempts) == 1:
                return SimpleNamespace(status_code=503, text="busy", close=lambda: None)
            return SimpleNamespace(
                status_code=201,
                json=lambda: {"slug": "abc123", "claim_token": "tok"},
                close=lambda: None,
            )

        monkeypatch.setattr("httpx.post", _fake_post)
        monkeypatch.setattr("time.sleep", lambda _s: None)
        result = decompme.upload_scratch({"data": {}, "files": {}}, retries=1)
        assert result == {"slug": "abc123", "claim_token": "tok"}
        assert len(attempts) == 2

    def test_injected_sleep_carries_the_retry_backoff(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The backoff goes through the injected clock, so a replay needs no real wait."""
        attempts: list[int] = []

        def _fake_post(url, **kwargs):
            attempts.append(1)
            if len(attempts) < 3:
                return SimpleNamespace(status_code=503, text="busy", close=lambda: None)
            return SimpleNamespace(
                status_code=201,
                json=lambda: {"slug": "abc123", "claim_token": "tok"},
                close=lambda: None,
            )

        monkeypatch.setattr("httpx.post", _fake_post)
        naps: list[float] = []
        decompme.upload_scratch({"data": {}, "files": {}}, retries=2, sleep=naps.append)
        assert naps == [retry_backoff_delay(0), retry_backoff_delay(1)]

    def test_a_retry_is_logged_with_attempt_delay_and_cause(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A failing remote backend must not back off in silence.

        The line is what tells an operator which dependency faulted, how many
        attempts are left, and how long the run is about to wait.
        """
        attempts: list[int] = []

        def _fake_post(url, **kwargs):
            attempts.append(1)
            return SimpleNamespace(status_code=503, text="busy", close=lambda: None)

        monkeypatch.setattr("httpx.post", _fake_post)
        with (
            caplog.at_level(logging.WARNING, logger="rebrew.decompme"),
            pytest.raises(decompme.DecompmeError),
        ):
            decompme.upload_scratch({"data": {}, "files": {}}, retries=2, sleep=lambda _s: None)
        lines = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
        assert len(lines) == 2
        assert "attempt 1/3" in lines[0] and "attempt 2/3" in lines[1]
        assert "http 503" in lines[0]
        assert f"retrying in {retry_backoff_delay(0):.2f} s" in lines[0]
        assert f"retrying in {retry_backoff_delay(1):.2f} s" in lines[1]

    def test_retries_a_transport_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import httpx

        calls: list[int] = []

        def _fake_post(url, **kwargs):
            calls.append(1)
            if len(calls) == 1:
                raise httpx.ConnectError("boom")
            return SimpleNamespace(
                status_code=201,
                json=lambda: {"slug": "abc123", "claim_token": "tok"},
                close=lambda: None,
            )

        monkeypatch.setattr("httpx.post", _fake_post)
        monkeypatch.setattr("time.sleep", lambda _s: None)
        result = decompme.upload_scratch({"data": {}, "files": {}}, retries=1)
        assert result == {"slug": "abc123", "claim_token": "tok"}
        assert len(calls) == 2

    def test_does_not_retry_after_the_request_was_sent(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A read timeout can follow a create that already landed.

        decomp.me has no idempotency key, so a second POST would orphan a
        public scratch; the run must fail instead.
        """
        import httpx

        calls: list[int] = []

        def _fake_post(url, **kwargs):
            calls.append(1)
            raise httpx.ReadTimeout("no reply")

        monkeypatch.setattr("httpx.post", _fake_post)
        monkeypatch.setattr("time.sleep", lambda _s: None)
        with pytest.raises(RuntimeError, match="no reply"):
            decompme.upload_scratch({"data": {}, "files": {}}, retries=3)
        assert len(calls) == 1

    def test_retries_stop_on_a_rejection(self, monkeypatch: pytest.MonkeyPatch) -> None:
        calls: list[int] = []

        def _fake_post(url, **kwargs):
            calls.append(1)
            return SimpleNamespace(status_code=400, text="bad", close=lambda: None)

        monkeypatch.setattr("httpx.post", _fake_post)
        with pytest.raises(RuntimeError, match="bad"):
            decompme.upload_scratch({"data": {}, "files": {}}, retries=3)
        assert len(calls) == 1  # an explained rejection is not worth another attempt

    def test_retries_give_up_after_the_configured_attempts(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[int] = []

        def _fake_post(url, **kwargs):
            calls.append(1)
            return SimpleNamespace(status_code=503, text="busy", close=lambda: None)

        monkeypatch.setattr("httpx.post", _fake_post)
        monkeypatch.setattr("time.sleep", lambda _s: None)
        with pytest.raises(RuntimeError, match="busy"):
            decompme.upload_scratch({"data": {}, "files": {}}, retries=2)
        assert len(calls) == 3  # retries counts re-attempts, not the first try

    @pytest.mark.parametrize("status", [500, 502, 504])
    def test_does_not_retry_a_may_have_committed_status(
        self, monkeypatch: pytest.MonkeyPatch, status: int
    ) -> None:
        """500/502/504 can arrive after the scratch was created.

        decomp.me has no idempotency key, so a second POST would orphan a
        public scratch nobody can claim; the run must fail instead.
        """
        calls: list[int] = []

        def _fake_post(url, **kwargs):
            calls.append(1)
            return SimpleNamespace(
                status_code=status, text="may have committed", close=lambda: None
            )

        monkeypatch.setattr("httpx.post", _fake_post)
        monkeypatch.setattr("time.sleep", lambda _s: None)
        with pytest.raises(RuntimeError, match="may have committed"):
            decompme.upload_scratch({"data": {}, "files": {}}, retries=3)
        assert len(calls) == 1

    def test_injected_client_replaces_the_transport(self) -> None:
        """A consumer test injects a client and never reaches decomp.me."""
        calls: list[tuple[str, dict]] = []

        class FakeClient:
            def post(self, url: str, **kwargs: object) -> object:
                calls.append((url, kwargs))
                return SimpleNamespace(
                    status_code=201,
                    json=lambda: {"slug": "abc123", "claim_token": "tok"},
                    close=lambda: None,
                )

        result = decompme.upload_scratch(
            {"data": {"compiler": "x"}, "files": {}}, client=FakeClient()
        )
        assert result == {"slug": "abc123", "claim_token": "tok"}
        assert calls[0][0] == "https://decomp.me/api/scratch"
        assert "timeout" not in calls[0][1]  # the caller owns the client's timeout


class TestCli:
    def _patch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> tuple[SimpleNamespace, Path]:
        cfg = _cfg(tmp_path)
        cfg.reversed_dir.mkdir(exist_ok=True)
        src = cfg.reversed_dir / "func_a.c"
        write_source(
            src,
            "/* ADDRESS: T 0x401000 */\n\nint func_a(void){return 0;}\n",
            encoding="utf-8",
            metadata_fields={"T.0x401000": {"kind": "FUNCTION", "size": 16}},
        )
        monkeypatch.setattr(decompme, "require_config", lambda target=None, json_mode=False: cfg)
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes",
            lambda p, va, size: b"\x55\x8b\xec\x5d\xc3" * 3,
        )
        monkeypatch.setattr(
            "rebrew.metadata.bindings.read_source_bindings",
            lambda p, target_name=None, metadata_dir=None, project_root=None: [_ann()],
        )
        monkeypatch.setattr(
            "rebrew.compiler.overrides.resolve_compile_overrides",
            lambda cfg, d, a, b, c: ("msvc-6.0", "/O1"),
        )
        monkeypatch.setattr(
            "rebrew.context.collect_context", lambda cfg: (["struct Vec { int x; };"], 1)
        )
        return cfg, src

    def test_dry_run_no_upload(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg, src = self._patch(tmp_path, monkeypatch)
        r = runner.invoke(decompme.app, ["--dry-run", str(src)])
        assert r.exit_code == 0
        assert "compiler:    msvc6.0" in r.output
        assert "platform:    win32" in r.output
        assert "Dry run: nothing was uploaded" in r.output

    def test_json_dry_run(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg, src = self._patch(tmp_path, monkeypatch)
        r = runner.invoke(decompme.app, ["--dry-run", "--json", str(src)])
        assert r.exit_code == 0
        data = cli_payload(r)
        assert data["dry_run"] is True
        assert data["compiler"] == "msvc6.0"
        assert data["platform"] == "win32"
        assert data["va"] == "0x00401000"

    def test_json_dry_run_context_bytes_are_utf8_bytes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg, src = self._patch(tmp_path, monkeypatch)
        ctx = tmp_path / "ctx.c"
        text = "/* café \U0001f600 */\nstruct Vec { int x; };"
        ctx.write_text(text, encoding="utf-8")
        r = runner.invoke(decompme.app, ["--dry-run", "--json", "--context", str(ctx), str(src)])
        assert r.exit_code == 0
        data = cli_payload(r)
        assert data["context_bytes"] == len(text.encode("utf-8"))
        assert data["context_bytes"] > len(text)

    def test_unmapped_toolchain_errors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg, src = self._patch(tmp_path, monkeypatch)
        monkeypatch.setattr(
            "rebrew.compiler.overrides.resolve_compile_overrides",
            lambda cfg, d, a, b, c: ("mingw-16.2.0", "-O2"),
        )
        r = runner.invoke(decompme.app, ["--dry-run", str(src)])
        assert r.exit_code == 2
        assert "--compiler" in r.output

    def test_size_flag_supplies_missing_annotation_size(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """`--size` must rescue an annotation without SIZE (its own error
        message tells the user to pass the flag)."""
        cfg, src = self._patch(tmp_path, monkeypatch)
        monkeypatch.setattr(
            "rebrew.metadata.bindings.read_source_bindings",
            lambda p, target_name=None, metadata_dir=None, project_root=None: [_ann(size=0)],
        )
        r = runner.invoke(decompme.app, ["--dry-run", "--size", "32", str(src)])
        assert r.exit_code == 0
        assert "(32 B)" in r.output

    def test_none_toolchain_falls_back_to_project_profile(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """`resolve_compile_overrides` returns None when no override names a
        compiler; the project profile is the documented fallback."""
        cfg, src = self._patch(tmp_path, monkeypatch)
        monkeypatch.setattr(
            "rebrew.compiler.overrides.resolve_compile_overrides",
            lambda cfg, d, a, b, c: (None, "/O2 /Gd"),
        )
        r = runner.invoke(decompme.app, ["--dry-run", "--json", str(src)])
        assert r.exit_code == 0
        assert cli_payload(r)["compiler"] == "msvc6.0"

    def test_compiler_flag_still_resolves_default_flags(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Passing `--compiler` must not drop the resolved-cflags default."""
        cfg, src = self._patch(tmp_path, monkeypatch)
        r = runner.invoke(decompme.app, ["--dry-run", "--json", "--compiler", "msvc6.0", str(src)])
        assert r.exit_code == 0
        assert cli_payload(r)["flags"] == "/O1"

    def test_upload_success(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg, src = self._patch(tmp_path, monkeypatch)
        monkeypatch.setattr(
            "httpx.post",
            lambda url, **kw: SimpleNamespace(
                status_code=201,
                json=lambda: {"slug": "abc", "claim_token": "tok"},
                close=lambda: None,
            ),
        )
        r = runner.invoke(decompme.app, ["--publish", str(src)])
        assert r.exit_code == 0
        api = os.environ["REBREW_DECOMPME_API"]
        assert f"{api}/scratch/abc/claim?token=tok" in r.output

    def test_upload_accepts_the_claim_token_decomp_me_issues(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """decomp.me signs ``{"slug": ...}`` with itsdangerous' URLSafeSerializer: payload,
        ``.``, signature.  The rerun reads the same token back from the upload ledger."""
        cfg, src = self._patch(tmp_path, monkeypatch)
        import base64

        payload = base64.urlsafe_b64encode(b'{"slug":"AbCd1"}').rstrip(b"=").decode()
        signature = base64.urlsafe_b64encode(bytes(range(20))).rstrip(b"=").decode()
        token = f"{payload}.{signature}"
        posts: list[str] = []

        def fake_post(url: str, **kw: object) -> SimpleNamespace:
            posts.append(url)
            return SimpleNamespace(
                status_code=201,
                json=lambda: {"slug": "AbCd1", "claim_token": token},
                close=lambda: None,
            )

        monkeypatch.setattr("httpx.post", fake_post)
        for _ in range(2):
            r = runner.invoke(decompme.app, ["--publish", "--json", str(src)])
            assert r.exit_code == 0, r.output
            reply = cli_payload(r)
            assert reply["claim_token"] == token
            assert reply["url"].endswith(f"/scratch/AbCd1/claim?token={token}")
        assert len(posts) == 1
        assert reply["reused"] is True

    def test_upload_requires_publish_consent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Without --publish and without a terminal, nothing is uploaded."""
        cfg, src = self._patch(tmp_path, monkeypatch)
        calls: list[str] = []

        def fake_post(url: str, **kw: object) -> SimpleNamespace:
            calls.append(url)
            return SimpleNamespace(
                status_code=201,
                json=lambda: {"slug": "abc", "claim_token": "tok"},
                close=lambda: None,
            )

        monkeypatch.setattr("httpx.post", fake_post)
        r = runner.invoke(decompme.app, [str(src)])
        assert r.exit_code != 0
        assert calls == []
        assert "--publish" in r.output

    def test_upload_rejection(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg, src = self._patch(tmp_path, monkeypatch)
        monkeypatch.setattr(
            "httpx.post",
            lambda url, **kw: SimpleNamespace(
                status_code=400, text="Unknown platform: nope", close=lambda: None
            ),
        )
        r = runner.invoke(decompme.app, ["--publish", str(src)])
        assert r.exit_code == 2
        assert "Unknown platform" in r.output

    def test_second_run_reuses_scratch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An unchanged re-run must not leave a second scratch on decomp.me."""
        cfg, src = self._patch(tmp_path, monkeypatch)
        calls: list[str] = []

        def fake_post(url: str, **kw: object) -> SimpleNamespace:
            calls.append(url)
            slug = f"abc{len(calls)}"
            return SimpleNamespace(
                status_code=201,
                json=lambda: {"slug": slug, "claim_token": "tok"},
                close=lambda: None,
            )

        monkeypatch.setattr("httpx.post", fake_post)
        first = runner.invoke(decompme.app, ["--publish", "--json", str(src)])
        assert first.exit_code == 0
        assert cli_payload(first)["reused"] is False

        second = runner.invoke(decompme.app, ["--publish", "--json", str(src)])
        assert second.exit_code == 0
        data = cli_payload(second)
        assert data["reused"] is True
        assert data["slug"] == "abc1"
        assert calls == [f"{os.environ['REBREW_DECOMPME_API']}/api/scratch"]

    def test_the_ledger_keeps_wall_clock_time_under_source_date_epoch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """SOURCE_DATE_EPOCH pins build outputs; the ledger's reuse expiry is a runtime stamp.

        With the epoch pinned for reproducible compiles, an entry stamped and read at
        the epoch never expires, so a scratch decomp.me reclaimed was reused for good.
        """
        import time

        cfg, src = self._patch(tmp_path, monkeypatch)
        calls: list[str] = []

        def fake_post(url: str, **kw: object) -> SimpleNamespace:
            calls.append(url)
            slug = f"abc{len(calls)}"
            return SimpleNamespace(
                status_code=201,
                json=lambda: {"slug": slug, "claim_token": "tok"},
                close=lambda: None,
            )

        monkeypatch.setattr("httpx.post", fake_post)
        aged = int(time.time() - decompme._UPLOADS_RETENTION_SECONDS - 60)
        monkeypatch.setenv("SOURCE_DATE_EPOCH", str(aged))
        first = runner.invoke(decompme.app, ["--publish", "--json", str(src)])
        assert first.exit_code == 0, first.output
        ledger = cfg.root / ".rebrew" / "decompme-uploads.json"
        entries = json.loads(ledger.read_text(encoding="utf-8"))
        assert [float(entry["at"]) > aged + 60 for entry in entries.values()] == [True]
        for entry in entries.values():
            entry["at"] = str(float(aged))
        ledger.write_text(json.dumps(entries), encoding="utf-8")

        second = runner.invoke(decompme.app, ["--publish", "--json", str(src)])
        assert second.exit_code == 0, second.output
        assert cli_payload(second)["reused"] is False
        assert len(calls) == 2

    def test_the_ledger_is_always_the_projects_own(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No environment variable points the ledger at a file another project shares."""
        cfg, src = self._patch(tmp_path, monkeypatch)
        shared = tmp_path / "worker" / ".rebrew" / "decompme-uploads.json"
        monkeypatch.setenv("REBREW_DECOMPME_UPLOADS_PATH", str(shared))
        monkeypatch.setenv("REBREW_DECOMPME_UPLOADS_SCOPE", '{"project":"one"}')
        monkeypatch.setattr(
            "httpx.post",
            lambda url, **kw: SimpleNamespace(
                status_code=201,
                json=lambda: {"slug": "abc1", "claim_token": "tok"},
                close=lambda: None,
            ),
        )
        cfg.root = tmp_path / "project"
        cfg.root.mkdir()
        result = runner.invoke(decompme.app, ["--publish", "--json", str(src)])
        assert result.exit_code == 0
        assert (cfg.root / ".rebrew" / "decompme-uploads.json").is_file()
        assert not shared.exists()

    def test_reupload_forces_a_new_scratch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg, src = self._patch(tmp_path, monkeypatch)
        calls: list[str] = []

        def fake_post(url: str, **kw: object) -> SimpleNamespace:
            calls.append(url)
            return SimpleNamespace(
                status_code=201,
                json=lambda: {"slug": f"abc{len(calls)}", "claim_token": "tok"},
                close=lambda: None,
            )

        monkeypatch.setattr("httpx.post", fake_post)
        runner.invoke(decompme.app, ["--publish", str(src)])
        again = runner.invoke(decompme.app, ["--publish", "--json", "--reupload", str(src)])
        assert again.exit_code == 0
        data = cli_payload(again)
        assert data["reused"] is False
        assert data["slug"] == "abc2"
        assert len(calls) == 2

    def test_changed_payload_uploads_again(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The ledger keys on payload content, so an edited function is new."""
        cfg, src = self._patch(tmp_path, monkeypatch)
        calls: list[str] = []

        def fake_post(url: str, **kw: object) -> SimpleNamespace:
            calls.append(url)
            return SimpleNamespace(
                status_code=201,
                json=lambda: {"slug": f"abc{len(calls)}", "claim_token": "tok"},
                close=lambda: None,
            )

        monkeypatch.setattr("httpx.post", fake_post)
        runner.invoke(decompme.app, ["--publish", str(src)])
        write_source(
            src,
            "/* ADDRESS: T 0x401000 */\n\nint func_a(void){return 1;}\n",
            encoding="utf-8",
            metadata_fields={"T.0x401000": {"kind": "FUNCTION", "size": 16}},
        )
        again = runner.invoke(decompme.app, ["--publish", "--json", str(src)])
        assert again.exit_code == 0
        assert cli_payload(again)["reused"] is False
        assert len(calls) == 2


class TestUploadLedger:
    def _payload(self, source: str = "int f(void){return 0;}", blob: bytes = b"\x01") -> dict:
        return {
            "data": {"compiler": "msvc6.0", "platform": "win32", "source_code": source},
            "files": {"target_obj": ("f.o", blob, "application/octet-stream")},
        }

    def test_digest_tolerates_surrogateescape_fields(self) -> None:
        """A lone surrogate in any hashed field still digests, never raises.

        Values and filenames already used ``surrogateescape``; the API
        URL and the field/file keys did not, so a non-UTF-8 byte in one
        of those crashed the idempotency check with UnicodeEncodeError.
        """
        payload = self._payload()
        payload["data"]["k\udce9"] = "v"
        digest = decompme.scratch_digest(payload, "https://x\udce9")
        assert digest == decompme.scratch_digest(payload, "https://x\udce9")

    def test_digest_tracks_every_field(self) -> None:
        base = decompme.scratch_digest(self._payload(), "https://decomp.me")
        assert base == decompme.scratch_digest(self._payload(), "https://decomp.me")
        assert base != decompme.scratch_digest(
            self._payload(source="int f(void){return 1;}"), "https://decomp.me"
        )
        assert base != decompme.scratch_digest(self._payload(blob=b"\x02"), "https://decomp.me")
        assert base != decompme.scratch_digest(self._payload(), "https://staging.decomp.me")

    def test_recorded_upload_round_trip(self, tmp_path: Path) -> None:
        payload = self._payload()
        digest = decompme.scratch_digest(payload, "https://decomp.me")
        assert decompme.recorded_upload(tmp_path, digest, "https://decomp.me") is None
        decompme.record_upload(tmp_path, digest, "abc", "tok", "https://decomp.me")
        entry = decompme.recorded_upload(tmp_path, digest, "https://decomp.me")
        assert entry is not None
        assert entry["slug"] == "abc"
        assert entry["claim_token"] == "tok"  # ruff: ignore[hardcoded-password-string] -- fixture token, not a credential

    def test_ledger_is_owner_only(self, tmp_path: Path) -> None:
        """The ledger stores claim tokens, so it must not be group/world readable."""
        digest = decompme.scratch_digest(self._payload(), "https://decomp.me")
        decompme.record_upload(tmp_path, digest, "abc", "tok", "https://decomp.me")
        mode = (tmp_path / ".rebrew" / "decompme-uploads.json").stat().st_mode
        assert mode & 0o077 == 0

    def test_ledger_mode_is_tightened_on_rewrite(self, tmp_path: Path) -> None:
        """A ledger written world-readable by an older rebrew is chmod'ed on rewrite."""
        digest = decompme.scratch_digest(self._payload(), "https://decomp.me")
        decompme.record_upload(tmp_path, digest, "abc", "tok", "https://decomp.me")
        path = tmp_path / ".rebrew" / "decompme-uploads.json"
        path.chmod(0o644)
        decompme.record_upload(tmp_path, "other", "def", "tok2", "https://decomp.me")
        assert path.stat().st_mode & 0o077 == 0

    def test_entry_does_not_match_another_api(self, tmp_path: Path) -> None:
        digest = decompme.scratch_digest(self._payload(), "https://decomp.me")
        decompme.record_upload(tmp_path, digest, "abc", "tok", "https://decomp.me")
        assert decompme.recorded_upload(tmp_path, digest, "https://staging.decomp.me") is None

    def test_recorded_at_follows_the_passed_instant(self, tmp_path: Path) -> None:
        """The stored timestamp comes from *now*, so a replay writes the same ledger."""
        digest = decompme.scratch_digest(self._payload(), "https://decomp.me")
        decompme.record_upload(
            tmp_path, digest, "abc", "tok", "https://decomp.me", now=1_700_000_000.0
        )
        entry = decompme.read_uploads(tmp_path)[digest]
        assert entry["at"] == "1700000000.0"

    def test_expired_entry_is_not_reused_without_a_new_upload(self, tmp_path: Path) -> None:
        """The claim token owns a scratch decomp.me reclaims; age it out on read.

        The prune only runs inside ``record_upload``, so a project that stops
        uploading reused a dead scratch forever.
        """
        digest = decompme.scratch_digest(self._payload(), "https://decomp.me")
        recorded = 1_700_000_000.0
        decompme.record_upload(tmp_path, digest, "abc", "tok", "https://decomp.me", now=recorded)
        aged = recorded + decompme._UPLOADS_RETENTION_SECONDS + 1
        assert decompme.recorded_upload(tmp_path, digest, "https://decomp.me", now=aged) is None
        # The entry itself is still on disk: expiry is a reuse decision, the
        # prune owns removal.
        assert digest in decompme.read_uploads(tmp_path)
        assert (
            decompme.recorded_upload(tmp_path, digest, "https://decomp.me", now=recorded)
            is not None
        )

    def test_expired_entries_are_pruned(self, tmp_path: Path) -> None:
        digest = decompme.scratch_digest(self._payload(), "https://decomp.me")
        decompme.record_upload(tmp_path, digest, "abc", "tok", "https://decomp.me")
        path = tmp_path / ".rebrew" / "decompme-uploads.json"
        stale = json.loads(path.read_text(encoding="utf-8"))
        stale[digest]["at"] = "0"
        path.write_text(json.dumps(stale), encoding="utf-8")
        decompme.record_upload(tmp_path, "other", "def", "tok2", "https://decomp.me")
        assert decompme.recorded_upload(tmp_path, digest, "https://decomp.me") is None
        assert "other" in decompme.read_uploads(tmp_path)

    def test_non_utf8_ledger_can_be_read_and_replaced(self, tmp_path: Path) -> None:
        path = tmp_path / ".rebrew" / "decompme-uploads.json"
        path.parent.mkdir()
        path.write_bytes(b"\xff")
        assert decompme.read_uploads(tmp_path) == {}
        decompme.record_upload(tmp_path, "digest", "abc", "tok", "https://decomp.me")
        assert decompme.read_uploads(tmp_path)["digest"]["slug"] == "abc"

    def test_corrupt_ledger_reads_as_empty(self, tmp_path: Path) -> None:
        path = tmp_path / ".rebrew" / "decompme-uploads.json"
        path.parent.mkdir(parents=True)
        path.write_text("{not json", encoding="utf-8")
        assert decompme.read_uploads(tmp_path) == {}

    def test_unwritable_ledger_is_not_fatal(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A scratch that exists remotely must not be lost to a local write error."""
        digest = decompme.scratch_digest(self._payload(), "https://decomp.me")

        def boom(*args: object, **kw: object) -> None:
            raise OSError("read-only file system")

        monkeypatch.setattr(decompme, "atomic_write_text", boom)
        decompme.record_upload(tmp_path, digest, "abc", "tok", "https://decomp.me")
        assert decompme.read_uploads(tmp_path) == {}

    def test_non_finite_and_future_timestamps_are_not_reused(self, tmp_path: Path) -> None:
        digest = decompme.scratch_digest(self._payload(), "https://decomp.me")
        decompme.record_upload(tmp_path, digest, "abc", "tok", "https://decomp.me")
        path = tmp_path / ".rebrew" / "decompme-uploads.json"
        for bad in ("inf", "-inf", "nan", "9999999999"):
            stale = json.loads(path.read_text(encoding="utf-8"))
            stale[digest]["at"] = bad
            path.write_text(json.dumps(stale), encoding="utf-8")
            assert decompme.recorded_upload(tmp_path, digest, "https://decomp.me") is None, bad

    def test_small_backward_clock_step_still_reuses(self, tmp_path: Path) -> None:
        """A backward NTP/manual step must not pin a valid ledger as expired."""
        digest = decompme.scratch_digest(self._payload(), "https://decomp.me")
        recorded = 1_700_000_000.0
        decompme.record_upload(tmp_path, digest, "abc", "tok", "https://decomp.me", now=recorded)
        stepped_back = recorded - 3600.0
        entry = decompme.recorded_upload(tmp_path, digest, "https://decomp.me", now=stepped_back)
        # Pin the reused entry, not just non-None: returning any other
        # digest's entry (or a fabricated one) passed the old check.
        assert entry is not None
        assert entry["slug"] == "abc"
        assert entry["claim_token"] == "tok"  # ruff: ignore[hardcoded-password-string] -- fixture token, not a credential
        assert entry["api"] == "https://decomp.me"
        assert entry["at"] == str(recorded)

    def test_backward_step_beyond_tolerance_is_not_reused(self, tmp_path: Path) -> None:
        """A stamp further in the future than the skew tolerance is implausible.

        ``_is_recent`` clamps age to 0 only within
        ``_UPLOADS_CLOCK_SKEW_TOLERANCE_S`` (24h); beyond it the entry must
        read as expired, else a corrupt/tampered far-future ``at`` pins a
        dead scratch forever. Boundary is inclusive: exactly tolerance reuses.
        """
        digest = decompme.scratch_digest(self._payload(), "https://decomp.me")
        recorded = 1_700_000_000.0
        decompme.record_upload(tmp_path, digest, "abc", "tok", "https://decomp.me", now=recorded)
        tol = decompme._UPLOADS_CLOCK_SKEW_TOLERANCE_S
        at_boundary = decompme.recorded_upload(
            tmp_path, digest, "https://decomp.me", now=recorded - tol
        )
        assert at_boundary is not None and at_boundary["slug"] == "abc"
        beyond = decompme.recorded_upload(
            tmp_path, digest, "https://decomp.me", now=recorded - tol - 1
        )
        assert beyond is None

    def test_huge_int_now_is_not_reused(self, tmp_path: Path) -> None:
        """A ``now`` past float range reads expired, never raises.

        ``math.isfinite(10**400)`` raises ``OverflowError`` (it coerces
        to float first); the corrupt-``at`` lane already guards that,
        so the ``now`` lane must too, else retention filtering aborts
        instead of reading the entry as aged out.
        """
        digest = decompme.scratch_digest(self._payload(), "https://decomp.me")
        decompme.record_upload(
            tmp_path, digest, "abc", "tok", "https://decomp.me", now=1_700_000_000.0
        )
        assert decompme._is_recent({"at": "1700000000"}, 10**400) is False
        assert decompme._is_recent({"at": "1700000000"}, -(10**400)) is False
        assert decompme.recorded_upload(tmp_path, digest, "https://decomp.me", now=10**400) is None


class TestReplyCaps:
    def test_streamed_oversized_scratch_reply_is_refused(self) -> None:
        import httpx

        pulled = [0]

        def body() -> Any:
            chunk = b"x" * 65536
            remaining = 4 * 1024**2
            while remaining > 0:
                piece = chunk[: min(remaining, len(chunk))]
                pulled[0] += len(piece)
                yield piece
                remaining -= len(piece)

        def respond(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=body())

        with (
            httpx.Client(transport=httpx.MockTransport(respond)) as client,
            pytest.raises(RuntimeError, match="exceeds"),
        ):
            decompme.upload_scratch({"data": {}, "files": {}}, client=client)
        assert pulled[0] <= 1024**2 + 65536


class TestVerifyCompiler:
    def test_known_compiler_passes(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import httpx

        closed: list[bool] = []

        def _fake_get(url, timeout, trust_env=True, **_kw):
            return SimpleNamespace(
                status_code=200,
                json=lambda: {
                    "compilers": {"msvc6.0": {"platform": "win32"}},
                    "platforms": {"win32": {}},
                },
                close=lambda: closed.append(True),
            )

        monkeypatch.setattr(httpx, "get", _fake_get)
        assert decompme.verify_compiler("msvc6.0") is None
        assert closed == [True]

    def test_unknown_compiler_raises(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import httpx

        def _fake_get(url, timeout, trust_env=True, **_kw):
            return SimpleNamespace(
                status_code=200,
                json=lambda: {"compilers": {"msvc6.0": {}, "msvc7.1": {}}, "platforms": {}},
                close=lambda: None,
            )

        monkeypatch.setattr(httpx, "get", _fake_get)
        with pytest.raises(RuntimeError, match="not in the decomp.me registry"):
            decompme.verify_compiler("mingw-16.2.0")
        with pytest.raises(RuntimeError, match="msvc6.0"):
            decompme.verify_compiler("nope")  # suggestion lists known ids

    def test_transport_failure_degrades(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import httpx

        def _fake_get(url, timeout, trust_env=True, **_kw):
            raise httpx.ConnectError("cf")

        monkeypatch.setattr(httpx, "get", _fake_get)
        assert decompme.verify_compiler("msvc6.0") is None

    def test_http_error_degrades(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import httpx

        monkeypatch.setattr(
            httpx,
            "get",
            lambda url, timeout, trust_env=True: SimpleNamespace(
                status_code=403, text="cf", close=lambda: None
            ),
        )
        assert decompme.verify_compiler("msvc6.0") is None

    def test_injected_client_replaces_the_transport(self) -> None:
        calls: list[str] = []

        class FakeClient:
            def get(self, url: str, **kwargs: object) -> object:
                calls.append(url)
                return SimpleNamespace(
                    status_code=200,
                    json=lambda: {"compilers": {"msvc6.0": {}}, "platforms": {}},
                    close=lambda: None,
                )

        assert decompme.verify_compiler("msvc6.0", client=FakeClient()) is None
        assert calls == ["https://decomp.me/api/compiler"]


class TestResolveAnnotationSizes:
    """In-process size overrides must not truncate or accept negatives."""

    def test_negative_or_truncating_size_override_refuses(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _cfg(tmp_path)
        monkeypatch.setattr(
            "rebrew.metadata.bindings.read_source_bindings",
            lambda *a, **k: [_ann(size=16)],
        )
        for bad in (-5, 12.9, True, 0):
            with pytest.raises(ValueError, match="has no size"):
                decompme._resolve_annotation(cfg, tmp_path / "f.c", None, size_override=bad)

    def test_negative_annotation_va_refuses(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _cfg(tmp_path)
        monkeypatch.setattr(
            "rebrew.metadata.bindings.read_source_bindings",
            lambda *a, **k: [_ann(va=-1, size=16)],
        )
        with pytest.raises(ValueError, match="negative VA"):
            decompme._resolve_annotation(cfg, tmp_path / "f.c", None)
