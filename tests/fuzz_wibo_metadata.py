"""Atheris (libFuzzer) target: wibo GitHub release metadata parsing.

``rebrew.wibo`` downloads a pinned runner binary from JSON supplied by
``api.github.com``: ``_read_release_metadata`` parses that untrusted body
and ``_download_wibo_locked`` gates on ``tag_name``, the matching asset's
``browser_download_url``/``digest``, and the in-tree SHA-256 pin before any
byte is fetched or written executable.  Arbitrary bytes must surface only
as ``WiboError`` -- a wrong-type raise or a hang is a crash, and an
*accepted* exotic shape is a logic bug the fuzzer must see: acceptance of
the parse means the returned dict is exactly the JSON object on the wire
and re-parsing reproduces it; acceptance of the install gate means the
tag is pinned, the selected asset vouches for a trusted-host URL, and its
digest is well-formed, hex-only, and never the in-tree pin claim the
harness supplies (so the gate refuses before any fetch or write).

Same harness body and invariants as ``tests/test_property_wibo_metadata.py``
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).  The body is fed through a stubbed
``httpx.stream`` answering 200 with the fuzz bytes, never the network;
the selected asset's digest is rewritten to a sentinel that never matches
the in-tree pin, so the harness stays shape-only (no fetch, no write).

    uv run --frozen --group fuzz --group dev python tests/fuzz_wibo_metadata.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_wibo_metadata.py tests/fixtures/wibo_metadata -runs=1000

Seed corpus: ``tests/fixtures/wibo_metadata/*.json`` (committed real
GitHub-release shapes, never production traffic).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Self
lazy from collections.abc import Iterator

import httpx
from fuzz_harness import run_main

from rebrew import wibo as _wibo
from rebrew.wibo import WiboError, _read_release_metadata

_MAX_INPUT = 65536
_ASSET_NAMES = ("wibo-x86_64", "wibo-i686")
# Never the in-tree pin: a seed claiming this digest must still be refused
# at the pin gate, keeping acceptance shape-only (no fetch, no write).
_SENTINEL_DIGEST = "0" * 64
_HEX = frozenset("0123456789abcdef")
_PROBE_DEST = Path("wibo-metadata-probe.bin")


class _FakeResponse:
    """``httpx.stream`` reply mirroring ``tests/test_wibo.py``'s fake."""

    def __init__(self, payload: bytes) -> None:
        self.content = payload
        self.text = payload.decode("utf-8", errors="replace")
        self.status_code = 200
        self.headers: dict[str, str] = {}
        self.closed = False

    def raise_for_status(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True

    def iter_bytes(self) -> Iterator[bytes]:
        yield self.content

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


def _parse_once(body: bytes, fetched: list[str]) -> dict[str, Any] | None:
    """One ``_read_release_metadata`` over *body* via stubbed transport.

    ``None`` is the documented ``WiboError`` path; a stubbed 200 reply makes
    any other escape a wrong-type raise the caller must not swallow.
    """
    real_stream = httpx.stream
    try:

        def _stream(_method: str, url: object, **_kw: object) -> _FakeResponse:
            fetched.append(str(url))
            return _FakeResponse(body)

        httpx.stream = _stream  # ty: ignore[invalid-assignment]
        try:
            return _read_release_metadata()
        except WiboError:
            return None
    finally:
        httpx.stream = real_stream


def _sentinel_probe(parsed: dict[str, Any]) -> bytes:
    """Re-encoded *parsed* with every selected asset's digest sentineled.

    The gate is then driven on exactly those wire bytes (pair assertion
    across the parse/install boundary): the sentinel never equals the
    in-tree pin, so acceptance there is impossible by construction.
    """
    probe = dict(parsed)
    assets = parsed.get("assets")
    if type(assets) is list:
        probe_assets: list[Any] = []
        for asset in assets:
            if type(asset) is dict and asset.get("name") in _ASSET_NAMES:
                asset = {**asset, "digest": f"sha256:{_SENTINEL_DIGEST}"}
            probe_assets.append(asset)
        probe["assets"] = probe_assets
    return json.dumps(probe).encode("utf-8")


def _assert_install_gate_shape(parsed: dict[str, Any]) -> None:
    """Drive the install gate shape-only over *parsed* (sentinel digest).

    Anything but ``WiboError`` escaping ``_download_wibo_locked`` is a bug;
    the refusal must happen before the asset GET, so the stubbed transport
    sees only the pinned metadata URL.  Acceptance is impossible: the
    sentinel digest differs from the in-tree pin by construction.
    """
    probe = _sentinel_probe(parsed)
    fetched: list[str] = []

    def _stream(_method: str, url: object, **_kw: object) -> _FakeResponse:
        fetched.append(str(url))
        return _FakeResponse(probe)

    real_stream = httpx.stream
    httpx.stream = _stream  # ty: ignore[invalid-assignment]
    try:
        try:
            _wibo._download_wibo_locked(_PROBE_DEST, "wibo-x86_64")
        except WiboError:
            assert fetched == [_wibo._WIBO_API_URL], fetched
            return
        except RecursionError:
            return
    finally:
        httpx.stream = real_stream
    raise AssertionError("install gate accepted a sentinel-digest body")


def _assert_accepted_metadata(parsed: Any, body: bytes) -> None:
    """Parse acceptance invariants: the dict on the wire, reproduced."""
    assert type(parsed) is dict, "accepted metadata must be a JSON object"
    # Pair across the wire boundary: re-encoding the accepted dict and
    # re-parsing it must reproduce it (no smuggled non-JSON value types).
    assert json.loads(json.dumps(parsed)) == parsed
    _assert_install_gate_shape(parsed)


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point.

    No exception other than ``WiboError`` may escape the metadata parse.
    Deeply nested JSON may raise ``RecursionError`` inside the stdlib
    decoder -- that is a documented refusal shape for a downloads parser,
    not a crash to chase, so it is caught at the JSON layer only.
    """
    if len(data) > _MAX_INPUT:
        return
    fetched: list[str] = []
    try:
        parsed = _parse_once(data, fetched)
    except RecursionError:
        return
    if parsed is None:
        return
    # Acceptance fetched only the pinned metadata URL (no redirect chase:
    # the stub always answers 200, so exactly one GET).
    assert fetched == [_wibo._WIBO_API_URL], fetched
    _assert_accepted_metadata(parsed, data)
    # Pair: the same bytes re-parsed reproduce the same dict.
    fetched2: list[str] = []
    try:
        repeat = _parse_once(data, fetched2)
    except RecursionError:
        raise AssertionError("second parse hit RecursionError where first accepted") from None
    assert repeat == parsed, "second parse of the same bytes diverged"


def TestOneInput(data: bytes) -> None:
    """Atheris entry point; delegates to ``run_one_input``."""
    run_one_input(data)


if __name__ == "__main__":
    run_main(TestOneInput)
