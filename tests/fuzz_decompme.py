"""Atheris (libFuzzer) target: decomp.me replies and the upload ledger.

``rebrew.decompme.upload_scratch`` parses a reply from the decomp.me
service (arbitrary remote JSON, decoded under the service's declared
charset) and ``read_uploads`` parses the on-disk upload ledger
(``.rebrew/decompme-uploads.json``, a claim-token-bearing cache a
tampered project tree can supply) with ``msgspec.json.decode`` before
either value reaches a printed claim URL or a retry decision.  Neither
surface had a fuzz target; both accept untrusted structured input where
a crash, hang, or regex bypass would be a real failure.

The first byte selects the surface:

- ``0``: streamed reply (``Client.stream`` +
  :func:`rebrew.utils.read_capped_body` + ``decode_http_body`` +
  ``json.loads``), the path an injected ``httpx.Client`` takes.
- ``1``: buffered reply (``.post`` + ``.content`` cap check +
  ``.json()``), the module-level ``httpx.post`` path.
- ``2``: upload ledger file bytes through ``read_uploads``.

The next byte picks an HTTP status for the reply surfaces (an index
into ``_STATUSES``); the remainder is the body handed to the parser.
For the ledger surface the remainder is the file content verbatim
(no status byte is consumed).

Invariants, asserted on every iteration:

- No exception other than :class:`DecompmeError` escapes either reply
  surface, and no exception at all escapes ``read_uploads`` (it
  degrades a corrupt ledger to ``{}`` by contract).
- A returned reply is a dict whose ``slug`` matches
  ``_SCRATCH_ID_RE`` and whose ``claim_token`` matches
  ``_CLAIM_TOKEN_RE`` — the shapes spliced into the claim URL.
- A 3xx reply is refused as ``protocol``; a 4xx/5xx reply is refused
  as ``http`` carrying that status code.  ``DecompmeError`` kinds stay
  within ``DECOMPME_ERROR_KINDS``.
- Determinism: the same bytes through the same surface twice yield
  the same outcome (success value or error kind/status).
- Pair across the persistence boundary: a ledger entry that survives
  ``read_uploads`` is re-readable — writing it back through
  ``record_upload`` and reading again preserves the entry, and
  ``recorded_upload`` for its digest returns it (same api, recent).

Same harness body and invariants as ``tests/test_fuzz_decompme.py``
(Hypothesis drives it in CI; this file is the coverage-guided
libFuzzer entry point for local/OSSFuzz runs).

    uv run --frozen --group fuzz --group dev python tests/fuzz_decompme.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_decompme.py tests/fixtures/decompme -runs=1000

Seed corpus: ``tests/fixtures/decompme/*`` (committed decomp.me reply
and ledger shapes, never production traffic; claim tokens are fake).
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any, Self

from fuzz_harness import run_main

from rebrew import decompme
from rebrew.decompme import (
    DECOMPME_ERROR_KINDS,
    DecompmeError,
    read_uploads,
    record_upload,
    recorded_upload,
    scratch_url,
    upload_scratch,
)

_MAX_INPUT = 65536

#: Status selector draws from real and hostile replies: success,
#: redirects, client/server failures, a retryable 503/429, and codes
#: outside the 2xx-5xx bands the parser branches on.
_STATUSES: tuple[int, ...] = (
    201,
    200,
    204,
    301,
    302,
    307,
    400,
    403,
    404,
    408,
    429,
    500,
    503,
    99,
    999,
)

_PAYLOAD: dict[str, object] = {"data": {}, "files": {}}
_API = "https://decomp.me"


class _Reply:
    """A minimal streamed/buffered reply stand-in over raw body bytes."""

    def __init__(self, status: int, body: bytes) -> None:
        self.status_code = status
        self._body = body
        self.headers: dict[str, str] = {"content-type": "application/json"}
        self.content = body
        self.text = body.decode("utf-8", errors="replace")

    def json(self) -> object:
        return json.loads(self.text)

    def iter_bytes(self) -> object:
        yield self._body

    def close(self) -> None:
        pass

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_args: object) -> None:
        pass


class _StreamClient:
    """Exposes only ``stream``: ``upload_scratch`` takes the capped path."""

    def __init__(self, reply: _Reply) -> None:
        self._reply = reply

    def post(self, *_args: object, **_kwargs: object) -> _Reply:
        # upload_scratch reads ``client.post`` for the buffered callable
        # before preferring ``stream``; hand back the same reply so the
        # buffered branch is never the one taken.
        return self._reply

    def stream(self, *_args: object, **_kwargs: object) -> _Reply:
        return self._reply


class _PostClient:
    """Exposes only ``post``: ``upload_scratch`` takes the buffered path."""

    def __init__(self, reply: _Reply) -> None:
        self._reply = reply

    def post(self, *_args: object, **_kwargs: object) -> _Reply:
        return self._reply


def _drive_upload(client: Any, status: int) -> dict[str, Any] | None:
    """One ``upload_scratch`` attempt; ``None`` when it refused the reply."""
    try:
        result = upload_scratch(dict(_PAYLOAD), client=client, retries=0)
    except DecompmeError as exc:
        assert exc.kind in DECOMPME_ERROR_KINDS, exc.kind
        if 300 <= status < 400:
            assert exc.kind == "protocol" and exc.status_code == status, (status, exc.kind)
        elif status >= 400:
            assert exc.kind == "http" and exc.status_code == status, (status, exc.kind)
        return None
    assert isinstance(result, dict), result
    assert decompme._SCRATCH_ID_RE.fullmatch(result["slug"]), result
    assert decompme._CLAIM_TOKEN_RE.fullmatch(result["claim_token"]), result
    # The claim URL must carry the identifiers verbatim, unescaped by
    # any markup the service smuggled into them.
    assert scratch_url(result["slug"], result["claim_token"], _API) == (
        f"{_API}/scratch/{result['slug']}/claim?token={result['claim_token']}"
    )
    return result


def _drive_ledger(raw: bytes) -> None:
    """``read_uploads`` over *raw* file bytes, then the write/read pair."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        ledger_dir = root / ".rebrew"
        ledger_dir.mkdir(parents=True)
        (ledger_dir / "decompme-uploads.json").write_bytes(raw)
        # No exception may escape: a corrupt ledger degrades to {}.
        entries = read_uploads(root)
        assert isinstance(entries, dict)
        for entry in entries.values():
            assert decompme._SCRATCH_ID_RE.fullmatch(entry["slug"]), entry
            assert decompme._CLAIM_TOKEN_RE.fullmatch(entry["claim_token"]), entry
        if not entries:
            return
        # Pair across the persistence boundary: record one surviving
        # entry back (fresh timestamp) and read it again; the entry
        # must round-trip and ``recorded_upload`` must return it.
        digest, entry = next(iter(entries.items()))
        record_upload(
            root,
            digest,
            entry["slug"],
            entry["claim_token"],
            entry.get("api", _API),
            now=1_700_000_000.0,
        )
        reread = read_uploads(root)
        assert digest in reread, reread
        assert reread[digest]["slug"] == entry["slug"]
        assert reread[digest]["claim_token"] == entry["claim_token"]
        recorded = recorded_upload(root, digest, entry.get("api", _API), now=1_700_000_000.0)
        assert recorded is not None and recorded["slug"] == entry["slug"], recorded


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point."""
    if len(data) > _MAX_INPUT:
        return
    if not data:
        data = b"\x00\x00{}"
    surface = data[0] % 3
    if surface == 2:
        _drive_ledger(data[1:])
        return
    status = _STATUSES[(data[1] if len(data) > 1 else 0) % len(_STATUSES)]
    body = data[2:]
    client: Any = (
        _StreamClient(_Reply(status, body)) if surface == 0 else _PostClient(_Reply(status, body))
    )
    first = _drive_upload(client, status)
    # Determinism: the same bytes again yield the same outcome. A fresh
    # reply/client pair is built because the first attempt may close it.
    again: Any = (
        _StreamClient(_Reply(status, body)) if surface == 0 else _PostClient(_Reply(status, body))
    )
    second = _drive_upload(again, status)
    assert (first is None) == (second is None)
    if first is not None and second is not None:
        assert first["slug"] == second["slug"]
        assert first["claim_token"] == second["claim_token"]


def TestOneInput(data: bytes) -> None:
    """Atheris entry point; delegates to ``run_one_input``."""
    run_one_input(data)


if __name__ == "__main__":
    run_main(TestOneInput)
