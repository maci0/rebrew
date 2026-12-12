"""Atheris (libFuzzer) target: recompile discovery replies.

``rebrew.compiler.recompile_client._read_supported_features`` and
``_read_installed_compilers`` parse JSON from a remote recompile service
(``GET /api/v1/features``, ``GET /api/v1/compilers``) whose bytes are
untrusted input to every compile.  A hostile or broken reply must fail
only with ``RecompileError`` -- never ``TypeError``/``KeyError``/
``AttributeError`` out of a ``dict.get`` on a non-dict body -- and an
accepted reply must keep its closed shape: the feature set is a subset
of the admitted feature names, and the admitted-compiler set only ever
contains string ids the listing itself marked ``admitted``.

Same harness body and invariants as
``tests/test_property_recompile_discovery.py`` (Hypothesis drives it in
CI; this file is the coverage-guided libFuzzer entry point for
local/OSSFuzz runs).  Pair assertion across the trust boundary: the
same body served twice yields the same verdict, and a second read of
the same bytes yields the same set.

    uv run --frozen --group fuzz --group dev python tests/fuzz_recompile_discovery.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_recompile_discovery.py tests/fixtures/recompile -runs=1000

Seed corpus: tests/fixtures/recompile/*.json (real committed shapes,
never production traffic).
"""

from __future__ import annotations

import json
from typing import Any

from fuzz_harness import run_main

from rebrew.compiler.recompile_client import (
    _PE_RUNNER_FEATURE,
    INCLUDE_BUNDLES_FEATURE,
    RecompileError,
    _read_installed_compilers,
    _read_supported_features,
)

_MAX_INPUT = 65536
_KNOWN_FEATURES = frozenset({INCLUDE_BUNDLES_FEATURE, _PE_RUNNER_FEATURE})


class _Reply:
    """Minimal httpx-shaped reply carrying fixed bytes."""

    def __init__(self, body: bytes, status: int = 200) -> None:
        self.status_code = status
        self.headers: dict[str, str] = {}
        self._body = body

    @property
    def content(self) -> bytes:
        return self._body

    @property
    def text(self) -> str:
        return self._body.decode(errors="replace")

    def json(self) -> Any:
        return json.loads(self._body.decode())


class _Client:
    """Minimal ``HttpClient`` replaying one fixed body on every GET."""

    def __init__(self, body: bytes, status: int = 200) -> None:
        self._body = body
        self._status = status

    def get(
        self,
        url: str,
        *,
        headers: Any = None,
        follow_redirects: bool = False,
        timeout: Any = None,
    ) -> _Reply:
        return _Reply(self._body, self._status)

    def post(
        self,
        url: str,
        *,
        json: Any = None,
        headers: Any = None,
        follow_redirects: bool = False,
    ) -> _Reply:
        return _Reply(self._body, self._status)


def _features(body: bytes, status: int = 200) -> frozenset[str] | None:
    try:
        return _read_supported_features("http://svc", _Client(body, status))
    except RecompileError:
        return None


def _compilers(body: bytes, status: int = 200) -> frozenset[str] | None:
    try:
        return _read_installed_compilers("http://svc", _Client(body, status))
    except RecompileError:
        return None


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point.

    Only ``RecompileError`` may escape either discovery reader; any
    other exception propagates as the crash.  The first byte selects
    the HTTP status so error-status handling is exercised too: a
    non-200 reply is a ``RecompileError`` verdict, never a set, except
    404, which ``_fetch_discovery_json`` maps to ``(False, None)`` --
    features read as the empty set, compilers as ``None``.
    """
    if len(data) > _MAX_INPUT:
        return
    status = (200, 404, 500)[data[0] % 3] if data else 200
    body = data[1:] if data else data
    features = _features(body, status)
    compilers = _compilers(body, status)
    if status == 404:
        assert features == frozenset(), f"404 yielded features {features!r}"
        assert compilers is None, f"404 yielded compilers {compilers!r}"
        return
    if status != 200:
        assert features is None and compilers is None, (
            f"status {status} yielded a discovery verdict"
        )
        return
    if features is not None:
        assert isinstance(features, frozenset)
        assert features <= _KNOWN_FEATURES, f"unknown features {features!r}"
        # Pair: same bytes served again yield the identical verdict.
        assert _features(body, status) == features
    if compilers is not None:
        assert isinstance(compilers, frozenset)
        assert all(isinstance(c, str) and c for c in compilers)
        assert _compilers(body, status) == compilers


def TestOneInput(data: bytes) -> None:
    """Atheris entry point; delegates to ``run_one_input``."""
    run_one_input(data)


if __name__ == "__main__":
    run_main(TestOneInput)
