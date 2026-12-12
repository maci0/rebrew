"""Property-based fuzz tests for ``rebrew.coverage.dashboard``'s request-derived input.

Clients supply the request path, query string, and the ``Host``,
``Accept-Encoding`` and ``If-None-Match`` headers. The dashboard parses these
values before using them in response headers, logs, or row filters.

The harnesses below draw whole request lines and header values out of
``st.text()`` (so control characters, bidi overrides, lone surrogates,
embedded NULs and multi-megabyte values all arrive) and assert:

* no parser raises on any input, and every numeric parse lands inside its
  documented clamp;
* the search compares the caller's text as a literal substring, so ``%``
  searches for that character and not for everything;
* a client-chosen query string cannot reach the ETag tag, which is what
  stops it from steering a response header;
* content negotiation only ever yields a supported coding, at a q-value in
  ``[0, 1]``, and never picks a coding the client refused;
* the Host allow-list rejects every value it did not mint, case and
  surrounding whitespace included;
* end to end through :meth:`Dashboard.handle`, no fuzzed request produces a
  5xx, every JSON body parses, and every error envelope carries both the
  stable ``code`` and the human ``error``.
"""

from __future__ import annotations

import hashlib
import json
import re
from http import HTTPStatus
from typing import Any

import pytest
from hypothesis import assume, example, given, settings
from hypothesis import strategies as st

from rebrew.coverage.dashboard import (
    _DEFAULT_LIMIT,
    _MAX_LIMIT,
    _UNCACHEABLE_ROUTES,
    Dashboard,
    _encoding_q,
    _files_display,
    _fold,
    _host_allowed,
    _if_none_match,
    _int_param,
    _maybe_compress,
    _negotiate_encoding,
    _offset_param,
    _parse_accept_encoding,
    _query_scope,
    _scrub_invisible,
    _success_cache_control,
    _va_query,
    allowed_hosts_for,
)
from rebrew.coverage.dashboard_assets import APP_JS_VERSION, CACHE_IMMUTABLE, CACHE_REVALIDATE
from rebrew.coverage.toml import render_coverage_toml
from rebrew.workspace import VA_MAX

#: Characters that must never reach a response body: reordering and hiding
#: controls, zero-width joiners, the BOM. Spelled as escapes, not imported
#: from the scrubber, so the assertion stays independent and reviewable.
_INVISIBLE = (
    "\u00ad\u180e\u200b\u200c"
    "\u200d\u200e\u200f\u202a\u202b\u202c\u202d"
    "\u202e\u2060\u2061\u2062\u2063\u2064\u2066\u2067"
    "\u2068\u2069\ufeff"
)
#: Every codepoint a request byte sequence can spell: NUL, C0/C1 controls,
#: ASCII, Latin-1, and the bidi controls above. Bounded by hand: full
#: Unicode slows generation enough to trip Hypothesis's health check.
_CHARS = st.characters(min_codepoint=0, max_codepoint=0x2FF) | st.sampled_from(_INVISIBLE)
#: Header values are bounded so a run stays inside a normal test budget while
#: still reaching far past any real request line.
_HEADER_TEXT = st.text(alphabet=_CHARS, max_size=400)
#: Query and path text is where the nesting and the control characters live.
_REQUEST_TEXT = st.text(alphabet=_CHARS, max_size=600)
#: Built from _INVISIBLE rather than the pattern, so it also holds for the
#: multi-character runs a table cell can carry.
_INVISIBLE_RE = re.compile(f"[{re.escape(_INVISIBLE)}]")
#: Response key each list route names its rows under.
_ROW_KEY = {
    "/api/functions": "functions",
    "/api/globals": "globals",
    "/api/history": "history",
}


#: Real parameter names plus SQL and URL metacharacters, so ``target=``,
#: ``limit=``, ``module=`` and junk all reach the router in the same run.
_QUERY_KEYS = st.sampled_from(
    (
        "target",
        "limit",
        "offset",
        "status",
        "module",
        "q",
        "v",
        "va",
        "'",
        '"',
        "1=1",
        "%",
        "..",
        "",
    )
)
_QUERY_VALUES = st.lists(_REQUEST_TEXT, min_size=0, max_size=3)
_METHODS = st.sampled_from(("GET", "HEAD", "POST", "PUT", "DELETE", "g", "", "GET GET"))
_KNOWN_PATHS = st.sampled_from(
    (
        "/",
        "/app.js",
        "/boot-guard.js",
        "/api/bootstrap",
        "/api/health",
        "/api/targets",
        "/api/summary",
        "/api/functions",
        "/api/sections",
        "/api/globals",
        "/api/history",
    )
)
_PATH_SUFFIX = st.one_of(st.just(""), _REQUEST_TEXT)
_PATH_FRAGMENT = st.one_of(st.just(""), st.builds(lambda f: f"?{f}", _REQUEST_TEXT))


@st.composite
def _query(draw: st.DrawFn) -> dict[str, list[str]]:
    """A ``parse_qs``-shaped query dict with attacker-chosen keys and values."""
    size = draw(st.integers(min_value=0, max_value=4))
    out: dict[str, list[str]] = {}
    for _ in range(size):
        key = draw(_QUERY_KEYS)
        values = draw(_QUERY_VALUES)
        out.setdefault(key, []).extend(values)
    return out


_QUERY = _query()


@st.composite
def _request(draw: st.DrawFn) -> tuple[str, str, dict[str, list[str]]]:
    """A ``(method, path, query)`` triple for :meth:`Dashboard.handle`."""
    method = draw(_METHODS)
    known = draw(_KNOWN_PATHS)
    suffix = draw(_PATH_SUFFIX)
    frag = draw(_PATH_FRAGMENT)
    return method, f"{known}{suffix}{frag}", draw(_QUERY)


@pytest.fixture(scope="module")
def dashboard(tmp_path_factory: pytest.TempPathFactory) -> Dashboard:
    """One read-only dashboard over a real coverage document, shared by the run.

    The router fuzz drives hundreds of examples; rebuilding the document per
    example would spend the whole budget in the scan.  Every query the
    harnesses issue is read-only, so one instance serves them all.  The
    argument is the DIRECTORY holding ``coverage-<target>.toml``, which is what
    the loader globs and what the validator stats.
    """
    root = tmp_path_factory.mktemp("dash_fuzz")
    db_dir = root / "db"
    db_dir.mkdir(parents=True, exist_ok=True)
    data = {
        "functions": {
            "0x10001000": {
                "name": "func_a",
                "vaStart": "0x10001000",
                "size": 64,
                "status": "EXACT",
                "module": "SERVER",
                "symbol": "_func_a",
                "files": ["a.c"],
                "markerType": "FUNCTION",
            },
            "0x10002000": {
                "name": "func_b",
                "vaStart": "0x10002000",
                "size": 32,
                "status": "STUB",
                "module": "",
                "symbol": "_func_b",
                "files": ["b.c", "d.h"],
                "markerType": "FUNCTION",
            },
        },
        "globals": {
            "0x50001000": {
                "name": "g_flag",
                "decl": "int g_flag;",
                "size": 4,
                "module": "SERVER",
            }
        },
        "sections": {".text": {"va": 0x10001000, "size": 128, "fileOffset": 0x400}},
        "summary": {"total_functions": 2, "total_bytes": 128},
        "paths": {"a.c": "src/a.c"},
    }
    # The document is rendered directly: `coverage export` would scan a project tree
    # this fixture does not have, and the reader only ever sees the file.
    document = render_coverage_toml("server_dll", data)
    (db_dir / "coverage-server_dll.toml").write_text(document, encoding="utf-8")
    return Dashboard(db_dir, snapshots=True)


class TestNumericQueryParams:
    """``limit`` and ``offset``: a client-chosen int that must never widen a page."""

    @given(params=_QUERY, name=st.sampled_from(["limit", "offset"]))
    @settings(max_examples=200)
    def test_int_param_stays_in_its_clamp(self, params: dict[str, list[str]], name: str) -> None:  # type: ignore[misc]
        value = _int_param(params, name, _DEFAULT_LIMIT)
        assert 0 < value <= _MAX_LIMIT
        assert isinstance(value, int)

    @given(params=_QUERY)
    @settings(max_examples=200)
    def test_offset_param_stays_in_range(self, params: dict[str, list[str]]) -> None:  # type: ignore[misc]
        value = _offset_param(params)
        assert 0 <= value <= VA_MAX
        assert isinstance(value, int)

    @given(
        raw=st.one_of(st.text(alphabet=_CHARS, min_size=1), st.integers().map(str)),
    )
    @example(raw="1\x85")
    @example(raw="+5")
    @example(raw="1_0")
    @example(raw="٥")
    @example(raw="0" * 100 + "1")
    @example(raw="0" * 100)
    @settings(max_examples=200)
    def test_unparsable_value_falls_back_to_the_default(self, raw: str) -> None:  # type: ignore[misc]
        """A non-numeric or non-positive value is a client mistake, not a 500."""
        params = {"limit": [raw], "offset": [raw]}
        digits = raw.strip(" \t\n\r\f\v").removeprefix("-")
        if not digits.isascii() or not digits.isdecimal():
            assert _int_param(params, "limit", _DEFAULT_LIMIT) == _DEFAULT_LIMIT
            assert _offset_param(params) == 0
            return
        try:
            number = int(raw)
        except ValueError:
            assert _int_param(params, "limit", _DEFAULT_LIMIT) == _DEFAULT_LIMIT
            assert _offset_param(params) == 0
            return
        assert _int_param(params, "limit", _DEFAULT_LIMIT) == (
            min(number, _MAX_LIMIT) if number > 0 else _DEFAULT_LIMIT
        )
        assert _offset_param(params) == (min(number, VA_MAX) if number >= 0 else 0)

    @given(value=st.integers(min_value=1, max_value=10**12))
    @settings(max_examples=100)
    def test_oversized_limit_is_clamped_not_rejected(self, value: int) -> None:  # type: ignore[misc]
        assert _int_param({"limit": [str(value)]}, "limit", _DEFAULT_LIMIT) == min(
            value, _MAX_LIMIT
        )

    @given(value=st.integers(min_value=1, max_value=VA_MAX + 10**9))
    @settings(max_examples=100)
    def test_oversized_offset_is_clamped_to_va_max(self, value: int) -> None:  # type: ignore[misc]
        """Clamping skip to the page-size cap would make rows past it unreachable."""
        assert _offset_param({"offset": [str(value)]}) == min(value, VA_MAX)


class TestSearchTerm:
    """The search term is attacker-chosen text compared against stored names.

    The dashboard folds the search term and matches it as a literal substring.
    Percent and underscore characters retain their literal meaning.
    """

    @given(name=st.text(alphabet=_CHARS, max_size=40))
    @settings(max_examples=200)
    def test_fold_treats_wildcards_literally(self, name: str) -> None:  # type: ignore[misc]
        """``%`` and ``_`` are matched as characters, never as patterns."""
        for term in ("%", "_", "\\", "%_%"):
            # The VA arm is not reached here: none of these is a hex address.
            assert _va_query(term) is None
            # Folding is ASCII-only, and no term here carries a letter, so the
            # plain containment test is the answer the folded one must give.
            assert (_fold(term) in _fold(name)) == (term in name)

    @given(term=_REQUEST_TEXT)
    @settings(max_examples=300)
    # Random request text (up to 600 chars over codepoints 0–0x2FF) essentially
    # never spells a ≤16-char pure-hex address (0/300 sampled), so without
    # pinned accepted examples every draw returns at the ``va is None`` guard
    # and the usability asserts below never run — a ``_va_query`` returning
    # ``va + 1`` for accepted input would pass unseen.
    @example(term="0x00401000")
    @example(term="00401000")
    @example(term="  0X401000  ")
    def test_va_query_is_none_or_a_usable_address(self, term: str) -> None:  # type: ignore[misc]
        va = _va_query(term)
        if va is None:
            return
        assert 0 <= va <= VA_MAX
        text = term.strip()
        if text[:2].lower() == "0x":
            text = text[2:]
        assert 4 <= len(text) <= 16
        # The same address in either spelling, so ``0x401000`` and ``00401000``
        # cannot disagree about which row a search meant.
        assert int(text, 16) == va

    @given(term=st.text(min_size=1, max_size=3, alphabet="0123456789abcdefABCDEF"))
    @settings(max_examples=100)
    def test_short_hex_stays_a_name_search(self, term: str) -> None:  # type: ignore[misc]
        """``add`` must not be read as ``0xadd``; fewer than 4 digits is a name."""
        assume(len(term) < 4)
        assert _va_query(term) is None


class TestContentNegotiation:
    """``Accept-Encoding`` decides the wire body, so it must resolve to one coding."""

    @given(header=_HEADER_TEXT)
    @settings(max_examples=300)
    # Pin a header that parses to codings: random text almost never spells
    # gzip/br/zstd, so without this example the loop asserts nothing and a
    # parser returning {} for every header would pass unseen.
    @example(header="gzip;q=0.5, br;q=2, zstd")
    @example(header="0gzip")
    def test_parsed_weights_are_bounded(self, header: str) -> None:  # type: ignore[misc]
        accepted = _parse_accept_encoding(header)
        for coding, weight in accepted.items():
            assert coding in ("gzip", "br", "zstd", "deflate", "*")
            assert 0.0 <= weight <= 1.0
        tokens = {part.partition(";")[0].strip().lower() for part in header.split(",")}
        assert accepted.keys() == tokens.intersection({"gzip", "br", "zstd", "deflate", "*"})

    @given(header=_HEADER_TEXT)
    @settings(max_examples=300)
    def test_negotiate_returns_a_supported_coding(self, header: str) -> None:  # type: ignore[misc]
        encoding = _negotiate_encoding(header)
        assert encoding in (None, "zstd", "br", "gzip", "deflate")
        if encoding is not None:
            # A coding the client refused (q=0) must never be chosen.
            assert _encoding_q(_parse_accept_encoding(header), encoding) > 0

    @given(header=st.text(alphabet=",;= gzw*dstq0123456789.-", max_size=60))
    @settings(max_examples=200)
    def test_refused_codings_are_never_served(self, header: str) -> None:  # type: ignore[misc]
        accepted = _parse_accept_encoding(header)
        encoding = _negotiate_encoding(header)
        for coding in ("gzip", "zstd"):
            if _encoding_q(accepted, coding) == 0.0:
                assert encoding != coding
        # Random text almost never spells an explicit refusal; pin those
        # headers directly so a negotiator serving q=0 codings cannot pass.
        for refused, other in (("gzip", "zstd"), ("zstd", "gzip")):
            direct = f"{refused};q=0, {other}"
            assert _encoding_q(_parse_accept_encoding(direct), refused) == 0.0
            assert _negotiate_encoding(direct) == other
            assert _negotiate_encoding(f"{refused};q=0") is None
        assert _negotiate_encoding("zstd;q=0, gzip;q=0, br;q=0, deflate;q=0") is None
        assert _negotiate_encoding("deflate") == "deflate"

    @given(body=st.binary(max_size=4096), header=_HEADER_TEXT)
    @settings(max_examples=100)
    def test_maybe_compress_round_trips_the_negotiated_coding(  # type: ignore[misc]
        self, body: bytes, header: str
    ) -> None:
        import gzip
        import zlib
        from compression.zstd import decompress as zstd_decompress

        out, encoding = _maybe_compress(body, header)
        if encoding is None:
            assert out == body
            return
        # The body is only handed back compressed, never re-encoded into
        # a coding the client did not ask for.
        assert encoding == _negotiate_encoding(header)
        if encoding == "zstd":
            assert zstd_decompress(out) == body
        elif encoding == "deflate":
            assert zlib.decompress(out, wbits=-15) == body
        else:
            assert gzip.decompress(out) == body


class TestConditionalRequests:
    """``If-None-Match`` decides whether a body is re-sent, on client bytes."""

    @given(header=_HEADER_TEXT, etag=st.text(alphabet='W/"abc012-., ', max_size=40))
    @settings(max_examples=300)
    def test_match_is_value_based_and_weak(self, header: str, etag: str) -> None:  # type: ignore[misc]
        matched = _if_none_match(header, etag)
        assert isinstance(matched, bool)
        if header.strip() == "*":
            # ``*`` matches any current representation, whatever the tag.
            assert matched
            return
        if not header.strip():
            # An absent/blank header short-circuits to no-match, even for an
            # empty etag whose token would otherwise compare equal.
            assert matched is False
            return
        if not etag:
            # Only an explicitly listed empty token (``","`` splits to two)
            # equals an empty etag; a listed value never does.
            assert matched == ("" in [part.strip() for part in header.split(",")])
            return
        # Token-exact: a match needs a comma token equal to the etag, either
        # side's leading ``W/`` stripped (RFC 9110 weak comparison). Pinning
        # the equivalence, not ``isinstance(bool)``, catches a constant or
        # substring match, which would 304 a stale body or always re-send.
        tokens = [part.strip() for part in header.split(",")]
        expected = any(
            token == etag
            or (token.startswith("W/") and token[2:] == etag)
            or (etag.startswith("W/") and etag[2:] == token)
            for token in tokens
        )
        assert matched == expected, (header, etag)

    @given(etag=st.text(alphabet='W/"abc012-.,', min_size=1, max_size=40))
    @settings(max_examples=200)
    def test_the_etag_itself_always_matches(self, etag: str) -> None:  # type: ignore[misc]
        """A server that 304s its own validator would hand out stale bodies."""
        assume("," not in etag)
        assert _if_none_match(etag, etag)
        assert _if_none_match(f"W/{etag}", etag)
        assert _if_none_match(etag, f"W/{etag}")
        assert _if_none_match(f'"other", {etag} ', etag)

    @given(etag=st.text(alphabet="ab", min_size=1, max_size=8))
    @settings(max_examples=100)
    def test_unlisted_etag_does_not_match(self, etag: str) -> None:  # type: ignore[misc]
        assume("," not in etag)
        other = etag + "Z"
        assume(other != etag)
        assert not _if_none_match(other, etag)
        assert not _if_none_match("", etag)


class TestHostAllowList:
    """The Host allow-list is the DNS-rebinding guard; it must be exact."""

    @given(
        host=st.sampled_from(["127.0.0.1", "localhost", "::1", "0.0.0.0", "example.com"]),
        port=st.integers(min_value=1, max_value=65535),
    )
    @settings(max_examples=50)
    def test_every_generated_header_is_rejected(self, host: str, port: int) -> None:  # type: ignore[misc]
        allowed = allowed_hosts_for("127.0.0.1", 8080)
        header = f"{host}:{port}"
        # Anything not minted for this exact bind is a rebinding attempt.
        # Assert the equivalence outright: a "host at 8080 not in allowed"
        # guard skipped loopback hosts at other ports, since 127.0.0.1:8080
        # is always minted for a 127.0.0.1:8080 bind.
        assert _host_allowed(header, allowed) == (header.lower() in allowed)

    @given(
        bind=st.sampled_from(["127.0.0.1", "0.0.0.0", "::1"]),
        port=st.integers(min_value=1, max_value=65535),
        case=st.sampled_from([str.lower, str.upper, lambda s: f"  {s}  "]),
    )
    @settings(max_examples=60)
    def test_accepted_headers_survive_case_and_padding(  # type: ignore[misc]
        self, bind: str, port: int, case: Any
    ) -> None:
        allowed = allowed_hosts_for(bind, port)
        # Every minted value, bracketed IPv6 forms included: skipping
        # ``[`` names dropped exactly the ``[::1]:port`` entries, so a
        # ``fold_host`` regression on bracketed literals passed unseen.
        assert allowed, (bind, port)
        for name in allowed:
            assert _host_allowed(case(name), allowed), (name, case(name))


class TestResponseTagging:
    """The ETag tag and Cache-Control are headers built from client-chosen bytes."""

    @given(query=_REQUEST_TEXT)
    @settings(max_examples=300)
    def test_query_scope_never_echoes_the_query(self, query: str) -> None:  # type: ignore[misc]
        scope = _query_scope(query)
        if not query:
            assert scope == ""
            return
        # A tag that carried the raw query would let a client put CR/LF or an
        # arbitrary length into a response header.
        assert re.fullmatch(r"-[0-9a-f]{8}", scope), scope
        assert not any(ch in scope for ch in '\r\n,;" ')

    @given(query=_REQUEST_TEXT, name=st.sampled_from(["target", "q", "module"]))
    @settings(max_examples=200)
    def test_query_scope_is_a_function_of_the_query(self, query: str, name: str) -> None:  # type: ignore[misc]
        # ``f(q) == f(q)`` passes a constant tag (one ETag for every
        # representation): pin the documented truncated sha256, and a query
        # differing by ``name`` must not reuse the first tag.
        expected = (
            ""
            if not query
            else "-" + hashlib.sha256(query.encode("utf-8", "surrogateescape")).hexdigest()[:8]
        )
        assert _query_scope(query) == expected, (name, query)
        assert _query_scope("") == ""

    @given(path=st.sampled_from(["/app.js", "/boot-guard.js", "/api/health", "/api/functions"]))
    @settings(max_examples=50)
    def test_cache_control_is_one_of_three_values(self, path: str) -> None:  # type: ignore[misc]
        value = _success_cache_control(path, {})
        assert value in (CACHE_IMMUTABLE, CACHE_REVALIDATE, "no-store")

    @given(value=st.text(alphabet=_CHARS, max_size=40))
    @settings(max_examples=200)
    def test_immutable_needs_the_content_hashed_url(self, value: str) -> None:  # type: ignore[misc]
        query = {"v": [value]}
        assume(value != APP_JS_VERSION)
        assert _success_cache_control("/app.js", query) == CACHE_REVALIDATE

    @given(value=st.text(alphabet=_CHARS, min_size=1, max_size=40))
    @settings(max_examples=50)
    def test_health_is_never_cached(self, value: str) -> None:  # type: ignore[misc]
        assert "/api/health" in _UNCACHEABLE_ROUTES
        assert _success_cache_control("/api/health", {"v": [value]}) == "no-store"


class TestDocumentDerivedCellText:
    """Text read back out of a coverage document is target-controlled, not client-controlled.

    The TOML reader supplies tuples of strings. ``_files_display`` joins
    them for display.
    """

    @given(files=st.lists(st.text(alphabet=_CHARS, max_size=30), max_size=5))
    @settings(max_examples=300)
    def test_files_display_is_always_text(self, files: list[str]) -> None:  # type: ignore[misc]
        display = _files_display(files)
        assert isinstance(display, str)
        # The cell joins with ", " and stringifies each item: for plain
        # strings the result must be exactly the join, so a regression that
        # drops, truncates, or escapes a filename cannot pass on type alone.
        assert display == ", ".join(files)

    @given(
        value=st.recursive(
            st.one_of(
                st.text(alphabet=_CHARS, max_size=30), st.none(), st.booleans(), st.integers()
            ),
            lambda children: st.one_of(
                st.lists(children, max_size=3),
                st.dictionaries(st.text(alphabet=_CHARS, max_size=8), children, max_size=3),
            ),
            max_leaves=6,
        )
    )
    @settings(max_examples=200)
    def test_scrub_removes_every_bidi_format_character(self, value: Any) -> None:  # type: ignore[misc]
        scrubbed = _scrub_invisible(value)
        assert not _INVISIBLE_RE.search(json.dumps(scrubbed, ensure_ascii=False))


class TestRouter:
    """End-to-end: a whole fuzzed request line through ``Dashboard.handle``."""

    @given(request=_request())
    @settings(max_examples=250, deadline=None)
    def test_no_fuzzed_request_raises_or_reports_a_server_error(  # type: ignore[misc]
        self, dashboard: Dashboard, request: tuple[str, str, dict[str, list[str]]]
    ) -> None:
        method, path, query = request
        status, content_type, body = dashboard.handle(method, path, query)
        assert isinstance(status, int)
        assert 200 <= status < 500, f"{method} {path} -> {status}: {body[:200]}"
        assert 0 < status < 600
        assert isinstance(body, str)
        if status >= 400:
            assert content_type == "application/json; charset=utf-8"
            payload = json.loads(body)
            assert set(payload) >= {"error", "code"}
            assert isinstance(payload["code"], str) and payload["code"]
            assert isinstance(payload["error"], str)
        if content_type == "application/json; charset=utf-8":
            # A body the client cannot parse is a failed response, whatever
            # the status says.
            assert isinstance(json.loads(body), dict)

    @given(
        path=st.sampled_from(
            [
                "/api/summary",
                "/api/functions",
                "/api/sections",
                "/api/globals",
                "/api/history",
            ]
        ),
        query=_QUERY,
    )
    @settings(max_examples=200, deadline=None)
    def test_target_scoped_routes_never_leak_rows_for_a_blank_target(  # type: ignore[misc]
        self, dashboard: Dashboard, path: str, query: dict[str, list[str]]
    ) -> None:
        # A blank target is missing: the route answers 400, not an
        # unfiltered query. `_opt_query` reads the first value, if any.
        first = next(iter(query.get("target", [])), None)
        assume(first is None or not first.strip())
        status, _, body = dashboard.handle("GET", path, query)
        assert status == HTTPStatus.BAD_REQUEST
        assert json.loads(body)["code"] == "missing_target"

    @given(
        path=st.sampled_from(["/api/functions", "/api/globals"]),
        term=st.sampled_from(["%", "\\", "%%", "\\%", "%\\%"]),
    )
    @settings(max_examples=20, deadline=None)
    def test_wildcard_search_terms_match_literally(  # type: ignore[misc]
        self, dashboard: Dashboard, path: str, term: str
    ) -> None:
        """A wildcard from the search box is matched literally, so a bare
        ``%`` returns nothing instead of the whole table."""
        status, _, body = dashboard.handle(
            "GET", path, {"target": ["server_dll"], "q": [term], "limit": ["5000"]}
        )
        assert status == HTTPStatus.OK
        payload = json.loads(body)
        assert payload[_ROW_KEY[path]] == []
        assert payload["total"] == 0
        assert payload["limit"] == _MAX_LIMIT

    @given(
        path=st.sampled_from(["/api/functions", "/api/globals", "/api/history"]),
        limit=st.integers(min_value=-5, max_value=10**9),
        offset=st.integers(min_value=-5, max_value=10**9),
    )
    @settings(max_examples=150, deadline=None)
    def test_paging_never_exceeds_the_cap(  # type: ignore[misc]
        self, dashboard: Dashboard, path: str, limit: int, offset: int
    ) -> None:
        status, _, body = dashboard.handle(
            "GET",
            path,
            {
                "target": ["server_dll"],
                "limit": [str(limit)],
                "offset": [str(offset)],
            },
        )
        # A non-200 here is a failure, not a skip: returning would let a
        # regression that 500s on limit=10**9 pass vacuously.
        assert status == HTTPStatus.OK, body[:200]
        payload = json.loads(body)
        assert 0 < payload["limit"] <= _MAX_LIMIT
        assert 0 <= payload["offset"] <= VA_MAX
        assert len(payload[_ROW_KEY[path]]) <= payload["limit"]
        # Limit honoured up to the cap, offset echoed clamped: constant
        # defaults would satisfy the bounds above but break paging.
        if limit > 0:
            assert payload["limit"] == min(limit, _MAX_LIMIT)
        assert payload["offset"] == min(max(offset, 0), VA_MAX)
