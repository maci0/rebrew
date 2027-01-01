"""compiler/recompile_client.py: HTTP client for the recompile compile service.

The recompile service (sibling ``recompile`` checkout) exposes the same
pinned toolchain images rebrew compiles against locally
(``POST /api/v1/compile`` + ``GET /api/v1/artifacts/{id}{ext}``).  This
module is the thin transport: request building, artifact download, and
error mapping.  Routing policy (when the remote backend is used) lives in
:func:`rebrew.compiler.compile.compile_to_obj`; the service contract
(request/response field names) mirrors ``recompile/models.py``.

``emit_assembly=True`` requests an assembly listing when the service supports
it. Current Recompile separates assembly output from training consent; this
client does not request corpus retention.
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Literal, Protocol, cast, get_args, runtime_checkable
lazy import atexit
lazy import contextlib
lazy import json
lazy import math
lazy import os
lazy import re
lazy import secrets
lazy import time
lazy import unicodedata
lazy import weakref
lazy from collections.abc import Callable, Generator, Mapping
lazy from contextlib import nullcontext
lazy from datetime import datetime
lazy from email.utils import parsedate_to_datetime
lazy from urllib.parse import urljoin, urlparse

from cachetools import TTLCache
lazy import tenacity

from rebrew.errors import RebrewError
lazy from rebrew import telemetry
lazy from rebrew.config.constants import HOSTNAME_RE
lazy from rebrew.utils import (
    RETRYABLE_HTTP_STATUS,
    close_response,
    counted,
    decode_http_body,
    read_capped_body,
    redact_log_personal_data,
    retry_backoff_delay,
    retry_log_detail,
    truncate_text,
)

log = logging.getLogger(__name__)

#: Request cap mirrored from the service (recompile ``_MAX_FLAGS``): longer
#: flag lists 422 instead of compiling.
_MAX_FLAGS = 64

#: Single-flag cap mirrored from the service (``_MAX_FLAG_BYTES``).  The
#: service measures the NFC form's UTF-8 bytes, not Python characters: a
#: 200-character flag of two-byte code points is 400 bytes and is refused
#: there, so counting characters here would post a request the service 422s.
_MAX_FLAG_BYTES = 256

#: Recompile's verified artifact limit. A streaming client reads the body
#: through the cap, so receipt stays bounded; a buffered stand-in is checked
#: after receipt, before writing or parsing.
_MAX_ARTIFACT_BYTES = 32 * 1024**2

#: Ceiling on one compile POST reply while it is read. The reply carries the
#: compiler log, which a failing compile can make large, so this sits well
#: above the JSON error bodies; an unbounded reply would otherwise buffer
#: without limit before parsing (or before the non-JSON refusal).
_MAX_COMPILE_REPLY_BYTES = 16 * 1024**2

#: Random bytes in one ``Idempotency-Key``; the service takes exactly 12
#: lowercase hex digits (recompile API doc in the sibling checkout).
_IDEMPOTENCY_KEY_BYTES = 6

#: Include bundle bounds mirrored from the service (sibling recompile
#: ``models.py`` ``MAX_INCLUDE_*``; API doc "Include bundles"): a larger bundle 422s.
MAX_INCLUDE_FILES = 256
MAX_INCLUDE_FILE_BYTES = 2_000_000
MAX_INCLUDE_TOTAL_BYTES = 6_000_000
MAX_INCLUDE_PATH_BYTES = 1024

#: The ``GET /api/v1/features`` entry of a service that takes ``includes`` and
#: ``source_dir``.  An older service refuses those fields as unknown with a
#: bare 422, so a bundle is never sent before the service names it.
INCLUDE_BUNDLES_FEATURE = "include-bundles"
_PE_RUNNER_FEATURE = "pe-runner"

#: Where the service lists its optional request features (recompile API doc
#: in the sibling checkout).  Not ``/``: a hosted ingress sends that to Platform.
_FEATURES_PATH = "/api/v1/features"

#: Longest features reply read; the document is a few dozen bytes.
_MAX_FEATURES_BYTES = 64 * 1024

#: Seconds a features listing is kept.  A service upgrade/downgrade must be
#: seen without a process restart: a positive answer kept forever would keep
#: sending include bundles to a service that stopped accepting them (400
#: ``bundles_unsupported``, terminal), and a downgrade is exactly when the
#: bundle path must stop.  Same window as the compilers listing below.
_FEATURES_WINDOW_SECONDS = 30.0

#: Base URL -> advertised feature names (bounded TTL cache).  The full set,
#: including the empty set, is cached, so probing an old service costs one
#: request per window, not one per compile.  A failed probe is kept for the
#: same window (see :data:`_feature_failures`), so a down service costs one
#: request per window, not one per caller: without it every follower of a
#: failed leader became the next leader and re-probed in turn.
_FEATURE_SERVICES_MAX = 8


def _new_feature_services_cache() -> TTLCache[str, frozenset[str]]:
    """Build a bounded TTL cache for ``GET /api/v1/features`` answers.

    Uses a lambda timer so tests monkeypatching ``time.monotonic`` on this
    module control cache expiry dynamically.
    """
    return TTLCache(
        maxsize=_FEATURE_SERVICES_MAX,
        ttl=_FEATURES_WINDOW_SECONDS,
        timer=lambda: time.monotonic(),
    )


_feature_services: TTLCache[str, frozenset[str]] = _new_feature_services_cache()
#: Base URL -> failed probe, kept for one window (built by
#: :func:`_new_feature_failures_cache` below, past :class:`RecompileError`).
#: Followers of a failed leader raise the same error instead of each
#: re-probing a down service; sequential compiles inside the window fail
#: fast on the cached error (retryable failures only; see
#: :func:`_accepts_feature`).  Same bound and window as the positive cache.
_feature_services_lock = threading.Lock()
#: One features refresh per base URL, so parallel compile workers expiring
#: together send one request, not one each.
_feature_inflight: dict[str, threading.Event] = {}
#: Bounds one wait, not the whole refresh: a live leader keeps owning the read.
_FEATURES_WAIT_TIMEOUT_S = 30.0
#: Overall bound on waiting for successive leaders in ``_accepts_feature``:
#: three waits cover a leader, its successor, and one retry claim; past
#: that the waiter fails closed (``False``) instead of parking forever
#: behind a chain of leaders that die before publishing.
_FEATURES_WAIT_DEADLINE_S = 3 * _FEATURES_WAIT_TIMEOUT_S

#: Where the service lists its compilers and whether this deployment can run
#: each (recompile API doc in the sibling checkout, ``GET /api/v1/compilers``).
_COMPILERS_PATH = "/api/v1/compilers"

#: The ``execution_status`` of a listed compiler this deployment has installed.
_ADMITTED = "admitted"

#: The ``code`` recompile refuses a compiler it has not installed with (400).
COMPILER_NOT_INSTALLED = "compiler_not_installed"

#: Seconds a listing is kept: recompile keeps its own answer that long
#: (``executor.ADMISSION_WINDOW_S``), and inside it a compiler listed
#: ``admitted`` is not refused as not installed.
_COMPILERS_WINDOW_SECONDS = 30.0

#: Longest listing reply read; the catalog is a few hundred rows.
_MAX_COMPILERS_BYTES = 4 * 1024**2

#: Listings kept at once; a process talks to one service, so the bound only
#: guards a long-lived one handed many URLs.
_COMPILERS_CACHE_MAX = 8


def _new_compilers_cache() -> TTLCache[str, frozenset[str] | None]:
    """Build a bounded TTL cache for ``GET /api/v1/compilers`` answers.

    Uses a lambda timer so tests monkeypatching ``time.monotonic`` on this
    module control cache expiry dynamically.
    """
    return TTLCache(
        maxsize=_COMPILERS_CACHE_MAX,
        ttl=_COMPILERS_WINDOW_SECONDS,
        timer=lambda: time.monotonic(),
    )


#: Base URL -> admitted ids or ``None`` (bounded TTL cache).
_compilers_cache: TTLCache[str, frozenset[str] | None] = _new_compilers_cache()
_compilers_cache_lock = threading.Lock()
#: One listing refresh per base URL.  Parallel verify workers otherwise all
#: miss the same 30-second window and stampede the service's catalog route.
_compilers_inflight: dict[str, threading.Event] = {}
#: Bounds one wait, not the whole refresh: a live leader keeps owning the read.
_COMPILERS_WAIT_TIMEOUT_S = 30.0
#: Overall bound on waiting for successive leaders in ``installed_compilers``;
#: past it the waiter fails closed (``None``, like a failed listing).
_COMPILERS_WAIT_DEADLINE_S = 3 * _COMPILERS_WAIT_TIMEOUT_S

#: Timeout for discovery GETs (features/compiler listing) when the caller
#: injected a client without one.  Production callers pass a client built
#: with ``LISTING_TIMEOUT_SECONDS`` (10 s, compile.py); an injected client
#: with no timeout (httpx default: none) would hang a compile forever on a
#: wedged service, so the request-level timeout bounds it regardless.
_DISCOVERY_TIMEOUT_SECONDS = 10.0

#: How a :class:`RecompileError` arose; callers branch on this instead of
#: matching message substrings.  ``service`` is a compile the service answered
#: but could not run; its ``error_code`` names why.  ``deadline`` is a compile
#: the call's deadline left no time to send or to retry.
RecompileErrorKind = Literal[
    "network",
    "http",
    "validation",
    "protocol",
    "service",
    "deadline",
]

RECOMPILE_ERROR_KINDS: frozenset[str] = frozenset(get_args(RecompileErrorKind))

#: Longest ``Retry-After`` honoured, in seconds: a longer one is waited this
#: long, so a malformed or hostile header cannot park a compile for hours.
MAX_RETRY_AFTER_SECONDS = 300

#: Seconds from its start a compile without a call deadline (a CLI run) waits
#: out capacity and throttle refusals before it reports the last one.
NO_DEADLINE_WAIT_SECONDS = 300

#: What one answer of the service says the compile's key cost: ``billed``,
#: ``free`` (nothing billed) or ``unknown`` (it may have been billed, and no
#: answer said).  A call ends with the cost of its last key
#: (:attr:`RecompileError.cost`); a call that returns a result was billed and
#: gave its verdict.
KeyCost = Literal["billed", "free", "unknown"]

#: What the client does after an answer: ``download`` the object (a compile's
#: ``status: "ok"``); take the answer as the ``verdict``; ``final``, no other
#: attempt; ``wait``, the same request after its ``Retry-After`` or the backoff,
#: until the call's deadline, spending no retry; ``retry``, the same request
#: after the backoff, spending one; ``new_key`` and ``new_key_wait``, the same as
#: ``retry`` and ``wait`` under a new ``Idempotency-Key``.
_NextStep = Literal["download", "verdict", "final", "wait", "retry", "new_key", "new_key_wait"]

#: Every :data:`_NextStep` member, for validating a ``then`` restored from
#: a stored error (see :attr:`RecompileError.then`).
_NEXT_STEPS: frozenset[str] = frozenset(get_args(_NextStep))

#: The two routes a compile reads: ``POST /api/v1/compile`` and the artifact
#: download ``GET /api/v1/artifacts/{artifact_name}``.
_Route = Literal["compile", "artifact"]


@dataclass(frozen=True, slots=True)
class _AnswerRule:
    """How the client reads one recompile answer (recompile API doc, "Client rules")."""

    #: What the answer says the key cost; ``None`` says nothing of it, so the key
    #: keeps what earlier answers left (a refused credential, a throttle).
    cost: KeyCost | None
    then: _NextStep


#: The ``code`` of a table row that holds for every code of its status that no
#: row of its own names.
_ANY_CODE = "*"

#: recompile compile/artifact responses key on route, HTTP status and body ``code``. For compile
#: 200 use ``error_code`` (``None`` for ``status: "ok"``). Costs follow client rule 4 and next
#: steps follow rules 3, 5 and 7 (recompile 14.0.1 API doc in the sibling checkout). Mark a key free only if
#: every supported release (12.0.0 to 14.x) agrees it was unbilled. Rows stricter than 14.0.1
#: name the release requiring caution.
#:
#: Unlisted responses are final. A 5xx may have been billed. Other statuses say nothing about
#: the key.
_ANSWERS: Mapping[tuple[_Route, int, str | None], _AnswerRule] = MappingProxyType(
    {
        # The compile ran: an object to download, or the compiler's rejection.
        ("compile", 200, None): _AnswerRule("billed", "download"),
        ("compile", 200, "toolchain_failure"): _AnswerRule("billed", "verdict"),
        # The service's own failures bill nothing; capacity and a runner that is
        # not up are waited out, a failed publish is compiled again (rule 5).
        ("compile", 200, "capacity"): _AnswerRule("free", "new_key_wait"),
        ("compile", 200, "runner_unavailable"): _AnswerRule("free", "new_key_wait"),
        ("compile", 200, "publish_failed"): _AnswerRule("free", "new_key"),
        ("compile", 200, "timeout"): _AnswerRule("free", "final"),
        ("compile", 200, "provenance_unavailable"): _AnswerRule("free", "final"),
        ("compile", 200, "missing_artifact"): _AnswerRule("free", "final"),
        ("compile", 200, "replay_rejected"): _AnswerRule("free", "final"),
        # A new compile refused; a known key may get it before Platform looks the key
        # up (12.0.0, and 14.0.0 against Platform 0.28.1), so it settles nothing.
        ("compile", 400, "compiler_not_installed"): _AnswerRule(None, "final"),
        ("compile", 400, "compiler_unavailable"): _AnswerRule(None, "final"),
        ("compile", 400, "compiler_withdrawn"): _AnswerRule(None, "final"),
        ("compile", 400, "bundles_unsupported"): _AnswerRule(None, "final"),
        # Refused by this service before it reached Platform; the same request is
        # refused the same way.
        ("compile", 400, "invalid_idempotency_key"): _AnswerRule("free", "final"),
        ("compile", 400, "invalid_attribution"): _AnswerRule("free", "final"),
        ("compile", 400, "malformed_request"): _AnswerRule("free", "final"),
        ("compile", 400, _ANY_CODE): _AnswerRule(None, "final"),
        # A refused credential: rebrew gets no other one to resend the key with.
        # 12.0.0 relays Platform's 401 after the compile, and its maintenance pass
        # then bills the retained outcome: unknown even on a first attempt.
        ("compile", 401, "unauthenticated"): _AnswerRule("unknown", "final"),
        ("compile", 401, "authentication_required"): _AnswerRule(None, "final"),
        ("compile", 401, _ANY_CODE): _AnswerRule(None, "final"),
        # A new compile refused until the account can pay.  Before 14.0.1 a known key
        # may get it before Platform looks the key up, so it settles nothing.
        ("compile", 402, "model_credits_exhausted"): _AnswerRule(None, "final"),
        ("compile", 402, "allowance_exhausted"): _AnswerRule(None, "final"),
        # 14.0.0 relays it for a compile Platform 0.29.0 billed while the plan was removed.
        ("compile", 402, "workbench_plan_required"): _AnswerRule("unknown", "final"),
        ("compile", 402, _ANY_CODE): _AnswerRule(None, "final"),
        # Billed, and this credential may not receive the result.
        ("compile", 403, "billed_not_delivered"): _AnswerRule("billed", "final"),
        # 12.0.0 answers it after Platform settled (billed) the compile: no new key.
        ("compile", 403, "delivery_denied"): _AnswerRule("unknown", "final"),
        # 12.0.0 relays Platform's 403 after the compile, which its maintenance pass bills.
        ("compile", 403, "forbidden"): _AnswerRule("unknown", "final"),
        ("compile", 403, "cross_origin_write"): _AnswerRule(None, "final"),
        ("compile", 403, "cross_site_write"): _AnswerRule(None, "final"),
        ("compile", 403, "edge_required"): _AnswerRule(None, "final"),
        ("compile", 403, _ANY_CODE): _AnswerRule(None, "final"),
        ("compile", 405, _ANY_CODE): _AnswerRule(None, "final"),
        ("compile", 408, _ANY_CODE): _AnswerRule(None, "retry"),
        ("compile", 409, "admission_abandoned"): _AnswerRule("free", "new_key"),
        ("compile", 409, "admission_expired"): _AnswerRule("free", "new_key"),
        # 12.0.0 answers it for an admission Platform settled billed with no result.
        ("compile", 409, "result_unavailable"): _AnswerRule("unknown", "final"),
        ("compile", 409, "admission_unrecoverable"): _AnswerRule("unknown", "final"),
        ("compile", 409, "retained_output_unavailable"): _AnswerRule("billed", "final"),
        # "No for this request" (14.0.1), and 12.0.0 relays every Platform 409 under it,
        # a settlement's among them: it settles nothing, and the same key goes again.
        ("compile", 409, "admission_conflict"): _AnswerRule(None, "retry"),
        ("compile", 409, _ANY_CODE): _AnswerRule(None, "final"),
        ("compile", 410, "artifact_expired"): _AnswerRule("billed", "final"),
        ("compile", 410, _ANY_CODE): _AnswerRule(None, "final"),
        # Platform's cap, relayed by 12.0.0 before Platform looks the key up.
        ("compile", 413, "source_too_large"): _AnswerRule(None, "final"),
        ("compile", 413, "body_too_large"): _AnswerRule("free", "final"),
        ("compile", 413, _ANY_CODE): _AnswerRule(None, "final"),
        ("compile", 415, "unsupported_media_type"): _AnswerRule("free", "final"),
        ("compile", 415, _ANY_CODE): _AnswerRule(None, "final"),
        ("compile", 422, "validation_failed"): _AnswerRule("free", "final"),
        ("compile", 422, _ANY_CODE): _AnswerRule("free", "final"),
        # 12.0.0 relays Platform's refusal of the caller after the compile, as for 401.
        ("compile", 423, "account_under_review"): _AnswerRule("unknown", "final"),
        ("compile", 423, _ANY_CODE): _AnswerRule(None, "final"),
        ("compile", 425, _ANY_CODE): _AnswerRule(None, "retry"),
        ("compile", 429, "rate_limited"): _AnswerRule(None, "wait"),
        ("compile", 429, "concurrency_limit"): _AnswerRule(None, "wait"),
        ("compile", 429, "failure_throttle"): _AnswerRule(None, "wait"),
        ("compile", 429, "request_budget"): _AnswerRule(None, "wait"),
        ("compile", 429, _ANY_CODE): _AnswerRule(None, "wait"),
        ("compile", 500, _ANY_CODE): _AnswerRule("unknown", "retry"),
        ("compile", 502, _ANY_CODE): _AnswerRule("unknown", "retry"),
        ("compile", 503, "runtime_unavailable"): _AnswerRule("unknown", "wait"),
        ("compile", 503, "platform_unavailable"): _AnswerRule("unknown", "wait"),
        ("compile", 503, "settlement_pending"): _AnswerRule("unknown", "wait"),
        ("compile", 503, "store_unavailable"): _AnswerRule("unknown", "wait"),
        # The credit ledger did not answer a new compile's reservation: nothing was
        # admitted, and a key already admitted is replayed before the credit check.
        ("compile", 503, "credit_ledger_unavailable"): _AnswerRule("free", "wait"),
        ("compile", 503, _ANY_CODE): _AnswerRule("unknown", "wait"),
        ("compile", 504, _ANY_CODE): _AnswerRule("unknown", "retry"),
        # The edge's own answers (Cloudflare, "Troubleshooting Cloudflare 5XX errors"):
        # a lost reply, retried under the same key (rule 3).  520: the origin reset
        # the connection or sent an empty or unreadable reply; 524: the origin took
        # longer than 100 s to answer.  Both may follow an admitted compile.
        ("compile", 520, _ANY_CODE): _AnswerRule("unknown", "wait"),
        ("compile", 524, _ANY_CODE): _AnswerRule("unknown", "wait"),
        # 521: the origin refused the connection; 522: the connection to it timed
        # out; 523: the origin is unreachable.  The request never reached it.
        ("compile", 521, _ANY_CODE): _AnswerRule(None, "wait"),
        ("compile", 522, _ANY_CODE): _AnswerRule(None, "wait"),
        ("compile", 523, _ANY_CODE): _AnswerRule(None, "wait"),
        # A download follows a billed compile and changes nothing of its cost.
        ("artifact", 200, None): _AnswerRule(None, "verdict"),
        ("artifact", 401, _ANY_CODE): _AnswerRule(None, "final"),
        ("artifact", 403, _ANY_CODE): _AnswerRule(None, "final"),
        ("artifact", 404, "artifact_not_found"): _AnswerRule(None, "final"),
        ("artifact", 404, _ANY_CODE): _AnswerRule(None, "final"),
        ("artifact", 408, _ANY_CODE): _AnswerRule(None, "retry"),
        ("artifact", 409, "retained_output_unavailable"): _AnswerRule(None, "final"),
        ("artifact", 409, _ANY_CODE): _AnswerRule(None, "final"),
        ("artifact", 410, "artifact_expired"): _AnswerRule(None, "final"),
        ("artifact", 410, _ANY_CODE): _AnswerRule(None, "final"),
        ("artifact", 423, _ANY_CODE): _AnswerRule(None, "final"),
        ("artifact", 425, _ANY_CODE): _AnswerRule(None, "retry"),
        ("artifact", 429, _ANY_CODE): _AnswerRule(None, "wait"),
        ("artifact", 500, _ANY_CODE): _AnswerRule(None, "retry"),
        ("artifact", 502, _ANY_CODE): _AnswerRule(None, "retry"),
        # A dependency of the download did not answer: waited out (rule 7).
        ("artifact", 503, "platform_unavailable"): _AnswerRule(None, "wait"),
        ("artifact", 503, "store_unavailable"): _AnswerRule(None, "wait"),
        ("artifact", 503, "artifact_evidence_unavailable"): _AnswerRule(None, "wait"),
        ("artifact", 503, _ANY_CODE): _AnswerRule(None, "wait"),
        ("artifact", 504, _ANY_CODE): _AnswerRule(None, "retry"),
        # The same edge failures as the compile route; the billed compile's cost
        # is already settled, so only the artifact GET is repeated.
        ("artifact", 520, _ANY_CODE): _AnswerRule(None, "wait"),
        ("artifact", 524, _ANY_CODE): _AnswerRule(None, "wait"),
        ("artifact", 521, _ANY_CODE): _AnswerRule(None, "wait"),
        ("artifact", 522, _ANY_CODE): _AnswerRule(None, "wait"),
        ("artifact", 523, _ANY_CODE): _AnswerRule(None, "wait"),
    }
)

#: A compile POST that got no readable answer: sent and maybe admitted.
_LOST_REPLY = _AnswerRule("unknown", "retry")

#: A compile POST that never connected: nothing reached the service.
_NOT_SENT = _AnswerRule(None, "retry")


def _answer_rule(route: _Route, status: int, code: str | None) -> _AnswerRule:
    """The :data:`_ANSWERS` row of one answer, or the rule of its status when none names it."""
    rule = _ANSWERS.get((route, status, code)) or _ANSWERS.get((route, status, _ANY_CODE))
    if rule is not None:
        return rule
    if route == "compile" and status >= 500:
        return _AnswerRule("unknown", "final")
    return _AnswerRule(None, "final")


#: The ``error_code`` values of a compile's 200 the client reads; another is a
#: protocol error.
_COMPILE_FAILURES = frozenset(
    code for route, status, code in _ANSWERS if route == "compile" and status == 200 and code
)

#: Infrastructure failures of a compile the service refused before running it,
#: so a re-sent ``emit_assembly`` request cannot repeat a retention side effect.
_NOT_RUN_FAILURES = frozenset({"capacity"})

#: Shape of a recompile error ``code``; another value is not read.
_ERROR_CODE = re.compile(r"[a-z][a-z_]{0,63}")


@runtime_checkable
class HttpResponse(Protocol):
    """Reply members :func:`compile_source` reads off an :class:`HttpClient`.

    An ``httpx.Response`` satisfies it.  A consumer test double has to
    supply these five members (and nothing else): the transport reads the
    status, the body text for the error message, the decoded JSON body, the
    artifact bytes, and the response headers (for the Content-Length bound
    on the artifact).  ``close()`` is absent on purpose:
    :func:`rebrew.utils.close_response` probes for it, so a stand-in holding
    no connection is still a valid reply.
    """

    @property
    def status_code(self) -> int:
        """HTTP status code."""
        ...

    @property
    def text(self) -> str:
        """Decoded body text (error message source)."""
        ...

    @property
    def content(self) -> bytes:
        """Raw body bytes (artifact)."""
        ...

    @property
    def headers(self) -> Mapping[str, str]:
        """Response headers (Content-Length bound)."""
        ...

    def json(self) -> Any:
        """Decoded JSON body."""
        ...


@runtime_checkable
class HttpClient(Protocol):
    """Minimal HTTP client surface used by :func:`compile_source`.

    Matches ``httpx.Client`` (``.post`` / ``.get``).  Inject a fake that
    implements this protocol in consumer tests; no live service required;
    its replies must satisfy :class:`HttpResponse`.
    """

    def post(
        self,
        url: str,
        *,
        json: Any = None,
        headers: Mapping[str, str] | None = None,
        follow_redirects: bool = False,
    ) -> HttpResponse:
        """POST *url* and return the reply (``httpx.Client.post`` shape)."""
        ...

    def get(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        follow_redirects: bool = False,
        timeout: Any = None,
    ) -> HttpResponse:
        """GET *url* and return the reply (``httpx.Client.get`` shape)."""
        ...


#: The request header that names the Workbench work a compile is for (recompile
#: API doc "Request" in the sibling checkout; recompile before 13 ignores it).
ATTRIBUTION_HEADER = "X-Relumea-Attribution"

#: Longest attribution member, in characters: recompile 13's bound, which it
#: enforces with ``400 invalid_attribution`` before admission, unbilled.  Checked
#: here first, so a malformed attribution is refused before anything is sent.
ATTRIBUTION_MEMBER_MAX_CHARS = 128


@dataclass(frozen=True, slots=True)
class Attribution:
    """Who a compile is for inside the Workbench: organization, project, user and job.

    The caller of a dispatch op names it and every recompile call the op makes
    carries it in :data:`ATTRIBUTION_HEADER`.  Each member is 1 to
    :data:`ATTRIBUTION_MEMBER_MAX_CHARS` printable ASCII characters.
    """

    #: The Workbench organization's Platform account id.
    org: str
    #: The Workbench project id.
    project: str
    #: The subject of the person the Workbench acted for.
    user: str
    #: The Workbench job that sent the op.
    job: str

    def __post_init__(self) -> None:
        for name in ("org", "project", "user", "job"):
            value = getattr(self, name)
            if (
                not isinstance(value, str)
                or not 1 <= len(value) <= ATTRIBUTION_MEMBER_MAX_CHARS
                or any(not " " <= char <= "~" for char in value)
            ):
                raise ValueError(
                    f"attribution {name} must be 1 to {ATTRIBUTION_MEMBER_MAX_CHARS} "
                    "printable ASCII characters"
                )

    def header_value(self) -> str:
        """The JSON object sent in :data:`ATTRIBUTION_HEADER`."""
        import msgspec

        return msgspec.json.encode(
            {"org": self.org, "project": self.project, "user": self.user, "job": self.job}
        ).decode("utf-8")


@dataclass(frozen=True, slots=True)
class RecompileResult:
    """Outcome of one remote compile (transport-level, pre-extraction)."""

    ok: bool
    obj_bytes: bytes | None = None
    log: str = ""
    compiler_version: str | None = None
    #: The service's ExecutionProvenance block for this compile, verbatim; None
    #: when the service sent none (never a placeholder).
    execution: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-safe dict, like :meth:`CompareResult.to_dict`.

        ``obj_bytes`` is the one field left out: it is the compiled object, not
        a JSON value.  A consumer that stores a remote compile's verdict
        writes ``log``, ``compiler_version`` and ``execution`` and keeps the
        bytes itself.
        """
        return {
            "ok": self.ok,
            "log": self.log,
            "compiler_version": self.compiler_version,
            **({"execution": self.execution} if self.execution is not None else {}),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RecompileResult:
        """Rebuild a result from :meth:`to_dict` output (``obj_bytes`` is ``None``).

        A missing ``ok`` is a build error, not a silent ``False``: a verdict
        that reads as "the remote compile failed" is the wrong default to
        invent, so this raises :class:`RecompileError` with
        ``kind="protocol"`` and the caller handles it beside every other
        malformed-reply case.
        """
        raw_ok = data.get("ok")
        if not isinstance(raw_ok, bool):
            raise RecompileError(
                f"RecompileResult.from_dict needs a boolean 'ok', got {raw_ok!r}",
                kind="protocol",
            )
        execution = data.get("execution")
        return cls(
            ok=raw_ok,
            log=str(data.get("log", "")),
            compiler_version=data.get("compiler_version"),
            execution=execution if isinstance(execution, dict) else None,
        )


class RecompileError(RebrewError, RuntimeError):
    """The recompile service cannot serve the request (unreachable, 4xx/5xx).

    Structured fields let callers recover without string-matching ``str(exc)``:

    - ``kind``: ``"network"`` / ``"http"`` / ``"validation"`` / ``"protocol"`` /
      ``"service"`` / ``"deadline"``
    - ``status_code``: HTTP status when ``kind == "http"``, else ``None``
    - ``error_code``: the service's failure kind when ``kind == "service"``
      (``capacity``, ``timeout``, ``runner_unavailable``, ``publish_failed``,
      ``provenance_unavailable``, ``missing_artifact``, ``replay_rejected``),
      the error body's ``code`` when ``kind == "http"`` and it sent one
      (recompile 11: ``admission_expired``, ``settlement_pending``, ...), else
      ``None``
    - ``retryable``: ``True`` for transport blips, transient HTTP codes and
      the service's infrastructure failures
    - ``retry_after``: the seconds the reply's ``Retry-After`` header asked
      to wait (at most :data:`MAX_RETRY_AFTER_SECONDS`), else ``None``

    ``cost`` is what the call's last key cost, set by :func:`compile_source` on the
    error it raises: ``"billed"`` when the service billed it and the call got no
    verdict (the object's download failed after ``status: "ok"``, or
    ``403 billed_not_delivered``, ``409 retained_output_unavailable``,
    ``410 artifact_expired``), ``"unknown"`` when it may have been billed and no
    answer under it said (a lost or unreadable reply, a 5xx other than
    ``credit_ledger_unavailable``, ``admission_unrecoverable``, an answer an
    earlier recompile release sends after billing such as ``403 delivery_denied``
    or a refused credential, and a throttle or other answer that says nothing of
    the key after one of those), else ``"free"``.  Each answer is read by one
    table, :data:`_ANSWERS`.
    """

    #: Set by :func:`compile_source` on the error it raises.
    cost: KeyCost = "free"

    STRUCTURED_FIELDS = (
        *RebrewError.STRUCTURED_FIELDS,
        "error_code",
        "retry_after",
        "cost",
        "then",
    )

    #: What :func:`compile_source` does next, from the answer's table row.
    #: A property (not a plain attribute) so ``RebrewError.from_dict`` cannot
    #: setattr a hostile ``then`` onto a rebuilt error and steer a retry:
    #: only a member of :data:`_NEXT_STEPS` is accepted, anything else reads
    #: back as unset and the caller falls back to ``retryable``.
    @property
    def then(self) -> _NextStep | None:
        """The next step this answer prescribed, or ``None`` when unset."""
        return getattr(self, "_then", None)

    @then.setter
    def then(self, value: _NextStep | None) -> None:
        self._then = value if value in _NEXT_STEPS else None

    @property
    def retry_after(self) -> float | None:
        """Seconds to wait before retrying, or ``None`` when unset or hostile."""
        return getattr(self, "_retry_after", None)

    @retry_after.setter
    def retry_after(self, value: float | None) -> None:
        # Property so ``RebrewError.from_dict`` setattr cannot park the gate:
        # a replayed 1e308 would sleep until monotonic overflow, and NaN
        # breaks allow_nan=False JSON plus every comparison on the delay.
        self._retry_after = _clamped_retry_after(value)

    def __init__(
        self,
        message: str,
        *,
        kind: RecompileErrorKind = "protocol",
        status_code: int | None = None,
        retryable: bool = False,
        error_code: str | None = None,
        retry_after: float | None = None,
    ) -> None:
        if kind not in RECOMPILE_ERROR_KINDS:
            raise ValueError(
                f"RecompileError kind must be one of {', '.join(sorted(RECOMPILE_ERROR_KINDS))}, got {kind!r}"
            )
        super().__init__(message)
        self.kind = kind
        self.status_code = status_code
        self.retryable = retryable
        self.error_code = error_code
        self.retry_after = retry_after


def _clamped_retry_after(retry_after: Any) -> float | None:
    """Cap or drop a ``retry_after`` value so a replay cannot park the gate.

    Compare before ``float()`` so a huge int caps instead of overflowing.
    Non-numeric, non-finite, bool, and negative values read as unset.
    """
    if (
        retry_after is None
        or isinstance(retry_after, bool)
        or not isinstance(retry_after, (int, float))
        or (isinstance(retry_after, float) and not math.isfinite(retry_after))
    ):
        return None
    try:
        if retry_after < 0:
            return None
        if retry_after > MAX_RETRY_AFTER_SECONDS:
            return float(MAX_RETRY_AFTER_SECONDS)
        return float(retry_after)
    except TypeError, OverflowError:
        return None


#: One failed probe's fields, replayed as a fresh error per follower: raising
#: the leader's instance from many threads would share one traceback.
_FeatureFailure = tuple[str, RecompileErrorKind, int | None, bool, str | None, float | None]


def _new_feature_failures_cache() -> TTLCache[str, _FeatureFailure]:
    """Build the bounded TTL cache of failed feature probes, per base URL."""
    return TTLCache(
        maxsize=_FEATURE_SERVICES_MAX,
        ttl=_FEATURES_WINDOW_SECONDS,
        timer=lambda: time.monotonic(),
    )


_feature_failures: TTLCache[str, _FeatureFailure] = _new_feature_failures_cache()

_JSON_UNSET = object()


@dataclass(frozen=True, slots=True)
class _CappedReply:
    """One reply read through a byte cap: status, headers and capped body bytes."""

    status_code: int
    headers: Mapping[str, str]
    body: bytes | None  # None when the reply exceeded the cap while reading
    text_override: str | None = None  # buffered stand-ins carry text apart from content
    # Buffered stand-ins hold a decoded JSON value apart from their content
    # bytes; a streaming reply parses from the capped body instead.
    json_data: Any = _JSON_UNSET

    @property
    def text(self) -> str:
        if self.text_override is not None:
            return self.text_override
        return "" if self.body is None else decode_http_body(self.body, self.headers)

    def parsed_json(self) -> Any:
        """The decoded JSON body; raises ``ValueError`` when it is not JSON."""
        if self.json_data is not _JSON_UNSET:
            if isinstance(self.json_data, Exception):
                raise self.json_data
            return self.json_data
        if self.body is None:
            raise ValueError("reply exceeded its size cap")
        # Honour the declared charset like ``.text`` does: ``json.loads``
        # on raw bytes sniffs only UTF-8/16/32, so a windows-1252 reply
        # (``b"caf\\xe9"``) raised UnicodeDecodeError where ``.text``
        # decoded it correctly.
        return json.loads(decode_http_body(self.body, self.headers))

    def error_code(self) -> str | None:
        """The ``code`` of an error body, or ``None`` when the body names none.

        A body that cannot be read as JSON is logged once at DEBUG with the
        parse failure: callers fall back to status-only classification, so
        without the log a malformed error body is indistinguishable from a
        well-formed one that simply carries no code.
        """
        try:
            body = self.parsed_json()
        except Exception as exc:
            log.debug("recompile error body unreadable (status %s): %s", self.status_code, exc)
            return None
        code = body.get("code") if isinstance(body, dict) else None
        return code if isinstance(code, str) and _ERROR_CODE.fullmatch(code) else None


def _read_capped(
    http: HttpClient,
    method: str,
    url: str,
    limit: int,
    *,
    json_body: Any = None,
    headers: Mapping[str, str] | None = None,
    timeout: Any = None,
) -> _CappedReply:
    """Read one reply through *limit* bytes, streaming when the client can.

    ``httpx.Client`` streams, so receipt stays bounded by *limit* whatever
    the service sends. A stand-in without ``stream`` already buffered its
    body; its ``.content`` is then checked against the same cap, returning
    ``body=None`` when over. Transport exceptions propagate unchanged.
    """
    stream = getattr(http, "stream", None)
    if callable(stream):
        kwargs: dict[str, Any] = {"follow_redirects": False}
        if json_body is not None:
            kwargs["json"] = json_body
        if headers is not None:
            kwargs["headers"] = headers
        if timeout is not None:
            kwargs["timeout"] = timeout
        with stream(method, url, **kwargs) as resp:
            return _CappedReply(resp.status_code, resp.headers, read_capped_body(resp, limit))
    if method == "POST":
        post_kwargs: dict[str, Any] = {
            "json": json_body,
            "headers": headers,
            "follow_redirects": False,
        }
        if timeout is not None:
            post_kwargs["timeout"] = timeout
        try:
            resp = http.post(url, **post_kwargs)
        except TypeError:
            # Same stand-in tolerance as the GET below: a double whose
            # post() takes no timeout kwarg retries bare. A TypeError from
            # inside the call itself would also retry once; httpx raises
            # it only for signature mismatches.
            if timeout is None:
                raise
            resp = http.post(url, json=json_body, headers=headers, follow_redirects=False)
    else:
        get_kwargs: dict[str, Any] = {"headers": headers, "follow_redirects": False}
        if timeout is not None:
            get_kwargs["timeout"] = timeout
        try:
            resp = http.get(url, **get_kwargs)
        except TypeError:
            # A stand-in whose get() takes no timeout kwarg: retry bare, as
            # the discovery reads always did. httpx.Client accepts it.
            if timeout is None:
                raise
            resp = http.get(url, headers=headers, follow_redirects=False)
    try:
        content = resp.content
        text = resp.text
        try:
            json_data: Any = resp.json()
        except Exception as exc:  # stand-ins raise ValueError; keep it for the reader
            json_data = exc
    finally:
        close_response(resp)
    if len(content) > limit:
        return _CappedReply(resp.status_code, resp.headers, None, text, json_data)
    return _CappedReply(resp.status_code, resp.headers, content, text, json_data)


def _retry_after(value: str | None, *, date_value: str | None = None) -> float | None:
    """Seconds a ``Retry-After`` header asks to wait: delta-seconds or an HTTP-date.

    An HTTP-date is an instant on the *server's* clock, so subtracting the
    local wall clock makes the wait wrong by the host's clock skew: a client
    an hour ahead reads a 60s holdoff as 0 and retries into the throttle,
    one an hour behind waits the cap instead.  Anchor to the same response's
    ``Date`` header when present (RFC 9110 §10.2.3: recipients SHOULD use it
    to interpret a date-form Retry-After): ``retry_at - date`` is the server's
    own interval, skew-free.  A missing or unparseable ``Date`` falls back to
    the local wall clock, as before.
    """
    if value is None:
        return None
    text = value.strip()
    if text.isascii() and text.isdecimal():
        # Bound the digit string before float(): an unbounded one makes
        # ``float`` return ``inf`` (capped below, but only by accident of
        # ``min``) and a short one past the cap is the same wait.
        significant = text.lstrip("0") or "0"
        seconds = float(significant) if len(significant) <= 20 else float(MAX_RETRY_AFTER_SECONDS)
    else:
        try:
            when = _http_date(text)
            if when is None:
                return None
            reference = _http_date(date_value) if date_value is not None else None
            if reference is not None:
                seconds = max(0.0, (when - reference).total_seconds())
            else:
                seconds = max(0.0, when.timestamp() - time.time())
        except TypeError, ValueError, OverflowError, OSError:
            return None
    return min(seconds, float(MAX_RETRY_AFTER_SECONDS))


def _http_date(text: str | None) -> datetime | None:
    """An HTTP-date as an aware datetime, or ``None`` when it does not parse.

    One reader for both ``Retry-After`` dates and the ``Date`` anchor:
    ``-0000`` (RFC 5322: zone unknown) and other zone-less spellings parse
    naive, and an HTTP-date is GMT by definition (RFC 9110 §5.6.7), so a
    naive result reads as UTC rather than local time.
    """
    if text is None:
        return None
    try:
        when = parsedate_to_datetime(text.strip())
    except TypeError, ValueError, OverflowError, OSError:
        return None
    if when.tzinfo is None:
        from datetime import UTC

        when = when.replace(tzinfo=UTC)
    return when


_GATE_CLIENTS_LOCK = threading.Lock()
_LIVE_SERVICE_GATES: Any = None
_GATES_ATEXIT_REGISTERED = False


def _close_all_service_gates() -> None:
    """Close every live :class:`ServiceGate`'s pooled HTTP client on process exit."""
    with _GATE_CLIENTS_LOCK:
        gates = list(_LIVE_SERVICE_GATES) if _LIVE_SERVICE_GATES is not None else []
    for gate in gates:
        gate.close()


def _track_service_gate(gate: ServiceGate) -> None:
    global _LIVE_SERVICE_GATES, _GATES_ATEXIT_REGISTERED
    with _GATE_CLIENTS_LOCK:
        if _LIVE_SERVICE_GATES is None:
            _LIVE_SERVICE_GATES = weakref.WeakSet()
        _LIVE_SERVICE_GATES.add(gate)
        if not _GATES_ATEXIT_REGISTERED:
            atexit.register(_close_all_service_gates)
            _GATES_ATEXIT_REGISTERED = True


class ServiceGate:
    """Paces the compiles one process sends one recompile service.

    At most *concurrency* attempts run at once, and none starts while a
    ``Retry-After`` the service named is running: one throttled compile holds
    every compile of the process back instead of each one sending into the
    throttle.  :func:`compile_source` takes it as *gate*.
    """

    def __init__(self, concurrency: int) -> None:
        if concurrency < 1:
            raise ValueError(f"concurrency must be >= 1, got {concurrency}")
        self._slots = threading.BoundedSemaphore(concurrency)
        self._lock = threading.Lock()
        self._not_before = 0.0
        self._client: Any = None
        _track_service_gate(self)

    def pooled_client(self, timeout: float) -> Any:
        """Return this gate's persistent ``httpx.Client``, recreating if closed."""
        import httpx

        with self._lock:
            if self._client is None or getattr(self._client, "is_closed", False):
                self._client = httpx.Client(timeout=timeout, trust_env=False)
            return self._client

    def close(self) -> None:
        """Close the gate's pooled ``httpx.Client`` if one was created."""
        with self._lock:
            client = self._client
            self._client = None
        if client is not None:
            with contextlib.suppress(Exception):
                client.close()

    def hold_off(self, seconds: float) -> None:
        """Start no attempt for *seconds* from now (a later hold-off already set stands)."""
        with self._lock:
            self._not_before = max(self._not_before, time.monotonic() + seconds)

    @contextlib.contextmanager
    def attempt(self, deadline: float | None, sleep: Callable[[float], None]) -> Generator[None]:
        """Hold a slot for one attempt, after the hold-off; refuse it past *deadline*.

        *deadline* is a :func:`time.monotonic` value or ``None``; *sleep* waits
        out the hold-off.  Raises :class:`RecompileError` (``kind="deadline"``)
        when the hold-off or a free slot comes later than *deadline*.
        """
        slept_until = time.monotonic()
        while True:
            now = max(slept_until, time.monotonic())
            with self._lock:
                not_before = self._not_before
            if not_before > now:
                if deadline is not None and not_before > deadline:
                    raise _deadline_refusal(
                        "the service's Retry-After runs past the call's deadline"
                    )
                sleep(not_before - now)
                slept_until = not_before
                continue
            # Track ownership inside the try so a BaseException between
            # acquire returning and the next statement still releases the
            # permit (KeyboardInterrupt used to land in that window and
            # permanently shrink the gate until process exit).
            acquired = False
            try:
                if deadline is None:
                    self._slots.acquire()
                elif not self._slots.acquire(timeout=max(0.0, deadline - now)):
                    raise _deadline_refusal("no compile slot came free before the call's deadline")
                acquired = True
                now = max(slept_until, time.monotonic())
                if deadline is not None and now >= deadline:
                    raise _deadline_refusal("no compile slot came free before the call's deadline")
                with self._lock:
                    if self._not_before <= now:
                        # Keep the permit for the yield below.
                        acquired = False
                        break
            finally:
                if acquired:
                    self._slots.release()
        try:
            yield
        except RecompileError as exc:
            if exc.retryable and exc.retry_after:
                self.hold_off(exc.retry_after)
            raise
        finally:
            self._slots.release()


def _deadline_refusal(why: str) -> RecompileError:
    return RecompileError(f"recompile not sent: {why}", kind="deadline")


def _answered(message: str, rule: _AnswerRule, **fields: Any) -> RecompileError:
    """A :class:`RecompileError` for one answer, retryable unless its *rule* is final."""
    error = RecompileError(message, retryable=rule.then != "final", **fields)
    error.then = rule.then
    return error


#: Names the one in-cluster service host that may receive the API key over plain HTTP.
#: Unset means HTTPS only. The compensating control is the cluster NetworkPolicy, which
#: must let rebrew reach nothing but that service (docs/TOOLCHAIN.md).
_INSECURE_CLUSTER_HOST_ENV = "REBREW_RECOMPILE_INSECURE_CLUSTER_HOST"

#: Host suffixes of in-cluster Kubernetes Services; the configured host must end in one.
_CLUSTER_HOST_SUFFIXES = (".svc", ".svc.cluster.local")

#: Longest DNS name.
_MAX_HOST_CHARS = 253


def insecure_cluster_host() -> str:
    """The configured in-cluster host allowed to take the API key over HTTP, or "".

    One host name of lowercase letters, digits, dots and hyphens, ending in ``.svc`` or
    ``.svc.cluster.local``. Anything else is a configuration error, so a typo cannot
    widen the exception.
    """
    raw = os.environ.get(_INSECURE_CLUSTER_HOST_ENV, "").strip()
    if not raw:
        return ""
    if (
        len(raw) > _MAX_HOST_CHARS
        or not HOSTNAME_RE.fullmatch(raw)
        or ".." in raw
        or not raw.endswith(_CLUSTER_HOST_SUFFIXES)
    ):
        raise RecompileError(
            f"{_INSECURE_CLUSTER_HOST_ENV} must be one in-cluster service host ending in "
            ".svc or .svc.cluster.local",
            kind="validation",
        )
    return raw


def _same_origin_artifact_url(base_url: str, artifact_url: str) -> str:
    """Resolve *artifact_url* against *base_url*, refusing off-origin targets.

    A compromised or malicious recompile service must not be able to redirect
    the client at an arbitrary URL (SSRF / credentialed-fetch pivot).  Only
    http(s) URLs whose scheme+netloc match *base_url* are accepted; relative
    paths (including ``./`` forms) are joined onto the base.
    """
    try:
        base = urlparse(base_url)
    except ValueError as exc:
        raise RecompileError(
            f"invalid recompile base URL: {base_url!r}", kind="validation"
        ) from exc
    if base.scheme not in ("http", "https") or not base.netloc:
        raise RecompileError(
            f"recompile base URL must be http(s) with a host: {base_url!r}",
            kind="validation",
        )
    raw = artifact_url.strip()
    if not raw:
        raise RecompileError(
            "recompile service returned an empty artifact_url",
            kind="protocol",
        )
    # Protocol-relative (``//evil``) and absolute URLs are parsed as-is;
    # everything else is joined onto the compile base.
    try:
        if raw.startswith("//") or "://" in raw:
            resolved = urlparse(raw)
        else:
            resolved = urlparse(urljoin(base_url.rstrip("/") + "/", raw.lstrip("/")))
    except ValueError as exc:
        raise RecompileError(
            f"recompile service returned an invalid artifact_url: {artifact_url!r}",
            kind="protocol",
        ) from exc
    if resolved.scheme != base.scheme or resolved.netloc != base.netloc:
        raise RecompileError(
            f"recompile artifact_url is not same-origin as {base_url!r}: {artifact_url!r}",
            kind="protocol",
        )
    if not resolved.path.startswith("/"):
        raise RecompileError(
            f"recompile artifact_url has no path: {artifact_url!r}",
            kind="protocol",
        )
    return resolved.geturl()


def _download_artifact(
    http: HttpClient,
    base_url: str,
    body: dict[str, Any],
    artifact_url: str,
    auth_headers: dict[str, str] | None = None,
    timeout: Any = None,
) -> RecompileResult:
    """Fetch the artifact for an ``status == "ok"`` reply and build the result."""
    resolved = _same_origin_artifact_url(base_url, artifact_url)
    try:
        # A client span like the compile POST's: the artifact GET is the
        # other half of the remote call, and a slow or denied download
        # retried after a billed 200 would otherwise leave no span saying
        # which half failed.  Sends the span's traceparent like the POST,
        # so the service joins this trace on the download leg too.
        with telemetry.span("recompile.artifact", kind=telemetry.KIND_CLIENT) as sent:
            sent.set("http.request.method", "GET")
            sent.set("http.route", "/api/v1/artifacts")
            art = _read_capped(
                http,
                "GET",
                resolved,
                _MAX_ARTIFACT_BYTES,
                headers={"traceparent": sent.traceparent, **(auth_headers or {})},
                timeout=timeout,
            )
            sent.set("http.response.status_code", art.status_code)
            if art.status_code >= 500:
                sent.fail(f"status {art.status_code}")
    except Exception as exc:
        raise RecompileError(
            f"recompile artifact download failed: {exc}",
            kind="network",
            retryable=True,
        ) from exc
    if art.status_code != 200:
        detail = redact_log_personal_data(art.text)
        if auth_headers:
            detail = detail.replace(
                auth_headers["Authorization"].removeprefix("Bearer "), "[redacted]"
            )
        code = art.error_code()
        raise _answered(
            f"recompile artifact download returned HTTP {art.status_code}: {truncate_text(detail, 200)}",
            _answer_rule("artifact", art.status_code, code),
            kind="http",
            status_code=art.status_code,
            error_code=code,
            retry_after=_retry_after(
                art.headers.get("Retry-After"), date_value=art.headers.get("Date")
            ),
        )
    # A declared length made of digits that is not a plain number: a Unicode
    # digit, or a digit string past int's conversion limit, is a protocol
    # error, not a length to trust; a non-numeric declaration is ignored and
    # the capped read above is the bound.
    declared = str(art.headers.get("content-length", "") or "").strip()
    if declared.isdigit():
        digits = declared.lstrip("0")
        if not declared.isascii():
            raise RecompileError("recompile artifact Content-Length is invalid", kind="protocol")
        if digits and len(digits) > len(str(_MAX_ARTIFACT_BYTES)):
            raise RecompileError(
                f"recompile artifact exceeds {_MAX_ARTIFACT_BYTES:,} bytes",
                kind="protocol",
            )
        if digits and int(digits) > _MAX_ARTIFACT_BYTES:
            raise RecompileError(
                f"recompile artifact exceeds {_MAX_ARTIFACT_BYTES:,} bytes",
                kind="protocol",
            )
    # The cap ran while reading (streaming) or over the buffered stand-in
    # body, so the artifact never exceeds the limit in memory or on disk.
    if art.body is None:
        raise RecompileError(
            f"recompile artifact exceeds {_MAX_ARTIFACT_BYTES:,} bytes",
            kind="protocol",
        )
    if not art.body:
        raise RecompileError("recompile delivered an empty artifact", kind="protocol")
    version = body.get("compiler_version") or None
    execution = body.get("execution")
    return RecompileResult(
        ok=True,
        obj_bytes=art.body,
        log=str(body.get("log", "")),
        compiler_version=str(version) if version else None,
        execution=execution if isinstance(execution, dict) else None,
    )


def _require_utf8(text: str, what: str) -> None:
    """Refuse *text* the service cannot receive: a lone surrogate has no UTF-8 form.

    A source read with ``surrogateescape`` (``compile_to_obj``) carries one per
    byte that is not UTF-8, such as a cp1252 comment.
    """
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise RecompileError(
            f"{what} is not UTF-8 text (character {exc.start}); "
            "the recompile service compiles UTF-8 text only",
            kind="validation",
        ) from None


def _check_bundle(includes: Mapping[str, str], source_dir: str) -> None:
    """Refuse a bundle over the service's bounds, or not UTF-8, before it is sent."""
    if len(includes) > MAX_INCLUDE_FILES:
        raise RecompileError(
            f"{len(includes)} include files exceed the service's {MAX_INCLUDE_FILES}",
            kind="validation",
        )
    total = 0
    for path in (source_dir, *includes):
        _require_utf8(path, "include path")
        if len(path.encode("utf-8")) > MAX_INCLUDE_PATH_BYTES:
            raise RecompileError(
                f"include path longer than {MAX_INCLUDE_PATH_BYTES} UTF-8 bytes: {truncate_text(path, 60)}",
                kind="validation",
            )
    for path, text in includes.items():
        _require_utf8(text, path)
        size = len(text.encode("utf-8"))
        if size > MAX_INCLUDE_FILE_BYTES:
            raise RecompileError(
                f"{path} is {size:,} bytes, over the service's {MAX_INCLUDE_FILE_BYTES:,} per file",
                kind="validation",
            )
        total += size
    if total > MAX_INCLUDE_TOTAL_BYTES:
        raise RecompileError(
            f"include files total {total:,} bytes, over the service's {MAX_INCLUDE_TOTAL_BYTES:,}",
            kind="validation",
        )


def accepts_include_bundles(base_url: str, *, client: HttpClient) -> bool:
    """Whether the service advertises support for include bundles."""
    return _accepts_feature(base_url, INCLUDE_BUNDLES_FEATURE, client)


def _accepts_feature(base_url: str, feature: str, client: HttpClient) -> bool:
    url = base_url.rstrip("/")
    wait_deadline = time.monotonic() + _FEATURES_WAIT_DEADLINE_S
    while True:
        with _feature_services_lock:
            try:
                return feature in _feature_services[url]
            except KeyError:
                pass
            failed = _feature_failures.get(url)
            if failed is not None:
                message, kind, status_code, retryable, error_code, retry_after = failed
                raise RecompileError(
                    message,
                    kind=kind,
                    status_code=status_code,
                    retryable=retryable,
                    error_code=error_code,
                    retry_after=retry_after,
                ) from None
            event = _feature_inflight.get(url)
            if event is None:
                event = threading.Event()
                _feature_inflight[url] = event
                break
        # A peer owns this refresh.  Re-check after every bounded wait rather
        # than sending a duplicate probe when the leader is merely slow.
        remaining_wait_s = wait_deadline - time.monotonic()
        if remaining_wait_s <= 0:
            return False
        event.wait(timeout=min(_FEATURES_WAIT_TIMEOUT_S, remaining_wait_s))
    try:
        try:
            supported = _read_supported_features(url, client)
        except RecompileError as exc:
            # Negative-cache a retryable failure for one window, as the
            # compilers listing does: followers (and sequential callers)
            # fail on this error instead of each re-probing a down service.
            # A non-retryable answer (a 4xx, a malformed reply) is not kept:
            # it names this probe, not the service's health, and the next
            # caller retries against a fixed service without a window's wait.
            if exc.retryable:
                # ``exc.kind`` reads through the base class's ``str | None``;
                # a retryable probe failure always carries a real kind.
                failure_kind = cast("RecompileErrorKind", exc.kind or "network")
                failure: _FeatureFailure = (
                    str(exc),
                    failure_kind,
                    exc.status_code,
                    True,
                    exc.error_code,
                    exc.retry_after,
                )
                with _feature_services_lock:
                    _feature_failures[url] = failure
            raise
        with _feature_services_lock:
            _feature_services[url] = supported
            _feature_failures.pop(url, None)
        return feature in supported
    finally:
        with _feature_services_lock:
            if _feature_inflight.get(url) is event:
                del _feature_inflight[url]
        event.set()


def _fetch_discovery_json(
    url: str,
    client: HttpClient,
    path: str,
    *,
    span_name: str,
    max_bytes: int,
) -> tuple[bool, Any]:
    """GET a discovery JSON endpoint; returns ``(found, parsed_json)`` (``(False, None)`` on 404)."""
    try:
        # A client span sending traceparent like the compile POST: the
        # span joins the caller's trace, and the service joins it too,
        # so a failing discovery probe is pivotable end to end.
        with telemetry.span(span_name, kind=telemetry.KIND_CLIENT) as sent:
            sent.set("http.request.method", "GET")
            sent.set("http.route", path)
            reply = _read_capped(
                client,
                "GET",
                f"{url}{path}",
                max_bytes,
                headers={"traceparent": sent.traceparent},
                timeout=_DISCOVERY_TIMEOUT_SECONDS,
            )
            sent.set("http.response.status_code", reply.status_code)
            if reply.status_code >= 500:
                sent.fail(f"status {reply.status_code}")
    except Exception as exc:
        raise RecompileError(
            f"recompile service at {redact_log_personal_data(url)} unreachable: {exc}",
            kind="network",
            retryable=True,
        ) from exc
    if reply.status_code == 404:
        return False, None
    if reply.status_code != 200:
        raise RecompileError(
            f"recompile service returned HTTP {reply.status_code} for {path}",
            kind="http",
            status_code=reply.status_code,
            retryable=reply.status_code in RETRYABLE_HTTP_STATUS,
        )
    if reply.body is None:
        raise RecompileError(f"recompile {path} reply is too large", kind="protocol")
    try:
        return True, reply.parsed_json()
    except Exception as exc:
        raise RecompileError(
            f"recompile service returned non-JSON for {path}: {exc}",
            kind="protocol",
        ) from exc


def _read_supported_features(url: str, client: HttpClient) -> frozenset[str]:
    """One read of :data:`_FEATURES_PATH`, for :func:`_accepts_feature`."""
    found, body = _fetch_discovery_json(
        url,
        client,
        _FEATURES_PATH,
        span_name="recompile.features",
        max_bytes=_MAX_FEATURES_BYTES,
    )
    if not found:
        return frozenset()
    features = body.get("features") if isinstance(body, dict) else None
    if not isinstance(features, list):
        raise RecompileError(f"recompile {_FEATURES_PATH} has no feature list", kind="protocol")
    return frozenset(
        name for name in (INCLUDE_BUNDLES_FEATURE, _PE_RUNNER_FEATURE) if name in features
    )


def installed_compilers(base_url: str, *, client: HttpClient) -> frozenset[str] | None:
    """The compiler ids the service's ``GET /api/v1/compilers`` lists ``execution_status: "admitted"``.

    ``None`` when the listing does not say what the deployment can run, and
    nothing is then held back: no row reads ``admitted`` (recompile before 13
    lists every row ``unavailable``, and recompile 13 does when its runtime does
    not answer), or the route answers 404 (the jobs owner's compile mediator
    forwards no listing).  A compiler that is not installed after all is then
    refused by the service itself, ``400 compiler_not_installed``, unbilled.
    The route needs no credential, so none is sent.  A transport failure or
    another reply raises :class:`RecompileError` (``network`` and transient HTTP
    codes are retryable).  The answer is kept per base URL for
    :data:`_COMPILERS_WINDOW_SECONDS`, and so is a read that failed: for that
    window the listing reads ``None`` without being asked again, so a failing
    route costs one request per window, not one per compile.
    """
    url = base_url.rstrip("/")
    wait_deadline = time.monotonic() + _COMPILERS_WAIT_DEADLINE_S
    while True:
        with _compilers_cache_lock:
            try:
                return _compilers_cache[url]
            except KeyError:
                pass
            event = _compilers_inflight.get(url)
            if event is None:
                event = threading.Event()
                _compilers_inflight[url] = event
                break
        # A peer owns this refresh.  Re-check after every bounded wait rather
        # than sending a duplicate when the leader is merely slow.
        remaining_wait_s = wait_deadline - time.monotonic()
        if remaining_wait_s <= 0:
            return None
        event.wait(timeout=min(_COMPILERS_WAIT_TIMEOUT_S, remaining_wait_s))
    try:
        try:
            answer = _read_installed_compilers(url, client)
        except RecompileError:
            _remember_compilers(url, None)
            raise
        _remember_compilers(url, answer)
        return answer
    finally:
        with _compilers_cache_lock:
            if _compilers_inflight.get(url) is event:
                del _compilers_inflight[url]
        event.set()


def _remember_compilers(url: str, answer: frozenset[str] | None) -> None:
    with _compilers_cache_lock:
        _compilers_cache[url] = answer


def _read_installed_compilers(url: str, client: HttpClient) -> frozenset[str] | None:
    """One read of :data:`_COMPILERS_PATH`, for :func:`installed_compilers`."""
    found, payload = _fetch_discovery_json(
        url,
        client,
        _COMPILERS_PATH,
        span_name="recompile.compilers",
        max_bytes=_MAX_COMPILERS_BYTES,
    )
    rows: Any = payload if found else []
    if not isinstance(rows, list) or not all(
        isinstance(row, dict) and isinstance(row.get("id"), str) and row["id"] for row in rows
    ):
        raise RecompileError(f"recompile {_COMPILERS_PATH} is not a compiler list", kind="protocol")
    admitted = frozenset(row["id"] for row in rows if row.get("execution_status") == _ADMITTED)
    return admitted or None


def compile_source(
    base_url: str,
    compiler: str,
    source: str,
    flags: list[str] | tuple[str, ...] | str,
    *,
    filename: str = "input.c",
    timeout: float = 180.0,
    emit_assembly: bool = False,
    client: HttpClient | None = None,
    retries: int = 0,
    sleep: Callable[[float], None] | None = None,
    includes: Mapping[str, str] | None = None,
    source_dir: str = "",
    gate: ServiceGate | None = None,
    deadline: float | None = None,
    attribution: Attribution | None = None,
    pe_runner: str = "",
    from_project: bool = False,
) -> RecompileResult:
    """Compile *source* via ``POST <base_url>/api/v1/compile``.

    Returns :class:`RecompileResult` with the downloaded artifact bytes on
    ``status == "ok"``.  A ``status == "error"`` reply is read by its
    ``error_code``: ``toolchain_failure`` (the compiler rejected the source)
    maps to ``ok=False`` with the service log; the service's own failures
    raise :class:`RecompileError` with ``kind="service"`` and that
    ``error_code``. Missing or unknown codes are protocol errors. Transport,
    HTTP and malformed-reply failures also raise :class:`RecompileError`.

    *client*, when given, must be an ``httpx.Client`` (or compatible stand-in
    with ``.post`` / ``.get``).  The caller owns its lifetime and its timeout
    settings; *timeout* is passed only to the client this function builds
    itself and is ignored for an injected *client*.  When omitted, one
    short-lived client covers both the compile POST and the artifact GET.

    ``REBREW_RECOMPILE_API_KEY`` supplies a bearer credential to this service and its
    same-origin artifact endpoint. Job-socket compiles use their own capability and
    never forward this credential.

    Each call starts with a fresh random ``Idempotency-Key``. The response
    policy (:data:`_ANSWERS`) determines billing and whether a retry reuses
    the key or needs a new one. A lost reply can be replayed under the same
    key. Unlisted 5xx replies are final with unknown billing. Neither the
    key nor the request persists across calls.

    Wait-class responses retry without spending *retries*, up to *deadline*
    (a monotonic timestamp) or :data:`NO_DEADLINE_WAIT_SECONDS` from the call's
    start. Other retryable failures spend *retries*, which defaults to zero.
    Backoff is exponential (``0.25 * 2**n`` seconds, capped at 8s, with
    *n* counting the waits or retries so far). A longer ``Retry-After``
    takes precedence. If the wait would exceed *deadline*, raise the last
    error immediately.

    *gate*, a :class:`ServiceGate` shared by the compiles of a process, runs
    each attempt in one of its slots after its hold-off, and a retryable
    reply's ``Retry-After`` holds the whole gate back, also when this call
    gives up on it; an attempt the gate cannot start before *deadline* raises
    ``kind="deadline"``, unsent.

    *sleep* is that backoff's only time source, the same seam
    :func:`rebrew.decompme.upload_scratch` and
    :func:`rebrew.compiler.headless._wait_for_socket` take: inject a stepper to replay
    a retry sequence from virtual time instead of waiting it out.  The wait
    bound counts what was slept when that runs ahead of the clock, so a stepper
    that returns at once still ends the waits.  Left unset it reads
    :func:`time.sleep` per attempt, so a patched clock is honoured.

    Once the compile POST returns ``status == "ok"``, retries never re-POST:
    Older services may retain assembly output as a side effect, so a lost
    artifact GET only retries the same ``artifact_url``.  A lost or unreadable
    POST reply and a 5xx are resent under the same key with the same body,
    ``emit_assembly`` or not: the service answers a known key with its first
    outcome.  An ``emit_assembly`` compile is retried under a new key only after
    ``capacity``, which the service refused before running it.

    *includes* (bundle path -> header text) and *source_dir* (the source's
    directory in that tree) are the include bundle: the service writes the
    headers at their paths and compiles the source in *source_dir*.  A bundle
    over the service's bounds or not UTF-8 is refused unsent; before the first
    POST the service's ``GET /api/v1/features`` must list ``include-bundles``
    (:func:`accepts_include_bundles`), else the call raises
    :class:`RecompileError` (``kind="validation"``) and nothing is compiled.
    Without a bundle neither field is sent, so an older service still compiles
    the source.

    *attribution*, when given, goes on every compile POST in
    :data:`ATTRIBUTION_HEADER`.
    *pe_runner* selects Wine, Wibo, or Zine on a service advertising ``pe-runner``.
    """
    import httpx

    from rebrew.config import PE_RUNNERS

    if pe_runner and pe_runner not in PE_RUNNERS:
        raise RecompileError("pe_runner must be wine, wibo, or zine", kind="validation")
    configured_key = os.environ.get("REBREW_RECOMPILE_API_KEY", "")
    if retries < 0:
        raise RecompileError(
            f"retries must be >= 0, got {retries}",
            kind="validation",
        )
    flags_list = [f for f in flags.split() if f] if isinstance(flags, str) else list(flags)

    if len(flags_list) > _MAX_FLAGS:
        raise RecompileError(
            f"too many flags ({len(flags_list)} > {_MAX_FLAGS})",
            kind="validation",
        )
    for index, flag in enumerate(flags_list):
        # Match the service's flag cap and fingerprint by measuring and
        # sending each flag in NFC-normalized UTF-8 form. ASCII flags are
        # already NFC; skip normalize on the common /O2-style path.
        flag = flag if flag.isascii() else unicodedata.normalize("NFC", flag)
        flags_list[index] = flag
        _require_utf8(flag, "flag")
        flag_bytes = len(flag.encode("utf-8"))
        if flag_bytes > _MAX_FLAG_BYTES:
            shown = flag.replace(configured_key, "[redacted]") if configured_key else flag
            raise RecompileError(
                f"flag too long ({flag_bytes} > {_MAX_FLAG_BYTES} UTF-8 bytes): {truncate_text(shown, 40)}",
                kind="validation",
            )
    _require_utf8(compiler, "compiler")
    _require_utf8(filename, "filename")
    _require_utf8(source, "source")
    bundled = bool(includes) or bool(source_dir)
    if bundled:
        _check_bundle(includes or {}, source_dir)

    # Fail fast on a mistyped base URL before opening a client / posting.
    # The configured URL (env/project file) is operator-supplied text that
    # these validation errors carry to callers and retained errors; redact
    # personal data (userinfo, query, home path) like the remote-body path.
    display_base = redact_log_personal_data(
        base_url.replace(configured_key, "[redacted]") if configured_key else base_url
    )
    try:
        parsed = urlparse(base_url.strip())
    except ValueError:
        raise RecompileError(
            f"invalid recompile base URL: {display_base!r}", kind="validation"
        ) from None
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise RecompileError(
            f"recompile base URL must be http(s) with a host: {display_base!r}",
            kind="validation",
        )

    url = base_url.rstrip("/")
    api_key = configured_key
    # Only the exact owner socket (the value `cfg effective` accepts) routes
    # through the mediator; any other truthy spelling is a misconfiguration,
    # not a job compile, so the key stays subject to the HTTPS gate below.
    if (
        os.environ.get("REBREW_JOB_COMPILE_SOCKET", "").strip() == "/run/rebrew-job/owner.sock"
        and parsed.scheme == "http"
        and parsed.netloc == "rebrew-job"
    ):
        api_key = ""
    if api_key and (not api_key.isascii() or any(not 33 <= ord(c) <= 126 for c in api_key)):
        raise RecompileError("invalid REBREW_RECOMPILE_API_KEY", kind="validation")
    cluster_host = insecure_cluster_host() if api_key else ""
    if (
        api_key
        and parsed.scheme != "https"
        and not (parsed.hostname and parsed.hostname == cluster_host)
    ):
        from rebrew.config import insecure_recompile_endpoint_message

        raise RecompileError(
            insecure_recompile_endpoint_message(from_project=from_project), kind="validation"
        )
    if api_key and from_project and parsed.hostname != cluster_host:
        from rebrew.config import RECOMPILE_PROJECT_ENDPOINT_TRUST_ENV, project_endpoint_allowed

        if not project_endpoint_allowed(base_url):
            raise RecompileError(
                f"project-supplied recompile endpoint may not receive "
                f"REBREW_RECOMPILE_API_KEY; set {RECOMPILE_PROJECT_ENDPOINT_TRUST_ENV}=1 "
                "to accept the project's endpoint, or set REBREW_RECOMPILE_URL",
                kind="validation",
            )
    if api_key and (
        parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise RecompileError(
            "authenticated recompile base URL has forbidden components", kind="validation"
        )
    safe_url = redact_log_personal_data(url.replace(api_key, "[redacted]") if api_key else url)
    auth_headers = {"Authorization": f"Bearer {api_key}"} if api_key else None
    # A fresh key identifies this attempt. An input digest would replay
    # an earlier compile of identical source and flags.
    post_headers: dict[str, str] = {
        **(auth_headers or {}),
        "Idempotency-Key": secrets.token_hex(_IDEMPOTENCY_KEY_BYTES),
        **({} if attribution is None else {ATTRIBUTION_HEADER: attribution.header_value()}),
    }
    payload: dict[str, Any] = {
        "compiler": compiler,
        "source": source,
        "flags": flags_list,
        "filename": filename,
        "emit_assembly": emit_assembly,
    }
    if bundled:
        payload["source_dir"] = source_dir
        payload["includes"] = [
            {"path": path, "content": text} for path, text in sorted((includes or {}).items())
        ]
    if pe_runner:
        payload["pe_runner"] = pe_runner
    bundle_checked = not bundled
    runner_checked = not pe_runner

    nap = sleep if sleep is not None else time.sleep
    started = time.monotonic()
    slept = 0.0

    def now() -> float:
        # The clock, or the waits slept when an injected sleep runs ahead of it.
        return max(time.monotonic(), started + slept)

    def wait(seconds: float) -> None:
        nonlocal slept
        slept += seconds
        nap(seconds)

    no_room_until = deadline if deadline is not None else started + NO_DEADLINE_WAIT_SECONDS
    failures = waits = 0
    # Body + artifact_url from a successful compile POST.  Set once; retries
    # only re-GET so a successful compile is not repeated.
    pending: tuple[dict[str, Any], str] | None = None
    # What the current key cost so far (see RecompileError.cost); a new key
    # starts free.
    cost: KeyCost = "free"

    def read(rule: _AnswerRule) -> None:
        nonlocal cost
        if rule.cost is not None:
            cost = rule.cost

    # Stopwatch for the terminal record: how long the run spent on a
    # dependency before giving up, which is the number an operator needs when
    # the service is the thing that changed.
    started_at = time.perf_counter()
    next_delay = 0.0
    next_no_room = False

    def _check_deadline(_rs: tenacity.RetryCallState) -> None:
        if deadline is not None and now() >= deadline:
            refusal = _deadline_refusal("the call's deadline has passed")
            refusal.cost = cost
            raise refusal

    def _run_attempt() -> RecompileResult:
        nonlocal bundle_checked, runner_checked, pending
        # One client for POST + GET.  Injected and gate-pooled clients are not closed here.
        cm: Any = (
            nullcontext(client)
            if client is not None
            else nullcontext(gate.pooled_client(timeout))
            if gate is not None
            else httpx.Client(timeout=timeout, trust_env=False)
        )
        with gate.attempt(deadline, wait) if gate is not None else nullcontext(), cm as http:
            if not bundle_checked:
                if not accepts_include_bundles(url, client=http):
                    raise RecompileError(
                        f"recompile service at {safe_url} does not accept include bundles "
                        f"(it does not list {INCLUDE_BUNDLES_FEATURE!r}); upgrade it, "
                        "or compile this source with a local backend",
                        kind="validation",
                    )
                bundle_checked = True
            if not runner_checked:
                if not _accepts_feature(url, _PE_RUNNER_FEATURE, http):
                    raise RecompileError(
                        f"recompile service at {safe_url} does not advertise PE runner selection",
                        kind="validation",
                    )
                runner_checked = True
            if pending is None:
                try:
                    with telemetry.span("recompile.compile", kind=telemetry.KIND_CLIENT) as sent:
                        sent.set("rebrew.compiler", compiler)
                        resp = _read_capped(
                            http,
                            "POST",
                            f"{url}/api/v1/compile",
                            _MAX_COMPILE_REPLY_BYTES,
                            json_body=payload,
                            headers={**post_headers, "traceparent": sent.traceparent},
                            timeout=timeout,
                        )
                        sent.set("http.response.status_code", resp.status_code)
                        if resp.status_code >= 500:
                            sent.fail(f"status {resp.status_code}")
                except Exception as exc:
                    rule = (
                        _NOT_SENT
                        if isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout))
                        else _LOST_REPLY
                    )
                    read(rule)
                    raise _answered(
                        f"recompile service at {safe_url} unreachable: {exc}",
                        rule,
                        kind="network",
                    ) from exc
                try:
                    if resp.status_code != 200:
                        code = resp.error_code()
                        rule = _answer_rule("compile", resp.status_code, code)
                        read(rule)
                        detail = redact_log_personal_data(resp.text)
                        if api_key:
                            detail = detail.replace(api_key, "[redacted]")
                        raise _answered(
                            f"recompile service returned HTTP {resp.status_code}"
                            f"{f' ({code})' if code else ''}: {truncate_text(detail, 300)}",
                            rule,
                            kind="http",
                            status_code=resp.status_code,
                            error_code=code,
                            retry_after=_retry_after(
                                resp.headers.get("Retry-After"), date_value=resp.headers.get("Date")
                            ),
                        )
                    # A 200 not yet read may be the key's billed result.
                    read(_LOST_REPLY)
                    if resp.body is None:
                        raise RecompileError(
                            f"recompile compile reply exceeds {_MAX_COMPILE_REPLY_BYTES:,} bytes",
                            kind="protocol",
                            retryable=True,
                        )
                    try:
                        body = resp.parsed_json()
                    except Exception as exc:
                        raise RecompileError(
                            f"recompile service returned non-JSON: {exc}",
                            kind="protocol",
                            retryable=True,
                        ) from exc
                    if not isinstance(body, dict):
                        raise RecompileError(
                            f"recompile service returned {type(body).__name__}, "
                            "expected a JSON object",
                            kind="protocol",
                            retryable=True,
                        )
                    status = body.get("status")
                    if status not in ("ok", "error"):
                        raise RecompileError(
                            f"recompile service returned unknown status {status!r}",
                            kind="protocol",
                            retryable=True,
                        )
                    if (status == "ok" and body.get("error_code") is not None) or (
                        status == "error" and body.get("artifact_url") is not None
                    ):
                        raise RecompileError(
                            "recompile service returned contradictory verdict fields",
                            kind="protocol",
                            retryable=True,
                        )
                    if status != "ok":
                        failure_log = redact_log_personal_data(str(body.get("log", "")))
                        if api_key:
                            failure_log = failure_log.replace(api_key, "[redacted]")
                        code = body.get("error_code")
                        if not isinstance(code, str) or code not in _COMPILE_FAILURES:
                            raise RecompileError(
                                truncate_text(
                                    f"recompile service returned a failed compile with unknown error_code {code!r}",
                                    300,
                                ),
                                kind="protocol",
                                retryable=True,
                            )
                        rule = _answer_rule("compile", 200, code)
                        read(rule)
                        if rule.then == "verdict":
                            return RecompileResult(ok=False, log=failure_log)
                        if emit_assembly and code not in _NOT_RUN_FAILURES:
                            # The compile may have run and kept its assembly output.
                            rule = _AnswerRule(rule.cost, "final")
                        raise _answered(
                            f"recompile service could not compile ({code}): {truncate_text(failure_log, 300)}",
                            rule,
                            kind="service",
                            error_code=code,
                            retry_after=_retry_after(
                                resp.headers.get("Retry-After"), date_value=resp.headers.get("Date")
                            ),
                        )
                    artifact_url = body.get("artifact_url")
                    if not artifact_url:
                        raise RecompileError(
                            'recompile service returned status "ok" with no artifact_url',
                            kind="protocol",
                            retryable=True,
                        )
                    if not isinstance(artifact_url, str):
                        raise RecompileError(
                            f"recompile service returned non-string artifact_url: {artifact_url!r}",
                            kind="protocol",
                            retryable=True,
                        )
                    read(_answer_rule("compile", 200, None))
                    if pe_runner:
                        execution = body.get("execution")
                        if (
                            not isinstance(execution, dict)
                            or execution.get("pe_runner") != pe_runner
                        ):
                            raise RecompileError(
                                "recompile result did not confirm the requested PE runner",
                                kind="protocol",
                            )
                    pending = (body, artifact_url)
                finally:
                    # _read_capped already released the reply (stream context
                    # exit, or the buffered stand-in closed there); this probe
                    # stays a no-op for the capped value it returns.
                    close_response(resp)
            body, artifact_url = pending
            result = _download_artifact(
                http, url, body, artifact_url, auth_headers, timeout=timeout
            )
            log_text = redact_log_personal_data(result.log)
            version_text = (
                redact_log_personal_data(result.compiler_version)
                if result.compiler_version is not None
                else None
            )
            if api_key:
                log_text = log_text.replace(api_key, "[redacted]")
                version_text = (
                    version_text.replace(api_key, "[redacted]") if version_text else version_text
                )
            if log_text != result.log or version_text != result.compiler_version:
                result = RecompileResult(
                    ok=result.ok,
                    obj_bytes=result.obj_bytes,
                    log=log_text,
                    compiler_version=version_text,
                    execution=result.execution,
                )
            return result

    def _should_retry(rs: tenacity.RetryCallState) -> bool:
        nonlocal cost, failures, waits, next_delay, next_no_room
        exc = rs.outcome.exception() if rs.outcome is not None else None
        if not isinstance(exc, RecompileError):
            return False
        exc.cost = cost
        then = exc.then or ("retry" if exc.retryable else "final")
        # Redact personal data from the remote-derived message whether or
        # not a key is configured: the log line below already redacts via
        # retry_log_detail, but the exception itself is re-raised to callers.
        exc.args = (redact_log_personal_data(str(exc)),)
        if api_key:
            exc.args = (str(exc.args[0]).replace(api_key, "[redacted]"),)
            exc.__cause__ = None
            exc.__context__ = None
            exc.__suppress_context__ = True
        # An answer that asks to wait is waited out until the deadline;
        # another retryable one spends a retry.
        no_room = then in ("wait", "new_key_wait")
        if no_room:
            waits += 1
        else:
            failures += 1
        if not exc.retryable or (not no_room and failures > retries):
            # Log the service and elapsed time even when no retries were allowed.
            elapsed_s = time.perf_counter() - started_at
            elapsed_unmeasured = not math.isfinite(elapsed_s) or elapsed_s < 0
            if elapsed_unmeasured:
                elapsed_s = 0.0
            log.warning(
                "recompile %s gave up after %s over %.1f s (%s%s): %s%s",
                safe_url,
                counted(failures + waits, "attempt"),
                elapsed_s,
                exc.kind,
                "" if exc.status_code is None else f" {exc.status_code}",
                retry_log_detail(exc),
                " [elapsed unmeasured: 0.0 decides nothing]" if elapsed_unmeasured else "",
            )
            return False
        if then in ("new_key", "new_key_wait"):
            # The service answered this attempt, and a hosted recompile
            # keeps the answer under its key, or says the key can never
            # yield a result: the retry is a new attempt.
            post_headers["Idempotency-Key"] = secrets.token_hex(_IDEMPOTENCY_KEY_BYTES)
            cost = "free"
        # Immediate re-POST of a 503/timeout hammers a recovering service;
        # exponential backoff (capped) gives it room without unbounded wait,
        # and a Retry-After the service named is the least it is given.  With
        # a gate the Retry-After holds the gate, and the next attempt waits it
        # out there with every other compile of the process.
        delay = retry_backoff_delay((waits if no_room else failures) - 1)
        if exc.retry_after and gate is None:
            delay = max(delay, exc.retry_after)
        resumes = now() + max(delay, exc.retry_after or 0.0)
        until = no_room_until if no_room else deadline
        if until is not None and resumes > until:
            elapsed_s = time.perf_counter() - started_at
            elapsed_unmeasured = not math.isfinite(elapsed_s) or elapsed_s < 0
            if elapsed_unmeasured:
                elapsed_s = 0.0
            log.warning(
                "recompile %s gave up after %s over %.1f s: its next attempt "
                "would start past %s (%s%s): %s%s",
                safe_url,
                counted(failures + waits, "attempt"),
                elapsed_s,
                "the call's deadline" if deadline is not None else "the wait for room",
                exc.kind,
                "" if exc.status_code is None else f" {exc.status_code}",
                retry_log_detail(exc),
                " [elapsed unmeasured: 0.0 decides nothing]" if elapsed_unmeasured else "",
            )
            return False
        next_delay = delay
        next_no_room = no_room
        return True

    def _log_retry(rs: tenacity.RetryCallState) -> None:
        exc = rs.outcome.exception() if rs.outcome is not None else None
        if not isinstance(exc, RecompileError):
            return
        if next_no_room:
            # One line when the wait starts; a wait of many attempts is
            # summed up by the line that ends it.
            (log.warning if waits == 1 else log.debug)(
                "recompile %s has no room for the compile (%s%s), waiting %.2fs and "
                "trying again until %s: %s",
                safe_url,
                exc.kind,
                "" if exc.status_code is None else f" {exc.status_code}",
                max(next_delay, exc.retry_after or 0.0),
                "the call's deadline"
                if deadline is not None
                else f"{NO_DEADLINE_WAIT_SECONDS} s have passed",
                retry_log_detail(exc),
            )
        else:
            # One line per retry, before the sleep: a remote backend that is
            # failing and recovering otherwise spends the backoff in silence,
            # so a `rebrew test` run against a flaky service looks hung with no
            # record of which dependency is faulting or how long the wait is.
            log.warning(
                "recompile %s attempt %d/%d failed (%s%s), retrying in %.2f s: %s",
                safe_url,
                failures,
                retries + 1,
                exc.kind,
                "" if exc.status_code is None else f" {exc.status_code}",
                next_delay,
                retry_log_detail(exc),
            )

    retrying = tenacity.Retrying(
        before=_check_deadline,
        retry=_should_retry,
        wait=lambda _rs: next_delay,
        before_sleep=_log_retry,
        sleep=wait,
        reraise=True,
    )
    return retrying(_run_attempt)


__all__ = [
    "ATTRIBUTION_HEADER",
    "ATTRIBUTION_MEMBER_MAX_CHARS",
    "COMPILER_NOT_INSTALLED",
    "INCLUDE_BUNDLES_FEATURE",
    "MAX_INCLUDE_FILES",
    "MAX_INCLUDE_FILE_BYTES",
    "MAX_INCLUDE_PATH_BYTES",
    "MAX_INCLUDE_TOTAL_BYTES",
    "MAX_RETRY_AFTER_SECONDS",
    "NO_DEADLINE_WAIT_SECONDS",
    "RECOMPILE_ERROR_KINDS",
    "Attribution",
    "HttpClient",
    "HttpResponse",
    "KeyCost",
    "RecompileError",
    "RecompileErrorKind",
    "RecompileResult",
    "ServiceGate",
    "accepts_include_bundles",
    "compile_source",
    "insecure_cluster_host",
    "installed_compilers",
]
