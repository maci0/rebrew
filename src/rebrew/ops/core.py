"""Core worker primitives, limits, refusals, request validation, and logging correlation."""

from __future__ import annotations

import contextlib
import logging
import threading
from contextvars import ContextVar
from dataclasses import dataclass, fields, is_dataclass
from functools import lru_cache
from pathlib import Path
lazy import dataclasses
lazy import itertools
lazy import json
lazy import math
lazy import os
lazy import re
lazy import subprocess
lazy import sys
lazy import time
lazy import types
lazy import typing
lazy from collections.abc import Callable, Generator, Iterable, Mapping
lazy from typing import Any

lazy import msgspec

from rebrew.errors import RebrewError
lazy from rebrew import telemetry
lazy from rebrew.call_progress import PROGRESS_FD_ENV, ProgressPipe
lazy from rebrew.cli import CONFLICTING_EXTERNS_KIND, EXIT_ERROR, console, error_exit
lazy from rebrew.compiler.compile import current_remote_compiles
lazy from rebrew.decompiler import PACKAGED_BACKEND_MAP
lazy from rebrew.metadata.bindings import DATA_KINDS, BindingConflictError
lazy from rebrew.ops.requests import (
    AnalyseRequest,
    CoverageReportRequest,
    DataListRequest,
    ReportRequest,
    SnapshotMutationRequest,
)
lazy from rebrew.utils import (
    atomic_write_text,
    holding_signal_exit,
    process_env_snapshot,
    read_json_text,
    read_toml_text,
    redact_log_personal_data,
    sha256_file,
    strip_bidi_format,
    truncate_text,
    within_char_limit,
)
lazy from rebrew.utils import escape_log_text as escape_log_text

_ERR_CODE_RE = re.compile(r"[a-z][a-z_]{0,63}")


def ops_binding(name: str, default: Any) -> Any:
    """Resolve *name* from ``rebrew.ops`` when loaded so monkeypatches take effect."""
    ops_mod = sys.modules.get("rebrew.ops")
    return getattr(ops_mod, name, default) if ops_mod is not None else default


logger = logging.getLogger(__name__)

#: Handler names, so a re-attach replaces the previous run's handler.
_OPS_HANDLER_NAME = "rebrew-ops"
_PACKAGE_HANDLER_NAME = "rebrew-ops-package"

#: Correlation id per ops request (like the dashboard's ``r<N>``), carried by
#: the ``X-Request-Id`` header, the access line, and every error line, so a
#: refusal leads to the log lines that explain it.
REQUEST_IDS = itertools.count(1)
#: Guards minting from :data:`REQUEST_IDS`. ``itertools.count.next`` is a
#: read-modify-write, not atomic (the dashboard also locks): two handler
#: threads an attacker drives in parallel could stamp two requests with one
#: id, pointing a refusal at the wrong request's log lines.
REQUEST_IDS_LOCK = threading.Lock()


def next_request_id() -> str:
    """The next correlation id, unique across handler threads."""
    with REQUEST_IDS_LOCK:
        return f"r{next(REQUEST_IDS)}"


#: The request in flight on this thread, for the logger records a library
#: warning raises inside the request path (see ``rebrew.coverage.dashboard._stamp_request``).
REQUEST_LOCAL = threading.local()


def stamp_request(request_id: str) -> None:
    """Record the correlation id of the request in flight on this thread."""
    REQUEST_LOCAL.request_id = request_id


def request_id() -> str:
    """The stamped correlation id, or ``"-"`` off the HTTP transport."""
    return getattr(REQUEST_LOCAL, "request_id", "-")


def trace_id() -> str:
    """Trace id of the open span, so logs join the MELT investigative path."""
    return telemetry.current_trace_id()


CorrelatedFormatter = telemetry.make_correlated_formatter(request_id)


def attach_server_log_handler() -> Callable[[], None]:
    """Send this module's and the package's records to the console in one format.

    Without a handler, records fall back to ``lastResort`` or to the root
    handler ``configure_logging`` installed, in a different format with no
    request id, so library warnings raised inside a request cannot be
    pivoted to by id.  Mirrors the dashboard: the ops logger gets an INFO
    handler on the console, the package logger gets the correlated
    formatter, both stamped in UTC with a level column and both escaping
    the rendered line (:class:`rebrew.telemetry.EscapingFormatter`).  Returns a
    disposer restoring both loggers.
    """
    fmt = telemetry.SERVER_LOG_TIME_FORMAT
    return telemetry.attach_server_log_handler(
        logger,
        stream=console.file,
        handler_name=_OPS_HANDLER_NAME,
        package_handler_name=_PACKAGE_HANDLER_NAME,
        own_formatter=telemetry.utc_formatter(fmt, cls=telemetry.EscapingFormatter),
        package_formatter=telemetry.utc_formatter(fmt, cls=CorrelatedFormatter),
    )


# ---------------------------------------------------------------------------
# Limits and wire constants
# ---------------------------------------------------------------------------

#: Environment variable holding the bearer token ``serve`` requires.
TOKEN_ENV = "REBREW_OPS_TOKEN"  # ruff: ignore[hardcoded-password-string] -- a variable name, not a credential

#: Largest request body on either transport. The biggest request,
#: ``disassemble_bytes`` with base64 code, fits a 1 MiB function many times.
MAX_REQUEST_BYTES = 16 << 20

#: Largest reply written.  The backend reads at most this much (its
#: ``dispatch.MaxReply``), so a larger reply is refused here, with a reason.
MAX_REPLY_BYTES = 64 << 20

#: Seconds an HTTP connection may stall while its request is read or its reply
#: written.  Engine work is not bounded by it.
SOCKET_TIMEOUT_SECONDS = 60

#: Wall-clock bound on one ``rebrew intake`` run (``analyse``).
INTAKE_TIMEOUT_SECONDS = 600

#: Wall-clock bound on a rebrew command an op runs as a child process.
COMMAND_TIMEOUT_SECONDS = 600

#: Wall-clock bound on the child commands that compile every function or
#: search flags or mutations: ``verify_target``, ``build``, ``flag_search`` and
#: the retained variant search.
SEARCH_TIMEOUT_SECONDS = 3600

#: Caps on a retained variant search's ``generations`` and ``population``,
#: sized to SEARCH_TIMEOUT_SECONDS: at most 100 * 100 candidates, about
#: 1,460 s at the measured 585 ms per compile and compare (docs/PERFORMANCE.md)
#: over the GA's default 4 parallel jobs.
VARIANT_MAX_GENERATIONS = 100
VARIANT_MAX_POPULATION = 100

#: Deadline of ``analyse``: its two intakes, the project's and the fresh capture's.
ANALYSE_TIMEOUT_SECONDS = 2 * INTAKE_TIMEOUT_SECONDS

#: Deadline of ``import_archive``, which runs in the worker and checks it
#: between steps.  The import of guild-rebrew's server project took 22-23 s
#: (CHANGELOG 6.40.0).
IMPORT_TIMEOUT_SECONDS = 600

#: Seconds a caller waits for an in-process worker op to finish; nothing stops
#: the op at this bound. Covers one decompilation: rizin's 300 s analysis plus
#: its 120 s decompile command (``rebrew.decompiler``).
IN_PROCESS_TIMEOUT_SECONDS = 600

#: Ops that read the project's source bindings (in process or via their command)
#: and so skip a function record whose source anchor names another function,
#: listing it in the reply's ``skipped_records``.
SKIPPED_RECORD_OPS = frozenset(
    {
        "rebrew.analyse",
        "rebrew.data_list",
        "rebrew.identify_library",
        "rebrew.coverage_report",
        "rebrew.report",
        "rebrew.describe",
        "rebrew.structs",
        "rebrew.import-project",
        "rebrew.import_archive",
        "rebrew.verify_function",
        "rebrew.build",
        "rebrew.apply_candidate",
        "rebrew.flag_search",
        "rebrew.retained_source_operation",
    }
)

#: Keys a reply's ``skipped_records`` lists; past it ``count`` stays exact and ``truncated`` is set.
MAX_SKIPPED_RECORD_KEYS = 256

#: SHA-256 of the dispatch schema this engine serves
#: (``tests/fixtures/dispatch/rebrew.schema.json``), answered by ``rebrew.release``;
#: a test holds it to the file, so a schema change updates it in the same commit.
DISPATCH_SCHEMA_SHA256 = "3a6045443c2b1a925e2e5edfb1cdcddd654e42bb6341396a29bb2beefc72c9f3"

#: Default of ``--concurrency``: calls ``serve`` runs at once.
DEFAULT_CONCURRENCY = 4
#: Highest ``--concurrency``/``--max-jobs`` honored (``rebrew.config.MAX_OPS_CONCURRENCY``,
#: re-exported here so the Typer bounds and ``WorkerConfig`` share one source).
MAX_CONCURRENCY = 1024
#: Highest ``--max-download`` honored, in bytes (16 GiB; see
#: ``rebrew.config.MAX_OPS_DOWNLOAD_BYTES``).
MAX_DOWNLOAD_BYTES = 16 << 30

#: Accepted HTTP connections that may hold a handler thread at once. The call
#: semaphore bounds engine work only; without this cap, idle or partial requests
#: would each take a thread and descriptor.
MAX_CONNECTIONS = 64

#: ``Retry-After`` seconds of the 503 ``serve`` answers when every slot is busy.
BUSY_RETRY_AFTER_SECONDS = 5

#: Request header naming the seconds the caller waits for the call; ``serve``
#: cancels the call once they pass.
TIMEOUT_HEADER = "X-Rebrew-Timeout"

#: Optional request header naming one logical call across retries. ``serve``
#: replays the first reply for a repeated key and byte-identical body instead
#: of rerunning the op, so a reply lost after commit cannot bill or write twice.
IDEMPOTENCY_HEADER = "Idempotency-Key"
#: Seconds a completed ``Idempotency-Key`` reply is retained for replay.
#: Bounds the dedup ledger; a retry after this window re-runs the op.
IDEMPOTENCY_RETENTION_SECONDS = 3600.0
#: Completed replies retained at most, whatever the window holds.
IDEMPOTENCY_MAX_ENTRIES = 1024
#: In-flight claims retained at most. A claim holds a ledger slot from
#: claim until its reply publishes or the call abandons it; without this
#: bound a bearer holder opening many slow calls pins one entry each for
#: the call's lifetime and the ledger grows without bound (completed
#: entries are capped above, in-flight entries never enter the heap).
#: ``serve`` refuses a new distinct key past the bound with 409
#: ``idempotency-key-in-progress`` instead of growing the ledger; a
#: duplicate of a live key still waits on that entry. Sized at the
#: completed cap: at most ``concurrency`` calls run at once, so every
#: running call can hold a claim with headroom to spare.
IDEMPOTENCY_MAX_INFLIGHT = 1024

#: Seconds of its deadline a child command keeps to finish and print its
#: report: the call deadline it gets in ``REBREW_CALL_DEADLINE``
#: (``rebrew.compiler.compile.CALL_DEADLINE_ENV``) ends this long before the
#: worker stops it, so its remote compiles stop retrying in time.
CHILD_REPORT_SECONDS = 30

#: Ceiling on a ``Retry-After`` wait, so a hostile or broken child reply of
#: 1e308 s cannot emit a 309-digit header. One day bounds any real refusal
#: (state window 30 s, child report 30 s).
RETRY_AFTER_MAX_SECONDS = 86_400

#: Seconds between checks for a running call's caller having given up, and
#: for its child command's call being cancelled or past its deadline.
CANCEL_POLL_SECONDS = 0.5

#: Media type of a progress stream: one JSON object per line, each
#: ``{"progress": {"done": N, "total": M}}`` the call's child command counted,
#: then ``{"status": S, "reply": R}`` (with ``retry_after`` when the refusal
#: names one) last.  ``serve`` answers with it a caller whose ``Accept`` names it,
#: once the call has a count to report.
PROGRESS_MEDIA_TYPE = "application/x-ndjson"

#: Names the file descriptor ``ops call`` writes the progress lines of its call
#: to, ``{"progress": {"done": N, "total": M}}`` each (the backend's exec transport).
DISPATCH_PROGRESS_FD_ENV = "RELUMEA_DISPATCH_PROGRESS_FD"

#: Default of ``--max-download``: the largest binary a ``url`` may name.
#: It matches the backend's default upload cap (``max_upload_bytes``).
DEFAULT_MAX_DOWNLOAD_BYTES = 256 << 20
#: Default ``--max-jobs`` (``rebrew``'s own ``jobs`` default): parallel jobs and
#: concurrent remote compiles one call may use, whatever the project's
#: ``[project] jobs`` and ``[compiler] recompile_concurrency`` ask for.
DEFAULT_WORKER_MAX_JOBS = 4

#: Seconds a ``url`` download may stall connecting or between reads.
DOWNLOAD_TIMEOUT_SECONDS = 60

#: Seconds a DNS resolution for a ``url`` host may stall. ``getaddrinfo`` has
#: no timeout, so a hung resolver would pin a worker slot for the kernel
#: timeout and queue later requests.
DNS_TIMEOUT_SECONDS = 10

#: Resolver threads that may stay blocked after their request timed out.
#: Python cannot cancel ``getaddrinfo``; the cap stops hung lookups retaining
#: a daemon thread per URL request.
DNS_RESOLUTION_LIMIT = 32
DNS_SLOTS = threading.BoundedSemaphore(DNS_RESOLUTION_LIMIT)

#: Bytes read per chunk of a ``url`` download.
DOWNLOAD_CHUNK_BYTES = 1 << 20

#: Directory under the workspace that holds a call's stage directories and ``url``
#: downloads while it runs.
SCRATCH_DIR = ".scratch"
#: Prefix of the directory under :data:`SCRATCH_DIR` that the supervisor makes for one
#: supervised call and removes when its child has ended.
CALL_DIR_PREFIX = "call-"
#: Directories under a project or snapshot root that hold the engine's own state
#: (caches, ledgers, run logs, source backups).  A retained manifest naming a path in
#: one is refused, a retained proposal returns none, and an imported archive's entries
#: in one are not extracted.  The dispatch schema publishes it as ``engine_state_dirs``.
ENGINE_STATE_DIRS = frozenset({".rebrew"})

#: Detail characters kept from a rebrew refusal.
DETAIL_MAX_CHARS = 400

#: One segment of a refusal's ``file``: not empty, not dots only, no backslash, colon
#: (drive letter) or control character.
_SOURCE_FILE_SEGMENT = r"[^/\\:\x00-\x1f]*[^/\\:.\x00-\x1f][^/\\:\x00-\x1f]*"
#: A refusal's ``file``: a project-relative path, so no leading ``/`` and no ``..``. RE2
#: syntax, without lookahead, so the backend's validator compiles the published copy.
SOURCE_FILE_PATTERN = f"^{_SOURCE_FILE_SEGMENT}(/{_SOURCE_FILE_SEGMENT})*$"
#: Precompiled form of :data:`SOURCE_FILE_PATTERN` for the per-refusal check
#: in :class:`OpsError`; ``re.fullmatch`` re-resolves the cached pattern and
#: re-anchors on every call. Keep the published string above unchanged.
_SOURCE_FILE_RE = re.compile(SOURCE_FILE_PATTERN)
#: Characters a refusal's ``file`` may hold; a longer path is left out.
SOURCE_FILE_MAX_CHARS = 1024

#: Listing formats ``disassemble`` accepts.
DISASM_FORMATS = frozenset({"nasm", "asm", "hex"})

#: Largest extent ``disassemble`` lists, the bound of the other extent ops.
DISASSEMBLE_MAX_BYTES = 1 << 20

#: Most reference kinds one ``xrefs`` call may narrow to.
XREFS_MAX_KINDS = 64

#: The one ISA rebrew's NASM source decodes.  ``disassemble_bytes`` lists every
#: other ISA in the ``asm`` format.
NASM_ARCH = "x86_32"

#: Backends ``decompile`` and ``structs`` accept (the backend's
#: ``DecompileRequest`` list). Derived from the packaged backend map so a
#: registered backend (``m2c``, ``angr``) cannot be selectable on the CLI
#: yet refused by ops, and the ``auto`` probe cannot silently drop one.
DECOMPILER_BACKENDS = frozenset({"auto", *PACKAGED_BACKEND_MAP})

#: The :data:`DECOMPILER_BACKENDS` entry that picks among the available backends.
AUTO_DECOMPILER = "auto"

#: ``binary_operand_locations`` bounds: functions per call, bytes per function,
#: locations per function and the highest capstone operand index.
OPERAND_MAX_FUNCTIONS = 128
OPERAND_MAX_FUNCTION_BYTES = 1 << 20
OPERAND_MAX_LOCATIONS = 256
OPERAND_MAX_INDEX = 7

#: ``binary_function_digests`` bounds: functions per call and bytes per function.
DIGEST_MAX_FUNCTIONS = 128
DIGEST_MAX_FUNCTION_BYTES = 1 << 20

#: The relocation-masked digest ``binary_function_digests`` answers.
DIGEST_ALGORITHM = "sha256-relocations-v1"

#: Largest splat config text ``splat_parse`` reads.
SPLAT_MAX_CONFIG_BYTES = 256 << 10

#: Where ``splat_parse`` places the config text: its relative paths hang from
#: this directory, and nothing there is opened.
SPLAT_ANCHOR = Path("/splat/splat.yaml")

#: Signature formats ``reference_flirt`` reads, by request ``format``.
FLIRT_FORMATS = frozenset({"sig", "pat"})

#: Flag-sweep tiers ``flag_search`` takes, by request ``tier``.
FLAG_SEARCH_TIERS = frozenset({"quick", "targeted", "normal", "thorough", "full"})

#: ``rebrew source rename`` selectors by request ``kind``; a function takes none.
RENAME_KINDS = {"function": (), "data": ("--data",), "type": ("--type",), "field": ("--field",)}

#: ``data_set`` request fields and the ``rebrew data set`` option each sets.
DATA_FIELD_OPTIONS = {
    "name": "--name",
    "type": "--type",
    "section": "--section",
    "kind": "--kind",
    "note": "--note",
    "storage_kind": "--storage-kind",
    "backing": "--backing",
    "link_symbol": "--link-symbol",
    "source_file": "--file",
}

#: Coverage rows that are data, not functions.
DATA_MARKERS = DATA_KINDS

SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
TARGET_UNSAFE = re.compile(r"[^A-Za-z0-9_]")
INT64_MIN = -(1 << 63)
INT64_MAX = (1 << 63) - 1

# ---------------------------------------------------------------------------
# Refusals
# ---------------------------------------------------------------------------

INVALID_REQUEST = "invalid-request"
UNKNOWN_OP = "unknown-op"
ENGINE_ERROR = "engine-error"
WORKER_BUSY = "worker-busy"
#: The caller closed the connection before the reply (499, after nginx).
CALLER_GONE = "caller-gone"
#: The call outlived its op's deadline (``Op.timeout_seconds``) or the seconds
#: its caller named in :data:`TIMEOUT_HEADER`.
DEADLINE_EXCEEDED = "deadline-exceeded"
#: A supervised call ended by one of its op's ceilings (CPU time, address space) or by a
#: signal (422): the input needs more than the op allows. The detail names the ceiling; the
#: same input meets it again, so it is not retryable.
RESOURCE_LIMIT = "resource-limit"
#: A supervised op on a host that cannot give its child the ceilings (501): resource
#: limits and the forkserver start method need a POSIX host.  No such host runs the op
#: without them.
SUPERVISION_UNAVAILABLE = "supervision-unavailable"
#: A remote compile of a source whose project headers cannot ship (relumea ADR 0010, decision 4).
REMOTE_HEADERS = "remote-compile-headers"
#: A supplied ``rebrew-project.toml`` rebrew cannot read (400); the detail
#: starts ``invalid project config:``.
INVALID_PROJECT_CONFIG = "invalid-project-config"
#: The remote compile service never ran an applied candidate's compile (503,
#: with ``Retry-After`` when the service named one): nothing was applied.
COMPILE_NOT_RUN = "compile-not-run"
#: The compiler a compile names is not offered (400): the registry withdrew it (the
#: detail says why), or the remote compile service's deployment has not installed it.
#: Nothing was compiled or billed; a retry is refused the same, so choose another compiler.
COMPILER_NOT_OFFERED = "compiler-not-offered"
#: The decompiler a request names is not offered here (400): this engine has not
#: installed it, or no Ghidra endpoint is configured; ``auto`` when none of the backends
#: it probes is.  The detail is a fixed sentence naming what is missing; a retry is
#: refused the same, so choose another decompiler (``rebrew.vocabulary``'s ``decompilers``).
DECOMPILER_NOT_OFFERED = "decompiler-not-offered"
#: The configured Ghidra endpoint the ``ghidra`` decompiler uses did not answer (503,
#: ``Retry-After``): an outage, retried later.
DECOMPILER_UNREACHABLE = "decompiler-unreachable"
#: An offered decompiler ran and produced no code for the requested address (or, for
#: ``rebrew.structs``, for any selected function): a fixed sentence naming the backend
#: and the address; the same request is answered the same.
NO_DECOMPILATION = "no-decompilation"
#: The toolchain ran and rejected the source (422): no verdict, and the detail
#: carries the compiler's diagnostics.  A toolchain that could not run stays
#: 500 ``engine-error``.
TOOLCHAIN_REJECTED = "toolchain-rejected"
#: A candidate that defines no C function or more than one (400): the detail says which.
CANDIDATE_NOT_ONE_FUNCTION = "candidate-not-one-function"
#: A candidate whose own ``ADDRESS`` comment is malformed, not on a line of its own, or
#: names another address (400).
CANDIDATE_ADDRESS_COMMENT = "candidate-address-comment"
#: A candidate naming its function as another function of the target is named (409):
#: the detail names both functions.
CANDIDATE_NAME_TAKEN = "candidate-name-taken"


class DecompmeContextChanged(RebrewError):
    """The decomp.me child refused a context that differed from the preview."""


class NoFunctionsFound(RebrewError):
    """The intake child's discoverers found no function in the binary."""


def _clamped_ops_retry_after(retry_after: Any) -> int | None:
    """Ceil and cap a ``Retry-After`` wait, or ``None`` when unset/hostile.

    Becomes a ``Retry-After`` header via ``str()``. A non-finite or negative
    wait (hostile or broken child reply, or a ``from_dict`` replay) would
    raise or emit an invalid header. Compare in the input type first:
    ``math.ceil(10**400)`` is exact but unbounded, and a 1e308 float wait
    ceils to a 309-digit int.
    """
    if (
        isinstance(retry_after, bool)
        or not isinstance(retry_after, (int, float))
        or (isinstance(retry_after, float) and not math.isfinite(retry_after))
    ):
        return None
    try:
        if retry_after > RETRY_AFTER_MAX_SECONDS:
            return RETRY_AFTER_MAX_SECONDS
        seconds = math.ceil(retry_after)
        return seconds if seconds > 0 else None
    except TypeError, OverflowError:
        return None


class OpsError(RebrewError):
    """A refusal: a detail safe to show, a stable code, and an HTTP status."""

    code: str = ENGINE_ERROR
    status: int = 500
    #: A compiling op's refusal carries ``count``, ``billed_undelivered``,
    #: ``unsettled`` and ``wait_ms``.
    remote_compile: dict[str, int] | None = None
    #: The project-relative source a ``source-refused`` refusal names, and its 1-based line
    #: (only with a file).
    file: str | None = None
    line: int | None = None

    STRUCTURED_FIELDS = (
        *RebrewError.STRUCTURED_FIELDS,
        "code",
        "status",
        "retry_after",
        "remote_compile",
        "file",
        "line",
    )

    @property
    def retry_after(self) -> int | None:
        """Seconds named for ``Retry-After``, or ``None`` when unset or hostile."""
        return getattr(self, "_retry_after", None)

    @retry_after.setter
    def retry_after(self, value: float | None) -> None:
        # Property so ``RebrewError.from_dict`` setattr cannot emit a
        # 309-digit header or a non-finite wait from a replayed payload.
        self._retry_after = _clamped_ops_retry_after(value)

    def __init__(
        self,
        detail: str,
        *,
        code: str = ENGINE_ERROR,
        status: int = 500,
        retry_after: float | None = None,
        file: str | None = None,
        line: int | None = None,
    ) -> None:
        super().__init__(detail)
        self.code = code
        self.status = status
        # Checked here, as retry_after is, so the body never names a path the schema refuses;
        # a path that redaction or bidi stripping would change is left out, not rewritten.
        if file is not None and (
            redact_log_personal_data(strip_bidi_format(file)) == file
            # Counted in NFC code points like every other character limit:
            # an NFD path otherwise loses its file name at half the length.
            and within_char_limit(file, SOURCE_FILE_MAX_CHARS)
            and not has_lone_surrogate(file)
            and _SOURCE_FILE_RE.fullmatch(file)
        ):
            self.file = file
        if self.file is not None and line is not None and line >= 1:
            self.line = line
        self.retry_after = retry_after


def invalid_request(detail: str) -> OpsError:
    """Build the 400 ``invalid_request`` refusal for a malformed op request."""
    return OpsError(detail, code=INVALID_REQUEST, status=400)


def engine_decompilers() -> list[Any]:
    """The :class:`~rebrew.decompiler.BackendState` of every decompiler the ops name.

    ``ghidra`` uses the endpoint :data:`rebrew.config.GHIDRA_MCP_ENDPOINT_ENV` names;
    without one it is not offered.
    """
    from rebrew.decompiler import backend_state, configured_ghidra_endpoint

    endpoint = configured_ghidra_endpoint()
    return [
        backend_state(name, endpoint=endpoint)
        for name in sorted(DECOMPILER_BACKENDS - {AUTO_DECOMPILER})
    ]


def refuse_unoffered_decompiler(name: str) -> None:
    """Refuse *name* when it cannot run here, before any work.

    ``auto`` is refused when none of the backends it probes can run.  A backend
    not installed is :data:`DECOMPILER_NOT_OFFERED` (400); a configured Ghidra
    endpoint that does not answer is :data:`DECOMPILER_UNREACHABLE` (503).
    """
    from rebrew.decompiler import (
        BACKENDS,
        REASON_TEXT,
        STATE_WINDOW_SECONDS,
        backend_state,
        configured_ghidra_endpoint,
    )

    endpoint = configured_ghidra_endpoint()
    if name == AUTO_DECOMPILER:
        probed = [backend for backend in BACKENDS if backend in DECOMPILER_BACKENDS]
        if not any(backend_state(b, endpoint=endpoint).state == "available" for b in probed):
            raise OpsError(
                "no decompiler 'auto' probes is offered here",
                code=DECOMPILER_NOT_OFFERED,
                status=400,
            )
        return
    state = backend_state(name, endpoint=endpoint)
    if state.reason is None:
        return
    missing = REASON_TEXT[state.reason]
    if state.state == "unreachable":
        raise OpsError(
            f"decompiler '{name}' is unavailable: {missing}",
            code=DECOMPILER_UNREACHABLE,
            status=503,
            retry_after=math.ceil(STATE_WINDOW_SECONDS),
        )
    raise OpsError(
        f"decompiler '{name}' is not offered here: {missing}",
        code=DECOMPILER_NOT_OFFERED,
        status=400,
    )


def ghidra_outage(exc: Exception) -> OpsError:
    """A Ghidra endpoint that stopped answering mid-call; its text goes to the log, bounded."""
    from rebrew.decompiler import STATE_WINDOW_SECONDS

    logger.warning(
        "%s ghidra endpoint failed trace_id=%s: %s",
        request_id(),
        trace_id(),
        truncate_text(escape_log_text(str(exc)), 200),
    )
    return OpsError(
        "decompiler 'ghidra' is unavailable: the configured Ghidra endpoint did not answer",
        code=DECOMPILER_UNREACHABLE,
        status=503,
        retry_after=math.ceil(STATE_WINDOW_SECONDS),
    )


def address_comment_refused(detail: str) -> OpsError:
    """Build the 400 refusal for a candidate carrying an ADDRESS anchor."""
    return OpsError(detail, code=CANDIDATE_ADDRESS_COMMENT, status=400)


#: A person-supplied compiler flag string reaches a compiler, so it is a
#: bounded list of plain option tokens. Anything that names a file, a path or an
#: output, or changes the command, is refused (the backend applies the same rule).
CFLAGS_MAX_CHARS = 256
_CFLAGS_TOKEN = re.compile(r"[/-][A-Za-z0-9_:=.+-]+")
# ``/O1`` and ``/MT`` are flags, ``/Fo`` names an output. MSVC-style options
# first, then the GCC-style options that take a path or run another program.
# The POSIX side also refuses the options that consume a following argv
# token as a path, sysroot, overlay, plugin or pass-through: a token tail
# cannot name them (``-Xpreprocessor`` carries its payload in the next
# token), so each is listed whole. The trailing comma in ``-Wa,``/``-Wp,``
# tails is not a plain token, so the bare ``-Wa``/``-Wp`` forms need their
# own entries. On the MSVC side, ``/export:``/``/ALTERNATENAME:``/``/merge:``
# are linker directives ``cl /link`` would act on, and ``/analyze:plugin=``
# loads a plugin DLL. The remote backend applies the same rule (see module
# doc).
# Long options: gcc/clang accept ``--`` spellings of several path/output
# options (verified against gcc 13 / clang: ``--include``, ``--output``,
# ``--specs`` read or write the named file), so the single-dash list is
# matched with an optional second dash. ``check_cflags`` is the gate for
# caller flags reaching a local compiler; the remote backend revalidates.
# The MSVC arm (``/``-prefixed) is matched case-insensitively: CL option
# names are case-insensitive, so ``/fobuild.obj`` names an output exactly
# as ``/Fo`` does. The POSIX arm stays case-sensitive (``-I`` and ``-i``
# are different gcc options).
_CFLAGS_REFUSED = re.compile(
    r"/(?:F(?![pP](?:[:]|$))|I|Y|AI|LD)|/(?:Tc|Tp).+|/(?:E|EP|P)$|/link"
    r"|/(?:export|ALTERNATENAME|merge)(?:[:=]|$)"
    r"|/analyze:plugin",
    re.IGNORECASE,
)
_CFLAGS_REFUSED_POSIX = re.compile(
    r"-{1,2}(?:o|I|L|l|B|T|x|M|include|isystem|iquote|specs|wrapper"
    r"|Xlinker|fplugin|dump|output|save-temps|aux-info|dumpbase|dumpdir"
    r"|print-prog-name|print-file-name|print-search-dirs|dependency-file)"
    # Glued pass-through tails: ``-Wa,<tail>``/``-Wp,<tail>``/``-Wl,<tail>``
    # carry the payload after the comma in the same token (gcc splits on
    # the comma), so the ``(?:$|[=])`` arm below misses them -- e.g.
    # ``-Wp,-MD,foo.d`` writes a dependency file. A tail without the comma
    # is not a pass-through (``-Wall`` is a warning flag), so only the
    # comma form is refused here.
    r"|-{1,2}(?:Wa|Wp|Wl),.+"
    # File-writing coverage/profile/dump/module options: ``-ftest-coverage``/
    # ``--coverage`` write ``.gcno``, ``-fdump-*`` writes ``*.original`` et al.,
    # ``-serialize-diagnostics<file>``/``-fmodule-file=<file>``/``-fprofile-*``
    # name their output in the token tail (relative names need no ``/``).
    r"|-{1,2}(?:ftest-coverage|fprofile-arcs|fprofile-generate|fprofile-use"
    r"|fprofile-instr-generate|fprofile-instr-use|fprofile-correction"
    r"|fbranch-probabilities|fauto-profile|fcoverage-notes|coverage"
    r"|fmodule-file|fmodules-cache-path|fstack-usage"
    r"|cc1|cc1as)(?:$|[=])"
    r"|-{1,2}fdump-.+|-{1,2}serialize-diagnostics.+"
    r"|-{1,2}(?:imacros|idirafter|iwithprefix|iwithprefixbefore|iprefix|isysroot|sysroot"
    r"|resource-dir|ivfsoverlay|internal-isystem|gcc-toolchain"
    r"|Xpreprocessor|Xassembler|Xassembler-with-cpp|Xcompiler|Xclang|mllvm"
    r"|Wa|Wp|plugin)(?:$|[=])"
    r"|-{1,2}(?:plugin-arg-|fplugin-arg-)|-{1,2}pass-exit-codes(?:$|[=])"
    r"|^--?$|^---"
)


def apply_project_cflags(root: Path, target_name: str, flags: str) -> tuple[int, str] | None:
    """Set the validated *flags* as the project cflags of the private snapshot at *root*.

    ``[compiler] cflags`` takes the flags, and so does the target's own compiler override when it sets cflags,
    which would otherwise shadow them. A function's own cflags metadata still overrides the project cflags, which
    is why the target's flags go here and not through ``--cflags``. Returns the rewritten file's size and digest, or
    None when *flags* is empty and nothing was touched.
    """
    import tomlkit

    text = checked_cflags(flags)
    if not text:
        return None
    path = root / "rebrew-project.toml"
    doc = tomlkit.parse(read_toml_text(path))
    if "compiler" not in doc:
        doc["compiler"] = tomlkit.table()
    doc["compiler"]["cflags"] = text
    targets = doc.get("targets")
    override = (targets.get(target_name) or {}).get("compiler") if targets is not None else None
    if override is not None and "cflags" in override:
        override["cflags"] = text
    # Atomic, so a crash or handler-thread reader never sees a truncated
    # project file; the caller's snapshot file lock covers the
    # read-modify-write.
    atomic_write_text(path, tomlkit.dumps(doc), encoding="utf-8")
    return path.stat().st_size, sha256_file(path)


@lru_cache(maxsize=256)
def _checked_cflags_cached(text: str) -> str:
    """Validate and normalize *text* (cached for repeated valid flag strings)."""
    if len(text) > CFLAGS_MAX_CHARS and not within_char_limit(text, CFLAGS_MAX_CHARS):
        raise invalid_request(f"invalid-cflags: longer than {CFLAGS_MAX_CHARS} characters")
    tokens = text.split()
    for token in tokens:
        if not _CFLAGS_TOKEN.fullmatch(token):
            raise invalid_request(f"invalid-cflags: {token[:40]!r} is not a plain option token")
        refused = (
            _CFLAGS_REFUSED.match(token) if token[0] == "/" else _CFLAGS_REFUSED_POSIX.match(token)
        )
        if refused:
            raise invalid_request(f"invalid-cflags: {token!r} names a file or changes the command")
    return " ".join(tokens)


def checked_cflags(text: str) -> str:
    """The flag string, normalized to single spaces, or a 400 naming the bad token."""
    return _checked_cflags_cached(text)


#: Bounds of one captured readset or retained source manifest, shared by every
#: site that reads or accepts one.  Intake writes one stub per discovered
#: function, so the file count is sized for binaries with tens of thousands of
#: functions; the byte bounds are the resource limit that matters.
MAX_READSET_FILES = 32768
#: Latency histogram upper bounds in ms for the ops request metric.
LATENCY_BUCKETS_MS = (100.0, 1000.0, 10000.0, 60000.0, float("inf"))
#: Elapsed time at which an ops request counts as slow: the access line alone
#: buries a degraded op in INFO, so a slow call also warns and increments the
#: slow counter /health and /metrics expose. Mirrors the dashboard threshold.
SLOW_REQUEST_MS = 500.0


MAX_READSET_BYTES = 32 * 1024 * 1024
MAX_READSET_FILE_BYTES = 8 * 1024 * 1024

#: Where a fresh analysis capture holds the analysis report (the discovered
#: functions and stubs).  Its shape is published in the dispatch schema under
#: ``documents``.
ANALYSIS_REPORT_PATH = ".relumea/analysis-report.json"

READSET_TOO_LARGE = "readset-too-large"
ANALYSIS_CAPTURE_FAILED = "analysis-capture-failed"
#: A retained report site rebrew generated that it will not retain: over
#: :data:`MAX_REPORT_FILES` or :data:`MAX_REPORT_BYTES`, empty, or holding a
#: symlink.  The site is rebrew's own output from a verified snapshot, so the
#: engine's failure (500), not the caller's.
REPORT_OUTPUT_INVALID = "report-output-invalid"

#: The most files and bytes a retained report site holds.
MAX_REPORT_FILES = 4096
MAX_REPORT_BYTES = 64 * 1024 * 1024
UNSUPPORTED_BINARY_FORMAT = "unsupported-binary-format"
#: A ``.sig`` or ``.pat`` file the caller supplied that python-flirt cannot parse (422).
MALFORMED_SIGNATURES = "malformed-signatures"
#: A stored binary whose import table rebrew cannot read (422): an empty list
#: would read as a binary that imports nothing.
IMPORT_TABLE_UNREADABLE = "import-table-unreadable"
#: An uploaded binary in which ``rebrew.analyse``'s intake discovers no function (422): the
#: caller can correct it (another binary), and the same upload is refused the same.
SOURCE_REFUSED = "source-refused"
#: The context changed between the preview and an attempted decomp.me upload.
DECOMPME_CONTEXT_CHANGED = "decompme-context-changed"
#: A project archive the worker will not import: an unsafe or oversized entry, no matching
#: target binary, or a setting that would run something.  The caller's to fix.
PROJECT_IMPORT_REFUSED = "project-import-refused"
#: A retained coverage input whose files or records do not match what it names (409).
COVERAGE_INPUT_UNVERIFIED = "coverage-input-unverified"
#: The HTTP transport's own refusals: no or a wrong bearer token, a Host the
#: server does not answer, a browser's cross-origin POST, a method other than POST.
UNAUTHORIZED = "unauthorized"
HOST_NOT_ALLOWED = "host-not-allowed"
CROSS_ORIGIN = "cross-origin"
METHOD_NOT_ALLOWED = "method-not-allowed"
#: No representation the caller accepts (406): ``Accept-Encoding`` refused
#: identity (the only coding this server sends).
NOT_ACCEPTABLE = "not-acceptable"
AUTH_THROTTLED = "auth-throttled"
#: An ``Idempotency-Key`` reused with a different request (409).
IDEMPOTENCY_KEY_REUSED = "idempotency-key-reused"
#: The same ``Idempotency-Key`` is in flight (409).
IDEMPOTENCY_KEY_IN_PROGRESS = "idempotency-key-in-progress"

#: Every refusal code an op or the HTTP transport answers, and the statuses it is
#: answered with.  The dispatch schema publishes it as ``errors``
#: (``tools/gen_dispatch_schema.py``); a test holds every refusal the code raises to it.
#: ``invalid-request`` takes the statuses the HTTP server answers a malformed
#: request with (``BaseHTTPRequestHandler.send_error``) besides 400.  501 is
#: absent: ``send_error`` routes an unimplemented method to the 405/404
#: answer before a body is written, so no refusal carries it.
PROBLEMS: dict[str, tuple[int, ...]] = {
    DECOMPME_CONTEXT_CHANGED: (409,),
    INVALID_REQUEST: (400, 411, 413, 414, 415, 431, 505),
    UNKNOWN_OP: (404,),
    METHOD_NOT_ALLOWED: (405,),
    NOT_ACCEPTABLE: (406,),
    UNAUTHORIZED: (401,),
    AUTH_THROTTLED: (429,),
    IDEMPOTENCY_KEY_REUSED: (409,),
    IDEMPOTENCY_KEY_IN_PROGRESS: (409,),
    HOST_NOT_ALLOWED: (403,),
    CROSS_ORIGIN: (403,),
    ENGINE_ERROR: (500, 503),
    WORKER_BUSY: (503,),
    CALLER_GONE: (499,),
    DEADLINE_EXCEEDED: (504,),
    RESOURCE_LIMIT: (422,),
    SUPERVISION_UNAVAILABLE: (501,),
    REMOTE_HEADERS: (422,),
    INVALID_PROJECT_CONFIG: (400,),
    COMPILE_NOT_RUN: (503,),
    COMPILER_NOT_OFFERED: (400,),
    DECOMPILER_NOT_OFFERED: (400,),
    DECOMPILER_UNREACHABLE: (503,),
    NO_DECOMPILATION: (422,),
    TOOLCHAIN_REJECTED: (422,),
    CANDIDATE_NOT_ONE_FUNCTION: (400,),
    CANDIDATE_ADDRESS_COMMENT: (400,),
    CANDIDATE_NAME_TAKEN: (409,),
    READSET_TOO_LARGE: (422,),
    ANALYSIS_CAPTURE_FAILED: (500,),
    REPORT_OUTPUT_INVALID: (500,),
    UNSUPPORTED_BINARY_FORMAT: (422,),
    MALFORMED_SIGNATURES: (422,),
    IMPORT_TABLE_UNREADABLE: (422,),
    SOURCE_REFUSED: (422,),
    PROJECT_IMPORT_REFUSED: (422,),
    COVERAGE_INPUT_UNVERIFIED: (409,),
}

#: The codes every op can answer: the HTTP transport's, the dispatcher's (a call
#: cut short, a worker that is busy, an exception it translates), and an
#: invalid request or engine failure.
DISPATCH_PROBLEMS = frozenset(
    {
        INVALID_REQUEST,
        METHOD_NOT_ALLOWED,
        NOT_ACCEPTABLE,
        UNAUTHORIZED,
        AUTH_THROTTLED,
        IDEMPOTENCY_KEY_REUSED,
        IDEMPOTENCY_KEY_IN_PROGRESS,
        HOST_NOT_ALLOWED,
        CROSS_ORIGIN,
        ENGINE_ERROR,
        WORKER_BUSY,
        CALLER_GONE,
        DEADLINE_EXCEEDED,
        UNSUPPORTED_BINARY_FORMAT,
        TOOLCHAIN_REJECTED,
    }
)

_RETAINED_PROBLEMS = frozenset({INVALID_PROJECT_CONFIG, READSET_TOO_LARGE})
#: The codes the supervisor answers for every supervised op.
_SUPERVISED_PROBLEMS = frozenset({RESOURCE_LIMIT, SUPERVISION_UNAVAILABLE})
_COMPILE_PROBLEMS = frozenset(
    {COMPILER_NOT_OFFERED, READSET_TOO_LARGE, REMOTE_HEADERS, *_SUPERVISED_PROBLEMS}
)
_CANDIDATE_PROBLEMS = _COMPILE_PROBLEMS | {
    CANDIDATE_ADDRESS_COMMENT,
    CANDIDATE_NAME_TAKEN,
    CANDIDATE_NOT_ONE_FUNCTION,
    COMPILE_NOT_RUN,
}
_DECOMPILE_PROBLEMS = frozenset({DECOMPILER_NOT_OFFERED, DECOMPILER_UNREACHABLE, NO_DECOMPILATION})
_COVERAGE_PROBLEMS = _RETAINED_PROBLEMS | {COVERAGE_INPUT_UNVERIFIED}

#: The codes an op answers besides :data:`DISPATCH_PROBLEMS`, by op; an op not
#: named answers no other.  The dispatch schema publishes each op's codes as its
#: ``errors``; a test holds every refusal an op's code reaches to its entry.
OP_PROBLEMS: dict[str, frozenset[str]] = {
    "rebrew.analyse": frozenset(
        {ANALYSIS_CAPTURE_FAILED, COMPILER_NOT_OFFERED, READSET_TOO_LARGE, SOURCE_REFUSED}
    ),
    "rebrew.apply_candidate": _CANDIDATE_PROBLEMS | {INVALID_PROJECT_CONFIG},
    "rebrew.verify_function": _CANDIDATE_PROBLEMS | {INVALID_PROJECT_CONFIG},
    "rebrew.build": _COMPILE_PROBLEMS | {INVALID_PROJECT_CONFIG},
    "rebrew.verify_target": _COMPILE_PROBLEMS | {INVALID_PROJECT_CONFIG},
    "rebrew.retained_source_operation": _COMPILE_PROBLEMS
    | {INVALID_PROJECT_CONFIG, CANDIDATE_NAME_TAKEN, DECOMPME_CONTEXT_CHANGED},
    "rebrew.flag_search": _COMPILE_PROBLEMS | {INVALID_PROJECT_CONFIG},
    "rebrew.coverage_report": _COVERAGE_PROBLEMS,
    "rebrew.report": _COVERAGE_PROBLEMS | {REPORT_OUTPUT_INVALID},
    "rebrew.data_list": _COVERAGE_PROBLEMS | {COMPILER_NOT_OFFERED},
    "rebrew.data_set": frozenset({COMPILER_NOT_OFFERED, INVALID_PROJECT_CONFIG}),
    "rebrew.reference_flirt": frozenset(
        {COMPILER_NOT_OFFERED, INVALID_PROJECT_CONFIG, MALFORMED_SIGNATURES, *_SUPERVISED_PROBLEMS}
    ),
    "rebrew.decompile": _DECOMPILE_PROBLEMS | {INVALID_PROJECT_CONFIG},
    "rebrew.decompile_snapshot": _DECOMPILE_PROBLEMS,
    "rebrew.structs": _DECOMPILE_PROBLEMS | {INVALID_PROJECT_CONFIG},
    "rebrew.import_archive": _RETAINED_PROBLEMS
    | {ANALYSIS_CAPTURE_FAILED, PROJECT_IMPORT_REFUSED, SOURCE_REFUSED, *_SUPERVISED_PROBLEMS},
    "rebrew.project_targets": _RETAINED_PROBLEMS,
    "rebrew.metadata_carry": frozenset({READSET_TOO_LARGE}),
    "rebrew.metadata_describe": frozenset({READSET_TOO_LARGE}),
    "rebrew.metadata_diff": frozenset({READSET_TOO_LARGE}),
    "rebrew.skeleton": _SUPERVISED_PROBLEMS | {INVALID_PROJECT_CONFIG},
    "rebrew.identify_library": _SUPERVISED_PROBLEMS | {INVALID_PROJECT_CONFIG},
    "rebrew.rename_identifier": _SUPERVISED_PROBLEMS,
    "rebrew.call_references": _SUPERVISED_PROBLEMS | {INVALID_PROJECT_CONFIG},
    "rebrew.control_flow_graph": frozenset({INVALID_PROJECT_CONFIG}),
    "rebrew.describe": frozenset({INVALID_PROJECT_CONFIG}),
    "rebrew.disassemble": frozenset({INVALID_PROJECT_CONFIG}),
    "rebrew.instruction_listing": frozenset({INVALID_PROJECT_CONFIG}),
    "rebrew.security_scan": frozenset({INVALID_PROJECT_CONFIG}),
    "rebrew.xrefs": frozenset({INVALID_PROJECT_CONFIG}),
    "rebrew.imports": frozenset({IMPORT_TABLE_UNREADABLE}),
    "rebrew.import-project": frozenset({SOURCE_REFUSED}),
}


def readset_limit(what: str, count: int, limit: int, unit: str = "files") -> OpsError:
    """The binary's own analysis is larger than the engine bounds: not the caller's fault."""
    return OpsError(
        f"{what} has {count} {unit}, over the limit of {limit}",
        code=READSET_TOO_LARGE,
        status=422,
    )


def check_manifest_size(files: Any) -> None:
    """A retained source manifest is non-empty and within the shared readset bounds."""
    if not files:
        raise invalid_request("invalid retained source manifest size")
    max_files = ops_binding("MAX_READSET_FILES", MAX_READSET_FILES)
    max_bytes = ops_binding("MAX_READSET_BYTES", MAX_READSET_BYTES)
    if len(files) > max_files:
        raise readset_limit("retained source manifest", len(files), max_files)
    size = sum(f.size for f in files)
    if size > max_bytes:
        raise readset_limit("retained source manifest", size, max_bytes, "bytes")


def invalid_project_config(root: Path, exc: Exception) -> OpsError:
    """A supplied ``rebrew-project.toml`` rebrew cannot read: 400 :data:`INVALID_PROJECT_CONFIG`.

    The detail is the caller's own file, named within *root* and never by the
    worker's scratch path.
    """
    detail = str(exc).replace(f"{root}{os.sep}", "").replace(str(root), ".")
    if not detail.startswith("rebrew-project.toml"):
        detail = f"rebrew-project.toml: {detail}"
    return OpsError(
        bounded(f"invalid project config: {detail}"), code=INVALID_PROJECT_CONFIG, status=400
    )


def import_refused(detail: str) -> OpsError:
    """A project archive refused for what it holds; *detail* names the entry or setting."""
    return OpsError(bounded(detail), code=PROJECT_IMPORT_REFUSED, status=422)


def report_output_invalid(detail: str) -> OpsError:
    """rebrew's own report site cannot be retained: the engine's failure."""
    return OpsError(detail, code=REPORT_OUTPUT_INVALID, status=500)


def capture_failed(detail: str) -> OpsError:
    """A self-check of the fresh analysis capture failed: the engine's fault, not the caller's."""
    return OpsError(detail, code=ANALYSIS_CAPTURE_FAILED, status=500)


#: The detail of a :data:`COMPILER_NOT_OFFERED` refusal for a compiler not installed.
_NOT_INSTALLED_DETAIL = (
    "the recompile service has not installed the compiler this compile names: "
    "nothing was compiled or billed"
)

#: The detail of a :data:`COMPILER_NOT_OFFERED` refusal the recompile service itself
#: answered ``compiler_withdrawn`` (its registry withdrew a compiler rebrew's still offers).
_SERVICE_WITHDRAWN_DETAIL = (
    "the recompile service has withdrawn the compiler this compile names: "
    "nothing was compiled or billed"
)

#: The refusal an op answers a compile with whose ``error_code`` is final for every
#: retry: (problem code, detail); a ``None`` detail is the refusal's own message, which
#: only rebrew's registry writes (a withdrawn compiler's names its reason).  Nothing
#: was compiled or billed.
FINAL_RECOMPILE_REFUSALS: dict[str, tuple[str, str | None]] = {
    "compiler_not_installed": (COMPILER_NOT_OFFERED, _NOT_INSTALLED_DETAIL),
    "compiler_withdrawn": (COMPILER_NOT_OFFERED, None),
    # recompile 13 checks the bound rebrew checks first (recompile_client.Attribution).
    "invalid_attribution": (INVALID_REQUEST, "the recompile service refused the attribution"),
}

#: ``RecompileError.kind`` values and how a :data:`COMPILE_NOT_RUN` detail names them.
_NOT_RUN_KINDS = {
    "network": "no readable reply",
    "http": "a refusal",
    "validation": "a request rebrew refused to send",
    "protocol": "a reply rebrew could not read",
    "service": "a failure of the service",
    "deadline": "the call's deadline",
}


def not_run_detail(error: Any) -> str:
    """The fixed :data:`COMPILE_NOT_RUN` sentence for a NOT_RUN result's *error*.

    It names the answer by its kind, HTTP status and ``code`` only: the error's
    message carries the service URL and the service's own text, which the client
    logged where it received them (``recompile_client.compile_source``).
    """
    fields = error if isinstance(error, dict) else {}
    if fields.get("type") == "ToolchainError":
        # The runtime's own words (hosts, paths) go to the worker log, never here.
        return "the toolchain did not run the compile: nothing was applied"
    status = fields.get("status_code")
    code = fields.get("error_code")
    named = [
        _NOT_RUN_KINDS.get(str(fields.get("kind")), "an error"),
        *([f"HTTP {status}"] if isinstance(status, int) and not isinstance(status, bool) else []),
        *([code] if isinstance(code, str) and _ERR_CODE_RE.fullmatch(code) else []),
    ]
    return (
        f"the recompile service did not run the compile ({', '.join(named)}): nothing was applied"
    )


@lru_cache(maxsize=1)
def _known_not_run_reasons() -> frozenset[str]:
    """Flattened set of ``NotRunReason`` literal values, computed once."""
    from typing import Literal, get_args, get_origin

    from rebrew.ops.replies import NotRunReason

    known: set[str] = set()
    for arg in get_args(NotRunReason):
        known.update(get_args(arg) if get_origin(arg) is Literal else (arg,))
    return frozenset(known)


def not_run_reason(verdict: dict[str, Any]) -> None:
    """Replace a ``NOT_RUN`` verdict's message with its closed-set ``not_run_reason``.

    The message and the error's text carry the compile client's words (a service
    URL, the service's body); the reason is the client's outcome kind
    (:data:`rebrew.ops.replies.NotRunReason`).
    """
    if verdict.get("status") != "NOT_RUN":
        return
    verdict.pop("message", None)
    error = verdict.get("error")
    fields = error if isinstance(error, dict) else {}
    # The error keeps its structured fields; its message carries the client's words.
    fields.pop("message", None)
    kind = fields.get("type")
    reason = (
        fields.get("error_code")
        if kind == "CompilerNotOffered"
        else "toolchain_not_run"
        if kind == "ToolchainError"
        else fields.get("kind")
    )
    if reason not in _known_not_run_reasons():
        raise ValueError(f"a NOT_RUN verdict without a known reason: {reason!r}")
    verdict["not_run_reason"] = reason


def withheld(value: Any, steps: list[str]) -> Any:
    """*value* without the member *steps* lead to: a member name, ``[]`` for each item
    of a list, ``*`` for each value of an object.  Copies what it changes."""
    step, rest = steps[0], steps[1:]
    if step == "[]":
        # Tuples ride along in handler answers and ``json`` encodes them as
        # arrays: walk them too, or the withheld member survives to the wire.
        return (
            [withheld(item, rest) for item in value] if isinstance(value, (list, tuple)) else value
        )
    if not isinstance(value, dict):
        return value
    if step == "*":
        return {key: withheld(item, rest) for key, item in value.items()}
    if not rest:
        return {key: item for key, item in value.items() if key != step}
    if step not in value:
        return value
    return {**value, step: withheld(value[step], rest)}


def declared_reply(name: str, reply: Mapping[str, Any]) -> dict[str, Any]:
    """*reply* as the op's declared reply (:mod:`rebrew.ops.replies`), not-run text closed."""
    from rebrew.ops.replies import DECLARED, WITHHELD, project

    closed = dict(reply)
    for path in WITHHELD.get(name, ()):
        closed = withheld(closed, path.replace("[]", ".[]").split("."))
    not_run_reason(closed)
    rows = closed.get("results")
    if isinstance(rows, list):
        closed["results"] = [dict(row) if isinstance(row, dict) else row for row in rows]
        for row in closed["results"]:
            if isinstance(row, dict):
                not_run_reason(row)
    return project(closed, DECLARED[name], name)


def final_recompile_refusal(result: dict[str, Any]) -> dict[str, Any]:
    """*result*, unless it is a NOT_RUN whose refusal no retry changes."""
    error = result.get("error")
    code = error.get("error_code") if isinstance(error, dict) else None
    if result.get("status") == "NOT_RUN" and code in FINAL_RECOMPILE_REFUSALS:
        assert isinstance(error, dict)
        problem, detail = FINAL_RECOMPILE_REFUSALS[code]
        if detail is None and error.get("type") != "CompilerNotOffered":
            # The service's own answer: its message holds the service's text.
            detail = _SERVICE_WITHDRAWN_DETAIL
        raise OpsError(detail or bounded(str(error.get("message", ""))), code=problem, status=400)
    return result


def toolchain_rejected(diagnostics: str, roots: Iterable[Path] = ()) -> OpsError:
    """The toolchain ran and rejected the source: 422 with its diagnostics, no verdict.

    The diagnostics keep their lines; a path under one of *roots* is named
    relative to it (:func:`without_host_paths`).
    """
    detail = bounded_lines(without_host_paths(diagnostics, roots))
    return OpsError(detail, code=TOOLCHAIN_REJECTED, status=422)


class Cancellation:
    """The refusal the running call gets once its caller has given up or its deadline passed."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._refusal: tuple[str, str, int] | None = None
        self._deadline: tuple[float, str] | None = None

    def cancel(self, detail: str, code: str, status: int) -> None:
        """Record the first reason; later ones change nothing."""
        with self._lock:
            if self._refusal is None:
                self._refusal = (detail, code, status)

    def limit(self, deadline: float, detail: str) -> None:
        """End the call at ``time.monotonic()`` *deadline* unless an earlier one is set."""
        with self._lock:
            if self._deadline is None or deadline < self._deadline[0]:
                self._deadline = (deadline, detail)

    def deadline(self) -> tuple[float, str] | None:
        """The call's deadline in ``time.monotonic()`` seconds and its refusal detail, if any."""
        with self._lock:
            return self._deadline

    def remaining(self) -> float | None:
        """Seconds left before the call's deadline, or ``None`` without one."""
        with self._lock:
            deadline = self._deadline
        return None if deadline is None else deadline[0] - time.monotonic()

    def check(self) -> None:
        """Raise the refusal once the call is cancelled or past its deadline."""
        # Snapshot both fields under the lock the writers hold: the watcher
        # thread cancels while the handler thread checks, and two unlocked
        # reads could pair one cancel with a deadline the other thread
        # superseded, or miss both on a free-threaded interpreter.
        with self._lock:
            refusal, deadline = self._refusal, self._deadline
        if refusal is not None:
            detail, code, status = refusal
            raise OpsError(detail, code=code, status=status)
        if deadline is not None and time.monotonic() >= deadline[0]:
            raise OpsError(deadline[1], code=DEADLINE_EXCEEDED, status=504)


#: The running call's cancellation, set around every op by the dispatcher (with
#: the op's deadline) and by the HTTP transport (with its caller's).
#: ``run_rebrew`` checks it while its child command runs, and a download, a
#: staged retained file and an op's own steps check it before they start;
#: other in-process work runs to its own end.
CANCELLATION_VAR: ContextVar[Cancellation | None] = ContextVar(
    "rebrew_ops_cancellation", default=None
)

#: Where the running call's progress goes, ``(done, total)`` per new count:
#: set by a transport that carries it (``serve`` to a caller accepting
#: :data:`PROGRESS_MEDIA_TYPE`, ``ops call`` with :data:`DISPATCH_PROGRESS_FD_ENV`).
#: ``run_rebrew`` relays its child command's counts there.
PROGRESS_VAR: ContextVar[Callable[[int, int], None] | None] = ContextVar(
    "rebrew_ops_progress", default=None
)


def progress_frame(done: int, total: int) -> bytes:
    """One progress line of a stream or of ``ops call``'s progress descriptor."""
    return msgspec.json.encode({"progress": {"done": done, "total": total}}) + b"\n"


def check_cancelled() -> None:
    """Raise the running call's refusal once it is cancelled or past its deadline."""
    cancellation = CANCELLATION_VAR.get()
    if cancellation is not None:
        cancellation.check()


#: The ops that may compile through recompile. Their requests take attribution,
#: and their replies and refusals carry remote compile totals.
COMPILING_OPS = frozenset(
    {
        "rebrew.verify_function",
        "rebrew.apply_candidate",
        "rebrew.verify_target",
        "rebrew.build",
        "rebrew.flag_search",
        "rebrew.retained_source_operation",
    }
)


def _basename_match(match: re.Match[str]) -> str:
    return match.group(0).replace("\\", "/").rsplit("/", 1)[-1]


def error_body(
    code: str,
    detail: str,
    status: int,
    remote_compile: dict[str, int] | None = None,
    *,
    op: str | None = None,
    file: str | None = None,
    line: int | None = None,
) -> bytes:
    """Build a refusal, with explicit zero totals for a compiling op refused without any calls.

    *file* and *line* come from an :class:`OpsError`, which validated them.

    *detail* may name a disk path carrying non-UTF-8 bytes as
    ``surrogateescape`` code points (U+DC80-U+DCFF), which
    ``msgspec.json.encode`` refuses: the refusal path must never crash on
    the text it exists to explain, so each surrogate becomes U+FFFD (the
    same replacement :func:`rebrew.utils.toml_safe` uses).
    """

    is_ascii = detail.isascii()
    if not is_ascii and has_lone_surrogate(detail):
        detail = "".join("\ufffd" if 0xD800 <= ord(char) <= 0xDFFF else char for char in detail)
    # Every refusal leaves the worker here, so this is the one egress every
    # detail crosses: cut absolute host paths to their file names (relative
    # paths pass through untouched). ``bounded`` and its callers scrub the
    # personal-data redaction, but several exception texts name the staged
    # database or config by its worker path; without this the workspace
    # layout and scratch ids ride the refusal to any bearer caller.
    if "/" in detail or "\\" in detail:
        detail = _ABSOLUTE_PATH_TEXT.sub(_basename_match, detail)
    clean_detail = detail if is_ascii else strip_bidi_format(detail)
    payload: dict[str, Any] = {
        "error": code,
        "detail": redact_log_personal_data(clean_detail),
        "status": status,
    }
    if remote_compile is not None:
        payload["remote_compile"] = remote_compile
    elif op is not None and op in COMPILING_OPS:
        payload["remote_compile"] = {
            "count": 0,
            "billed_undelivered": 0,
            "unsettled": 0,
            "wait_ms": 0,
        }
    if file is not None:
        payload["file"] = file
    if line is not None:
        payload["line"] = line
    return msgspec.json.encode(payload)


def bounded(text: str) -> str:
    """*text* on one line, cut at :data:`DETAIL_MAX_CHARS`.

    Personal data (emails, URL queries, home paths) is redacted first: this
    text is the refusal a remote ops caller reads, and exception text it
    carries may name the operator.
    """

    clean = redact_log_personal_data(strip_bidi_format(text))
    return truncate_text(" ".join(clean.split()), DETAIL_MAX_CHARS)


def bounded_lines(text: str) -> str:
    """*text* line by line, each line's whitespace collapsed and blank lines dropped, cut at
    :data:`DETAIL_MAX_CHARS`: a compiler's diagnostics stay one per line."""

    clean = redact_log_personal_data(strip_bidi_format(text))
    lines = (" ".join(line.split()) for line in clean.splitlines())
    return truncate_text("\n".join(line for line in lines if line), DETAIL_MAX_CHARS)


#: A URL in failure text; its query string can be a presigned credential.
_URL_TEXT = re.compile(r"https?://[^\s'\"<>]+")
#: An absolute path in failure text, not the tail of a relative one: POSIX
#: (``/srv/...``), Windows drive (``C:\...`` / ``C:/...``) or UNC
#: (``\\srv\...``).  On a Windows host the compiler's diagnostics spell paths
#: with backslashes, and a POSIX-only pattern left the whole host root in the
#: refusal instead of cutting it.
#: A POSIX path needs two components: one alone is spelled like an MSVC option
#: (``/Fo``, ``/link``), and a root-level name shows no host layout.
_ABSOLUTE_PATH_TEXT = re.compile(
    r"(?<![\w.~/-])(?:\\\\[\w.@+~-]+(?:\\[\w.@+~-]+)+|[A-Za-z]:[\\/][\w.@+~-]+(?:[\\/][\w.@+~-]+)*"
    r"|/(?:[\w.@+~-]+/)+[\w.@+~-]+)"
)


def without_host_paths(text: str, roots: Iterable[Path] = ()) -> str:
    """*text* with every URL as ``<url>`` and every absolute path cut to what a user can place.

    A path under one of *roots* (a project, the workspace, the filestore) is
    named relative to it, a scratch directory under ``.scratch`` dropped (it
    is the private copy of a snapshot), and a supervised call's own directory
    above it; any other absolute path is its file
    name.
    """
    # Spell roots with forward slashes so a Windows root (``C:\srv\ws``)
    # matches the same path written with either separator in diagnostics;
    # each candidate path below is normalised the same way before slicing.
    known = sorted(
        {str(root).replace("\\", "/").rstrip("/") for root in roots}, key=len, reverse=True
    )

    def placed(match: re.Match[str]) -> str:
        path = match.group(0).replace("\\", "/")
        # A drive/UNC spelling of a POSIX-spelled root (a config or test
        # naming the root without its drive) still cuts at the root.
        variants = [path]
        if len(path) >= 2 and path[1] == ":":
            variants.append(path[2:])
        for root in known:
            for candidate in variants:
                if candidate.startswith(f"{root}/"):
                    relative = candidate[len(root) + 1 :]
                    parts = relative.split("/")
                    if len(parts) > 1 and parts[0] == SCRATCH_DIR:
                        # Drop the stage directory, and before it a supervised call's own.
                        drop = 3 if parts[1].startswith(CALL_DIR_PREFIX) else 2
                        relative = "/".join(parts[drop:])
                    return relative or "."
                if candidate == root:
                    return "."
        return path.rsplit("/", 1)[-1]

    # URLs already collapse to ``<url>`` above; run the shared redactor for
    # the remaining personal data (emails, home-path user names) so a
    # diagnostic naming the operator cannot ride the refusal verbatim.
    return redact_log_personal_data(_ABSOLUTE_PATH_TEXT.sub(placed, _URL_TEXT.sub("<url>", text)))


#: The step an unexplained failure of the running call escaped from, as
#: ``(step, exception)``: set by :func:`step`, read by the dispatcher.
FAILED_STEP_VAR: ContextVar[list[tuple[str, BaseException]] | None] = ContextVar(
    "rebrew_ops_failed_step", default=None
)


@contextlib.contextmanager
def step(what: str) -> Generator[None]:
    """Name what the running op is doing, for the refusal of a failure nothing else explains.

    The innermost step an exception leaves is the one recorded; *what* reads
    after "failed while" (``"staging the retained snapshot"``).
    """
    try:
        yield
    except Exception as exc:
        failed = FAILED_STEP_VAR.get()
        if failed is not None and (not failed or failed[0][1] is not exc):
            failed[:] = [(what, exc)]
        raise


def failure_detail(config: WorkerConfig, name: str, exc: BaseException) -> str:
    """The refusal of a failure nothing else explained: its step and its message, no host path."""
    failed = FAILED_STEP_VAR.get() or []
    chain: list[BaseException] = []
    link: BaseException | None = exc
    while link is not None and link not in chain:
        chain.append(link)
        link = link.__cause__ or link.__context__
    step = next((what for what, raised in failed if raised in chain), "")
    if isinstance(exc, OSError) and exc.strerror:
        message = f"{exc.strerror}: {exc.filename}" if exc.filename else exc.strerror
    else:
        message = str(exc) or type(exc).__name__
    roots = [path for path in (config.workspace, config.filestore) if path is not None]
    where = f" while {step}" if step else ""
    return bounded(f"{name} failed{where}: {without_host_paths(message, roots)}")


# ---------------------------------------------------------------------------
# Worker configuration
# ---------------------------------------------------------------------------

#: Most ``call_references`` answers a worker keeps, and most bytes they hold together as
#: JSON (provisional until RFC 001 stage (d) measures them).
CALL_SCANS_MAX_ENTRIES = 8
CALL_SCANS_MAX_BYTES = 64 << 20

#: A :class:`CallScans` key: the project root and the SHA-256 of its binary's bytes.
type CallScanKey = tuple[str, str]


class CallScans:
    """A worker's ``call_references`` answers, least recently used first.

    Keyed by :data:`CallScanKey`, so no project's call reads or warms another
    project's entry, nor learns from a fast answer that another project on the
    worker holds the same binary.  An answer is held as its JSON encoding and decoded
    for each call that reads it, so *max_bytes* bounds what is held, with
    *max_entries*; an answer larger than *max_bytes* is answered and not kept.  One
    scan per key runs at a time: a concurrent call waits for it.
    """

    def __init__(self, max_entries: int, max_bytes: int) -> None:
        self._max_entries = max_entries
        self._max_bytes = max_bytes
        self._lock = threading.Lock()
        self._entries: dict[CallScanKey, bytes] = {}
        self._bytes = 0
        self._scanning: dict[CallScanKey, threading.Event] = {}
        self._closed = False

    def answer(
        self, key: CallScanKey, scan: Callable[[], tuple[Mapping[str, Any], bool]]
    ) -> Mapping[str, Any]:
        """The kept answer for *key*, else *scan*'s, kept when *scan* says it may be."""
        event = threading.Event()
        while True:
            with self._lock:
                if self._closed:
                    raise OpsError("the worker is stopping", code=WORKER_BUSY, status=503)
                kept = self._entries.pop(key, None)
                if kept is not None:
                    self._entries[key] = kept
                scanning = self._scanning.setdefault(key, event) if kept is None else event
            if kept is not None:
                cached: Mapping[str, Any] = msgspec.json.decode(kept)
                return cached
            if scanning is event:
                break
            # The scan in flight publishes its answer or fails; either way look again.
            # Poll cancellation so a follower whose caller gave up (or whose
            # deadline passed) while the leader scans hangs no longer than
            # CANCEL_POLL_SECONDS instead of until the leader finishes.
            while not scanning.wait(CANCEL_POLL_SECONDS):
                cancellation = CANCELLATION_VAR.get()
                if cancellation is not None:
                    cancellation.check()
        try:
            answer, keep = scan()
            if keep:
                self._keep(key, answer)
            return answer
        finally:
            with self._lock:
                # ``clear()`` may have dropped the claim already; pop, not
                # del, so the leader's exit never raises over the answer.
                self._scanning.pop(key, None)
            event.set()

    def _keep(self, key: CallScanKey, answer: Mapping[str, Any]) -> None:
        try:
            encoded = msgspec.json.encode(answer)
        except UnicodeEncodeError:
            # An answer naming a non-UTF-8 disk path (surrogateescape code
            # points) cannot be held as JSON; caching is optional, so the
            # answer stands uncached instead of crashing the call.
            return
        if len(encoded) > self._max_bytes:
            return
        with self._lock:
            # Subtract a replaced answer for the same key, or _bytes drifts
            # above the held total and eviction fires on phantom weight.
            self._bytes -= len(self._entries.get(key, b""))
            self._entries[key] = encoded
            self._bytes += len(encoded)
            while len(self._entries) > self._max_entries or self._bytes > self._max_bytes:
                self._bytes -= len(self._entries.pop(next(iter(self._entries))))

    def clear(self) -> None:
        """Release every kept answer and wake followers (the worker is stopping).

        Followers wait on the leader's event with only a cancellation poll:
        a follower with no cancellation context (batch/direct callers) would
        otherwise hang until the leader scan finishes, and the ``_scanning``
        claims would outlive the cache that owned them. Waking them lets
        each re-check the closed flag and refuse instead of rescanning.
        """
        with self._lock:
            self._closed = True
            self._entries.clear()
            self._bytes = 0
            scanning = list(self._scanning.values())
            self._scanning.clear()
        for event in scanning:
            event.set()


@dataclass(frozen=True, slots=True)
class WorkerConfig:
    """Where the worker reads stored binaries and writes projects and reports.

    ``max_download_bytes`` bounds a binary fetched from a request ``url``.
    ``max_jobs`` clamps the parallel jobs and concurrent remote compiles a
    project's configuration asks for, in process and in child commands.
    ``scratch`` is where a call stages; the supervisor sets it to a supervised
    call's own directory.  ``call_scans`` is the worker's ``call_references``
    cache, made and released with the server; without one every call scans, and a
    supervised child never gets one.
    """

    filestore: Path | None = None
    workspace: Path | None = None
    max_download_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES
    max_jobs: int = DEFAULT_WORKER_MAX_JOBS
    scratch: Path | None = None
    call_scans: CallScans | None = None

    def require_filestore(self) -> Path:
        """Configured filestore path, or ``OpsError`` when unset."""
        if self.filestore is None:
            raise OpsError("the rebrew worker has no filestore configured (--filestore)")
        return self.filestore

    def __post_init__(self) -> None:
        # Defense in depth behind the Typer max= bounds and env-knob checks
        # (rebrew.config.MAX_OPS_*, pinned equal by test): a programmatic
        # WorkerConfig with a 10**400 cap would otherwise reach the
        # download streamer / jobs clamp unbounded. Non-int values (a Typer
        # OptionInfo default leaking through a direct serve_command call,
        # a bool, a float) refuse here too, as OpsError not TypeError.
        for name, value, ceiling in (
            ("max_download_bytes", self.max_download_bytes, MAX_DOWNLOAD_BYTES),
            ("max_jobs", self.max_jobs, MAX_CONCURRENCY),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= ceiling:
                raise OpsError(f"{name} must be an integer in 1..{ceiling}")

    def require_workspace(self) -> Path:
        """Configured workspace path, or ``OpsError`` when unset."""
        if self.workspace is None:
            raise OpsError("the rebrew worker has no workspace configured (--workspace)")
        return self.workspace

    def scratch_dir(self) -> Path:
        """Where a call stages: ``scratch``, else ``<workspace>/.scratch``."""
        return self.scratch if self.scratch is not None else self.require_workspace() / SCRATCH_DIR


def existing_dir(value: Path | None, flag: str) -> Path | None:
    """Resolve an optional CLI directory to an absolute path, or exit 2.

    ``None`` stays ``None``; a relative or missing path is a usage error
    naming *flag*, so a mistyped ``--workspace`` fails at startup instead
    of staging writes in an unexpected tree.
    """
    if value is None:
        return None
    if not value.is_absolute() or not value.is_dir():
        error_exit(f"{flag} must be an absolute path to an existing directory: {value}")
    return value.resolve()


def has_lone_surrogate(value: str) -> bool:
    """Whether *value* holds a surrogate code point (U+D800 to U+DFFF).

    Strict UTF-8 refuses exactly those, so the codec scans the string in C
    instead of one Python comparison per character.
    """
    if value.isascii():
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return True
    return False


_MSGSPEC_MISSING_RE = re.compile(r"^Object missing required field `([^`]+)`(?: - at `\$([^`]*)`)?$")

#: Per-request-dataclass known field names and nested dataclass fields.
_REQUEST_SCHEMA: dict[type, tuple[frozenset[str], dict[str, tuple[type, bool]]]] = {}
#: Guards the publish only: the parse runs lock-free, and setdefault under
#: this lock returns one shared tuple to concurrent first callers (the ops
#: server validates requests on handler threads).
_REQUEST_SCHEMA_LOCK = threading.Lock()


def _request_schema(cls: type) -> tuple[frozenset[str], dict[str, tuple[type, bool]]]:
    """Cached ``(known_field_names, nested_dataclass_fields)`` for *cls*.

    Each nested entry maps a field name to ``(dataclass_type, is_list)`` so
    unknown-field rejection recurses into nested dataclasses without re-walking
    primitive hints. Two threads racing a first parse store equal entries.
    """
    found = _REQUEST_SCHEMA.get(cls)
    if found is not None:
        return found
    hints = typing.get_type_hints(cls)
    if not is_dataclass(cls):
        raise TypeError(f"request schema must be a dataclass: {cls!r}")
    known = frozenset(spec.name for spec in fields(cls))
    nested: dict[str, tuple[type, bool]] = {}
    for name, hint in hints.items():
        if typing.get_origin(hint) is types.UnionType:
            args = [arg for arg in typing.get_args(hint) if arg is not type(None)]
            if len(args) == 1:
                hint = args[0]
        if typing.get_origin(hint) is list:
            (item,) = typing.get_args(hint)
            if dataclasses.is_dataclass(item) and isinstance(item, type):
                nested[name] = (item, True)
        elif dataclasses.is_dataclass(hint) and isinstance(hint, type):
            nested[name] = (hint, False)
    with _REQUEST_SCHEMA_LOCK:
        return _REQUEST_SCHEMA.setdefault(cls, (known, nested))


def _check_json_value_fast(value: Any) -> bool:
    """Return False if *value* violates JSON wire bounds, without allocating path strings."""
    t = type(value)
    if t is str:
        return value.isascii() or not has_lone_surrogate(value)
    if t is int:
        return INT64_MIN <= value <= INT64_MAX
    if t is dict:
        for key, entry in value.items():
            if type(key) is str and not key.isascii() and has_lone_surrogate(key):
                return False
            et = type(entry)
            if et is str:
                if not entry.isascii() and has_lone_surrogate(entry):
                    return False
            elif et is int:
                if not INT64_MIN <= entry <= INT64_MAX:
                    return False
            elif et is list or et is dict:
                if not _check_json_value_fast(entry):
                    return False
            elif et is bytes:
                return False
        return True
    if t is list:
        for entry in value:
            et = type(entry)
            if et is dict:
                for key, item in entry.items():
                    if type(key) is str and not key.isascii() and has_lone_surrogate(key):
                        return False
                    it = type(item)
                    if it is str:
                        if not item.isascii() and has_lone_surrogate(item):
                            return False
                    elif it is int:
                        if not INT64_MIN <= item <= INT64_MAX:
                            return False
                    elif it is list or it is dict:
                        if not _check_json_value_fast(item):
                            return False
                    elif it is bytes:
                        return False
            elif et is str:
                if not entry.isascii() and has_lone_surrogate(entry):
                    return False
            elif et is int:
                if not INT64_MIN <= entry <= INT64_MAX:
                    return False
            elif et is list:
                if not _check_json_value_fast(entry):
                    return False
            elif et is bytes:
                return False
        return True
    return t is not bytes


def _check_json_value(value: Any, where: str) -> None:
    """Enforce JSON wire bounds msgspec does not check on Python primitives.

    * 64-bit signed integer range (``INT64_MIN .. INT64_MAX``);
    * no unpaired UTF-16 surrogates in strings or object keys (JSON accepts
      ``\\uD800`` escapes that would fail downstream ``.encode("utf-8")``);
    * no raw ``bytes`` values (``bytes`` fields must arrive as base64 strings).
    """
    t = type(value)
    if t is int:
        if not INT64_MIN <= value <= INT64_MAX:
            raise invalid_request(f"{where} must be a 64-bit integer")
    elif t is str:
        if not value.isascii() and has_lone_surrogate(value):
            raise invalid_request(f"{where} contains an unpaired surrogate")
    elif t is bytes:
        raise invalid_request(f"{where} must be a base64 string")
    elif t is list:
        for index, entry in enumerate(value):
            _check_json_value(entry, f"{where}[{index}]")
    elif t is dict:
        for key, entry in value.items():
            if type(key) is str and not key.isascii() and has_lone_surrogate(key):
                raise invalid_request(f"{where} contains an unpaired surrogate")
            _check_json_value(entry, f"{where}.{key}")


def _check_unknown_fields(cls: type, raw: dict[Any, Any], where: str) -> None:
    """Refuse keys *cls* (or any nested dataclass inside *cls*) does not declare."""
    known, nested = _request_schema(cls)
    if not (raw.keys() <= known):
        unknown = sorted(str(k) for k in raw if k not in known)
        raise invalid_request(f"{where} has unknown fields: {', '.join(unknown)}")
    if not nested:
        return
    for name, (sub_cls, is_list) in nested.items():
        if name not in raw:
            continue
        val = raw[name]
        if is_list:
            if type(val) is list:
                sub_known, sub_nested = _request_schema(sub_cls)
                if not sub_nested:
                    for index, entry in enumerate(val):
                        if type(entry) is dict and not (entry.keys() <= sub_known):
                            unknown = sorted(str(k) for k in entry if k not in sub_known)
                            raise invalid_request(
                                f"{where}.{name}[{index}] has unknown fields: {', '.join(unknown)}"
                            )
                else:
                    for index, entry in enumerate(val):
                        if type(entry) is dict:
                            _check_unknown_fields(sub_cls, entry, f"{where}.{name}[{index}]")
        elif type(val) is dict:
            _check_unknown_fields(sub_cls, val, f"{where}.{name}")


_COVERAGE_INPUT_KEYS = frozenset(
    {"coverage_input", "coverage_input_digest", "verification_records"}
)


def parse_request[T](cls: type[T], raw: Any, where: str = "request") -> T:
    """Build *cls* from a decoded JSON object, refusing unknown and missing fields."""
    if type(raw) is not dict:
        raise invalid_request(f"{where} must be a JSON object")
    if cls is ReportRequest or cls is CoverageReportRequest or cls is DataListRequest:
        if not raw.get("files") and (_COVERAGE_INPUT_KEYS & raw.keys()):
            raise invalid_request("coverage input requires a retained snapshot")
        if raw.get("coverage_input") and "verification_records" not in raw:
            raise OpsError(
                "coverage verification records are required",
                code=COVERAGE_INPUT_UNVERIFIED,
                status=409,
            )
    _check_unknown_fields(cls, raw, where)
    if (
        cls is AnalyseRequest
        and isinstance(raw.get("project_id"), str)
        and not raw.get("project_id")
    ):
        raise invalid_request(f"{where}.project_id must not be empty")
    if cls is SnapshotMutationRequest:
        _check_decompme_context(raw)
    if not _check_json_value_fast(raw):
        _check_json_value(raw, where)
    try:
        return msgspec.convert(raw, cls, strict=True)
    except msgspec.ValidationError as exc:
        msg = str(exc)
        match = _MSGSPEC_MISSING_RE.match(msg)
        if match is not None:
            field_name, path = match.group(1), match.group(2) or ""
            raise invalid_request(f"{where}{path} is missing {field_name}") from None
        raise invalid_request(f"{where}: {msg}") from None
    except ValueError as exc:  # a type that checks its own values (Attribution)
        raise invalid_request(f"{where}: {exc}") from None


def _check_decompme_context(raw: dict[str, Any]) -> None:
    """Require consent for the exact nonempty context a retained upload would send."""
    if raw.get("operation") != "decompme":
        if {"context_mode", "context_sha256"} & raw.keys():
            raise invalid_request("context_mode and context_sha256 apply only to decompme")
        return
    mode = raw.get("context_mode")
    if mode not in ("none", "project"):
        raise invalid_request("decompme requires context_mode to be none or project")
    if mode == "project" and raw.get("dry_run") is not True:
        digest = raw.get("context_sha256")
        if not isinstance(digest, str) or SHA256_RE.fullmatch(digest) is None:
            raise invalid_request("a project-context upload requires a 64-digit context_sha256")
    elif "context_sha256" in raw:
        raise invalid_request("context_sha256 applies only to project-context uploads")


APPLY_METADATA_FILE = "rebrew-functions.toml"
REPLY_HEADERS_VAR: ContextVar[dict[str, str] | None] = ContextVar(
    "rebrew_ops_reply_headers", default=None
)


def no_decompilation(backend: str, va: int) -> OpsError:
    """The decompiler *backend* (or every one ``auto`` tried) gave no code for *va*."""
    return OpsError(
        f"decompiler '{backend}' produced no code for 0x{va:x}",
        code=NO_DECOMPILATION,
        status=422,
    )


def attested_registry_digest(published: list[dict[str, Any]]) -> str:
    """Digest of the published metadata database or TOML registry in *published*."""
    from rebrew.metadata.sqlite import DATABASE_FILENAME

    digests = {item["path"]: item["digest"] for item in published}
    return str(digests.get(DATABASE_FILENAME, digests.get(APPLY_METADATA_FILE, "")))


def verified_coverage_inputs_required() -> None:
    """Coverage metadata needs producer custody, not merely a supplied manifest."""
    raise OpsError(
        "retained coverage requires verified inventory and result provenance",
        code=COVERAGE_INPUT_UNVERIFIED,
        status=409,
    )


#: The detail of a write refused for a function record and source that disagree; the
#: record's key goes to the worker log.
BINDING_CONFLICT_DETAIL = (
    "invalid project config: a function record names another function than its source's "
    "address anchor; rebrew doctor lists such records and a re-analysis repairs a generated stub"
)


def binding_conflict() -> OpsError:
    """The project's own function record and source disagree: 400, a fixed sentence."""
    return OpsError(BINDING_CONFLICT_DETAIL, code=INVALID_PROJECT_CONFIG, status=400)


@contextlib.contextmanager
def refusing_disagreeing_records() -> Generator[None]:
    """Refuse a record-writing op over a record whose source's anchor names another function.

    Every other op skips such a record and answers for the rest of the project; a write
    the caller aimed at the project answers 400 :data:`INVALID_PROJECT_CONFIG` on purpose.
    """
    from rebrew.cli import BINDING_CONFLICT_KIND, CommandExit
    from rebrew.metadata.bindings import strict_bindings

    operation = "rebrew.retained_source_operation"
    try:
        with strict_bindings():
            yield
    except BindingConflictError as exc:
        # The key, never the names: an in-process refusal carries it, a child's message is it.
        record = f"{exc.module}.0x{exc.va:08x}" if exc.module else escape_log_text(str(exc))
        logger.warning(
            "%s %s refused a function record whose source's anchor names another function: "
            "%s trace_id=%s",
            request_id(),
            operation,
            record,
            trace_id(),
        )
        raise binding_conflict() from None
    except CommandExit as exc:
        if exc.kind != BINDING_CONFLICT_KIND:
            raise
        logger.warning(
            "%s %s refused a function record: %s trace_id=%s",
            request_id(),
            operation,
            exc.message,
            trace_id(),
        )
        raise binding_conflict() from None


#: Child refusal kinds that refuse the caller's request (400 ``invalid-request``): clispec
#: ``usage``, and ``source merge``'s conflicting declarations, which the person resolves.
_REQUEST_REFUSAL_KINDS = frozenset({"usage", CONFLICTING_EXTERNS_KIND})


def run_rebrew(
    arguments: list[str],
    project: Path,
    timeout: int,
    *,
    outcome_exit: bool = False,
    environment: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Run ``rebrew <arguments>`` in *project* and answer the JSON object it prints.

    *arguments* must select JSON output.  The commands an op runs this way
    work in their working directory, print their report rather than return
    it, or exit through ``error_exit``, while ``serve`` handles calls on
    threads sharing one cwd and one stdout, so each runs as a child process
    in its own session; a timeout kills the whole group.  With
    *outcome_exit*, exit 1 (rebrew's mismatch or failed-check outcome) also
    answers the printed report; any other non-zero exit is a refusal carrying
    the command's JSON error message.  *environment* adds child-only variables
    without mutating the worker process's environment (which concurrent calls
    share).  The child gets the call's deadline (or
    *timeout*, when sooner) less :data:`CHILD_REPORT_SECONDS` in
    ``REBREW_CALL_DEADLINE``, so its remote compiles stop retrying in time.
    The worker merges keys for records the child skipped because of
    conflicting source anchors into the call's skipped-record set.
    """
    override = ops_binding("run_rebrew", run_rebrew)
    if override is not run_rebrew:
        extra = {"environment": environment} if environment is not None else {}
        return typing.cast(
            "dict[str, Any]",
            override(arguments, project, timeout, outcome_exit=outcome_exit, **extra),
        )
    from rebrew.compiler.temp_dirs import remove_temp_dir, writable_temp_dir
    from rebrew.metadata.bindings import note_skipped_records

    directory = writable_temp_dir("rebrew-skipped-records-")
    skipped_file = directory / "skipped.json"
    try:
        return run_rebrew_child(
            arguments,
            project,
            timeout,
            outcome_exit=outcome_exit,
            skipped_file=skipped_file,
            environment=environment,
        )
    finally:
        if skipped_file.is_file():
            # A child killed while writing leaves an unreadable file: it skipped what it
            # logged, and the reply names none of it rather than failing the call.
            # try_parse_int: bare int(va) truncates a corrupt float VA (12.9 -> 12)
            # into the skipped set and treats True as VA 1.
            from rebrew.utils import try_parse_int

            with contextlib.suppress(ValueError, TypeError):
                note_skipped_records(
                    (str(module), parsed)
                    for module, va in json.loads(read_json_text(skipped_file))
                    if (parsed := try_parse_int(va)) is not None
                )
        remove_temp_dir(directory)


def run_rebrew_child(
    arguments: list[str],
    project: Path,
    timeout: int,
    *,
    outcome_exit: bool,
    skipped_file: Path,
    environment: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """:func:`run_rebrew` with the file the child writes its skipped records to."""
    override = ops_binding("run_rebrew_child", run_rebrew_child)
    if override is not run_rebrew_child:
        return typing.cast(
            "dict[str, Any]",
            override(
                arguments,
                project,
                timeout,
                outcome_exit=outcome_exit,
                skipped_file=skipped_file,
                environment=environment,
            ),
        )
    from rebrew.compiler.compile import CALL_DEADLINE_ENV, CALL_REMAINING_ENV
    from rebrew.config import WORKER_ADDRESS_COMMENTS_ENV, WORKER_MAX_JOBS_ENV, worker_jobs_limit
    from rebrew.metadata.bindings import SKIPPED_RECORDS_ENV

    name = " ".join(word for word in arguments[:2] if not word.startswith("-"))
    cancellation = CANCELLATION_VAR.get()
    left = None
    if cancellation is not None:
        cancellation.check()
        left = cancellation.remaining()
    budget = timeout if left is None else min(timeout, left)
    # Both spellings of one deadline: the Unix time for any reader that
    # predates the companion, and the seconds remaining the child anchors
    # to its monotonic clock, so a wall-clock step between this compute
    # and the child's conversion cannot shift its budget by the step.
    child_remaining = max(0.0, budget - CHILD_REPORT_SECONDS)
    child_deadline = time.time() + child_remaining
    # -P keeps the project cwd off sys.path so a rebrew/ tree inside the
    # project cannot shadow the installed rebrew.app.main (code exec).
    command = [sys.executable, "-P", "-m", "rebrew.app.main"]
    # A caller that takes progress gets the counts the child writes (verify
    # and build round-trip do) through a pipe; pass_fds is POSIX-only.
    sink = PROGRESS_VAR.get()
    remote = current_remote_compiles()
    jobs_limit = worker_jobs_limit()
    pipe = ProgressPipe() if sink is not None and os.name == "posix" else None
    # A SIGTERM exit (ops call) raised before the try that stops the child would
    # leave it running; it waits until that try holds the child.
    with holding_signal_exit() as release:
        try:
            with step(f"starting rebrew {name}"):
                process = subprocess.Popen(
                    [*command, *arguments],
                    cwd=project,
                    # The child exports its own spans (the remote compile's client span)
                    # under this one.
                    env={
                        **process_env_snapshot(),
                        **(environment or {}),
                        **telemetry.child_environment(),
                        CALL_DEADLINE_ENV: repr(child_deadline),
                        CALL_REMAINING_ENV: repr(child_remaining),
                        WORKER_ADDRESS_COMMENTS_ENV: "1",
                        **({} if jobs_limit is None else {WORKER_MAX_JOBS_ENV: str(jobs_limit)}),
                        # The child counts its remote compiles into the op call's ledger.
                        **({} if remote is None else remote.environment()),
                        **({} if pipe is None else {PROGRESS_FD_ENV: str(pipe.write_fd)}),
                        # The child writes the records its reads skipped there (see _noted_skips).
                        SKIPPED_RECORDS_ENV: str(skipped_file),
                    },
                    pass_fds=() if pipe is None else (pipe.write_fd,),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    # POSIX setsid only; Windows raises ValueError (see
                    # utils.run_process_group). stop_process_tree handles the
                    # Windows tree via proc.kill().
                    start_new_session=os.name == "posix",
                )
        except BaseException:
            if pipe is not None:
                pipe.close()
            raise
        relay = None
        if pipe is not None and sink is not None:
            pipe.close_write()
            relay = _relay(pipe, sink)
        try:
            release()
            stdout, stderr = communicate(process, timeout, cancellation, relay)
        except (subprocess.TimeoutExpired, OpsError) as stopped:
            from rebrew.utils import stop_process_tree

            # Snapshot descendants before signalling the group. A helper that called
            # setsid escapes the group; killing only the group first reparents it to
            # init, so the later process-tree walk can no longer find or stop it.
            stop_process_tree(process)
            # Do not call communicate() unbounded here: a grandchild that escaped
            # the process group can hold the pipe write end, and Python's
            # communicate() waits for EOF forever on it.  utils.run_process_group
            # handles the same wedged-writer case by killing descendants, waiting
            # with a timeout, then closing the read ends.
            try:
                process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                from rebrew.utils import release_captured_pipes, stop_process_tree

                stop_process_tree(process)
                release_captured_pipes(process)
            if isinstance(stopped, OpsError):  # the call was cancelled
                raise
            raise OpsError(f"rebrew {name} did not finish within {timeout} s") from None
        except BaseException:
            # KeyboardInterrupt / SystemExit during communicate(): without this
            # the child (and its whole process group) outlives the serve thread
            # that spawned it, accumulating one orphaned rebrew per interrupted
            # request.  Mirror utils.run_process_group's BaseException path.
            from rebrew.utils import stop_process_tree

            stop_process_tree(process)
            raise
        finally:
            if pipe is not None:
                pipe.close()
    return _child_report(
        name, project, process.returncode, stdout, stderr, outcome_exit=outcome_exit
    )


def _child_report(
    name: str,
    project: Path,
    returncode: int,
    stdout: str,
    stderr: str,
    *,
    outcome_exit: bool,
) -> dict[str, Any]:
    """The JSON report of a finished ``rebrew`` child, or the refusal its exit and stderr name."""
    refused = returncode != 0 and not (outcome_exit and returncode == 1)
    if refused and outcome_exit and returncode == EXIT_ERROR:
        # rebrew test prints a NOT_RUN result (the compile service never ran it) and exits 2.
        with contextlib.suppress(json.JSONDecodeError):
            printed = json.loads(stdout)
            if isinstance(printed, dict) and printed.get("status") == "NOT_RUN":
                return final_recompile_refusal(printed)
    if refused:
        kind, message = _command_refusal(stderr)
        if kind in _REQUEST_REFUSAL_KINDS:
            # The command refused the caller's request (clispec ``usage``, or merge's conflicts).
            raise invalid_request(
                bounded(f"rebrew {name} refused: {without_host_paths(message, [project])}")
            )
        from rebrew.cli import (
            BINDING_CONFLICT_KIND,
            COMPILER_NOT_OFFERED_KIND,
            DECOMPME_CONTEXT_CHANGED_KIND,
            NO_FUNCTIONS_KIND,
            TOOLCHAIN_REJECTED_KIND,
        )

        if kind == BINDING_CONFLICT_KIND:
            # The child names the record by its key; _refusing_disagreeing_records answers it.
            raise BindingConflictError(bounded(message))
        if kind == TOOLCHAIN_REJECTED_KIND:
            raise toolchain_rejected(message, [project])
        if kind == COMPILER_NOT_OFFERED_KIND:
            # The child's message is the refusal's own: a withdrawn compiler's reason.
            raise OpsError(bounded(message), code=COMPILER_NOT_OFFERED, status=400)
        if kind == DECOMPME_CONTEXT_CHANGED_KIND:
            raise DecompmeContextChanged(message)
        if kind == NO_FUNCTIONS_KIND:
            # run_intake answers it: only rebrew.analyse runs intake.
            raise NoFunctionsFound(without_host_paths(message, [project]))
        logger.error(
            "%s rebrew %s exited %d trace_id=%s: %s",
            request_id(),
            name,
            returncode,
            trace_id(),
            escape_log_text(without_host_paths(stderr.strip(), [project])),
        )
        raise OpsError(bounded(f"rebrew {name} failed: {without_host_paths(message, [project])}"))
    try:
        report = json.loads(stdout)
    except json.JSONDecodeError:
        logger.exception(
            "%s rebrew %s printed no JSON report trace_id=%s: %s",
            request_id(),
            name,
            trace_id(),
            escape_log_text(without_host_paths(stderr.strip(), [project])),
        )
        raise OpsError(f"rebrew {name} printed no JSON report") from None
    if not isinstance(report, dict):
        raise OpsError(f"rebrew {name} answered a report that is not an object")
    return report


def _relay(pipe: ProgressPipe, sink: Callable[[int, int], None]) -> Callable[[], None]:
    """Hand *sink* each new count the child wrote to *pipe*."""

    def forward() -> None:
        count = pipe.poll()
        if count is not None:
            sink(*count)

    return forward


def communicate(
    process: subprocess.Popen[str],
    timeout: float,
    cancellation: Cancellation | None,
    relay: Callable[[], None] | None = None,
) -> tuple[str, str]:
    """``process.communicate(timeout=timeout)`` that also ends when the call is cancelled.

    Raises ``subprocess.TimeoutExpired`` at *timeout*, and the call's
    :class:`OpsError` once *cancellation* is set; the caller stops the child
    either way.  *relay* forwards the child's progress at each check and once
    the child is done.
    """
    override = ops_binding("communicate", communicate)
    if override is not communicate:
        return typing.cast("tuple[str, str]", override(process, timeout, cancellation, relay))
    deadline = ops_binding("time", time).monotonic() + timeout
    while True:
        try:
            stdout, stderr = process.communicate(
                timeout=timeout
                if cancellation is None
                else min(CANCEL_POLL_SECONDS, max(0.0, deadline - time.monotonic()))
            )
        except subprocess.TimeoutExpired:
            if cancellation is None:
                raise
            if relay is not None:
                relay()
            cancellation.check()
            if time.monotonic() >= deadline:
                raise
            continue
        if relay is not None:
            relay()
        return stdout, stderr


def _command_refusal(stderr: str) -> tuple[str, str]:
    """The kind and message of a command's JSON error line, or its exit being unexplained."""
    for line in reversed(stderr.splitlines()):
        with contextlib.suppress(json.JSONDecodeError):
            payload = json.loads(line)
            if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
                error = payload["error"]
                return str(error.get("kind", "")), str(error.get("message", ""))
    return "", "no error report"
