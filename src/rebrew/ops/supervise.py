"""Supervised children: an op that parses tenant data runs in a process of its own.

The worker forks each such call from a fork server (``multiprocessing``'s
``forkserver`` start method): a separate interpreter that imports
:data:`PRELOAD` once and then only forks.  It never serves a request and runs
one thread, so a child inherits no lock another thread held.  The child sets
its op's :class:`Ceilings` (``RLIMIT_CPU``, ``RLIMIT_AS``, both inherited by a
command it runs) and answers through the dispatcher's own
:func:`rebrew.ops.run_parsed`, so its reply and refusals are the ones the
worker process would give.

Each call gets a directory of its own under the workspace's ``.scratch``
(:data:`rebrew.ops.core.CALL_DIR_PREFIX`): the child stages there and its
``TMPDIR`` is inside it, and the worker removes it after the child has ended,
however it ended, since a killed child runs no cleanup of its own.

The child gets the call's deadline, :data:`CHILD_STOP_SECONDS` early, as its own
cancellation, and ``SIGTERM`` cancels it, so a command it started is stopped
the way the worker stops one.  When the call is cancelled or past its deadline
the worker answers that refusal and ends the child: ``SIGTERM``, then
``SIGKILL`` after :data:`CHILD_STOP_SECONDS`.

A child that ends without an answer by its address-space ceiling, by
``SIGXCPU`` or by any other signal answers 422 ``resource-limit``; one that
exits otherwise is the engine's failure (500).  See
``docs/rfc/001-supervised-tenant-parsers.md``.

A supervised op runs only where the worker proved at start what it needs
(:func:`capabilities`): each of its ceilings set in a probe child, and for an op
that runs commands the sweep of a call's processes.  Elsewhere it answers 501
``supervision-unavailable`` naming what was missing.
"""

from __future__ import annotations

import dataclasses
import functools
import logging
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, Protocol, cast, override
lazy import contextlib
lazy import mmap
lazy import multiprocessing
lazy import os
lazy import resource
lazy import select
lazy import signal
lazy import sys
lazy import tempfile
lazy import time
lazy from collections.abc import Callable, Mapping

lazy from rebrew import telemetry
lazy from rebrew.compiler.compile import (
    RemoteCompiles,
    counting_remote_compiles,
    current_remote_compiles,
)
lazy from rebrew.config.constants import DECOMPME_API_ENV, OTLP_ALLOW_HTTP_ENV, OTLP_ENDPOINT_ENV
lazy from rebrew.metadata.bindings import binding_conflicts, note_skipped_records
lazy from rebrew.ops.core import (
    CALL_DIR_PREFIX,
    CALLER_GONE,
    CANCELLATION_VAR,
    COMPILING_OPS,
    DEADLINE_EXCEEDED,
    PROGRESS_VAR,
    RESOURCE_LIMIT,
    SCRATCH_DIR,
    SUPERVISION_UNAVAILABLE,
    Cancellation,
    OpsError,
    check_cancelled,
    request_id,
    trace_id,
)
lazy from rebrew.utils import (
    process_env_locked,
    process_env_snapshot,
    redact_log_personal_data,
    remove_tree,
)

if TYPE_CHECKING:
    from multiprocessing.connection import Connection

    from rebrew.ops.core import WorkerConfig

#: An op's answering function, as :class:`rebrew.ops.Op` holds it.
type Runner = Callable[[WorkerConfig, Any], Mapping[str, Any]]
#: The dispatcher's answer to a parsed request of op *name* with *run* as its function.
type Answer = Callable[[WorkerConfig, str, Runner, Any], Mapping[str, Any]]

#: Modules the fork server imports before its first fork.  ``__main__`` is the
#: caller's main module, which a child would otherwise import again on every
#: call; :mod:`rebrew.ops.preload` imports every rebrew module with its imports.
PRELOAD = ("__main__", "rebrew.ops.preload")
#: The refusal of a supervised call when this process's fork server runs without
#: :data:`PRELOAD`: something else started it first (a default ``ProcessPoolExecutor``
#: does on Python 3.15), and a preload set afterwards is ignored.
FORK_SERVER_WITHOUT_PRELOAD = (
    "the fork server for supervised ops was started without their preload; "
    "something in this process started it first (multiprocessing does not record what; "
    "a default process pool does on Python 3.15)"
)
#: The environment a supervised child sees, by name (and every ``LC_*``): what its op needs
#: to run, never a credential.  A child keeps only these before its op runs, so neither it
#: nor a command it runs holds ``REBREW_OPS_TOKEN``, an API key or a job token; an op that
#: needs one is handed it per call (a compiling op's child gets :data:`COMPILE_ENVIRONMENT`).
#: The fork server itself keeps the worker's environment:
#: it runs no op and starts no command.
CHILD_ENVIRONMENT = frozenset(
    {
        OTLP_ALLOW_HTTP_ENV,
        OTLP_ENDPOINT_ENV,
        telemetry.TRACEPARENT_ENV,
        "HOME",
        # Windows home/cache anchors: a Windows host has no HOME, and
        # Path.home()/cache lookups read USERPROFILE/LOCALAPPDATA instead.
        # SystemRoot loads side-by-side assemblies a child command may need.
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "SystemRoot",
        "SYSTEMROOT",
        "LANG",
        "LANGUAGE",
        "LOGNAME",
        "NO_COLOR",
        "OMP_NUM_THREADS",
        "OPENBLAS_NUM_THREADS",
        "PATH",
        "PYTHONHASHSEED",
        "SSL_CERT_DIR",
        "SSL_CERT_FILE",
        "TEMP",
        "TMP",
        "TMPDIR",
        "TZ",
        "USER",
        "VIRTUAL_ENV",
        "REBREW_CONTAINER_RUNTIME",
        "REBREW_DOCKER_BINARY",
        "REBREW_FLIRT_SIGS_DIR",
        "REBREW_LOG_LEVEL",
        "REBREW_OCI_RUNTIME",
        "REBREW_RUNNER",
        "REBREW_OPS_ALLOW_PRIVATE_DOWNLOAD",
        "REBREW_OPS_STRICT_REPLIES",
        "REBREW_PROJECTS_ROOT",
        "REBREW_SKILLS_DIR",
        "REBREW_TOOLCHAINS_DIR",
        "REBREW_TOOLCHAIN_OVERLAY_DIR",
    }
)
logger = logging.getLogger(__name__)

#: Exit status of a child whose op ran out of its address space (``MemoryError``).
ADDRESS_SPACE_EXIT = 75
#: Seconds past the CPU ceiling's ``SIGXCPU`` before the kernel's ``SIGKILL``.
CPU_HARD_GRACE_SECONDS = 1
#: Seconds between the worker's checks of a running child's call for its deadline.
POLL_SECONDS = 0.5
#: Seconds a child's own deadline comes before the worker's, and the worker waits
#: after ``SIGTERM`` before ``SIGKILL``: time to stop a command the child started.
CHILD_STOP_SECONDS = 2
#: Wait bound for the capabilities probe child.  The probe only sets rlimits and
#: reserves address space, so a child silent past this is wedged: terminate it and
#: report supervision unavailable instead of blocking worker startup (or the first
#: supervised call) forever.
PROBE_TIMEOUT_SECONDS = 30.0
#: Ceiling on how long one supervised child may run when its call carries no
#: deadline.  Every dispatched op sets a deadline on its cancellation (see
#: ``rebrew.ops._answer``), but a caller that reaches supervision without
#: dispatch has none, and the worker then blocked in ``poll`` /
#: ``check_cancelled`` forever on a wedged child, holding its slot.
#: Sized past the longest op timeout (3600 s) with the same slack the probe
#: budget allows, so a dispatched call never sees it.
CHILD_CALL_CEILING_SECONDS = 3720.0


#: The rebrew commands one call of an op runs beside its child, one by one
#: (``run_rebrew``): ``none`` or ``one``.  A command's jobs are threads in it, not more
#: commands.  Published per supervised op in the dispatch schema as ``commands``.
type Commands = Literal["none", "one"]
#: The compiler processes one call starts when the worker compiles locally (no
#: ``REBREW_RECOMPILE_URL``): ``none``, ``one``, or ``per_job``, one for each of up to
#: ``--max-jobs`` jobs.  A worker that compiles remotely starts none.  Published as
#: ``local_compilers``.
type LocalCompilers = Literal["none", "one", "per_job"]


@dataclass(frozen=True, slots=True)
class Ceilings:
    """What one call of an op may use in its child: CPU seconds and bytes of address space."""

    cpu_seconds: int
    address_space_bytes: int


#: The ceilings below hold the fork server's preload (about 250 MiB of address space)
#: and are provisional until they are measured on the corpus's largest inputs.
#: ``rebrew.skeleton``: one call measured 16 ms CPU in its child.
SKELETON_CEILINGS = Ceilings(cpu_seconds=30, address_space_bytes=512 << 20)
#: ``rebrew.rename_identifier``: one C text, at most the request's 16 MiB.
RENAME_CEILINGS = Ceilings(cpu_seconds=60, address_space_bytes=1 << 30)
#: ``rebrew.identify_library`` and ``rebrew.reference_flirt``: FLIRT signatures, whose
#: largest real file inflates to 41 MiB and compiles in 538 MiB.
FLIRT_CEILINGS = Ceilings(cpu_seconds=600, address_space_bytes=2 << 30)
#: The compiling ops (:data:`rebrew.ops.core.COMPILING_OPS`): their commands and local
#: toolchains inherit both limits, and a call may run an hour.
COMPILE_CEILINGS = Ceilings(cpu_seconds=3600, address_space_bytes=8 << 30)
#: The address space a local wine toolchain needs, which a compiling op's commands
#: inherit.  MSVC 6.0 SP6 through the ``unshare`` backend, one compile under
#: ``prlimit --as``:
#:
#: ======== ============================================
#: limit    result
#: ======== ============================================
#: 8 GiB    compiled (121 MiB peak resident)
#: 4 GiB    compiled
#: 3.5 GiB  compiled
#: 3 GiB    did not run: wine exits 5 without a word
#: 2.5 GiB  did not run
#: 2 GiB    did not run
#: ======== ============================================
LOCAL_COMPILE_ADDRESS_SPACE_BYTES = 3584 << 20

#: Measured peak resident memory of an op's supervised child or of a command it runs,
#: whichever is larger: ``VmHWM`` read inside the child after the real op, and the
#: child's ``RUSAGE_CHILDREN`` peak for its commands.  Published per op in the dispatch
#: schema as ``peak_rss_bytes``; an op not here was not measured, and its address-space
#: ceiling is its bound.  Inputs: ``tcmd1100x32.exe`` (5.6 MB PE, 445 functions),
#: recondb ``v4.0.0``, and ``bench-rebrew`` compiled locally (MSVC 6.0 SP6 through
#: ``unshare``; a production worker compiles remotely, so its commands are rebrew alone).
PEAK_RSS_BYTES: dict[str, int] = {
    # Its largest function.
    "rebrew.skeleton": 149 << 20,
    # The scan of tcmd.
    "rebrew.call_references": 204 << 20,
    # Every x86 signature file of the recondb checkout (about 42,000), in batches.
    "rebrew.identify_library": 1033 << 20,
    # The flare_msvc_atlmfc_32_64.sig scan (7.6 MB, the largest-inflating real
    # file); child and scan-signatures command alike.
    "rebrew.reference_flirt": 628 << 20,
    # An archive of tcmd's analysed project (5.6 MB).
    "rebrew.import_archive": 169 << 20,
    # One function of bench-rebrew.
    "rebrew.rename_identifier": 121 << 20,
    "rebrew.verify_function": 137 << 20,
    # Every function of bench-rebrew; the peak is a compile command's.
    "rebrew.verify_target": 130 << 20,
    "rebrew.build": 121 << 20,
}
#: Measured resident memory of the worker after an ``analyse`` of tcmd1100x32.exe, and of
#: its fork server with the preload.
WORKER_RSS_BYTES = 150 << 20
FORK_SERVER_RSS_BYTES = 145 << 20
#: ``rebrew.call_references``: the call scan of one analysed binary.
CALL_REFERENCES_CEILINGS = Ceilings(cpu_seconds=120, address_space_bytes=2 << 30)
#: ``rebrew.import_archive``: an archive of at most 256 MiB unpacked and its capture.
IMPORT_ARCHIVE_CEILINGS = Ceilings(cpu_seconds=600, address_space_bytes=2 << 30)
#: Ops whose own handler runs in the worker and supervises one part of its work, with that
#: part's ceilings: the dispatch schema publishes them as the op's.
PARTLY_SUPERVISED: dict[str, Ceilings] = {"rebrew.call_references": CALL_REFERENCES_CEILINGS}
#: Every ceiling a supervised op declares, which the startup probe proves (a test holds
#: this to :data:`rebrew.ops.OPS` and :data:`PARTLY_SUPERVISED`).
DECLARED_CEILINGS = (
    SKELETON_CEILINGS,
    RENAME_CEILINGS,
    FLIRT_CEILINGS,
    COMPILE_CEILINGS,
    CALL_REFERENCES_CEILINGS,
    IMPORT_ARCHIVE_CEILINGS,
)


def _context() -> multiprocessing.context.ForkServerContext:
    context = multiprocessing.get_context("forkserver")
    context.set_forkserver_preload(list(PRELOAD), on_error="fail")
    return context


def check_local_compile_ceiling() -> None:
    """Refuse a worker that may compile locally under a ceiling its toolchain cannot run in.

    Without ``REBREW_RECOMPILE_URL`` (or with it empty) the worker compiles with a local
    toolchain, whose processes inherit :data:`COMPILE_CEILINGS`.  Raises :class:`OpsError`
    when that ceiling is below :data:`LOCAL_COMPILE_ADDRESS_SPACE_BYTES`; every compile
    would otherwise answer not run.
    """
    if os.environ.get("REBREW_RECOMPILE_URL", "").strip():
        return
    if COMPILE_CEILINGS.address_space_bytes < LOCAL_COMPILE_ADDRESS_SPACE_BYTES:
        raise OpsError(
            f"this worker compiles locally (REBREW_RECOMPILE_URL is unset), and the compiling "
            f"ops' address-space ceiling of {COMPILE_CEILINGS.address_space_bytes:,} bytes is "
            f"below the {LOCAL_COMPILE_ADDRESS_SPACE_BYTES:,} bytes a local wine toolchain needs"
        )


def check_container_runtime_conflict() -> None:
    """Refuse a worker whose environment names a VM-shim runtime and a recompile service.

    ``REBREW_CONTAINER_RUNTIME=sbx|edera`` selects a local compile backend that
    conflicts with ``REBREW_RECOMPILE_URL``; every project load would otherwise
    fail and the refusal would read as the tenant's config.  Raises :class:`OpsError`.
    """
    from rebrew.utils import CONTAINERD_SHIMS

    runtime = os.environ.get("REBREW_CONTAINER_RUNTIME", "").strip()
    if runtime in CONTAINERD_SHIMS and os.environ.get("REBREW_RECOMPILE_URL", "").strip():
        raise OpsError(
            f"REBREW_CONTAINER_RUNTIME={runtime} selects a local compile backend, which "
            "conflicts with REBREW_RECOMPILE_URL; unset one of them"
        )


#: The refusal of a supervised op on a host that cannot supervise it, with what was missing.
SUPERVISION_UNAVAILABLE_DETAIL = (
    "this op runs in a supervised child under its CPU and address-space ceilings, "
    "and this worker cannot supervise it on this host: {}"
)
#: Where Linux lets a process raise its own OOM score; other kernels have no such file.
OOM_SCORE_ADJ = Path("/proc/self/oom_score_adj")


@dataclass(frozen=True, slots=True)
class Supervision:
    """What this host proved at start it can do for a supervised call (:func:`capabilities`).

    ``lacking`` is what no supervised op runs without here.  ``cpu_seconds`` and
    ``address_space_bytes`` hold each ceiling the ops declare: None once the probe child
    set it and read it back (and, for address space, was refused a mapping of its size
    under it and granted one without), else why not.  The probe does not spend CPU to
    see ``SIGXCPU``.  ``sweep`` is why the worker cannot stop a call's processes that
    outlive its child (:func:`_stop_call_processes`), or None.
    """

    preloaded: bool = True
    lacking: tuple[str, ...] = ()
    cpu_seconds: Mapping[int, str | None] = dataclasses.field(default_factory=dict)
    address_space_bytes: Mapping[int, str | None] = dataclasses.field(default_factory=dict)
    sweep: str | None = None

    def refusal(self, ceilings: Ceilings, commands: Commands) -> str | None:
        """The 501 detail of an op with *ceilings* that runs *commands*, or None when it runs here."""
        missing = list(self.lacking)
        if not missing:
            cpu = self.cpu_seconds.get(ceilings.cpu_seconds, "not probed")
            if cpu is not None:
                missing.append(f"CPU-time ceiling of {ceilings.cpu_seconds} s: {cpu}")
            space = self.address_space_bytes.get(ceilings.address_space_bytes, "not probed")
            if space is not None:
                missing.append(
                    f"address-space ceiling of {ceilings.address_space_bytes:,} bytes: {space}"
                )
            if commands != "none" and self.sweep is not None:
                missing.append(self.sweep)
        return SUPERVISION_UNAVAILABLE_DETAIL.format("; ".join(missing)) if missing else None


def start() -> None:
    """Start this process's fork server with :data:`PRELOAD`, or confirm the running one has it.

    ``multiprocessing`` keeps one fork server per process, and a preload set after it
    started is ignored: the probe child of :func:`capabilities` reports whether the
    preload is there.  ``rebrew ops serve`` calls this at startup and refuses to
    start without it; every supervised call calls it too.  Raises :class:`OpsError`
    (500 ``engine-error``) when the server runs without the preload; the answer is
    probed and logged once per process.  A host that cannot supervise starts no
    server; its supervised ops refuse.
    """
    if not capabilities().preloaded:
        raise OpsError(FORK_SERVER_WITHOUT_PRELOAD)


@functools.lru_cache(maxsize=1)
def _probe_capabilities() -> Supervision:
    """One probe of what this host can do; see :func:`capabilities`."""
    import importlib.util

    lacking = []
    if importlib.util.find_spec("resource") is None:
        lacking.append("no 'resource' module for resource limits")
    if "forkserver" not in multiprocessing.get_all_start_methods():
        lacking.append("no 'forkserver' start method")
    if lacking:
        supervision = Supervision(lacking=tuple(lacking))
        logger.warning("supervised ops are refused on this host: %s", supervision)
        return supervision
    context = _context()
    receiver, sender = context.Pipe(duplex=False)
    try:
        probe = context.Process(
            target=_probe_child,
            args=(
                sender,
                sorted({ceilings.cpu_seconds for ceilings in DECLARED_CEILINGS}, reverse=True),
                sorted(
                    {ceilings.address_space_bytes for ceilings in DECLARED_CEILINGS}, reverse=True
                ),
            ),
            daemon=True,
        )
        probe.start()
    except BaseException:
        receiver.close()
        sender.close()
        raise
    sender.close()
    probe_deadline = _monotonic() + PROBE_TIMEOUT_SECONDS
    try:
        answer = _received(receiver, probe_deadline)
        preloaded = bool(answer)
        report: tuple[list[str], dict[int, str | None], dict[int, str | None]] | None = (
            _received(receiver, probe_deadline) if preloaded else None
        )
    finally:
        # A wedged probe (one that neither answers nor exits) must not park
        # startup forever: terminate, escalate to kill, then bounded join.
        if probe.is_alive():
            probe.terminate()
            probe.join(CHILD_STOP_SECONDS)
            if probe.is_alive():
                probe.kill()
                probe.join(CHILD_STOP_SECONDS)
        else:
            probe.join(CHILD_STOP_SECONDS)
        receiver.close()
    if not preloaded:
        # multiprocessing records nothing about who started its server, so the caller
        # cannot be named here; a default ProcessPoolExecutor is the usual one on 3.15.
        logger.error("%s", FORK_SERVER_WITHOUT_PRELOAD)
        if answer is None:
            # No answer at all may be a server not ready yet: capabilities() re-probes.
            lacking.append("the probe child sent no preload answer")
        return Supervision(preloaded=False, lacking=tuple(lacking))
    if report is None:
        if probe.is_alive():  # timed out above and was just terminated/killed
            lacking.append(
                f"the probe child did not report within {PROBE_TIMEOUT_SECONDS:.0f} s "
                "and was terminated"
            )
        else:
            lacking.append(
                f"the probe child exited with status {probe.exitcode} before it reported"
            )
        supervision = Supervision(lacking=tuple(lacking))
    else:
        probed_lacking, cpu_seconds, address_space_bytes = report
        supervision = Supervision(
            lacking=tuple(probed_lacking),
            cpu_seconds=cpu_seconds,
            address_space_bytes=address_space_bytes,
            sweep=_sweep_missing(),
        )
    unproved = [
        why
        for why in (*supervision.cpu_seconds.values(), *supervision.address_space_bytes.values())
        if why is not None
    ]
    if supervision.lacking or supervision.sweep or unproved:
        logger.warning("supervised ops are limited on this host: %s", supervision)
    return supervision


_capabilities_lock = threading.Lock()


def capabilities() -> Supervision:
    """What this host can do for a supervised call, probed once per process.

    Without the ``resource`` module or the ``forkserver`` start method (Windows) nothing
    is probed.  Otherwise one child of the fork server, started now if it is not
    running, sets every ceiling the ops declare and reports, and the worker checks it
    can find and signal a call's processes.  Anything missing is logged.

    A transient probe failure (no preload answer, no report) is not memoized:
    the next call re-probes, so a fork server that was not ready yet does not
    refuse every supervised op for the process lifetime.  A completed probe
    that found real limits, or a server that answered without the preload, is
    memoized: a preload set after the server started is never picked up.
    """
    # One lock around the probe + conditional clear: concurrent first calls
    # on handler threads otherwise each probe (``lru_cache`` deduplicates only
    # calls that overlap inside it, and a clearing thread evicts the entry the
    # next thread just filled), and a straggler's delayed clear can evict a
    # newer good probe, re-probing a held fork server on the next call.
    with _capabilities_lock:
        result = _probe_capabilities()
        if result.lacking:
            clear = getattr(_probe_capabilities, "cache_clear", None)
            if clear is not None:
                clear()
        return result


def _monotonic() -> float:
    return time.monotonic()


class _Receiver(Protocol):
    def recv(self) -> Any: ...
    def poll(self, timeout: float, /) -> bool: ...


def _received(receiver: _Receiver, deadline: float | None = None) -> Any:
    """The probe child's next message, or None once it has ended (or timed out).

    With *deadline* (monotonic), poll instead of blocking in ``recv`` so a
    wedged probe that neither answers nor exits cannot park the caller; the
    ``finally`` in :func:`capabilities` then terminates it.
    """
    try:
        if deadline is None:
            return receiver.recv()
        while True:
            remaining = deadline - _monotonic()
            if remaining <= 0:
                return None
            if receiver.poll(remaining):
                return receiver.recv()
    except EOFError:
        return None


def _probe_child(
    sender: Connection, cpu_seconds: list[int], address_space_bytes: list[int]
) -> None:
    """Report whether this fork server has :data:`PRELOAD`, then what this child could do as
    a supervised child: each ceiling, largest first (a limit only lowers)."""
    sender.send("rebrew.ops.preload" in sys.modules)
    lacking: list[str] = []
    cpu: dict[int, str | None] = {}
    for seconds in cpu_seconds:
        cpu[seconds] = _set_limit(resource.RLIMIT_CPU, (seconds, seconds + CPU_HARD_GRACE_SECONDS))
    space: dict[int, str | None] = {}
    for size in address_space_bytes:
        try:
            _reserve(size)
        except OSError as exc:
            space[size] = f"a mapping of its size fails without it ({exc}), so it cannot be proved"
            continue
        space[size] = _set_limit(resource.RLIMIT_AS, (size, size))
        if space[size] is None:
            try:
                _reserve(size)
            except OSError:
                continue
            space[size] = "not enforced: a mapping of its size succeeded under it"
    sender.send((lacking, cpu, space))
    sender.close()


def _set_limit(limit: int, values: tuple[int, int]) -> str | None:
    """Set resource *limit* to *values* in this process: None, or why it does not hold.

    A refusal names the (soft, hard) limit held before it: Python words every ``EINVAL``
    from ``setrlimit`` as "current limit exceeds maximum limit", whatever its cause."""
    before = resource.getrlimit(limit)
    try:
        resource.setrlimit(limit, values)
    except (OSError, ValueError) as exc:
        return f"setrlimit refused it ({exc}; the limit held was {before})"
    held = resource.getrlimit(limit)
    return None if held == values else f"set to {values}, it reads back as {held}"


class _PosixMmap(Protocol):
    def __call__(self, fd: int, length: int, /, *, flags: int, prot: int) -> mmap.mmap: ...


def _reserve(size: int) -> None:
    """Map *size* bytes of address space and unmap them: a read-only private mapping, which
    takes no memory and no overcommit charge, only address space."""
    if sys.platform == "win32":
        raise OSError("address-space probes require a POSIX private mapping")
    cast("_PosixMmap", mmap.mmap)(-1, size, flags=mmap.MAP_PRIVATE, prot=mmap.PROT_READ).close()


def _sweep_missing() -> str | None:
    """Why this worker cannot find and stop a call's processes (:func:`_stop_call_processes`):
    it reads ``/proc/<pid>/environ`` and signals through a pidfd, both Linux's."""
    pid = os.getpid()
    try:
        Path(f"/proc/{pid}/environ").read_bytes()
        pidfd = os.pidfd_open(pid)
        try:
            # The null signal: checked like any other, delivered to no one.
            signal.pidfd_send_signal(pidfd, 0)
        finally:
            os.close(pidfd)
    except (OSError, AttributeError) as exc:  # AttributeError: no pidfd functions off Linux
        return (
            "it runs commands, and this host cannot find and stop a call's processes "
            f"that outlive its child ({type(exc).__name__}: {exc})"
        )
    return None


#: The directory in a call's own directory that is its child's ``TMPDIR``; every
#: command the child starts inherits it, and the sweep finds them by it.
CALL_TMP_DIR = "tmp"
#: Rounds the worker looks for a call's processes once its child has ended, and the
#: seconds it waits for each one it kills to exit.
SWEEP_ROUNDS = 5
SWEEP_EXIT_SECONDS = 5.0
#: A supervised child's ``oom_score_adj``, the most the kernel allows: when the pod
#: runs out of memory the kernel kills a child, not the worker, and the worker answers
#: that call ``resource-limit`` as for any SIGKILL it did not send.
CHILD_OOM_SCORE_ADJ = 1000
#: The variables that hand recompile's address and credential (or the job owner's
#: compile socket) to a compile, and the in-cluster host that credential may reach
#: over plain HTTP: a compiling op's child gets the worker's, no other child does.
COMPILE_ENVIRONMENT = (
    "REBREW_RECOMPILE_URL",
    "REBREW_RECOMPILE_API_KEY",
    "REBREW_JOB_COMPILE_SOCKET",
    "REBREW_RECOMPILE_INSECURE_CLUSTER_HOST",
)


def run_supervised(
    config: WorkerConfig,
    name: str,
    run: Runner,
    ceilings: Ceilings,
    commands: Commands,
    request: Any,
    answer: Answer,
) -> Mapping[str, Any]:
    """The reply of op *name*, which runs *commands*, to *request*, from a child under *ceilings*.

    The child calls ``answer(config, name, run, request)``: the dispatcher's own
    answer with *run* as the op's function (:func:`rebrew.ops.answer_unsupervised`).
    *run* and *answer* reach the child by reference, so both are module-level functions.
    A compiling op's child counts its recompile calls into the call's ledger
    (:func:`~rebrew.compiler.compile.current_remote_compiles`).  Once the child has
    ended without an answer, every process of the call is stopped
    (:func:`_stop_call_processes`) before the call's directory is removed and the
    ledger read, so no recompile call is made after the totals are taken; a sweep
    that fails is logged, and the call is answered by how its child ended.  Where
    this host has not proved what the op needs (:meth:`Supervision.refusal`) the
    call answers 501 ``supervision-unavailable``: no op that parses tenant data runs
    without its ceilings, and none that runs commands without the sweep.
    """
    start()
    supervision = capabilities()
    refusal = supervision.refusal(ceilings, commands)
    if refusal is not None:
        raise OpsError(refusal, code=SUPERVISION_UNAVAILABLE, status=501)
    scratch = None if config.workspace is None else config.workspace / SCRATCH_DIR
    if scratch is not None:
        scratch.mkdir(exist_ok=True)
    call_dir = Path(tempfile.mkdtemp(prefix=CALL_DIR_PREFIX, dir=scratch))
    message: tuple[Any, ...] | None = None
    try:
        message, exitcode = _answer_in_child(
            # The call_references cache is the worker's: a child gets none.
            dataclasses.replace(config, scratch=call_dir, call_scans=None),
            name,
            run,
            ceilings,
            request,
            answer,
        )
    finally:
        # A child that answered returned from its op, and run_rebrew returns only once its
        # command has exited; a child that did not (killed, ended by the worker) may have
        # left its commands running.  Where the host cannot sweep, only ops that run no
        # command are served, so there is nothing to stop.
        if message is None and supervision.sweep is None:
            try:
                _stop_call_processes(call_dir)
            except Exception:  # the host's cleanup, not the call's outcome: never a 500
                logger.exception(
                    "%s could not stop the processes of a supervised %s call trace_id=%s",
                    request_id(),
                    name,
                    trace_id(),
                )
        _remove_call_dir(call_dir)
    if message is None:
        raise _without_answer(name, ceilings, exitcode)
    *_answer, skipped, records = message
    note_skipped_records(skipped)
    for record in records:
        logging.getLogger(record.name).handle(record)
    if message[0] == "reply":
        reply: Mapping[str, Any] = message[1]
        return reply
    _kind, detail, code, status, retry_after, file, line, _skipped, _records = message
    raise OpsError(detail, code=code, status=status, retry_after=retry_after, file=file, line=line)


def _answer_in_child(
    config: WorkerConfig,
    name: str,
    run: Runner,
    ceilings: Ceilings,
    request: Any,
    answer: Answer,
) -> tuple[tuple[Any, ...] | None, int | None]:
    """The message a child of the fork server sent for one call (None if it sent none)
    and its exit code, once it has ended."""
    cancellation = CANCELLATION_VAR.get()
    deadline = None if cancellation is None else cancellation.deadline()
    # No caller deadline governs this wait (every dispatched op sets one on
    # its cancellation; a direct caller may not): check_cancelled() then
    # never fires and a wedged child parks the worker forever. Bound the
    # wait with CHILD_CALL_CEILING_SECONDS, derived from the call's start so
    # a dispatched call's own deadline still fires first via check_cancelled().
    ceiling = deadline[0] if deadline is not None else _monotonic() + CHILD_CALL_CEILING_SECONDS
    sink = PROGRESS_VAR.get()
    compiling = name in COMPILING_OPS
    remote = current_remote_compiles() if compiling else None
    # One locked snapshot: per-key live reads could straddle a peer publish,
    # handing the child a torn generation.
    snapshot = process_env_snapshot()
    environment = (
        {key: snapshot[key] for key in COMPILE_ENVIRONMENT if key in snapshot} if compiling else {}
    )
    # The child's own spans (a compiling child's recompile client span) export
    # under the call's trace: the endpoint rides the scrubbed environment and
    # the open span's traceparent is passed explicitly, because the fork
    # server's child never sees the worker's contextvars.
    # A decomp.me upload goes to the worker's instance: the scrub would leave the child
    # the public decomp.me default.
    for knob in (OTLP_ENDPOINT_ENV, OTLP_ALLOW_HTTP_ENV, DECOMPME_API_ENV):
        if knob in snapshot:
            environment[knob] = snapshot[knob]
    environment.update(telemetry.child_environment())
    context = _context()
    receiver, sender = context.Pipe(duplex=False)
    try:
        child = context.Process(
            target=_child_main,
            args=(
                sender,
                config,
                name,
                run,
                ceilings,
                request,
                answer,
                deadline,
                logging.getLogger().getEffectiveLevel(),
                remote,
                environment,
                sink is not None,
            ),
            name=f"rebrew {name}",
            daemon=True,
        )
        child.start()
    except BaseException:
        # No child owns the pipe yet: close both ends so a forkserver that
        # refuses every child cannot leak one descriptor pair per call.
        receiver.close()
        sender.close()
        raise
    sender.close()
    message: tuple[Any, ...] | None = None
    try:
        while message is None:
            while not receiver.poll(POLL_SECONDS):
                check_cancelled()
                if _monotonic() >= ceiling:
                    raise OpsError(
                        f"{name} outlived its child ceiling",
                        code=DEADLINE_EXCEEDED,
                        status=504,
                    )
            # A child that ends without sending makes the pipe readable at EOF.
            message = receiver.recv()
            if message[0] == "progress":
                # The child sends counts only when the worker has a sink for them.
                if sink is not None:
                    sink(message[1], message[2])
                message = None
    except EOFError:
        message = None
    finally:
        if message is None and child.is_alive():
            # The call was cancelled or is past its deadline: its refusal is on its way out.
            child.terminate()
            child.join(CHILD_STOP_SECONDS)
            if child.is_alive():
                child.kill()
                # Bound the re-wait too: a child that ignores SIGKILL (D-state)
                # must not park the worker forever after the first grace fired.
                child.join(CHILD_STOP_SECONDS)
                if child.is_alive():
                    logger.error(
                        "%s supervised child for %s did not exit after SIGTERM+SIGKILL "
                        "(%s+%ss); leaving it orphaned and answering the call trace_id=%s",
                        request_id(),
                        name,
                        CHILD_STOP_SECONDS,
                        CHILD_STOP_SECONDS,
                        trace_id(),
                    )
        else:
            child.join(CHILD_STOP_SECONDS)
            if child.is_alive():
                # Answered but not yet exited: give it the same bounded grace
                # rather than an unbounded join that can hang the worker.
                logger.error(
                    "%s supervised child for %s answered but did not exit within %s s; "
                    "killing it trace_id=%s",
                    request_id(),
                    name,
                    CHILD_STOP_SECONDS,
                    trace_id(),
                )
                child.kill()
                child.join(CHILD_STOP_SECONDS)
        receiver.close()
    return message, child.exitcode


def _stop_call_processes(call_dir: Path) -> None:
    """Kill every process still running for the call whose directory is *call_dir*.

    A command the child started runs in its own session and outlives a child the
    kernel killed.  Each process the call started holds the child's ``TMPDIR`` in
    its environment, so a walk of ``/proc`` finds them; each is checked again through
    a pidfd before it is signalled, so a reused pid is never signalled, and no other
    call's process or the worker holds that ``TMPDIR``.  A process still found after
    :data:`SWEEP_ROUNDS` rounds is logged with its pid; the call is answered.
    """
    # Explicit encoding: a call dir under a non-UTF-8 disk name carries
    # surrogateescape code points, which a bare .encode() refuses; the
    # /proc environ bytes hold the same raw bytes.
    marker = f"TMPDIR={call_dir / CALL_TMP_DIR}".encode("utf-8", errors="surrogateescape")
    for _round in range(SWEEP_ROUNDS):
        found = _call_processes(marker)
        if not found:
            return
        for pid in found:
            _kill_call_process(pid, marker)
    for pid in _call_processes(marker):
        logger.error(
            "%s process %d of a supervised call outlived %d sweeps trace_id=%s",
            request_id(),
            pid,
            SWEEP_ROUNDS,
            trace_id(),
        )


def _call_processes(marker: bytes) -> list[int]:
    """The pids whose environment holds *marker* (empty where ``/proc`` is absent).

    macOS/Windows have no ``/proc``: ``_sweep_missing`` already refuses
    command ops there, and non-command ops reach the sweep only as
    belt-and-braces after a child that ran no command, so an absent
    ``/proc`` must read as "nothing to stop", not crash the worker.
    """
    try:
        entries = os.scandir("/proc")
    except OSError:
        return []
    with entries:
        pids: list[int] = []
        for entry in entries:
            name = entry.name
            if name.isascii() and name.isdigit():
                pid = int(name)
                if _holds(pid, marker):
                    pids.append(pid)
        return pids


def _holds(pid: int, marker: bytes) -> bool:
    """Whether process *pid* has *marker* in its environment; a process gone, exited or
    of another user has none to read."""
    try:
        environment = Path(f"/proc/{pid}/environ").read_bytes()
    except OSError:
        return False
    if marker not in environment:
        return False
    return marker in environment.split(b"\0")


def _kill_call_process(pid: int, marker: bytes) -> None:
    """SIGKILL *pid* through a pidfd if it still holds *marker*, and wait for it to exit."""
    try:
        pidfd = os.pidfd_open(pid)
    except ProcessLookupError, AttributeError:
        # ProcessLookupError: already gone. AttributeError: no pidfd off
        # Linux (macOS/Windows), where _sweep_missing already refuses
        # command ops; the sweep helper stays a no-op there, not a crash.
        return
    try:
        # The pidfd names this process even if its pid is reused once it is reaped.
        if _holds(pid, marker):
            signal.pidfd_send_signal(pidfd, signal.SIGKILL)
            # A pidfd turns readable once its process has exited.
            select.select([pidfd], [], [], SWEEP_EXIT_SECONDS)
    except ProcessLookupError, AttributeError:
        # It exited after the pidfd was opened; nothing is left to stop.
        # AttributeError: no pidfd signalling off Linux (see above).
        return
    finally:
        os.close(pidfd)


def _remove_call_dir(call_dir: Path) -> None:
    """Remove a supervised call's directory; a failure is logged and the call's answer stands.

    ``remove_tree`` clears read-only entries first: managed metadata the
    child staged is mode 0444, and Windows refuses to unlink those
    (``shutil.rmtree`` alone would strand the call dir and log an
    exception where POSIX deletes happily).
    """
    try:
        remove_tree(call_dir)
    except OSError:
        logger.exception(
            "%s could not remove supervised call directory %s trace_id=%s",
            request_id(),
            call_dir.name,
            trace_id(),
        )


def _without_answer(name: str, ceilings: Ceilings, exitcode: int | None) -> OpsError:
    """The refusal of a child that ended on its own without an answer, by how it ended."""
    if exitcode == ADDRESS_SPACE_EXIT:
        detail = (
            f"{name} exceeded its address-space ceiling of {ceilings.address_space_bytes:,} bytes"
        )
    elif getattr(signal, "SIGXCPU", None) is not None and exitcode == -signal.SIGXCPU:
        detail = f"{name} exceeded its CPU-time ceiling of {ceilings.cpu_seconds} s"
    elif exitcode is not None and exitcode < 0:
        # The kernel's SIGKILL may be the CPU ceiling's hard limit or the memory controller:
        # the exit status cannot tell which, so the detail names both ceilings.
        detail = (
            f"{name} was killed by signal {-exitcode}; its ceilings are {ceilings.cpu_seconds} s "
            f"of CPU time and {ceilings.address_space_bytes:,} bytes of address space"
        )
    else:
        return OpsError(f"{name} failed: its process exited with status {exitcode}")
    return OpsError(detail, code=RESOURCE_LIMIT, status=422)


def _child_main(
    sender: Connection,
    config: WorkerConfig,
    name: str,
    run: Runner,
    ceilings: Ceilings,
    request: Any,
    answer: Answer,
    deadline: tuple[float, str] | None,
    log_level: int,
    remote: RemoteCompiles | None,
    environment: Mapping[str, str],
    progress: bool,
) -> None:
    """Answer one call in the child under *ceilings* and send the answer to the worker.

    The records the call logs at the worker's *log_level* go with the answer, and the
    worker emits them through its own handlers.
    """
    kept = {
        name: value
        for name, value in process_env_snapshot().items()
        if name in CHILD_ENVIRONMENT or name.startswith("LC_")
    }
    # Raising its own score needs no privilege; commands the child starts inherit it.  Best
    # effort only: a kernel or policy that denies the write (even of 0) must not refuse the
    # call or kill the child: the ceilings, not the OOM score, bound the child.
    if OOM_SCORE_ADJ.exists():
        with contextlib.suppress(OSError):
            OOM_SCORE_ADJ.write_text(str(CHILD_OOM_SCORE_ADJ), encoding="utf-8")
    # One locked rewrite: a lingering worker from a prior call in this reused
    # child can snapshot the environment mid-scrub (torn copy, KeyError) when
    # the clear/update steps run unlocked.
    with process_env_locked():
        os.environ.clear()
        os.environ.update(kept)
        # Temporary files of the op and of every command it runs go to the call's directory.
        # A compiling op's child alone gets the compile variables, after the scrub.
        os.environ.update(environment)
        temporary = config.scratch_dir() / CALL_TMP_DIR
        temporary.mkdir()
        for variable in ("TMPDIR", "TEMP", "TMP"):
            os.environ[variable] = str(temporary)
    tempfile.tempdir = str(temporary)
    records = _Records()
    root = logging.getLogger()
    root.setLevel(log_level)
    root.handlers = [records]
    resource.setrlimit(
        resource.RLIMIT_CPU, (ceilings.cpu_seconds, ceilings.cpu_seconds + CPU_HARD_GRACE_SECONDS)
    )
    resource.setrlimit(
        resource.RLIMIT_AS, (ceilings.address_space_bytes, ceilings.address_space_bytes)
    )
    cancellation = Cancellation()
    if deadline is not None:
        # time.monotonic() is the system's clock, so the worker's deadline holds here as is.
        cancellation.limit(deadline[0] - CHILD_STOP_SECONDS, deadline[1])
    _sigterm = getattr(signal, "SIGTERM", None)
    if _sigterm is not None:
        signal.signal(
            _sigterm,
            lambda _signum, _frame: cancellation.cancel(f"{name} was canceled", CALLER_GONE, 499),
        )
    CANCELLATION_VAR.set(cancellation)

    def bounded(config: WorkerConfig, request: Any) -> Mapping[str, Any]:
        try:
            return run(config, request)
        except MemoryError:
            # Nothing more can be allocated reliably, not even the answer: the exit status says it.
            os._exit(ADDRESS_SPACE_EXIT)

    lock = threading.Lock()

    def send(*message: Any) -> None:
        # A command's progress is relayed from a thread while the op runs.
        with lock:
            sender.send(message)

    if progress:
        PROGRESS_VAR.set(lambda done, total: send("progress", done, total))
    # Export this child's spans under the call's trace.  The reply is sent
    # only after the span has closed and the exporter has flushed, so the
    # worker cannot answer (and the child exit) before its span leaves;
    # a failed export is counted in the child and never loses the reply.
    from rebrew import __version__

    try:
        stop_telemetry = telemetry.configure_from_env("relumea-rebrew", __version__, warn=False)
    except ValueError:
        # The worker validated the endpoint at serve; a direct dispatch
        # caller may not have.  Export nothing rather than lose the reply.
        stop_telemetry = lambda: None  # ruff: ignore[lambda-assignment] -- no-op stand-in must stay a lambda for assignability
    inbound = os.environ.get(telemetry.TRACEPARENT_ENV)
    outcome: tuple[Any, ...] | None = None
    try:
        with (
            binding_conflicts() as skipped,
            contextlib.nullcontext() if remote is None else counting_remote_compiles(remote),
        ):
            span_ctx = (
                telemetry.span(name, traceparent=inbound)
                if telemetry.valid_traceparent(inbound)
                else contextlib.nullcontext()
            )
            with span_ctx:
                try:
                    reply = answer(config, name, bounded, request)
                except OpsError as exc:
                    # Fail the span on a 5xx refusal: run_parsed already
                    # logged it, but the trace the operator pivots METRIC ->
                    # span -> log read green for a dead child.  4xx stays OK:
                    # the caller's diagnosis, not a server failure.
                    opened = telemetry.current()
                    if opened is not None and exc.status >= 500:
                        opened.fail(f"status {exc.status}")
                    outcome = (
                        "refusal",
                        str(exc),
                        exc.code,
                        exc.status,
                        exc.retry_after,
                        exc.file,
                        exc.line,
                    )
                else:
                    outcome = ("reply", dict(reply))
            # Records/skip snapshot read inside the with: exiting it first
            # would lose the binding-conflict set the worker needs.
            # Copy ``taken`` under the handler lock: the telemetry exporter
            # thread keeps logging (queue-full/export warnings) while the
            # main thread later pickles this outcome in ``send``.
            if outcome is not None:
                records_lock = records.lock
                assert records_lock is not None  # Handler.__init__ creates it
                with records_lock:
                    outcome = (*outcome, skipped, list(records.taken))
    finally:
        stop_telemetry()
    if outcome is not None:
        send(*outcome)
    sender.close()


class _Records(logging.Handler):
    """A child's log records, made picklable for the worker."""

    def __init__(self) -> None:
        super().__init__()
        self.taken: list[logging.LogRecord] = []
        self._exc_formatter = logging.Formatter()

    @override
    def emit(self, record: logging.LogRecord) -> None:
        # The message is formatted here: its arguments and traceback may not pickle.
        # Redact at capture, not only at the worker's formatter: the record is
        # pickled to the worker and handed to whatever handlers exist there,
        # so an email, URL query, or home path must not ride it verbatim.
        record.msg = redact_log_personal_data(record.getMessage())
        record.args = None
        if record.exc_info:
            record.exc_text = redact_log_personal_data(
                self._exc_formatter.formatException(record.exc_info)
            )
            record.exc_info = None
        # Capture correlation here, while the child's span is open: the
        # worker re-emitting this record has no span to read, so an
        # unstamped line pivots to no trace (see telemetry.stamp_log_record).
        telemetry.stamp_log_record(record, request_id)
        self.taken.append(record)
