"""Supervised children: an op that parses tenant data runs in a process of its own.

The worker forks each such call from a fork server (``multiprocessing``'s
``forkserver`` start method): a separate interpreter that imports
:data:`PRELOAD` once and then only forks.  It never serves a request and runs
one thread, so a child inherits no lock another thread held.  The child sets
its op's :class:`Ceilings` (``RLIMIT_CPU``, ``RLIMIT_AS``, both inherited by a
command it runs) and answers through the dispatcher's own
:func:`rebrew.ops.run_parsed`, so its reply and refusals are the ones the
worker process would give.

The child gets the call's deadline, :data:`CHILD_STOP_SECONDS` early, as its own
cancellation, and ``SIGTERM`` cancels it, so a command it started is stopped
the way the worker stops one.  When the call is cancelled or past its deadline
the worker answers that refusal and ends the child: ``SIGTERM``, then
``SIGKILL`` after :data:`CHILD_STOP_SECONDS`.

A child that ends without an answer by its address-space ceiling, by
``SIGXCPU`` or by any other signal answers 422 ``resource-limit``; one that
exits otherwise is the engine's failure (500).  See
``docs/rfc/001-supervised-tenant-parsers.md``.
"""

from __future__ import annotations

import functools
import logging
import multiprocessing
import os
import resource
import signal
import sys
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, override
lazy from collections.abc import Callable, Mapping

from rebrew.metadata.bindings import binding_conflicts, note_skipped_records
from rebrew.ops.core import (
    CALLER_GONE,
    CANCELLATION_VAR,
    RESOURCE_LIMIT,
    Cancellation,
    OpsError,
    check_cancelled,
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
#: needs one is handed it per call.  The fork server itself keeps the worker's environment:
#: it runs no op and starts no command.
CHILD_ENVIRONMENT = frozenset(
    {
        "HOME",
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


@dataclass(frozen=True)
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
#: ``rebrew.import_archive``: an archive of at most 256 MiB unpacked and its capture.
IMPORT_ARCHIVE_CEILINGS = Ceilings(cpu_seconds=600, address_space_bytes=2 << 30)


def _context() -> multiprocessing.context.ForkServerContext:
    context = multiprocessing.get_context("forkserver")
    context.set_forkserver_preload(list(PRELOAD), on_error="fail")
    return context


def start() -> None:
    """Start this process's fork server with :data:`PRELOAD`, or confirm the running one has it.

    ``multiprocessing`` keeps one fork server per process, and a preload set after it
    started is ignored: a probe child forked from it reports whether the preload is
    there.  ``rebrew ops serve`` calls this at startup and refuses to
    start without it; every supervised call calls it too.  Raises :class:`OpsError`
    (500 ``engine-error``) when the server runs without the preload; the answer is
    probed and logged once per process.
    """
    if not _server_has_preload():
        raise OpsError(FORK_SERVER_WITHOUT_PRELOAD)


@functools.cache
def _server_has_preload() -> bool:
    """Whether this process's fork server, started now if it is not running, has :data:`PRELOAD`."""
    context = _context()
    receiver, sender = context.Pipe(duplex=False)
    probe = context.Process(target=_preload_probe, args=(sender,), daemon=True)
    probe.start()
    sender.close()
    try:
        preloaded = receiver.recv()
    except EOFError:
        preloaded = False
    finally:
        probe.join()
        receiver.close()
    if not preloaded:
        # multiprocessing records nothing about who started its server, so the caller
        # cannot be named here; a default ProcessPoolExecutor is the usual one on 3.15.
        logger.error("%s", FORK_SERVER_WITHOUT_PRELOAD)
    return bool(preloaded)


def _preload_probe(sender: Connection) -> None:
    """Whether this child's fork server imported :mod:`rebrew.ops.preload` (nothing else does)."""
    sender.send("rebrew.ops.preload" in sys.modules)
    sender.close()


def run_supervised(
    config: WorkerConfig,
    name: str,
    run: Runner,
    ceilings: Ceilings,
    request: Any,
    answer: Answer,
) -> Mapping[str, Any]:
    """The reply of op *name* to *request*, from a child under *ceilings*.

    The child calls ``answer(config, name, run, request)``: the dispatcher's own
    answer with *run* as the op's function (:func:`rebrew.ops.answer_unsupervised`).
    *run* and *answer* reach the child by reference, so both are module-level functions.
    """
    start()
    cancellation = CANCELLATION_VAR.get()
    deadline = None if cancellation is None else cancellation.deadline()
    context = _context()
    receiver, sender = context.Pipe(duplex=False)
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
        ),
        name=f"rebrew {name}",
        daemon=True,
    )
    child.start()
    sender.close()
    message: tuple[Any, ...] | None = None
    try:
        while not receiver.poll(POLL_SECONDS):
            check_cancelled()
        # A child that ends without sending makes the pipe readable at EOF.
        message = receiver.recv()
    except EOFError:
        message = None
    finally:
        if message is None and child.is_alive():
            # The call was cancelled or is past its deadline: its refusal is on its way out.
            child.terminate()
            child.join(CHILD_STOP_SECONDS)
            if child.is_alive():
                child.kill()
        child.join()
        receiver.close()
    if message is None:
        raise _without_answer(name, ceilings, child.exitcode)
    *_answer, skipped, records = message
    note_skipped_records(skipped)
    for record in records:
        logging.getLogger(record.name).handle(record)
    if message[0] == "reply":
        reply: Mapping[str, Any] = message[1]
        return reply
    _kind, detail, code, status, retry_after, _skipped, _records = message
    raise OpsError(detail, code=code, status=status, retry_after=retry_after)


def _without_answer(name: str, ceilings: Ceilings, exitcode: int | None) -> OpsError:
    """The refusal of a child that ended on its own without an answer, by how it ended."""
    if exitcode == ADDRESS_SPACE_EXIT:
        detail = (
            f"{name} exceeded its address-space ceiling of {ceilings.address_space_bytes} bytes"
        )
    elif exitcode == -signal.SIGXCPU:
        detail = f"{name} exceeded its CPU-time ceiling of {ceilings.cpu_seconds} s"
    elif exitcode is not None and exitcode < 0:
        # The kernel's SIGKILL may be the CPU ceiling's hard limit or the memory controller:
        # the exit status cannot tell which, so the detail names both ceilings.
        detail = (
            f"{name} was killed by signal {-exitcode}; its ceilings are {ceilings.cpu_seconds} s "
            f"of CPU time and {ceilings.address_space_bytes} bytes of address space"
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
) -> None:
    """Answer one call in the child under *ceilings* and send the answer to the worker.

    The records the call logs at the worker's *log_level* go with the answer, and the
    worker emits them through its own handlers.
    """
    kept = {
        name: value
        for name, value in os.environ.items()
        if name in CHILD_ENVIRONMENT or name.startswith("LC_")
    }
    os.environ.clear()
    os.environ.update(kept)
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
    signal.signal(
        signal.SIGTERM,
        lambda _signum, _frame: cancellation.cancel(f"{name} was cancelled", CALLER_GONE, 499),
    )
    CANCELLATION_VAR.set(cancellation)

    def bounded(config: WorkerConfig, request: Any) -> Mapping[str, Any]:
        try:
            return run(config, request)
        except MemoryError:
            # Nothing more can be allocated reliably, not even the answer: the exit status says it.
            os._exit(ADDRESS_SPACE_EXIT)

    with binding_conflicts() as skipped:
        try:
            reply = answer(config, name, bounded, request)
        except OpsError as exc:
            refusal = (str(exc), exc.code, exc.status, exc.retry_after)
            sender.send(("refusal", *refusal, skipped, records.taken))
        else:
            sender.send(("reply", dict(reply), skipped, records.taken))
    sender.close()


class _Records(logging.Handler):
    """A child's log records, made picklable for the worker."""

    def __init__(self) -> None:
        super().__init__()
        self.taken: list[logging.LogRecord] = []

    @override
    def emit(self, record: logging.LogRecord) -> None:
        # The message is formatted here: its arguments and traceback may not pickle.
        record.msg = record.getMessage()
        record.args = None
        if record.exc_info:
            record.exc_text = logging.Formatter().formatException(record.exc_info)
            record.exc_info = None
        self.taken.append(record)
