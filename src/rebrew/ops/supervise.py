"""Supervised children: an op that parses tenant data runs in a process of its own.

The worker forks each such call from a fork server (``multiprocessing``'s
``forkserver`` start method): a separate interpreter that imports
:data:`PRELOAD` once and then only forks.  It never serves a request and runs
one thread, so a child inherits no lock another thread held.  The child sets
its op's :class:`Ceilings` (``RLIMIT_CPU``, ``RLIMIT_AS``) and answers through
the dispatcher's own :func:`rebrew.ops.run_parsed`, so its reply and its
refusals are the ones the worker process would give.  The op's deadline still
holds: the worker kills the child when the call is cancelled or past it.

A child that dies by a ceiling or a signal answers 422 ``resource-limit``,
naming the ceiling; one that exits otherwise without an answer is the
engine's failure (500).  See ``docs/rfc/001-supervised-tenant-parsers.md``.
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
from typing import TYPE_CHECKING, Any
lazy from collections.abc import Callable, Mapping

from rebrew.ops.core import RESOURCE_LIMIT, OpsError, check_cancelled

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
logger = logging.getLogger(__name__)

#: Exit status of a child whose op ran out of its address space (``MemoryError``).
ADDRESS_SPACE_EXIT = 75
#: Seconds past the CPU ceiling's ``SIGXCPU`` before the kernel's ``SIGKILL``.
CPU_HARD_GRACE_SECONDS = 1
#: Seconds between the worker's checks of a running child's call for its deadline.
POLL_SECONDS = 0.5


@dataclass(frozen=True)
class Ceilings:
    """What one call of an op may use in its child: CPU seconds and bytes of address space."""

    cpu_seconds: int
    address_space_bytes: int


#: ``rebrew.skeleton``: one call measured 16 ms CPU and a 139 MiB address-space peak in its
#: child, 137 MiB of it the fork server's preloaded modules.  Provisional until the ceilings
#: are measured on the corpus's largest inputs.
SKELETON_CEILINGS = Ceilings(cpu_seconds=30, address_space_bytes=512 << 20)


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
    context = _context()
    receiver, sender = context.Pipe(duplex=False)
    child = context.Process(
        target=_child_main,
        args=(sender, config, name, run, ceilings, request, answer),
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
            child.kill()
        child.join()
        receiver.close()
    if message is None:
        raise _without_answer(name, ceilings, child.exitcode)
    if message[0] == "reply":
        reply: Mapping[str, Any] = message[1]
        return reply
    _kind, detail, code, status, retry_after = message
    raise OpsError(detail, code=code, status=status, retry_after=retry_after)


def _without_answer(name: str, ceilings: Ceilings, exitcode: int | None) -> OpsError:
    """The refusal of a child that ended without an answer, by how it ended."""
    if exitcode == ADDRESS_SPACE_EXIT:
        detail = (
            f"{name} exceeded its address-space ceiling of {ceilings.address_space_bytes} bytes"
        )
    elif exitcode in (-signal.SIGXCPU, -signal.SIGKILL):
        detail = f"{name} exceeded its CPU-time ceiling of {ceilings.cpu_seconds} s"
    elif exitcode is not None and exitcode < 0:
        detail = (
            f"{name} ended by signal {-exitcode} under its ceilings of {ceilings.cpu_seconds} s "
            f"CPU time and {ceilings.address_space_bytes} bytes of address space"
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
) -> None:
    """Answer one call in the child under *ceilings* and send the answer to the worker."""
    resource.setrlimit(
        resource.RLIMIT_CPU, (ceilings.cpu_seconds, ceilings.cpu_seconds + CPU_HARD_GRACE_SECONDS)
    )
    resource.setrlimit(
        resource.RLIMIT_AS, (ceilings.address_space_bytes, ceilings.address_space_bytes)
    )

    def bounded(config: WorkerConfig, request: Any) -> Mapping[str, Any]:
        try:
            return run(config, request)
        except MemoryError:
            # Nothing more can be allocated reliably, not even the answer: the exit status says it.
            os._exit(ADDRESS_SPACE_EXIT)

    try:
        reply = answer(config, name, bounded, request)
    except OpsError as exc:
        sender.send(("refusal", str(exc), exc.code, exc.status, exc.retry_after))
    else:
        sender.send(("reply", dict(reply)))
    sender.close()
