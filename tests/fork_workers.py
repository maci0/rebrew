"""Run a collected suite on forked workers, so one collection serves all of them.

pytest-xdist starts fresh interpreters: each worker imports and collects the
whole suite (about 11 CPU-s), and a 32-CPU host paid that 34 times, more than
the tests themselves cost. :class:`ForkWorkers` collects once in the
controller, then forks; the workers share the imported modules and test items
copy-on-write. ``tests/pytest_ansi_env.py`` picks it for full-suite runs on
Linux (``--fork-workers``) and leaves xdist to the other platforms and to an explicit ``-n``.

The controller hands out runs of consecutive tests, large ones first and
single tests at the end, so module fixtures stay together and no worker idles
long. A worker asks for more while its last test is still queued: a test must
know its successor to decide which fixtures to tear down. Reports travel as
pytest's serialized form and are replayed on the controller's hooks, so the
terminal, junit, cache and ``--maxfail`` plugins see an ordinary session. A
worker that dies fails the test it was running, and a fresh fork takes over the
rest of its tests. A passed test's reports skip pytest's serialized form, which
exists to carry a failure's traceback, and cross as pickled objects.

Workers name themselves the way xdist's do (``PYTEST_XDIST_WORKER``, a
``popen-gwN`` base temp), which is what :mod:`session_cache` reads.
"""

from __future__ import annotations

import atexit
import gc
import os
import signal
import sys
import traceback
import warnings
from collections import deque
from multiprocessing.connection import Pipe, wait
from typing import Any

import pytest

#: A chunk is the remaining tests over this many times the worker count.
_CHUNK_DIVISOR = 4
#: How long a worker may take to tear down its session fixtures and exit.
_EXIT_GRACE_SECONDS = 60


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--fork-workers",
        type=int,
        default=0,
        metavar="N",
        help="Collect once, then run the tests on N forked workers (Linux)",
    )


def pytest_configure(config: pytest.Config) -> None:
    if config.option.fork_workers > 0 and not config.option.collectonly:
        config.pluginmanager.register(
            ForkWorkers(config, config.option.fork_workers), "fork-workers"
        )


def supported() -> bool:
    """Whether forking a process with the suite's native modules loaded is safe here."""
    return sys.platform == "linux"


class _Worker:
    def __init__(self, name: str, pid: int, pipe: Any) -> None:
        self.name = name
        self.pid = pid
        self.pipe = pipe
        #: Tests sent and not reported finished, in run order.
        self.pending: deque[int] = deque()
        self.finished = False


class ForkWorkers:
    """Controller-side plugin that replaces pytest's serial run loop."""

    def __init__(self, config: pytest.Config, count: int) -> None:
        self._config = config
        self._count = count
        self._started = 0
        self._workers: dict[Any, _Worker] = {}
        #: ``[start, stop)`` ranges of tests no worker holds.
        self._ranges: deque[tuple[int, int]] = deque()

    @pytest.hookimpl(tryfirst=True)
    def pytest_runtestloop(self, session: pytest.Session) -> bool | None:
        if session.testsfailed and not session.config.option.continue_on_collection_errors:
            return None  # pytest's own loop words the collection-error interrupt
        if not session.items:
            return None
        self._ranges.append((0, len(session.items)))
        for item in session.items:
            _ = item.location  # cached, and otherwise worked out here and in a worker
        # The workers' base temps are its children; the first call creates it.
        _tmp_path_factory(self._config).getbasetemp()
        try:
            for _ in range(min(self._count, len(session.items))):
                self._start(session)
            while self._workers:
                for pipe in wait(list(self._workers)):
                    self._receive(session, self._workers[pipe])
                    if session.shouldfail:
                        raise session.Failed(session.shouldfail)
                    if session.shouldstop:
                        raise session.Interrupted(session.shouldstop)
        finally:
            self._stop()
        return True

    def _start(self, session: pytest.Session) -> None:
        name = f"gw{self._started}"
        self._started += 1
        ours, theirs = Pipe()
        sys.stdout.flush()
        sys.stderr.flush()
        with warnings.catch_warnings():
            # Collection may leave a library's idle pool thread behind; the
            # libraries that do reset their pools in the child.
            warnings.simplefilter("ignore", DeprecationWarning)
            pid = os.fork()
        if pid == 0:
            status = 1
            try:
                ours.close()
                for other in self._workers:
                    other.close()
                _work(session, theirs, name, self._count)
                status = 0
            except BaseException:
                traceback.print_exc(file=sys.__stderr__)
            finally:
                os._exit(status)
        theirs.close()
        worker = _Worker(name, pid, ours)
        self._workers[ours] = worker
        self._send_more(worker)

    def _take(self) -> list[int]:
        """The next chunk of unassigned tests; empty when none are left."""
        if not self._ranges:
            return []
        start, stop = self._ranges.popleft()
        remaining = stop - start + sum(end - begin for begin, end in self._ranges)
        size = max(1, remaining // (_CHUNK_DIVISOR * self._count))
        if start + size < stop:
            self._ranges.appendleft((start + size, stop))
        return list(range(start, min(stop, start + size)))

    def _send_more(self, worker: _Worker) -> None:
        chunk = self._take()
        worker.pending.extend(chunk)
        worker.pipe.send(chunk)

    def _receive(self, session: pytest.Session, worker: _Worker) -> None:
        try:
            kind, *payload = worker.pipe.recv()
        except EOFError, ConnectionResetError:
            self._reap(session, worker)
            return
        hook = self._config.hook
        if kind == "more":
            self._send_more(worker)
        elif kind == "warning":
            message, when, nodeid, location = payload
            hook.pytest_warning_recorded.call_historic(
                kwargs={
                    "warning_message": message,
                    "when": when,
                    "nodeid": nodeid,
                    "location": location,
                }
            )
        elif kind == "finished":
            # Reaped here: a process a test left behind can hold the pipe open.
            worker.finished = True
            self._reap(session, worker)
        else:
            index, reports = payload
            worker.pending.remove(index)
            item = session.items[index]
            hook.pytest_runtest_logstart(nodeid=item.nodeid, location=item.location)
            for data in reports:
                report = (
                    data
                    if isinstance(data, pytest.TestReport)
                    else hook.pytest_report_from_serializable(config=self._config, data=data)
                )
                item.ihook.pytest_runtest_logreport(report=report)
            hook.pytest_runtest_logfinish(nodeid=item.nodeid, location=item.location)

    def _reap(self, session: pytest.Session, worker: _Worker) -> None:
        """Collect an exited worker; after a crash, fail its test and replace it."""
        del self._workers[worker.pipe]
        worker.pipe.close()
        _pid, status = os.waitpid(worker.pid, 0)
        if worker.finished and status == 0:
            return
        code = os.waitstatus_to_exitcode(status)
        cause = f"signal {signal.Signals(-code).name}" if code < 0 else f"exit status {code}"
        if not worker.pending:
            raise RuntimeError(f"test worker {worker.name} failed outside a test: {cause}")
        index = worker.pending.popleft()
        item = session.items[index]
        report = pytest.TestReport(
            nodeid=item.nodeid,
            location=item.location,
            keywords={},
            outcome="failed",
            longrepr=f"worker {worker.name} died ({cause}) while running {item.nodeid}",
            when="call",
        )
        self._config.hook.pytest_runtest_logstart(nodeid=item.nodeid, location=item.location)
        item.ihook.pytest_runtest_logreport(report=report)
        self._config.hook.pytest_runtest_logfinish(nodeid=item.nodeid, location=item.location)
        self._ranges.extendleft((rest, rest + 1) for rest in reversed(worker.pending))
        if self._ranges:
            self._start(session)

    def _stop(self) -> None:
        """Terminate the workers an interrupted run leaves behind."""
        for pipe, worker in self._workers.items():
            os.kill(worker.pid, signal.SIGTERM)
            pipe.close()
        for worker in self._workers.values():
            os.waitpid(worker.pid, 0)
        self._workers.clear()


class _Reporter:
    """Worker-side plugin that sends each test's reports and warnings to the controller."""

    def __init__(self, config: pytest.Config, pipe: Any) -> None:
        self._config = config
        self._pipe = pipe
        self.reports: list[Any] = []

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        if type(report) is pytest.TestReport and report.passed and report.longrepr is None:
            self.reports.append(report)
            return
        self.reports.append(
            self._config.hook.pytest_report_to_serializable(config=self._config, report=report)
        )

    def pytest_warning_recorded(
        self, warning_message: Any, when: str, nodeid: str, location: Any
    ) -> None:
        # Only the text crosses: a warning's arguments, category or source may not pickle.
        plain = warnings.WarningMessage(
            f"{warning_message.category.__name__}: {warning_message.message}",
            UserWarning,
            warning_message.filename,
            warning_message.lineno,
        )
        self._pipe.send(("warning", plain, when, nodeid, location))


def _tmp_path_factory(config: Any) -> Any:
    return config._tmp_path_factory


def _detach(config: pytest.Config, name: str, count: int) -> None:
    """Make the forked pytest a worker: no reporting plugins, own capture files and base temp."""
    os.environ["PYTEST_XDIST_WORKER"] = name
    os.environ["PYTEST_XDIST_WORKER_COUNT"] = str(count)
    manager = config.pluginmanager
    for plugin in list(manager.get_plugins()):
        if isinstance(plugin, ForkWorkers) or type(plugin).__name__ in {
            "TerminalReporter",
            "LogXML",
        }:
            manager.unregister(plugin)
    # The controller's capture files are shared through the fork: one offset, one length.
    capture = manager.getplugin("capturemanager")
    if capture is not None:
        capture.stop_global_capturing()
        capture.start_global_capturing()
    factory = _tmp_path_factory(config)
    base = factory.getbasetemp() / f"popen-{name}"
    base.mkdir(mode=0o700)
    factory._basetemp = base


def _work(session: Any, pipe: Any, name: str, count: int) -> None:
    """Run the tests the controller sends until it sends none, then tear the session down."""
    config = session.config
    _detach(config, name, count)
    reporter = _Reporter(config, pipe)
    # Registering replays historic hooks: warnings from collection are the controller's.
    config.hook.pytest_warning_recorded._call_history.clear()
    config.pluginmanager.register(reporter, "fork-reporter")
    # Expired base temps are the controller's to delete, not every worker's.
    atexit.unregister(_tmp_path_factory(config)._exit_stack.close)
    queue: deque[int] = deque(pipe.recv())
    more = bool(queue)
    while queue:
        index = queue.popleft()
        while more and not queue:
            pipe.send(("more",))
            chunk = pipe.recv()
            queue.extend(chunk)
            more = bool(chunk)
        item = session.items[index]
        config.hook.pytest_runtest_protocol(
            item=item, nextitem=session.items[queue[0]] if queue else None
        )
        pipe.send(("ran", index, reporter.reports))
        reporter.reports = []
    signal.alarm(_EXIT_GRACE_SECONDS)
    pipe.send(("finished",))
    atexit._run_exitfuncs()
    gc.unfreeze()
