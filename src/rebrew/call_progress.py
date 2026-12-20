"""call_progress.py – The counted progress a long command reports to the process that started it.

``rebrew verify`` and ``rebrew build round-trip`` report how many functions of
how many they have finished: one JSON line ``{"done": N, "total": M}`` per
update, written to the file descriptor :data:`PROGRESS_FD_ENV` names, at most
one every :data:`WRITE_INTERVAL_SECONDS` and always the final count.  The op
worker (:mod:`rebrew.ops`) starts them with a pipe there (:class:`ProgressPipe`)
and relays each new count to its caller.  Without the variable nothing is
written.  The counts are the command's own: a function is done once its
verdict (or its splice) is settled, never by elapsed time.
"""

import threading
from dataclasses import dataclass, field
lazy import json
lazy import os
lazy import time

from rebrew.errors import ConfigError

#: Names the file descriptor a command writes its progress lines to.
PROGRESS_FD_ENV = "REBREW_PROGRESS_FD"

#: Least seconds between two written counts; the final count is always written.
WRITE_INTERVAL_SECONDS = 0.5

#: Longest progress line a reader keeps; a longer one is dropped.
MAX_LINE_BYTES = 4096

#: Bytes read from the pipe per read call.
_READ_BYTES = 65536


@dataclass
class ProgressReporter:
    """Writes a command's counts to its parent's pipe; inert without one.

    ``report`` is safe for concurrent callers: ``rebrew verify --jobs N``
    drains workers on one thread today, but ``fd`` / ``_last`` are one
    check-then-act (interval gate, write, clear-on-OSError), so two threads
    reporting the same reporter would race those fields without a lock.
    """

    fd: int | None
    _last: float | None = field(default=None, init=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    @classmethod
    def from_environment(cls) -> ProgressReporter:
        """The reporter :data:`PROGRESS_FD_ENV` names, or an inert one when it is unset.

        Raises :class:`ConfigError` when the variable names no open file descriptor.
        """
        value = os.environ.get(PROGRESS_FD_ENV)
        if value is None:
            return cls(None)
        try:
            # Strict decimal (as in the cfg-effective validator): bare int()
            # reads "1_0"/non-ASCII digits as an unnamed descriptor.
            from rebrew.utils import parse_decimal_int

            fd = parse_decimal_int(value)
            os.fstat(fd)
        except ValueError, OverflowError, OSError:
            raise ConfigError(
                f"{PROGRESS_FD_ENV} must name an open file descriptor, got {value!r}"
            ) from None
        # A full pipe drops the update rather than stall the command; the
        # reader keeps only the newest count.
        os.set_blocking(fd, False)
        return cls(fd)

    def report(self, done: int, total: int) -> None:
        """Write ``done`` of ``total``; a count with no total, or one too soon after the last, is skipped."""
        # Mirror :func:`_count`: bool is not a count, and a done outside
        # ``[0, total]`` is dropped by the parent — including a final
        # ``done == total + 1`` overshoot that would otherwise never land.
        # Hold the lock for the ``fd`` read too: a peer report clears it on
        # OSError, and an unlocked outer ``None`` check is a data race under
        # free threading (same discipline as lint's ``_LazyPathSet``).
        if type(total) is not int or type(done) is not int or total < 1 or not 0 <= done <= total:
            return
        with self._lock:
            if self.fd is None:
                return
            now = time.monotonic()
            if (
                done < total
                and self._last is not None
                and now - self._last < WRITE_INTERVAL_SECONDS
            ):
                return
            try:
                os.write(
                    self.fd,
                    f'{{"done": {done}, "total": {total}}}\n'.encode("ascii"),
                )
            except BlockingIOError:
                return
            except OSError:
                # Reader gone (call ended or cancelled); the result does not
                # depend on a watcher.
                self.fd = None
                return
            self._last = now


class ProgressPipe:
    """The pipe a parent hands a child command as :data:`PROGRESS_FD_ENV`, and the newest count read from it.

    ``poll`` / ``close`` / ``close_write`` share one lock: a supervisor that
    relays on one thread and closes from another (or double-closes) must not
    race ``_read`` / ``_write_open`` into a double-close or a read of ``-1``.
    """

    def __init__(self) -> None:
        self._read, self.write_fd = os.pipe()
        try:
            os.set_blocking(self._read, False)
        except BaseException:
            # No object exists for a caller to close, so both ends go here.
            os.close(self._read)
            os.close(self.write_fd)
            raise
        self._write_open = True
        self._pending = b""
        self._forwarded: tuple[int, int] | None = None
        self._lock = threading.Lock()

    def close_write(self) -> None:
        """Close the parent's copy of the write end, once the child holds its own."""
        with self._lock:
            if self._write_open:
                self._write_open = False
                os.close(self.write_fd)

    def close(self) -> None:
        """Close both ends.  A second close is a no-op: the read number may
        already name another owner's descriptor by then."""
        # Close each end even if the other fails, so a failed write-end close
        # cannot strand the read fd in a long-lived worker.
        try:
            self.close_write()
        finally:
            with self._lock:
                if self._read >= 0:
                    read, self._read = self._read, -1
                else:
                    read = -1
            if read >= 0:
                os.close(read)

    def poll(self) -> tuple[int, int] | None:
        """The newest valid ``(done, total)`` written since the last poll, or ``None`` when it did not change."""
        newest: tuple[int, int] | None = None
        with self._lock:
            if self._read < 0:
                return None
            while True:
                try:
                    chunk = os.read(self._read, _READ_BYTES)
                except BlockingIOError:
                    break
                except OSError:
                    # Closed underfoot or the fd was revoked; treat as EOF.
                    break
                if not chunk:
                    break
                *lines, self._pending = (self._pending + chunk).split(b"\n")
                if len(self._pending) > MAX_LINE_BYTES:
                    self._pending = b""
                for line in lines:
                    count = _count(line)
                    if count is not None:
                        newest = count
            if newest is None or newest == self._forwarded:
                return None
            self._forwarded = newest
            return newest


def _count(line: bytes) -> tuple[int, int] | None:
    """The ``(done, total)`` of one progress line, or ``None`` for a line that is not one."""
    if len(line) > MAX_LINE_BYTES:
        return None
    try:
        payload = json.loads(line)
    except ValueError:
        return None
    if not isinstance(payload, dict):
        return None
    done, total = payload.get("done"), payload.get("total")
    if type(done) is not int or type(total) is not int or not 0 <= done <= total or total < 1:
        return None
    return done, total
