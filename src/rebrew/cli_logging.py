"""Typer-free CLI logging configuration and redacting formatter.

Shared by ``rebrew.cli`` (full Typer command path) and
``rebrew.app.main._fast_prepare_run`` (fast dispatch path) so fast commands
(``status --json``, ``lint --json``, ``todo --json``, ``data status --json``,
``build driver``) install UTC redacting logging without importing ``typer``.
"""

from __future__ import annotations

import logging
import os
import sys
import threading
import time
import warnings
from typing import Any, Literal, override

lazy from rebrew.config import DEFAULT_LOG_LEVEL, ConfigError, parse_env_log_level
lazy from rebrew.telemetry import current_trace_id
lazy from rebrew.utils import console, error_text, escape_log_text, untrusted_text

#: Timestamp format shared by every log line.  UTC is forced in
#: :func:`configure_logging`; the default converter is localtime, so a host in
#: a DST zone stamps verbose logs with a wall clock that jumps or repeats and
#: disagrees with CI.  Match status/verify metadata, which label UTC.
LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"
LOG_DATE_FORMAT = "%Y-%m-%d %H:%M:%S UTC"


class _RedactingFormatter(logging.Formatter):
    """``LOG_FORMAT`` formatter that keeps one record on one safe line.

    Library warnings interpolate paths and exceptions (``%s`` args) straight
    into the record message; the ops/dashboard handlers already escape this
    via ``escape_log_text``, but the CLI root handler installed by
    :func:`configure_logging` did not, so ``/home/<user>/...``, an email, or a
    ``?token=`` URL query in a warning survived verbatim in retained logs,
    and a newline, bidi override or terminal ESC in a binary- or
    remote-derived name forged a second log line or drove the terminal.

    Inside a span (a supervised child's command, a remote-compile caller)
    the line also carries ``trace_id=<id>``, matching the servers'
    correlated form, so a library warning raised during the command pivots
    to the exported span instead of only to its timestamp. A record
    replayed from a supervised child carries the id its emit captured
    (``rebrew_trace_id``); the worker re-emitting it has no open span.
    """

    @override
    def format(self, record: logging.LogRecord) -> str:
        line = escape_log_text(super().format(record))
        trace_id = getattr(record, "rebrew_trace_id", None)
        if not trace_id:
            trace_id = current_trace_id()
        if trace_id and trace_id != "-":
            line = f"trace_id={trace_id} {line}"
        return line


class _TerminalHandler(logging.Handler):
    """Print a record the way commands print their own ``warning:`` lines.

    Someone at a terminal reads the message, not a log: the stamp, the logger
    name and the traceback stay in redirected output. ``-v`` adds the logger
    name. Printing through the shared console keeps a running progress bar
    whole. A repeated message prints once.
    """

    def __init__(self) -> None:
        super().__init__()
        self._printed: set[str] = set()

    @override
    def emit(self, record: logging.LogRecord) -> None:
        try:
            label = record.levelname.lower()
            style = {"warning": "yellow", "error": "red", "critical": "red"}.get(label, "dim")
            text = record.getMessage()
            if effective_log_level() < logging.WARNING:
                text = f"{record.name}: {text}"
            if record.exc_info and record.exc_info[1] is not None:
                error = record.exc_info[1]
                text += f" ({type(error).__name__}: {error})"
            if text in self._printed:
                return
            self._printed.add(text)
            console.print(
                f"[{style}]{label}:[/{style}] {error_text(untrusted_text(escape_log_text(text)))}",
                highlight=False,
            )
        except Exception:
            self.handleError(record)


#: Verbosity flags recorded so far, keyed by flag. Umbrella and injected
#: per-command ``--verbose``/``--quiet`` both land here, so ``rebrew -vv diff``
#: and ``rebrew diff -vv`` agree and neither resets the other.
_verbosity: dict[str, int] = {"verbose": 0, "quiet": 0}
_log_level: int = logging.WARNING
#: The root handler this module installed; an embedding program's own is never here.
_root_handler: logging.Handler | None = None
_verbosity_lock = threading.Lock()


def effective_log_level() -> int:
    """The level the last :func:`configure_logging` call resolved to."""
    with _verbosity_lock:
        return _log_level


def reset_verbosity() -> None:
    """Forget the verbosity flags recorded so far.

    :func:`rebrew.cli.run_cli` calls this before each run so a long-lived
    process that drives two commands in a row (an embedding app, a test) does
    not carry the first command's ``-v`` into the second.
    """
    global _log_level
    with _verbosity_lock:
        _verbosity["verbose"] = 0
        _verbosity["quiet"] = 0
        _log_level = logging.WARNING


def configure_logging(verbose: int = 0, *, quiet: bool = False) -> None:
    """Set the root log level from the verbosity flags, in UTC.

    The first call installs the root handler. A later one, from a flag written
    after the command, changes the level unless another program owns the root.
    """
    global _log_level, _root_handler
    with _verbosity_lock:
        if quiet:
            _verbosity["quiet"] = 1
        if verbose > 0:
            _verbosity["verbose"] = verbose
        if _verbosity["quiet"]:
            level = logging.WARNING
        elif _verbosity["verbose"] >= 2:
            level = logging.DEBUG
        elif _verbosity["verbose"] == 1:
            level = logging.INFO
        else:
            raw_env = os.environ.get("REBREW_LOG_LEVEL", "")
            if not raw_env.strip():
                level = logging.WARNING
            else:
                try:
                    level = parse_env_log_level(raw_env, default=DEFAULT_LOG_LEVEL)
                except ConfigError as exc:
                    # Warn and keep the default rather than exit: `rebrew cfg effective`
                    # is the command that names the bad knob, and it is unusable while
                    # every run aborts on one.
                    console.print(f"[yellow]warning:[/yellow] {error_text(untrusted_text(exc))}")
                    level = DEFAULT_LOG_LEVEL
        _log_level = level
    root = logging.getLogger()
    unconfigured = not root.handlers
    if console.is_terminal:
        logging.basicConfig(handlers=[_TerminalHandler()], level=level)
    else:
        logging.basicConfig(format=LOG_FORMAT, datefmt=LOG_DATE_FORMAT, level=level)
    if unconfigured:
        _root_handler = next(iter(root.handlers), None)
    elif _root_handler in root.handlers:
        root.setLevel(level)
    # basicConfig is a no-op when root already has handlers; still force UTC
    # on whatever formatter is installed so a prior localtime config cannot
    # leak into -v output, and swap a pre-existing plain formatter for the
    # redacting one so its lines redact too.
    for handler in logging.root.handlers:
        formatter = handler.formatter
        if formatter is not None:
            formatter.converter = time.gmtime
            formatter.datefmt = LOG_DATE_FORMAT
            if not isinstance(formatter, _RedactingFormatter):
                style_cls = type(formatter._style)
                style: Literal["%", "{", "$"] = (
                    "{"
                    if style_cls is logging.StrFormatStyle
                    else "$"
                    if style_cls is logging.StringTemplateStyle
                    else "%"
                )
                handler.setFormatter(
                    _RedactingFormatter(formatter._fmt, datefmt=formatter.datefmt, style=style)
                )
    # ``warnings.warn`` prints through ``warnings.showwarning`` straight to
    # stderr, bypassing the redacting formatter above: a library warning
    # interpolating a home path, email, or URL query from a binary/remote
    # name survived verbatim in retained output. Route it through the same
    # escape so the warning stream carries the same redaction as logs.
    # Idempotent per process: re-installing would wrap the wrapper.
    if getattr(warnings.showwarning, "_rebrew_redacting", False) is not True:

        def _redacting_showwarning(
            message: Warning | str,
            category: type[Warning],
            filename: str,
            lineno: int,
            file: Any = None,
            line: str | None = None,
        ) -> None:
            if file is None and console.is_terminal:
                # At a terminal a warning is a ``warning:`` line, as in _TerminalHandler.
                text = f"{filename}:{lineno}: " if effective_log_level() < logging.WARNING else ""
                console.print(
                    f"[yellow]warning:[/yellow] {error_text(untrusted_text(escape_log_text(f'{text}{message}')))}",
                    highlight=False,
                )
                return
            out = file if file is not None else sys.stderr
            # Escape parts, not the joined text: structural newlines stay
            # real, only carried text collapses to one safe line.
            text = f"{escape_log_text(f'{filename}:{lineno}: ')}{escape_log_text(f'{category.__name__}: {message}')}\n"
            if line:
                text += f"  {escape_log_text(line)}\n"
            out.write(text)

        _redacting_showwarning._rebrew_redacting = True  # ty: ignore[missing-attribute] -- marker attr on the stdlib hook
        warnings.showwarning = _redacting_showwarning  # ty: ignore[invalid-assignment] -- stdlib hook replacement
