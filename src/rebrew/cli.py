"""Shared CLI utilities for rebrew tools.

Provides common Typer options, config-loading helpers, and standardised
output / error helpers so that every tool gets consistent ``--target``
support, error reporting, VA parsing, and JSON output without boilerplate.

Usage in a tool::

    import typer
    from rebrew.cli import TargetOption, require_config, error_exit, json_print, parse_va

    app = typer.Typer()

    @app.callback(invoke_without_command=True)
    def main(target: str | None = TargetOption) -> None:
        cfg = require_config(target)
        ...
"""

from __future__ import annotations

import functools
import logging
import threading
from contextvars import ContextVar
from dataclasses import dataclass
from typing import override
lazy import copy
lazy import inspect
lazy import io
lazy import json
lazy import math
lazy import os
lazy import re
lazy import stat
lazy import sys
lazy import textwrap
lazy import unicodedata
lazy import warnings
lazy from collections.abc import Callable, Iterator
lazy from pathlib import Path
lazy from typing import Any, Literal, NoReturn, get_args

import typer
from typer.core import HAS_RICH, TyperCommand, TyperGroup
lazy from typer._click import globals as typer_click_globals
lazy from typer._click.core import Command as TyperBaseCommand
lazy from typer._click.core import Context as TyperContext
lazy from typer._click.core import Parameter as TyperParameter
lazy from typer._click.exceptions import BadOptionUsage
lazy from typer._click.exceptions import UsageError as TyperUsageError
lazy from typer.core import TyperOption
lazy from typer.models import OptionInfo, ParamMeta

from rebrew.cli_logging import (
    LOG_DATE_FORMAT as LOG_DATE_FORMAT,
)
from rebrew.cli_logging import (
    LOG_FORMAT as LOG_FORMAT,
)
from rebrew.cli_logging import (
    configure_logging as configure_logging,
)
from rebrew.cli_logging import (
    effective_log_level as effective_log_level,
)
from rebrew.cli_logging import (
    reset_verbosity as reset_verbosity,
)
lazy from rebrew import telemetry as telemetry
lazy from rebrew.config import DEFAULT_LOG_LEVEL as DEFAULT_LOG_LEVEL
lazy from rebrew.config import ConfigError as ConfigError
lazy from rebrew.config import (
    ConfigNotFoundError,
    ConfigWarning,
    ProjectConfig,
    find_root,
    load_config,
    reference_binaries,
    target_module,
)
lazy from rebrew.config import parse_env_log_level as parse_env_log_level
lazy from rebrew.help_layout import (
    EXIT_CODES_LINE,
    GLOBAL_TITLE,
    HelpPage,
    HelpRow,
    HelpSection,
    argument_row,
    help_color,
    help_width,
    option_row,
    order_options,
    render_help,
    summary_row,
    usage_text,
)
lazy from rebrew.metadata.bindings import (
    BindingConflictError,
    SourceBinding,
    find_source_binding_by_symbol,
    read_source_bindings,
)
lazy from rebrew.source.discovery import iter_sources
lazy from rebrew.utils import (
    console,
    error_text,
    make_stdout_console,
    parse_int_literal,
    process_env_locked,
    redact_log_personal_data,
    replace_lone_surrogates,
    snapshot_stdout_consoles,
    untrusted_ident,
    untrusted_literal,
    untrusted_text,
    when,
)
lazy from rebrew.utils import escape_log_text as escape_log_text
lazy from rebrew.workspace.va import VA_MAX

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Standardised exit codes
# ---------------------------------------------------------------------------

EXIT_OK = 0  # Success (all functions matched / no errors)
EXIT_MISMATCH = 1  # Actionable failure (fix your code)
EXIT_ERROR = 2  # Infrastructure error (build/config broken)
#: Exit status of a process killed by SIGPIPE (128 + 13), what a shell reports
#: for ``yes | head``.
EXIT_SIGPIPE = 141
#: Exit status after Ctrl+C (128 + SIGINT).
EXIT_INTERRUPTED = 130

TargetOption: str | None = typer.Option(
    None,
    "--target",
    "-t",
    help="Target name from rebrew-project.toml (default: project default target); a final --target lists targets.",
)


RootOption: Path | None = typer.Option(
    None,
    "--root",
    help="Project root directory (default: auto-detected from rebrew-project.toml).",
)


# Selection flags name different axes. ``--all`` is items in the selected
# target. ``--all-targets`` repeats the command for every configured target.
# ``--source-targets`` repeats it for targets bound to one source file.
# ``verify --no-cache`` skips saved verdicts for the selected functions.
ALL_TARGETS_HELP = (
    "Repeat this command for every configured target. "
    "Does not change which items each target selects. Excludes --target."
)
ALL_ITEMS_HELP_SUFFIX = " in the selected target. Does not select other targets."
GRADED_HELP = (
    "With --json, add graded_similarity, graded and the instruction counts to each compared row. "
    "Saved verdicts are not used"
)
NO_CACHE_HELP = (
    "Ignore the verification-result cache for selected functions. "
    "The compiler-object cache may still be reused."
)
EXPECTED_DIGEST_HELP = "Require the input digest from a reviewed preview"
CREATE_MISSING_HELP = "Create STUB files for catalog-known BinSync functions with no local source"
JOBS_HELP = "Parallel jobs (default: project.jobs, or 4)"
BUILT_IMAGE_HELP = "Built image (default: build/<target>)"
BUILT_IMAGE_REQUIRED_HELP = "Built image to compare"
TIER_HELP = "Flag sweep tier: quick, targeted, normal, thorough, or full"
CFLAGS_HELP = "Compiler flags (default: resolved metadata or project config)"
SIZE_HELP = "Target size in bytes (default: stored SIZE)"
DIR_HELP = "Restrict to this subdirectory of reversed_dir"
MODULE_HELP = "Restrict to one module (e.g. GAME)"
WATCH_FILE_HELP = "Re-run when the source file changes (terminal only; no --json)"
WATCH_TREE_HELP = "Re-run when any reversed .c file changes (terminal only; no --json)"
MIN_STRING_LEN_HELP = "Minimum string length to report"
MIN_TABLE_LEN_HELP = "Minimum number of entries to qualify as a dispatch table"
LINK_MAP_HELP = "MSVC link map for library data owners (default: raw_link's .map)"
SOURCE_TARGETS_HELP = (
    "Repeat this command for every target bound to the given source file. "
    "Unbound targets are skipped. Excludes --target and --all-targets."
)


def all_items_option(noun: str) -> Any:
    """``--all`` for one command: every eligible item in the selected target."""
    return typer.Option(False, "--all", help=f"Every {noun}{ALL_ITEMS_HELP_SUFFIX}")


AllTargetsOption: bool = typer.Option(
    False,
    "--all-targets",
    help=ALL_TARGETS_HELP,
)


def run_for_each_target(
    names: list[str],
    run_one: Any,
    *,
    json_mode: bool = False,
) -> int:
    """Run ``run_one(target_name)`` once per target and aggregate.

    Shared mechanics behind ``--all-targets``: the per-target run is usually
    the tool's own entry point re-invoked with ``target=<name>``.  One bad
    target must not discard the others' results, so ``typer.Exit`` and
    unexpected errors are caught per target and the WORST exit code is
    returned (0 all ok, 1 any mismatch, 2 any error).

    In JSON mode each run's stdout is captured and nested under a single
    ``{"targets": {name: <doc>}}`` envelope — the aggregate stays one
    parseable document instead of interleaved fragments.
    """
    import contextlib
    import io

    collected: dict[str, Any] = {}
    worst = 0
    for name in names:
        buf: Any = None
        captured: list[Any] = []
        failure = ""
        code = 0
        try:
            if json_mode:
                buf = io.StringIO()
                capture_token = _JSON_CAPTURE.set(captured)
                try:
                    with contextlib.redirect_stdout(buf):
                        run_one(name)
                finally:
                    _JSON_CAPTURE.reset(capture_token)
            else:
                if name != names[0]:
                    console.print()
                if len(names) > 1:
                    console.print(f"[bold]Target {untrusted_text(name)}[/bold]")
                run_one(name)
        except (typer.Exit, SystemExit) as exc:
            raw_code = exc.code if isinstance(exc, SystemExit) else exc.exit_code
            code = raw_code if type(raw_code) is int else EXIT_ERROR if raw_code else 0
            if code == EXIT_INTERRUPTED:
                raise
            worst = max(worst, code)
            if code:
                failure = f"target command exited with code {code}"
        except Exception as exc:
            log.warning("target %s failed", name, exc_info=True)
            worst = max(worst, EXIT_ERROR)
            code = EXIT_ERROR
            failure = f"{type(exc).__name__}: {exc}"
            if not json_mode:
                console.print(
                    f"[yellow]warning:[/yellow] target {untrusted_text(name)} failed:"
                    f" {untrusted_text(type(exc).__name__)}: {error_text(untrusted_text(exc))}"
                )
        if json_mode:
            raw = (buf.getvalue() if buf is not None else "").strip()
            if captured and (raw or len(captured) > 1):
                # Two documents, as concatenated text would have been.
                collected[name] = {"error": "target command emitted invalid JSON"}
                worst = max(worst, EXIT_ERROR)
            elif captured:
                collected[name] = captured[0]
            elif raw:
                try:
                    collected[name] = _decode_target_json(raw)
                except ValueError:
                    collected[name] = {"error": "target command emitted invalid JSON"}
                    worst = max(worst, EXIT_ERROR)
            else:
                collected[name] = {"error": failure} if failure else None
            if code == EXIT_ERROR and failure:
                collected[name] = {"error": failure, "result": collected[name]}
    if json_mode:
        envelope = {"targets": collected}
        if sys.stdout.isatty():
            json_print(_captured_value(envelope))
        else:
            _emit_json_text(_compact_text(envelope))
    return worst


def _decode_target_json(raw: str) -> Any:
    """Decode one target's ``--json`` output; ``ValueError`` when it is not JSON.

    ``msgspec`` decodes the document about twice as fast as :func:`json.loads`;
    anything it rejects goes through :func:`json.loads`, so both accept the
    same documents.
    """
    import msgspec

    try:
        return msgspec.json.decode(raw)
    except msgspec.DecodeError:
        return json.loads(raw)


def all_targets_run(
    *,
    target: str | None,
    all_targets: bool,
    json_mode: bool,
    run_one: Any,
    root: Path | None = None,
) -> bool:
    """Dispatch an ``--all-targets`` sweep; return True when it handled the run.

    Entry points call this first::

        if all_targets_run(
            target=target, all_targets=all_targets, json_mode=json_output,
            run_one=lambda n: main(..., target=n, all_targets=False),
        ):
            return

    Validates mutual exclusion of ``--target`` and ``--all-targets``, takes
    the target list from the project config, delegates to
    :func:`run_for_each_target`, and raises ``typer.Exit`` with the worst
    per-target code.  Returns False when the caller should run normally for
    a single target.
    """
    if not all_targets:
        return False
    if target is not None:
        error_exit(
            "--all-targets and --target are mutually exclusive; pick one target or sweep them all",
            json_mode=json_mode,
            kind="usage",
        )
    names = configured_target_names(root, json_mode=json_mode)
    if len(set(names)) != len(names):
        # A target repeated in all_targets would compile (and write STATUS)
        # twice; the second pass reports the first pass's work as its own.
        log.warning(
            "duplicate targets in all_targets: %s; running each once",
            ", ".join(sorted(set(names))),
        )
        names = list(dict.fromkeys(names))
    code = run_for_each_target(names, run_one, json_mode=json_mode)
    if code:
        raise typer.Exit(code=code)
    return True


SourceTargetsOption: bool = typer.Option(
    False,
    "--source-targets",
    help=SOURCE_TARGETS_HELP,
)


def configured_target_names(root: Path | None = None, *, json_mode: bool = False) -> list[str]:
    """Enumerate configured targets without loading the default target's settings."""
    from rebrew.workspace.config import WorkspaceConfigError, read_config

    resolved = require_root(root, json_mode=json_mode)
    try:
        document = read_config(resolved)
        targets = document.get("targets")
        if not isinstance(targets, dict) or not targets:
            raise ValueError("rebrew-project.toml has no [targets] section")
        return list(targets)
    except (OSError, ValueError, WorkspaceConfigError) as exc:
        error_exit(str(exc), json_mode=json_mode)


def source_targets_run(
    source: str | None,
    *,
    enabled: bool,
    target: str | None,
    all_targets: bool,
    json_mode: bool,
    run_one: Any,
    root: Path | None = None,
) -> bool:
    """Preflight exact source bindings before running a source-scoped target sweep.

    Unbound targets are explicit skips. Invalid configurations or bindings are
    errors, isolated from healthy targets; an entirely unbound scope fails.
    """
    if not enabled:
        return False
    if target is not None or all_targets:
        error_exit(
            "--source-targets excludes --target and --all-targets",
            json_mode=json_mode,
            kind="usage",
        )
    path = Path(source).resolve() if source else None
    if path is None or not path.is_file():
        error_exit("--source-targets requires an existing source file", json_mode=json_mode)
    try:
        # Stat fingerprint instead of re-reading the source per target. A
        # same-size same-mtime rewrite is the accepted residual, as with the
        # include-closure fingerprint in compiler.cache.
        _st = path.stat()
        source_stamp = (_st.st_mtime_ns, _st.st_size, _st.st_ino, _st.st_ctime_ns)
    except OSError as exc:
        error_exit(str(exc), json_mode=json_mode)

    def _source_changed() -> bool:
        try:
            _s = path.stat()
        except OSError:
            return True
        return (_s.st_mtime_ns, _s.st_size, _s.st_ino, _s.st_ctime_ns) != source_stamp

    resolved = require_root(root, json_mode=json_mode)
    names = configured_target_names(resolved, json_mode=json_mode)
    plans: dict[str, dict[str, Any]] = {}
    for name in names:
        try:
            cfg = load_config(root=resolved, target=name)
            bindings = read_source_bindings(
                path,
                target_name=target_module(cfg),
                metadata_dir=cfg.metadata_dir,
                project_root=resolved,
            )
            bound = any(row.is_function for row in bindings)
            plans[name] = (
                {} if bound else {"skipped": "source has no function binding for this target"}
            )
        except (OSError, ValueError) as exc:
            plans[name] = {"error": str(exc)}
    if _source_changed():
        error_exit("source changed during target preflight; retry", json_mode=json_mode)

    def run(name: str) -> None:
        plan = plans[name]
        if plan:
            if json_mode:
                json_print(plan)
            else:
                console.print(untrusted_text(next(iter(plan.values()))))
            if "error" in plan:
                raise typer.Exit(code=EXIT_ERROR)
            return
        if _source_changed():
            error_exit("source changed after target preflight; retry", json_mode=json_mode)
        run_one(name)

    code = run_for_each_target(names, run, json_mode=json_mode)
    if not any(not plan for plan in plans.values()) and not code:
        code = EXIT_MISMATCH
    if code:
        raise typer.Exit(code=code)
    return True


#: Remedy carried in the error object's ``hint`` when no project config is found.
_MISSING_PROJECT_HINT = "Run rebrew inside a project directory, or create one with 'rebrew init'."


def require_config(
    target: str | None = None,
    *,
    json_mode: bool = False,
    root: Path | None = None,
) -> ProjectConfig:
    """Load the project config, exiting with a user-friendly error on failure."""
    try:
        cfg = load_config(root=root, target=target)
    except ConfigNotFoundError as exc:
        error_exit(str(exc), json_mode=json_mode, code=EXIT_ERROR, hint=_MISSING_PROJECT_HINT)
    except FileNotFoundError as exc:
        error_exit(str(exc), json_mode=json_mode, code=EXIT_ERROR)
    except (KeyError, ValueError) as exc:
        error_exit(f"Config error: {exc}", json_mode=json_mode, code=EXIT_ERROR)
    return cfg


def require_root(root: Path | None = None, *, json_mode: bool = False) -> Path:
    """Return *root* if supplied, else find the enclosing Rebrew project.

    An explicit root must be an existing directory. Writers report any
    permission error when they attempt to write there.
    """
    if root is not None:
        resolved = root.resolve()
        if not resolved.exists():
            error_exit(f"--root does not exist: {resolved}", json_mode=json_mode, code=EXIT_ERROR)
        if not resolved.is_dir():
            error_exit(
                f"--root must be a directory, not a file: {resolved}",
                json_mode=json_mode,
                code=EXIT_ERROR,
            )
        return resolved
    try:
        return find_root()
    except ConfigNotFoundError as exc:
        error_exit(str(exc), json_mode=json_mode, code=EXIT_ERROR, hint=_MISSING_PROJECT_HINT)


def refuse_reference_binary_output(output: Path, *, json_mode: bool = False) -> None:
    """Exit when *output* resolves to any configured target's reference binary."""
    try:
        protected = reference_binaries()
    except (OSError, ValueError) as exc:
        error_exit(f"Config error: {exc}", json_mode=json_mode, code=EXIT_ERROR)
    if output.resolve() in protected:
        error_exit("--output must not replace a configured reference binary", json_mode=json_mode)


# ---------------------------------------------------------------------------
# Standardised output helpers
# ---------------------------------------------------------------------------


def _output_choice_from(ctx: TyperContext | None) -> str:
    """The root ``--output`` value visible from *ctx*, or ``auto``."""
    while ctx is not None:
        params = ctx.params or {}
        if "output_format" in params and params["output_format"] is not None:
            return str(params["output_format"])
        ctx = ctx.parent
    return "auto"


def _value_option_names(ctx: TyperContext | None) -> set[str]:
    """Option spellings in *ctx* and its parents that consume the next token."""
    names: set[str] = set()
    while ctx is not None:
        for param in getattr(ctx.command, "params", ()):
            if not getattr(param, "is_flag", False) and not getattr(param, "count", False):
                names.update(getattr(param, "opts", ()))
                names.update(getattr(param, "secondary_opts", ()))
        ctx = ctx.parent
    return names


def _invocation_value_names(ctx: TyperContext | None) -> set[str]:
    """Value options from a live context, or the last parsed command."""
    if ctx is not None:
        return _value_option_names(ctx)
    with _invocation_lock:
        return set(_invocation_value_options)


_OUTPUT_FORMAT_CHOICES = frozenset({"auto", "text", "json"})

#: Short flags click accepts bundled in one token (``-vq``, ``-vojson``).
GLOBAL_SHORT_FLAGS = frozenset("vqhV")


def bundled_short(token: str) -> tuple[bool, str | None, bool]:
    """Split a bundled short token into (known, attached ``-o`` value, consumes-next).

    Click bundles single-letter flags: ``-vq`` is ``-v -q`` and ``-vojson``
    is ``-v -ojson``; a trailing ``-o`` (``-vo``) takes the next token as
    its value. ``-o``/``-V``/``-h`` stop options after them. ``(False, ...)``
    covers anything click would reject as an option rather than a command.
    """
    if len(token) < 3 or token[0] != "-" or token[1] == "-":
        return (False, None, False)
    attached: str | None = None
    consumes_next = False
    chars = token[1:]
    for position, char in enumerate(chars):
        if char == "o":
            rest = chars[position + 1 :]
            if rest:
                attached = rest.removeprefix("=")
            else:
                consumes_next = True
            break
        if char not in GLOBAL_SHORT_FLAGS:
            return (False, None, False)
        if char in "hV":
            break
    return (True, attached, consumes_next)


def attached_output_value(token: str) -> str | None:
    """``-o`` value glued in *token* (``-ojson``, ``-vo=json``), else ``None``.

    ``None`` also covers a trailing bundled ``-o`` (``-vo``), whose value is
    the next token.
    """
    if token.startswith("-o") and len(token) > 2 and not token.startswith("--"):
        return token[2:].removeprefix("=")
    known, attached, _ = bundled_short(token)
    return attached if known else None


_GLOBAL_VALUE_FLAGS = frozenset({"--output", "-o"})
_GLOBAL_SINGLE_TOKENS = frozenset(
    {
        "--verbose",
        "-v",
        "--quiet",
        "-q",
        "--no-color",
        "--no-input",
        "--help",
        "-h",
        "--version",
        "-V",
    }
)


def _only_global_tokens(args: list[str]) -> bool:
    """True when *args* holds only global flags (values included), no command.

    ``--help``/``--version`` still count: a bare group plus eager flags falls
    through to click's normal eager handling once ``--help`` is appended, and
    ``--version`` keeps winning exactly as the root does.
    """
    index = 0
    n = len(args)
    while index < n:
        token = args[index]
        if token in _GLOBAL_VALUE_FLAGS:
            index += 2
            continue
        if (
            token in _GLOBAL_SINGLE_TOKENS
            or token.startswith("--output=")
            or (token.startswith("-o") and len(token) > 2 and not token.startswith("--"))
        ):
            index += 1
            continue
        known, attached, consumes_next = bundled_short(token)
        if consumes_next:
            index += 2
        elif known or attached is not None:
            index += 1
        else:
            return False
    return True


def argv_format_choice(
    argv: list[str] | None = None, *, ctx: TyperContext | None = None
) -> str | None:
    """Format selected before the subcommand, from argv when click has no context.

    ``-o`` / ``--output`` counts only before the first positional and only when
    the value is ``auto``, ``text``, or ``json``. A later ``-o`` is a path.
    Repeated root options keep the last value, like click. ``--output text``
    wins over ``--json``; a final ``auto`` leaves that flag in control. Tokens
    consumed as another option's value are not format flags.
    """
    args = list(argv if argv is not None else sys.argv[1:])
    if ctx is None:
        ctx = typer_click_globals.get_current_context(silent=True)
    value_options = _invocation_value_names(ctx) | {"-o", "--output"}
    choice: str | None = None
    saw_json = False
    saw_command = False
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "--":
            break
        if arg in value_options:
            if (
                not saw_command
                and arg in ("-o", "--output")
                and index + 1 < len(args)
                and args[index + 1] in {"auto", "text", "json"}
            ):
                choice = args[index + 1]
            index += 2
            continue
        known, attached, consumes_next = bundled_short(arg)
        attached_value = (
            arg[2:].removeprefix("=")
            if arg.startswith("-o") and len(arg) > 2 and not arg.startswith("--")
            else attached
            if known
            else None
        )
        if consumes_next and index + 1 < len(args) and args[index + 1] in _OUTPUT_FORMAT_CHOICES:
            # Bundled ``-vo json``: -o is last, so the next token is its value.
            if not saw_command:
                choice = args[index + 1]
            index += 2
            continue
        if arg == "--json":
            saw_json = True
        elif arg.startswith("--output="):
            value = arg.split("=", 1)[1]
            if not saw_command and value in _OUTPUT_FORMAT_CHOICES:
                choice = value
        elif attached_value in _OUTPUT_FORMAT_CHOICES:
            # Click accepts attached short-option values: -otext / -ojson
            # and bundled forms such as -vojson, -o=json and -vo=json.
            if not saw_command:
                choice = attached_value
        elif not arg.startswith("-"):
            saw_command = True
        index += 1
    if choice is not None:
        return choice
    return "json" if saw_json else None


def json_mode_active(ctx: TyperContext | None = None) -> bool:
    """True when this invocation asked for JSON.

    ``--output text`` wins over ``--json``. ``auto`` stays text, including
    when stdout is not a terminal: rebrew's pipe contract is text unless the
    caller asks. ``--json`` remains the explicit request.
    """
    choice = "auto"
    found_format = False
    found_json_param = False
    flagged = False
    if ctx is None:
        ctx = typer_click_globals.get_current_context(silent=True)
    scan_ctx = ctx
    with _invocation_lock:
        captured_root_choice = _invocation_root_choice
        captured_root_ctx = _invocation_root_ctx if _invocation_root_seen else None
    # Only the captured root context or a descendant may use the capture, so
    # a later direct invoke (fresh root context) falls through to the argv scan.
    use_captured = False
    if captured_root_ctx is not None:
        walk: TyperContext | None = scan_ctx
        while walk is not None:
            if walk is captured_root_ctx:
                use_captured = True
                break
            walk = walk.parent
    while ctx is not None:
        params = ctx.params or {}
        if "json_output" in params:
            found_json_param = True
            flagged = flagged or bool(params["json_output"])
        if "output_format" in params and params["output_format"] is not None:
            if not use_captured:
                choice = str(params["output_format"])
                found_format = True
            break
        ctx = ctx.parent
    if use_captured:
        # The root parse args are authoritative over ``ctx.params``: Click
        # fills ``output_format`` from tokens after ``--`` too, where they
        # are operands, not the format flag.
        if captured_root_choice is not None:
            choice = captured_root_choice
            found_format = True
    elif not found_format:
        argv_choice = argv_format_choice(ctx=scan_ctx)
        if argv_choice is not None:
            choice = argv_choice
    if choice == "json":
        return True
    if choice == "text":
        return False
    if found_json_param:
        return flagged
    with _invocation_lock:
        captured_args_json = _invocation_args_json
    if use_captured:
        # A captured root parse already scanned the real args: a bare
        # ``--json`` there is the request, and ``sys.argv`` (a test runner's,
        # or the ops server's) must not invent or veto one.
        return flagged or captured_args_json
    return flagged or _json_requested(ctx=scan_ctx)


def _json_mode_from_choice(ctx: TyperContext | None, local_json: bool) -> bool:
    """Root ``--output`` and a command's ``--json``, the same rule as invoke.

    ``json`` and ``text`` win. ``auto`` keeps the command's own ``--json``.
    """
    choice = _output_choice_from(ctx)
    if choice == "json":
        return True
    if choice == "text":
        return False
    return local_json


def _apply_output_choice(ctx: TyperContext) -> None:
    """Copy a root ``--output json|text`` onto a command's ``--json`` parameter."""
    if "json_output" not in ctx.params:
        return
    ctx.params["json_output"] = _json_mode_from_choice(ctx, bool(ctx.params.get("json_output")))


#: Whether this process has written a stderr error object since
#: :func:`run_cli` last reset it.
_error_written = False

#: JSON mode resolved by the invoked command. Click has closed its context by
#: the time :func:`run_cli` handles a bare exit, so retain the parsed choice.
_invocation_json_mode: bool | None = None

#: Value-taking option spellings captured before Click closes a failed parse.
_invocation_value_options: frozenset[str] = frozenset()

#: Format choice scanned from the actual parse args at the root command.
#: ``None`` is also "no root format chosen", so ``_invocation_root_seen``
#: distinguishes a captured root parse from a direct in-process call.
#: Click parses root options after ``--`` into ``ctx.params`` while treating
#: them as the command name, so the context alone cannot be trusted there:
#: ``rebrew -- -o json status`` is a text usage error, not JSON mode.
_invocation_root_choice: str | None = None
_invocation_root_seen = False
_invocation_root_ctx: TyperContext | None = None

#: Innermost context seen by :func:`capture_invocation_args`. Click raises
#: some usage errors (``BadOptionUsage``) with no ``ctx`` after popping its
#: context stack, so the error hooks recover the command path from here.
_invocation_leaf_ctx: TyperContext | None = None

#: Set by the help rewrite (:func:`_help_args`) when it raises the
#: unknown-command usage error: that raise runs before Click fills the
#: root params, and the group-level re-capture has already overwritten
#: the captured root choice with ``None``, so the error hooks consult
#: this marker (with the choice recorded at raise time) instead of the
#: clobbered capture.
_invocation_help_unknown = False
_invocation_help_choice: str | None = None

#: ``--json`` scanned from the innermost command's parse args. A usage error
#: fails before the invoke wrapper records ``json_output``, and ``sys.argv``
#: does not hold the args when a test runner (or the ops server) invokes the
#: command in-process, so the parse args are the only record of the request.
_invocation_args_json = False

#: ``--no-input`` given after the subcommand (the injected copy). The root
#: spelling stays in the root context; this record covers the leaf spelling.
_invocation_no_input = False

#: Guards the invocation globals above: worker threads (and the in-process
#: ops server) can reach :func:`error_exit`/:func:`_write_error` concurrently,
#: and unserialized ``sys.stderr.write`` tears the JSON envelope. Also guards
#: the rich globals below (``_configure_rich_utils`` runs on whichever
#: thread formats help/errors first).
#:
#: Reentrant: ``_configure_rich_utils`` holds this lock while it publishes
#: ``rich_show``, and that hook re-acquires it to read
#: ``_invocation_leaf_ctx`` when it formats a context-less error on the same
#: thread — a plain ``Lock`` self-deadlocks that interleaving (the hook is
#: installed with the lock held, so the first context-less error on the
#: configuring thread hangs). Every holder is a save/restore or
#: check-then-write on invocation globals for its own thread's invocation,
#: so same-thread re-entry is the intended nesting, not a second owner.
_invocation_lock = threading.RLock()


def _help_unknown_is_json_invocation() -> bool:
    """Whether the recorded unknown-command help error asked for JSON.

    The pair is published and read under :data:`_invocation_lock` like every
    other invocation global: two in-process invocations (ops server worker
    threads) must not read one invocation's flag with the other's choice.
    """
    with _invocation_lock:
        return _invocation_help_unknown and _invocation_help_choice == "json"


#: Message of the envelope :func:`run_cli` appends when a JSON-mode command
#: exits :data:`EXIT_ERROR` after reporting its cause only on stdout.
_UNREPORTED_FAILURE = "command failed; the JSON document on stdout names the cause"


def capture_invocation_args(ctx: TyperContext, args: list[str]) -> None:
    """Record the format request from one command's actual parse args.

    Called before Click parses, so a usage error raised by that parse can
    still be reported in the format the caller asked for. The root parse
    (no parent context) resets the record and captures the root ``-o``
    choice from the full args; every level then records whether its own
    remaining args carry ``--json``. Resilient parsing (completion and
    help-only passes) never records: it does not run a command.
    """
    if ctx.resilient_parsing:
        return
    global \
        _invocation_args_json, \
        _invocation_leaf_ctx, \
        _invocation_root_choice, \
        _invocation_root_ctx, \
        _invocation_root_seen, \
        _invocation_value_options
    is_root = ctx.parent is None
    with _invocation_lock:
        # Click re-parses a group with the same context after stripping a
        # leading ``--``; the first root parse holds the caller's tokens.
        if is_root and _invocation_root_seen and _invocation_root_ctx is ctx:
            _invocation_value_options = frozenset(_value_option_names(ctx))
            return
    root_choice = argv_format_choice(list(args), ctx=ctx) if is_root else None
    args_json = _json_requested(list(args), ctx=ctx)
    if not is_root and not args_json:
        # The root scan cannot see this leaf's value options (``--cflags
        # --json`` looks like JSON there). This leaf's scan decides ``--json``;
        # only a pre-command root ``-o``/``--output`` may still select JSON.
        root_ctx = ctx
        while root_ctx.parent is not None:
            root_ctx = root_ctx.parent
        root_param = (root_ctx.params or {}).get("output_format")
        root_choice = str(root_param) if root_param in ("json", "text") else None
    with _invocation_lock:
        _invocation_value_options = frozenset(_value_option_names(ctx))
        _invocation_leaf_ctx = ctx
        if is_root:
            _invocation_root_seen = True
            _invocation_root_choice = root_choice
            _invocation_root_ctx = ctx
        elif root_choice is not None or not args_json:
            # Leaf scan found no ``--json`` flag: drop the root scan's
            # stale ``json`` (see above). A leaf ``--json`` leaves the
            # root choice (``-o text`` still wins) untouched.
            _invocation_root_choice = root_choice
        _invocation_args_json = args_json


def _write_error(kind: str, message: str, hint: str) -> None:
    """Write one clispec error object as the next stderr line.

    Redact personal data here too: this is the egress for errors that never
    went through :func:`error_exit` (an uncaught exception's text, a usage
    error), and the JSON envelope must not keep an email, URL query, or home
    path verbatim in a retained stderr log.
    """
    global _error_written
    payload = {
        "error": {
            "kind": replace_lone_surrogates(kind),
            "message": replace_lone_surrogates(redact_log_personal_data(message)),
            "hint": replace_lone_surrogates(redact_log_personal_data(hint)),
        }
    }
    line = json.dumps(payload, separators=(",", ":")) + "\n"
    with _invocation_lock:
        sys.stderr.write(line)
        sys.stderr.flush()
        _error_written = True


def _active_json_mode() -> bool:
    """Parsed JSON choice, including after Click has closed its context."""
    with _invocation_lock:
        captured = _invocation_json_mode
    if captured is not None:
        return captured
    return json_mode_active()


def _report_interrupt() -> None:
    """Report Ctrl+C in the caller's selected output format."""
    global _error_written
    if _active_json_mode():
        _write_error("interrupted", "Interrupted by user", "")
        return
    console.print("[red bold]error:[/red bold] interrupted by user")
    # exit_130_on_interrupt reports, then raises SystemExit(130); run_cli's
    # SystemExit handler checks this flag before reporting again. The JSON
    # branch sets it via _write_error; without this the text report printed
    # twice.
    with _invocation_lock:
        _error_written = True


def _close_unreported_failure(code: Any) -> None:
    """Append the error object a JSON-mode ``EXIT_ERROR`` exit left out.

    A command that prints its report and raises ``typer.Exit(EXIT_ERROR)``
    would otherwise exit 2 with no error object on stderr.

    Claim and write under one lock hold: releasing after only setting
    ``_error_written`` let a concurrent :func:`_write_error` (worker
    ``error_exit``, ops server) emit a second envelope on stderr.
    """
    global _error_written
    if code != EXIT_ERROR or not _active_json_mode():
        return
    payload = {"error": {"kind": "failure", "message": _UNREPORTED_FAILURE, "hint": ""}}
    line = json.dumps(payload, separators=(",", ":")) + "\n"
    with _invocation_lock:
        if _error_written:
            return
        sys.stderr.write(line)
        sys.stderr.flush()
        _error_written = True


_rich_color_disabled = False
_rich_force_terminal_off = False
_rich_utils_configured = False


def _format_help_page(*, obj: Any, ctx: TyperContext, markup_mode: Any) -> None:
    """Print one command's help in the layout every page shares.

    Installed over ``typer.rich_utils.rich_format_help``. Click echoes the
    empty string this leaves in its formatter, which ends the page's last line.
    """
    del markup_mode
    panels: dict[str, list[HelpRow]] = {}
    for param in obj.get_params(ctx):
        if getattr(param, "hidden", False):
            continue
        default = _help_default(param, ctx)
        if isinstance(param, TyperOption):
            title = param.rich_help_panel or "Options"
            row = option_row(
                param.opts,
                secondary=param.secondary_opts,
                meta=param.display_type_rich(ctx=ctx) or "",
                text=param.help or "",
                default=default,
                value_range=param._get_number_range_help_str(),
                required=param.required,
                repeatable=param.multiple,
            )
            if "--help" in param.opts:
                title = GLOBAL_TITLE
        else:
            title = getattr(param, "rich_help_panel", None) or "Arguments"
            name = param.display_name_raw + ("..." if param.nargs != 1 else "")
            row = argument_row(
                name, text=param.help or "", default=default, required=param.required
            )
        panels.setdefault(title, []).append(row)
    groups: dict[str, list[HelpRow]] = {}
    for name in obj.list_commands(ctx) if hasattr(obj, "list_commands") else ():
        command = obj.get_command(ctx, name)
        if command is None or command.hidden:
            continue
        title = getattr(command, "rich_help_panel", None) or "Commands"
        groups.setdefault(title, []).append(
            summary_row(name, command.short_help or command.help or "")
        )
    page = HelpPage(
        obj.get_usage(ctx).removeprefix("Usage: "),
        inspect.cleandoc(obj.help or "").partition("\f")[0],
        [HelpSection(title, rows) for title, rows in groups.items()],
        order_options(panels),
        obj.epilog or "",
    )
    with _invocation_lock:
        plain = _rich_color_disabled or _rich_force_terminal_off
    text = render_help(page, help_width(), color=help_color(no_color=plain))
    sys.stdout.write(text.removesuffix("\n"))


def _help_default(param: Any, ctx: TyperContext) -> str:
    """The default a parameter's help names, or ``""`` when it names none."""
    value = param._extract_default_help_str(ctx=ctx)
    stated = isinstance(param.show_default, str)
    if not stated and (value is None or not (param.show_default or ctx.show_default)):
        return ""
    return str(
        param._get_default_string(ctx=ctx, show_default_is_str=stated, default_value=value) or ""
    )


def _configure_rich_utils() -> None:
    """Install rebrew's help page, color settings, and JSON error hook in ``typer.rich_utils``.

    Serialized on :data:`_invocation_lock`: the help/error hooks call this
    from whichever thread formats first, and the check-then-set on
    ``_rich_utils_configured`` plus the ``rich_format_error`` wrap must be
    one atomic step or two threads stack hooks (each re-entering
    ``_write_error`` for one error).
    """
    global _rich_utils_configured
    try:
        from typer import rich_utils as _ru
    except ImportError:
        return
    from typer._click.exceptions import UsageError as _TyperUsageError

    with _invocation_lock:
        if _rich_force_terminal_off:
            _ru.FORCE_TERMINAL = False
        if _rich_color_disabled:
            _ru.FORCE_TERMINAL = False
            _ru.COLOR_SYSTEM = None
        if _rich_utils_configured:
            return
        _rich_utils_configured = True
        _ru.__dict__["rich_format_help"] = _format_help_page
        original_rich = _ru.rich_format_error
        if not getattr(original_rich, "_rebrew_hook", False):

            def rich_show(self: Any) -> None:
                if (
                    json_mode_active(getattr(self, "ctx", None))
                    or _help_unknown_is_json_invocation()
                ):
                    click_mod = sys.modules.get("click.exceptions")
                    click_usage = getattr(click_mod, "UsageError", None) if click_mod else None
                    is_usage = isinstance(self, _TyperUsageError) or (
                        click_usage is not None and isinstance(self, click_usage)
                    )
                    kind = "usage" if is_usage else "failure"
                    _write_error(kind, self.format_message(), _usage_hint(self))
                    return
                if getattr(self, "ctx", None) is None:
                    # Click raises BadOptionUsage (``Option '--x' requires
                    # an argument``) with no ctx, so the rich formatter
                    # prints the panel alone: no Usage line, no Try-help
                    # line. Attach the innermost captured context so the
                    # error names its command like every other usage error.
                    with _invocation_lock:
                        self.ctx = _invocation_leaf_ctx
                _print_usage_error(self)

            rich_show.__dict__["_rebrew_hook"] = True
            _ru.__dict__["rich_format_error"] = rich_show


def _print_usage_error(exc: Any) -> None:
    """Report one Click error: the problem, the command's usage, then where to look."""
    # Help already went to stdout; the exception only carries the exit code.
    if type(exc).__name__ == "NoArgsIsHelpError":
        return
    ctx = getattr(exc, "ctx", None)
    message = untrusted_text(redact_log_personal_data(exc.format_message())).rstrip("\n")
    lines = [f"[red bold]error:[/red bold] {error_text(message)}"]
    if hint := _usage_hint(exc):
        lines.append(f"[bold]hint:[/bold] {untrusted_text(hint)}")
    if ctx is not None:
        usage = ctx.get_usage()
        if console.is_terminal:
            usage = usage_text(usage, console.width)
        lines.append(untrusted_text(usage))
        if ctx.command.get_help_option(ctx) is not None:
            lines.append(
                untrusted_text(f"Try '{ctx.command_path} {ctx.help_option_names[0]}' for help.")
            )
    console.print("\n".join(lines), soft_wrap=not console.is_terminal, highlight=False)
    sys.stderr.flush()


def _usage_hint(exc: Any) -> str:
    """Actionable hint for a usage error click cannot phrase itself.

    ``--json`` before the subcommand parses at a group (the root or a nested
    group such as ``binary``), whose only options are the global ones, so
    click suggests ``--version`` — the one global nobody meant. The flag
    belongs after the subcommand (or use ``-o json`` before it). A group
    context carries subcommands; a leaf ``--json`` (a command with no such
    flag, such as ``schema``) still gets click's own possible-options text.
    The root format flag misplaced after a group word (``binary -o json``)
    is the same mistake in mirror: click suggests ``--no-input`` or nothing,
    and the flag belongs before the first subcommand.
    """
    option = getattr(exc, "option_name", None)
    if option not in ("--json", "--output", "-o"):
        return ""
    ctx = getattr(exc, "ctx", None)
    command = getattr(ctx, "command", None) if ctx is not None else None
    if option != "--json" and ctx is not None and not getattr(command, "commands", None):
        # Leaf: `-o`/`--output` exists only on the root (and as a path flag
        # on the commands that own it, which never raise this error), so a
        # leaf rejection is always the misplaced root format flag. `--json`
        # on a leaf instead stays hintless: the flag is meaningless there
        # (e.g. `schema`, whose document is already JSON).
        return "Put '-o json' before the subcommand, e.g. 'rebrew -o json binary imports list'."
    if ctx is not None and not getattr(command, "commands", None):
        return ""
    if option == "--json":
        return (
            "Put --json after the subcommand, e.g. 'rebrew status --json' (or '-o json' before it)."
        )
    return "Put '-o json' before the subcommand, e.g. 'rebrew -o json binary imports list'."


def _install_click_error_hook() -> None:
    """JSON mode turns Click errors into the stderr envelope. Text mode stays human."""
    from typer._click.exceptions import ClickException as _TyperClickException
    from typer._click.exceptions import UsageError as _TyperUsageError

    pairs: list[tuple[type[Any], type[Any]]] = [(_TyperClickException, _TyperUsageError)]
    click_exc_mod = sys.modules.get("click.exceptions")
    if click_exc_mod is not None:
        pairs.append((click_exc_mod.ClickException, click_exc_mod.UsageError))

    def _make_show(original: Any, usage_original: Any, usage_error: type[Any]) -> Any:
        def show(self: Any, file: Any = None) -> None:
            if json_mode_active(getattr(self, "ctx", None)) or _help_unknown_is_json_invocation():
                kind = "usage" if isinstance(self, usage_error) else "failure"
                _write_error(kind, self.format_message(), _usage_hint(self))
                return
            if isinstance(self, usage_error):
                usage_original(self, file=file)
            else:
                original(self, file=file)
            if hint := _usage_hint(self):
                (file or sys.stderr).write(f"{hint}\n")
                (file or sys.stderr).flush()

        show.__dict__["_rebrew_hook"] = True
        return show

    for click_exc, usage_exc in pairs:
        _exc_any: Any = click_exc
        _usage_any: Any = usage_exc
        original = _exc_any.show
        usage_original = _usage_any.show
        if not (
            getattr(original, "_rebrew_hook", False)
            and getattr(usage_original, "_rebrew_hook", False)
        ):
            show = _make_show(original, usage_original, usage_exc)
            _exc_any.show = show
            # UsageError overrides show() in click 8.5, so patching only the
            # base class never fires for usage errors (bad flags, missing args).
            _usage_any.show = show
        # Defer importing typer.rich_utils (and rich.markdown / markdown_it)
        # until an exception is actually constructed or help is formatted.
        orig_init = _exc_any.__init__
        if not getattr(orig_init, "_rebrew_rich_init_hook", False):

            def _init_with_rich_hook(
                self: Any, *args: Any, _orig: Any = orig_init, **kwargs: Any
            ) -> None:
                _configure_rich_utils()
                _orig(self, *args, **kwargs)

            _init_with_rich_hook.__dict__["_rebrew_rich_init_hook"] = True
            _exc_any.__init__ = _init_with_rich_hook


_install_click_error_hook()


#: The JSON error kind of a write refused because a function record and its source's
#: address anchor name different functions.
BINDING_CONFLICT_KIND = "binding_conflict"
_BINDING_CONFLICT_HINT = (
    "rebrew doctor lists such records; re-running rebrew intake repairs a generated stub"
)


def _binding_conflict_message(module: str, va: int) -> str:
    """The JSON message of a refused record: its key, never the names (a caller logs it)."""
    return (
        f"the function record {module}.0x{va:08x} names another function than its source's "
        "address anchor"
    )


#: The ``error_exit`` kind of a compile the toolchain ran and rejected: the
#: source does not build, rather than a toolchain that could not run.
TOOLCHAIN_REJECTED_KIND = "toolchain_rejected"

#: The ``error_exit`` kind of a compile refused unsent because its compiler is not
#: offered (withdrawn from the registry, or not installed on the remote compile
#: service's deployment): nothing was compiled or billed.
COMPILER_NOT_OFFERED_KIND = "compiler_not_offered"

#: The ``error_exit`` kind of a decompile refused before it ran because its
#: decompiler cannot run here (``rebrew.decompiler.cli_backend_state``).
DECOMPILER_NOT_AVAILABLE_KIND = "decompiler_not_available"

#: The previewed context differs from the context a scratch would publish.
DECOMPME_CONTEXT_CHANGED_KIND = "decompme_context_changed"

#: The ``error_exit`` kind of an intake whose discoverers find no function in the binary:
#: the binary (or the discoverers installed) cannot be onboarded, so another binary or
#: discoverer is needed, not a retry.
NO_FUNCTIONS_KIND = "no_functions"

#: The JSON error kind of a command that cannot run without a terminal.
TTY_REQUIRED_KIND = "tty_required"

#: The ``error_exit`` kind of a plain ``source merge`` refused because the
#: merged output would carry incompatible prototype declarations for one
#: symbol; nothing was written.
CONFLICTING_EXTERNS_KIND = "conflicting_externs"


class CommandExit(typer.Exit):
    """The exit :func:`error_exit` raises: its JSON error *kind* and *message* ride along.

    A caller running a command's library function in process (``rebrew ops``)
    reads the kind the JSON envelope carries for a child process.
    """

    def __init__(self, code: int, *, kind: str, message: str) -> None:
        super().__init__(code=code)
        self.kind = kind
        self.message = message


def _emit_outcome(message: str, *, json_mode: bool) -> None:
    """Report an exit-1 mismatch without an error envelope."""
    if json_mode:
        json_print({"outcome": "mismatch", "message": message})
        return
    console.print(
        f"[red bold]error:[/red bold] {error_text(untrusted_text(message))}",
        soft_wrap=not console.is_terminal,
    )


def refusal_kind(exc: BaseException | None) -> str:
    """The :func:`error_exit` kind for *exc*: ``usage`` for a ``ValueError`` (the request
    is invalid), ``failure`` for anything else, the metadata store failing under the
    request included (:class:`~rebrew.metadata.sqlite.MetadataStorageError` is also a
    ``ValueError``).  ``None`` (a refusal with no underlying error) is ``usage``.
    """
    from rebrew.metadata.sqlite import MetadataStorageError

    if exc is None:
        return "usage"
    if isinstance(exc, ValueError) and not isinstance(exc, MetadataStorageError):
        return "usage"
    return "failure"


def error_exit(
    msg: str,
    *,
    json_mode: bool = False,
    code: int = EXIT_ERROR,
    kind: str = "failure",
    hint: str = "",
) -> NoReturn:
    """Print *msg* as an error and raise :class:`CommandExit` (a ``typer.Exit``).

    JSON mode writes ``{"error": {"kind", "message", "hint"}}`` as one stderr
    line. Exit :data:`EXIT_MISMATCH` is an outcome, not an error kind: stdout
    carries ``{"outcome": "mismatch", "message": ...}`` and stderr carries no
    error envelope.

    On the text branch *msg* is rendered literally (markup escaped, terminal
    control characters other than tab/newline shown as ``\\xNN``): error text
    often embeds file contents, paths, and remote responses that must not be
    interpreted as markup or escape sequences. Personal data (emails, URL
    queries, home paths) is redacted from *msg* and *hint* first: this is the
    one egress every command error crosses, in-process callers read
    ``CommandExit.message``, and a retained stderr log must not keep the
    operator's name or a query token verbatim. The JSON branch still carries
    the (redacted) value JSON-escaped, because a consumer parses it.
    """
    msg = redact_log_personal_data(msg)
    hint = redact_log_personal_data(hint)
    use_json = json_mode or json_mode_active()
    if code == EXIT_MISMATCH:
        _emit_outcome(msg, json_mode=use_json)
        raise typer.Exit(code=code)
    from rebrew.metadata.bindings import recorded_binding_conflicts, strict_bindings_active

    refused = sorted(recorded_binding_conflicts()) if strict_bindings_active() else []
    if use_json and refused:
        # A command that caught the refusal of a disagreeing record and reported it as its
        # own failure: the caller is told which refusal it was, by the record's key.
        module, va = refused[0]
        _write_error(
            BINDING_CONFLICT_KIND, _binding_conflict_message(module, va), _BINDING_CONFLICT_HINT
        )
        raise CommandExit(
            code=code, kind=BINDING_CONFLICT_KIND, message=_binding_conflict_message(module, va)
        )
    if use_json:
        _write_error(kind, msg, hint)
    else:
        # A trailing newline would fuse hint onto the last message line.
        safe = untrusted_text(msg).rstrip("\n").removeprefix("Config error: ")
        suffix = f"\n[bold]hint:[/bold] {untrusted_text(hint)}" if hint else ""
        console.print(
            f"[red bold]error:[/red bold] {error_text(safe)}{suffix}",
            soft_wrap=not console.is_terminal,
        )
    raise CommandExit(code, kind=kind, message=msg)


def _json_safe(value: Any) -> Any:
    """*value* JSON-safe: surrogates replaced, non-finite floats -> None.

    JSON cannot represent inf/nan and :func:`json_print` forbids them
    (``allow_nan=False``): a computed NaN/inf (overflowed percent, corrupt
    cache row) must read as absent, not raise ``ValueError`` and lose the
    whole report, matching ``rebrew.errors._json_safe``.
    """
    t = type(value)
    if t is str:
        return value if value.isascii() else replace_lone_surrogates(value)
    if value is None or t is int or t is bool:
        return value
    if t is float or isinstance(value, float):
        return value if math.isfinite(value) else None
    if t is dict or isinstance(value, dict):
        return {
            (k if k.isascii() else replace_lone_surrogates(k)) if type(k) is str else k: _json_safe(
                v
            )
            for k, v in value.items()
        }
    if t is list or isinstance(value, (list, tuple, set, frozenset)):
        return [_json_safe(item) for item in value]
    return value


# Each chunk is sliced and then encoded. Below glibc's 128 KiB mmap threshold
# both copies reuse heap memory that stays in cache; 256 KiB chunks measured
# 5x slower writing 100 MB because each copy faulted in fresh pages.
_JSON_WRITE_CHARS = 1 << 16
#: Set by :func:`run_for_each_target` while a JSON-mode target runs: its
#: :func:`json_print` documents land here instead of in captured text.
_JSON_CAPTURE: ContextVar[list[Any] | None] = ContextVar("rebrew_json_capture", default=None)


def in_json_target_sweep() -> bool:
    """Whether this run is one target of a JSON ``--all-targets`` / ``--source-targets`` sweep.

    An error raised here leaves no rows for the target, and the caller reads
    the document as a whole, so a command reports failures as rows instead.
    """
    return _JSON_CAPTURE.get() is not None


@dataclass(frozen=True, slots=True)
class _CapturedJSON:
    """One captured target document as compact :func:`_json_text` output."""

    text: str


def _captured_value(value: Any) -> Any:
    """*value* with captured documents decoded back to objects."""
    if isinstance(value, _CapturedJSON):
        return json.loads(value.text)
    if isinstance(value, dict):
        return {k: _captured_value(v) for k, v in value.items()}
    return value


def _compact_text(value: Any) -> str:
    """Compact JSON for *value*, splicing captured documents in unchanged."""
    if isinstance(value, _CapturedJSON):
        return value.text
    if (
        type(value) is dict
        and all(type(k) is str for k in value)
        and any(isinstance(v, _CapturedJSON | dict) for v in value.values())
    ):
        return (
            "{"
            + ",".join(
                f"{_json_text(k, indent=False)}:{_compact_text(v)}" for k, v in value.items()
            )
            + "}"
        )
    return _json_text(value, indent=False)


#: List items per :func:`_plain_json_pieces` chunk, about 8 MB of contract rows.
_JSON_PIECE_ROWS = 20_000


def json_print(data: dict[str, Any] | list[Any], *, plain: bool = False) -> None:
    """Print *data* as one JSON document on stdout.

    A bare list is a collection and is wrapped in an items envelope. The
    document is indented on a terminal and compact otherwise. *plain* promises
    :func:`_plain_json_text` input and only changes the encoding speed.
    """
    if isinstance(data, list):
        data = {"items": data, "total": len(data)}
    sink = _JSON_CAPTURE.get()
    if sink is not None:
        # A captured ``--all-targets`` run: hand over the compact text, which
        # the parent splices into its envelope unchanged.
        sink.append(_CapturedJSON(_json_text(data, indent=False, plain=plain)))
        return
    indent = sys.stdout.isatty()
    if plain and not indent and data:
        for piece in _plain_json_pieces(data):
            sys.stdout.write(piece)
        sys.stdout.write("\n")
        return
    _emit_json_text(_json_text(data, indent=indent, plain=plain))


def _plain_json_pieces(data: dict[str, Any]) -> Iterator[str]:
    """Compact JSON text of the non-empty *data* in pieces that bound the encoded copy.

    Each list value is encoded :data:`_JSON_PIECE_ROWS` items at a time. Every
    piece is encoded on its own, through :func:`_json_text`, so one that needs
    the ``json.dumps`` fallback leaves the text already yielded valid.
    """
    if not all(map(str.isascii, data)):
        # Keys that need the fallback's repairs can merge into one.
        yield _json_text(data, indent=False, plain=True)
        return
    opener = "{"
    for key, value in data.items():
        yield f"{opener}{_json_text(key, indent=False)}:"
        opener = ","
        if type(value) is not list or not value:
            yield _json_text(value, indent=False, plain=True)
            continue
        for start in range(0, len(value), _JSON_PIECE_ROWS):
            text = _json_text(value[start : start + _JSON_PIECE_ROWS], indent=False, plain=True)
            yield ("," if start else "[") + text[1:-1]
        yield "]"
    yield "}"


def _plain_json_text(data: Any) -> str | None:
    """Compact JSON text of *data* via ``msgspec``, or None to use ``json.dumps``.

    *data* must hold only exact ``dict`` (string keys), ``list``, ``str``,
    ``int``, ``bool`` and ``None`` values: ``msgspec`` spells floats
    differently and accepts types ``json`` refuses. Text ``json.dumps`` would
    escape (non-ASCII and DEL) declines.
    """
    import msgspec

    try:
        raw = msgspec.json.encode(data)
    except TypeError, ValueError:
        return None
    return raw.decode("ascii") if raw.isascii() and b"\x7f" not in raw else None


def _json_text(data: Any, *, indent: bool, plain: bool = False) -> str:
    """*data* as JSON text, indented or compact, via the :func:`_json_safe` fallback.

    ``json.dumps`` (default ``ensure_ascii=True``) rejects NaN/Inf via
    ``allow_nan=False`` (ValueError) and sets (TypeError), and escapes every
    surrogate code unit as ``\\ud800..\\udfff``. Only then is the document
    re-encoded from ``_json_safe``: lone surrogates become U+FFFD, sets lists,
    NaN/Inf ``null``. Compact text composes: a document's text equals its
    span inside an enclosing compact document.
    """
    if plain and not indent and (fast := _plain_json_text(data)) is not None:
        return fast
    try:
        text = _dumps(data, indent)
        if "\\ud" in text:
            text = _dumps(_json_safe(data), indent)
    except ValueError, TypeError:
        text = _dumps(_json_safe(data), indent)
    return text


def _dumps(data: Any, indent: bool) -> str:
    if indent:
        return json.dumps(data, indent=2, allow_nan=False)
    return json.dumps(data, separators=(",", ":"), allow_nan=False)


def _emit_json_text(text: str) -> None:
    """Write one finished JSON document and a newline to stdout."""
    is_tty = sys.stdout.isatty()
    # Finish encoding the document before emitting anything. Bound the
    # temporary byte buffer TextIOWrapper creates for each large write.
    out = sys.stdout
    if (
        len(text) > _JSON_WRITE_CHARS
        and not is_tty
        and type(out) is io.TextIOWrapper
        and out.encoding in ("utf-8", "ascii")
    ):
        for start in range(0, len(text), _JSON_WRITE_CHARS):
            out.write(text[start : start + _JSON_WRITE_CHARS])
        out.write("\n")
    else:
        print(text)


#: Entries of one list shown as text; ``--json`` has the rest.
_REPORT_ENTRIES = 20
#: Report fields that hold an address, whatever the prefix (``image_base``).
_STAMP = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d")
_ADDRESS_FIELD = re.compile(r"(?:.*_)?(?:va|address|base|entry_point)")


def _report_text_lines(value: Any, *, width: int, indent: int = 0) -> list[str]:
    """Render a report value as human text rows, never a Python repr.

    A mapping prints one aligned ``key: value`` row per field. A nested mapping
    or list goes below its key; each entry of a list starts with one dash and
    its fields line up under the first. A value that does not fit beside its
    key moves to its own line, uncut, so a path can still be copied. Values
    keep :func:`json_print`'s lone-surrogate and non-finite handling via
    :func:`_json_safe`, but stay unredacted like every other text report row:
    the paths and digests a report carries are the finding, and ``--json`` is
    the machine channel.
    """
    pad = " " * indent
    if isinstance(value, dict) and value:
        lines: list[str] = []
        labels = {key: untrusted_text(replace_lone_surrogates(str(key))) for key in value}
        flat = [labels[key] for key, item in value.items() if not _nested(item, width - indent)]
        room = max((len(label) for label in flat if len(label) <= width // 3), default=0) + 2
        shown = list(value.items())
        # A map from names to values (path to digest) is a list; a report is not.
        rest = len(shown) - _REPORT_ENTRIES if indent and not _is_record(value) else 0
        for key, item in shown[:_REPORT_ENTRIES] if rest > 0 else shown:
            if type(item) is int and _ADDRESS_FIELD.fullmatch(str(key)):
                item = f"0x{item:08x}"
            elif isinstance(item, str) and _STAMP.match(item):
                item = when(item)
            label = f"{labels[key]}:"
            if _nested(item, width - indent):
                lines.append(f"{pad}{label}")
                lines.extend(_report_text_lines(item, width=width, indent=indent + 2))
                continue
            text = report_scalar_text(item).splitlines() or [""]
            if len(text) == 1 and indent + max(room, len(label) + 1) + len(text[0]) <= width:
                lines.append(
                    f"{pad}{label:<{room}}{text[0]}"
                    if len(label) < room
                    else f"{pad}{label} {text[0]}"
                )
            else:
                lines.append(f"{pad}{label}")
                lines.extend(f"{pad}  {line}" for line in text)
        if rest > 0:
            lines.append(f"{pad}Use --json for all {len(shown):,}.")
        return lines
    if isinstance(value, list) and value:
        lines = []
        for entry in value[:_REPORT_ENTRIES]:
            entry_lines = _report_text_lines(entry, width=width, indent=indent + 2)
            lines.append(f"{pad}- {entry_lines[0].lstrip()}")
            lines.extend(entry_lines[1:])
        if len(value) > _REPORT_ENTRIES:
            lines.append(f"{pad}Use --json for all {len(value):,}.")
        return lines
    return [f"{pad}{line}" for line in report_scalar_text(value).splitlines() or [""]]


def _nested(value: Any, width: int) -> bool:
    """True for a value that takes its own rows: records, and a list too long for one line."""
    if isinstance(value, dict):
        return bool(value)
    if not isinstance(value, list) or not value:
        return False
    return any(isinstance(entry, dict | list) for entry in value) or (
        len(value) > 1 and len(report_scalar_text(value)) > width // 2
    )


def _is_record(value: dict[Any, Any]) -> bool:
    """True when the keys are field names, false when they are data such as paths."""
    return all(str(key).isidentifier() for key in value)


def report_text(value: Any, *, width: int | None = None) -> str:
    """*value* as the rows :func:`print_report` prints in text mode."""
    lines = _report_text_lines(value, width=width or console.width)
    if width is None and console.is_terminal:
        lines = [part for line in lines for part in _broken_between_words(line, console.width)]
    return "\n".join(lines)


def _broken_between_words(line: str, width: int) -> list[str]:
    """*line* as lines of *width* columns. A longer word, such as a path, stays whole."""
    if len(line) <= width:
        return [line]
    text = line.lstrip().removeprefix("- ")
    lead = line[: len(line) - len(text)]
    return textwrap.wrap(
        text,
        width,
        initial_indent=lead,
        subsequent_indent=" " * len(lead),
        break_long_words=False,
        break_on_hyphens=False,
    )


def report_scalar_text(value: Any) -> str:
    """One report value as a single human string (no Python repr syntax)."""
    value = _json_safe(value)
    if value is None:
        return "none"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return untrusted_text(value)
    if isinstance(value, (list, tuple, set, frozenset)):
        return ", ".join(report_scalar_text(item) for item in value) or "none"
    if isinstance(value, dict):
        return ", ".join(
            f"{untrusted_text(str(key))}: {report_scalar_text(item)}" for key, item in value.items()
        )
    return untrusted_text(str(value))


def print_report(
    report: dict[str, Any] | list[Any], *, json_output: bool, plain: bool = False
) -> None:
    """Print *report* as JSON when *json_output*, else as console text.

    The text of a report with ``dry_run`` opens with a sentence instead of that
    field. *plain* is passed to :func:`json_print`.
    """
    if json_output:
        json_print(report, plain=plain)
        return
    if isinstance(report, dict) and "dry_run" in report:
        if report["dry_run"]:
            console.print("Dry run: nothing was written")
        report = {key: value for key, value in report.items() if key != "dry_run"}
    console.print(report_text(report), markup=False, soft_wrap=True)


CACHE_STATS_FIELDS = {
    "exists": "boolean",
    "backend": "string",
    "cache_dir": "string",
    "entries": "integer",
    "volume_bytes": "integer",
    "volume_mib": "number",
    "size_limit_mib": "number",
    "session_hits": "integer",
    "session_misses": "integer",
    "session_hit_rate_pct": "number",
}


def select_output_fields(
    fields: str | None, available: tuple[str, ...], *, json_mode: bool
) -> tuple[str, ...]:
    """Validate JSON field selection. An empty tuple means use all fields."""
    fields = option_default(fields, None)
    if fields is None:
        return ()
    if not json_mode:
        # Under `-o text` the explicit text choice wins over a command
        # `--json`, so only the no-root-format case may suggest `--json`.
        with _invocation_lock:
            root_choice = _invocation_root_choice
        if root_choice is None:
            root_choice = argv_format_choice()
        hint = "Pass --json." if root_choice != "text" else "Remove -o text to use --fields."
        error_exit("--fields requires JSON output", kind="usage", hint=hint)
    selected = tuple(field.strip() for field in fields.split(",") if field.strip())
    if not selected:
        return ()
    if unknown := sorted(set(selected) - set(available)):
        error_exit(
            f"Unknown --fields value: {', '.join(repr(field) for field in unknown)}",
            json_mode=True,
            kind="usage",
            hint=f"Choose from {', '.join(available)}.",
        )
    return selected


def _calling_module(main: Any) -> Any:
    """Return the module a single-command ``main`` was defined in, or ``None``."""
    return sys.modules.get(getattr(main, "__module__", None) or "")


def _standalone_command_kwargs(main: Any) -> dict[str, Any]:
    """Help-facing Typer settings copied from the calling module's ``app``.

    ``rebrew diff --help`` and ``python -m rebrew.compare.diff --help`` run the same command,
    so they must print the same help, examples, and exit codes.  Building a
    bare ``typer.Typer()`` dropped the module's ``help=`` / ``epilog=``,
    leaving module execution with a bare option list. Typer reads them
    from the *command* registration, not the app, for a single-command app.
    Unset fields hold a ``DefaultPlaceholder``, which the constructor would
    not accept, so only plain values are copied.
    """
    from typer.models import DefaultPlaceholder

    module = _calling_module(main)
    source = getattr(module, "app", None)
    info = getattr(source, "info", None)
    if info is None:
        return {}
    return {
        name: value
        for name in ("help", "epilog", "short_help", "context_settings", "options_metavar")
        if not isinstance(value := getattr(info, name, None), DefaultPlaceholder)
    }


#: Help text for shared options.
VERSION_HELP = "Show version and exit."
VERBOSE_HELP = "Increase log verbosity (-v: info, -vv: debug)."
QUIET_HELP = "Cancel --verbose; leave logs at warning."
NO_INPUT_HELP = "Disable interactive prompts and terminal-only modes."
NO_COLOR_HELP = "Disable color output (same as NO_COLOR=1)."

#: Inputs accepted by source-resolving commands, rather than identity-only selectors.
SOURCE_HELP = "Source file, symbol name, or VA (hex)"


def _print_version(ctx: TyperContext, _param: TyperParameter, value: bool) -> None:
    """Eager ``--version`` callback: print ``rebrew <version>`` and exit 0.

    The module's ``__version__``, not ``importlib.metadata``: the installed
    metadata is baked at install time, so in an editable checkout it drifts
    from the code that is actually running. An explicit ``-o json`` before
    the subcommand selects one JSON document on stdout, like every other
    command; the bare text stays the default.
    """
    if not value or ctx.resilient_parsing:
        return
    from rebrew import __version__

    # ``-O`` strips asserts repo-wide, so the build mode belongs beside
    # the version: a reader must be able to tell shipped (standard)
    # figures from optimized-mode ones without guessing the invocation.
    build_mode = "optimized" if sys.flags.optimize else "standard"
    if json_mode_active():
        json_print({"name": "rebrew", "version": __version__, "build_mode": build_mode})
    else:
        make_stdout_console().print(f"rebrew {__version__} \\[{build_mode}]")
    ctx.exit(EXIT_OK)


def _apply_verbose(ctx: TyperContext, _param: TyperParameter, value: int) -> None:
    """Eager ``--verbose`` callback: raise the log level before the body runs."""
    if value and not ctx.resilient_parsing:
        configure_logging(value)


def _apply_quiet(ctx: TyperContext, _param: TyperParameter, value: bool) -> None:
    """Eager ``--quiet`` callback: pin logs at warning."""
    if value and not ctx.resilient_parsing:
        configure_logging(quiet=True)


def disable_color() -> None:
    """Turn color off for this process: Typer help/errors and Rich consoles.

    Typer caches ``FORCE_TERMINAL`` from ``FORCE_COLOR`` at import, so the
    flag must clear it as well as the shared consoles' cached verdicts.
    """
    global _rich_color_disabled
    with _invocation_lock:
        _rich_color_disabled = True
    ru: Any = sys.modules.get("typer.rich_utils")
    if ru is not None:
        ru.FORCE_TERMINAL = False
        ru.COLOR_SYSTEM = None
    console.disable_color()
    for stdout_console in snapshot_stdout_consoles():
        stdout_console.disable_color()
    rich_mod = sys.modules.get("rich")
    if rich_mod is not None:
        rich_mod.get_console().no_color = True
        rich_mod.get_console()._color_system = None  # rich global console, not owned here


def _apply_no_color(ctx: TyperContext, _param: TyperParameter, value: bool) -> None:
    """Eager ``--no-color`` callback: strip ANSI from help and text output."""
    if value and not ctx.resilient_parsing:
        disable_color()


def _apply_no_input(ctx: TyperContext, _param: TyperParameter, value: bool) -> None:
    """Eager ``--no-input`` callback: record the choice after the subcommand.

    The root flag lands in the root context; this injected copy lands in the
    leaf context, so :func:`no_input_requested` also reads this record.
    """
    global _invocation_no_input
    if value and not ctx.resilient_parsing:
        with _invocation_lock:
            _invocation_no_input = True


def _option(name: str, annotation: type, declaration: Any) -> TyperOption:
    """Build the option Typer makes from *declaration* on *name* typed *annotation*.

    Uses Typer's private option builder so injected options parse like
    declared ones. The CLI contract tests catch builder changes.
    """
    option = typer.main._get_param(ParamMeta(name=name, default=declaration, annotation=annotation))
    if not isinstance(option, TyperOption):
        raise TypeError(f"typer built {type(option).__name__} for option {name}")
    return option


@functools.lru_cache(maxsize=16)
def _global_option(name: str) -> TyperOption:
    """One shared build of an injected ``--version``/``--verbose``/``--quiet``/``--no-color`` option.

    Building an option through Typer costs far more than a shallow copy, and
    every command receives these. :func:`add_global_options` appends a
    copy, so per-command attribute edits (``metavar``, help panel) stay local.
    """
    if name == "version":
        return _option(
            "version",
            bool,
            typer.Option(
                False,
                "--version",
                "-V",
                is_eager=True,
                expose_value=False,
                callback=_print_version,
                help=VERSION_HELP,
            ),
        )
    if name == "verbose":
        return _option(
            "verbose",
            int,
            typer.Option(
                0,
                "--verbose",
                "-v",
                count=True,
                metavar="",
                show_default=False,
                is_eager=True,
                expose_value=False,
                callback=_apply_verbose,
                help=VERBOSE_HELP,
            ),
        )
    if name == "quiet":
        return _option(
            "quiet",
            bool,
            typer.Option(
                False,
                "--quiet",
                "-q",
                is_eager=True,
                expose_value=False,
                callback=_apply_quiet,
                help=QUIET_HELP,
            ),
        )
    if name == "no_color":
        return _option(
            "no_color",
            bool,
            typer.Option(
                False,
                "--no-color",
                is_eager=True,
                expose_value=False,
                callback=_apply_no_color,
                help=NO_COLOR_HELP,
            ),
        )
    if name == "no_input":
        return _option(
            "no_input",
            bool,
            typer.Option(
                False,
                "--no-input",
                is_eager=True,
                expose_value=False,
                callback=_apply_no_input,
                help=NO_INPUT_HELP,
            ),
        )
    raise ValueError(f"no injected global option {name!r}")


def _help_unknown_is_json(ctx: TyperContext, args: list[str]) -> bool:
    """Format of the unknown-command-with-``--help`` error, resolved at raise time.

    The group-level capture has already overwritten the captured root
    choice with ``None`` by the time :func:`_help_args` raises, and the
    root params still read the default, so neither source alone decides:
    an explicit ``-o text`` before the command (in the full argv, or a
    filled root param) wins text; otherwise an explicit JSON request
    (``-o json``, a bare ``--json`` in this level's args, or the captured
    root scan) is JSON. ``--json`` consumed as a value is not a request,
    so the scan reuses :func:`_json_requested`'s value-option skipping.
    """
    root_ctx = ctx
    while root_ctx.parent is not None:
        root_ctx = root_ctx.parent
    argv_choice = argv_format_choice(ctx=root_ctx)
    root_param = (root_ctx.params or {}).get("output_format")
    if argv_choice == "text" or root_param == "text":
        return False
    if argv_choice == "json" or root_param == "json":
        return True
    if _json_requested(list(args), ctx=ctx):
        return True
    with _invocation_lock:
        return _invocation_root_choice == "json" or _invocation_args_json


def _unknown_command_message(cmd: TyperBaseCommand, name: str) -> str:
    """Click-style ``No such command`` text, with a close-match suggestion."""
    import difflib

    message = f"No such command {name!r}."
    match = difflib.get_close_matches(name, list(getattr(cmd, "commands", {})), n=1)
    if match:
        message += f" Did you mean {match[0]!r}?"
    return message


def _rewrite_group_help(cmd: TyperBaseCommand, args: list[str], ctx: TyperContext) -> list[str]:
    """Rewrite a subgroup ``help`` route to ``--help``, like the root verb.

    ``rebrew binary help functions`` mirrors ``rebrew help binary
    functions``: the root group owns the verb at the top level, and every
    subgroup owns it below. A trailing ``--help``/``-h`` is dropped first
    (the root rewrite does the same). Only the first non-option token is
    the verb, so a leaf's own ``help`` operand after its command word is
    untouched; an unknown route word is a usage error naming this group.
    """
    children = getattr(cmd, "commands", {}) or {}
    if not children:
        return args
    options = {
        opt
        for param in cmd.params
        if isinstance(param, TyperOption) and not (param.is_flag or param.count)
        for opt in param.opts
    }
    index = 0
    while index < len(args):
        word = args[index]
        if word == "--":
            return args
        if word in options:
            index += 2
            continue
        if word.startswith("-"):
            index += 1
            continue
        break
    else:
        return args
    if word != "help":
        return args
    route = args[index + 1 :]
    if route and route[-1] in ("--help", "-h"):
        route = route[:-1]
    head = args[:index]
    if not route or route == ["help"]:
        return [*head, "--help"]
    command: TyperBaseCommand | None = cmd
    for position, name in enumerate(route):
        siblings = getattr(command, "commands", {}) or {}
        command = siblings.get(name)
        if command is None or command.hidden:
            import difflib

            message = f"No such command {' '.join(route)!r}."
            match = difflib.get_close_matches(name, sorted(siblings), n=1)
            if match:
                corrected = " ".join([*route[:position], match[0], *route[position + 1 :]])
                message += f" Did you mean {corrected!r}?"
            raise TyperUsageError(message, ctx)
    return [*head, *route, "--help"]


def _help_args(cmd: TyperBaseCommand, args: list[str], ctx: TyperContext) -> list[str]:
    """Give help priority over validation while preserving the command route.

    Help still wins over bad options and missing arguments, but an unknown
    command word before ``--help`` is a usage error, not the parent's help:
    ``rebrew stats --help`` must not exit 0 showing root help.
    """
    help_index = next(
        (index for index, token in enumerate(args) if token in ("--", "--help", "-h")), None
    )
    if help_index is None or args[help_index] == "--":
        return args
    children = getattr(cmd, "commands", {})
    if children:
        options = {
            opt
            for param in cmd.params
            if isinstance(param, TyperOption) and not (param.is_flag or param.count)
            for opt in param.opts
        }
        prefix = iter(enumerate(args[:help_index]))
        for index, token in prefix:
            if token in options or bundled_short(token)[2]:
                next(prefix, None)
            elif token == "help" and ctx.parent is None:  # ruff: ignore[hardcoded-password-string] -- argv word, not a credential
                # The root group owns the ``help <command>`` route and
                # rewrites it to ``<command> --help`` (validating the
                # route); this wrapper runs first, so hand the tokens
                # through instead of rejecting ``help`` as unknown.
                return args
            elif not token.startswith("-"):
                if token in children:
                    return args[index:]
                global _invocation_help_choice, _invocation_help_unknown
                # Resolve the format now, from the ctx chain plus the
                # argv scan, before capture clobbers it: ``text`` stays
                # text, an explicit ``-o json``/``--json`` becomes JSON.
                # Publish the pair under the invocation lock (see
                # _help_unknown_is_json_invocation).
                choice = "json" if _help_unknown_is_json(ctx, args) else "text"
                with _invocation_lock:
                    _invocation_help_unknown = True
                    _invocation_help_choice = choice
                raise TyperUsageError(_unknown_command_message(cmd, token), ctx)
    return [args[help_index]]


_GLOBAL_INJECT_SPECS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("version", ("--version",)),
    ("verbose", ("--verbose", "-v")),
    ("quiet", ("--quiet", "-q")),
    ("no_color", ("--no-color",)),
    ("no_input", ("--no-input",)),
)
_PROJECT_PANEL_OPTS = frozenset({"--root", "--target", "--all-targets"})
_OUTPUT_PANEL_OPTS = frozenset({"--json", "--output", "--dry-run", "--apply"})
_GLOBAL_PANEL_OPTS = frozenset({"--version", "--verbose", "--quiet"})
_GLOBAL_PANEL_HELPS = frozenset({VERSION_HELP, VERBOSE_HELP, QUIET_HELP})
_PANEL_ORDER = {"Output options": 1, "Project options": 2, "Global options": 3}


def add_global_options(cmd: TyperBaseCommand) -> TyperBaseCommand:
    """Give *cmd* the umbrella's ``--version``/``--verbose``/``--quiet`` flags.

    The root callback covers flags before the subcommand name; injection also
    accepts them after it (``rebrew diff --version``). Direct module execution
    uses the same options. Eager options use ``expose_value=False`` to
    preserve callback signatures. Injection recurses into groups, so
    ``rebrew binsync push --version`` works too.

    A command that declares a flag itself keeps it: ``lint --quiet`` means
    "errors only", not "logs at warning", so the injector adds ``--verbose``
    there and leaves ``--quiet`` alone.

    The invoke wrapper copies a root ``--output json|text`` onto ``--json``.
    Wrapping is once per command object: ``get_command`` and ``run_cli`` both
    call this, and a second wrap would apply the choice twice.
    """
    if getattr(cmd, "_rebrew_global_options", False):
        return cmd
    cmd.__dict__["_rebrew_global_options"] = True
    original_invoke = cmd.invoke

    def invoke(ctx: TyperContext) -> Any:
        global _invocation_json_mode, _invocation_value_options
        with _invocation_lock:
            _invocation_value_options = frozenset(_value_option_names(ctx))
        _apply_output_choice(ctx)
        if "json_output" in ctx.params:
            with _invocation_lock:
                _invocation_json_mode = bool(ctx.params["json_output"])
        return original_invoke(ctx)

    cmd.invoke = invoke
    original_parse_for_output = cmd.parse_args

    def parse_args_for_output(ctx: TyperContext, args: list[str]) -> list[str]:
        global _invocation_value_options
        with _invocation_lock:
            _invocation_value_options = frozenset(_value_option_names(ctx))
        capture_invocation_args(ctx, args)
        if not ctx.resilient_parsing:
            # Only a group scans for the root --output: at a leaf, ``-o`` is
            # the command's own path option, and the root prefix was already
            # validated by the root's eager callback.
            if getattr(cmd, "commands", None):
                # A trailing valueless root ``-o`` must read as missing, not
                # invalid: the bare-group ``--help`` append below would
                # otherwise lend ``--help`` as its value.
                VersionedGroup._reject_missing_root_output(args, ctx)
                VersionedGroup._reject_bad_root_output(args, ctx)
                # The root group rewrites ``help`` itself; subgroups (plain
                # TyperGroup commands) get the verb here, in the wrapper
                # every command carries. Root ctx has no parent: skip, as
                # ``_RootGroup.parse_args`` already rewrote it.
                if ctx.parent is not None:
                    args = _rewrite_group_help(cmd, args, ctx)
            args = _help_args(cmd, args, ctx)
            # A bare group mirrors the bare root: help on stdout, exit 0 --
            # unless JSON was requested, which keeps the usage envelope.
            if (
                getattr(cmd, "commands", None)
                and _only_global_tokens(list(args))
                and not _json_requested(list(args), ctx=ctx)
                and VersionedGroup._root_format(ctx) != "json"
                and (ctx.parent is not None or argv_format_choice(list(args), ctx=ctx) != "json")
            ):
                args = [*args, "--help"]
        try:
            return original_parse_for_output(ctx, args)
        except BadOptionUsage as exc:
            # The vendored parser raises these without a context, so the
            # rich error renderer prints no Usage/Try lines. Bind the
            # parsing context so every usage error names its command.
            if exc.ctx is None:
                exc.ctx = ctx
            raise

    cmd.parse_args = parse_args_for_output
    if not getattr(cmd.format_help, "_rebrew_rich_help_hook", False):
        original_format_help = cmd.format_help

        def _format_help_with_rich(ctx: TyperContext, formatter: Any) -> None:
            # Typer's standard Rich path would import rich_utils just to
            # dispatch back to Rebrew's formatter.
            if (
                HAS_RICH
                and getattr(original_format_help, "__func__", None)
                in (TyperCommand.format_help, TyperGroup.format_help)
                and getattr(cmd, "rich_markup_mode", None) is not None
            ):
                _format_help_page(obj=cmd, ctx=ctx, markup_mode=None)
                return
            _configure_rich_utils()
            original_format_help(ctx, formatter)

        _format_help_with_rich.__dict__["_rebrew_rich_help_hook"] = True
        cmd.format_help = _format_help_with_rich
    cmd.context_settings.setdefault("help_option_names", ["--help", "-h"])
    target_option = next(
        (
            param
            for param in cmd.params
            if isinstance(param, TyperOption)
            and "--target" in param.opts
            and param.help
            and param.help.startswith("Target name from rebrew-project.toml")
        ),
        None,
    )
    if target_option is not None and not getattr(cmd, "_rebrew_target_listing", False):
        original_parse_args = cmd.parse_args

        def _list_targets(ctx: TyperContext, remaining: list[str]) -> NoReturn:
            values, _, _ = cmd.make_parser(ctx).parse_args(args=remaining)
            json_mode = _json_mode_from_choice(ctx, bool(values.get("json_output")))
            root = values.get("root")
            cfg = require_config(root=Path(root) if root else None, json_mode=json_mode)
            names = list(cfg.all_targets) or [cfg.target_name]
            if json_mode:
                json_print(
                    {
                        "items": names,
                        "total": len(names),
                        "default_target": cfg.target_name,
                    }
                )
            else:
                # The listing is command output (the text twin of the JSON
                # items document), so it goes to stdout; warnings stay on
                # the shared stderr console.
                listing = make_stdout_console()
                listing.print("Configured targets:")
                for name in names:
                    suffix = " (default)" if name == cfg.target_name else ""
                    listing.print(f"  {untrusted_text(name)}{suffix}")
            ctx.exit(EXIT_OK)

        def _bare_target_index(argv: list[str]) -> int | None:
            # Click hands ``--target --json`` the value ``--json``; only a
            # trailing bare ``--target`` otherwise lists targets. Treat a
            # bare ``--target``/``-t`` before another declared option the
            # same, so ``status --target --json`` mirrors the documented
            # final form instead of naming a target ``--json``. Eager
            # ``--help``/``--version`` keep their existing priority.
            spellings: set[str] = set()
            value_options: set[str] = set()
            for param in cmd.params:
                if not isinstance(param, TyperOption):
                    continue
                param_spellings = {opt for opt in (*param.opts, *param.secondary_opts) if opt}
                spellings |= param_spellings
                if not param.is_flag and not param.count:
                    value_options |= param_spellings
            eager = {"--help", "-h"}

            tokens = iter(enumerate(argv))
            for index, token in tokens:
                if token == "--":  # ruff: ignore[hardcoded-password-string] -- argv terminator, not a credential
                    return None
                if token in value_options:
                    if token in target_option.opts:
                        following = argv[index + 1] if index + 1 < len(argv) else None
                        if following is not None and following in eager:
                            return None
                        if following is not None and (
                            following == "--"
                            or (following in spellings and following not in eager)
                            # An undeclared dash token is an option error,
                            # not a target named "--bogus": route it to the
                            # parser (via the listing's own parse, which
                            # re-raises it as a usage error) instead of
                            # letting Click swallow it as the target value.
                            or (len(following) > 1 and following.startswith("-"))
                        ):
                            return index
                    next(tokens, None)
            return None

        def parse_args(ctx: TyperContext, args: list[str]) -> list[str]:
            argv = list(args)
            bare_index = None if ctx.resilient_parsing else _bare_target_index(argv)
            if bare_index is not None:
                following = argv[bare_index + 1] if bare_index + 1 < len(argv) else None
                if following is not None and (
                    following in ("--version", "-V")
                    or (
                        len(following) > 2
                        and following[0] == "-"
                        and following[1] != "-"
                        and "V" in following[1:]
                    )
                ):
                    # Eager --version keeps priority: drop the bare
                    # --target so the parser sees --version as an option
                    # (it would otherwise swallow it as the target value).
                    return original_parse_args(ctx, argv[:bare_index] + argv[bare_index + 1 :])
                _list_targets(ctx, argv[:bare_index] + argv[bare_index + 1 :])
            try:
                return original_parse_args(ctx, args)
            except BadOptionUsage as exc:
                if exc.option_name not in target_option.opts:
                    raise
                _list_targets(ctx, argv[:-1])

        cmd.parse_args = parse_args
        cmd.__dict__["_rebrew_target_listing"] = True
    existing_opts = {opt for param in cmd.params for opt in param.opts}
    for key, flags in _GLOBAL_INJECT_SPECS:
        if existing_opts.isdisjoint(flags):
            cmd.params.append(copy.copy(_global_option(key)))
    # Typer 0.29 labels a flag <bool> and a repeatable option <list[str]> in help. A flag takes no value
    # and each use of a repeatable option takes one, and the wider labels narrow the flag column until
    # long names are cut at 60 columns, so the help labels what one use takes. --help is built per
    # command on first use, outside cmd.params.
    original_help_option = cmd.get_help_option

    def get_help_option(ctx: TyperContext) -> TyperOption | None:
        option = original_help_option(ctx)
        if option is not None and option.metavar is None:
            option.metavar = ""
        return option

    cmd.get_help_option = get_help_option
    for param in cmd.params:
        if not isinstance(param, TyperOption):
            continue
        if param.metavar is None:
            if param.is_flag and not param.count:
                param.metavar = ""
            elif (
                param.multiple
                and (item := get_args(param.type_descriptor.annotation))
                and isinstance(item[0], type)
            ):
                param.metavar = f"<{item[0].__name__}>"
        if param.rich_help_panel is not None:
            continue
        opts = param.opts
        if not _PROJECT_PANEL_OPTS.isdisjoint(opts):
            param.rich_help_panel = "Project options"
        elif not _OUTPUT_PANEL_OPTS.isdisjoint(opts):
            param.rich_help_panel = "Output options"
        elif (
            (not _GLOBAL_PANEL_OPTS.isdisjoint(opts) and param.help in _GLOBAL_PANEL_HELPS)
            or ("--no-color" in opts and param.help == NO_COLOR_HELP)
            or ("--no-input" in opts and param.help == NO_INPUT_HELP)
        ):
            param.rich_help_panel = "Global options"
    cmd.params.sort(
        key=lambda param: _PANEL_ORDER.get(getattr(param, "rich_help_panel", None) or "", 0)
    )
    for sub in getattr(cmd, "commands", {}).values():
        add_global_options(sub)
    if "Exit codes:" not in (cmd.epilog or ""):
        cmd.epilog = f"{(cmd.epilog or '').rstrip()}\n\n{EXIT_CODES_LINE}"
    return cmd


class VersionedGroup(TyperGroup):
    """Umbrella group offering the shared options on every subcommand.

    The umbrella registers its commands from the plugin component graph at
    startup, so ``run_cli``'s eager walk of ``cmd.commands`` runs before they
    exist.  Hooking ``get_command`` covers them the moment click resolves one,
    which is also what makes ``rebrew diff --version`` work next to the
    group-level ``rebrew --version``.

    A bare group (``rebrew source``, ``rebrew -o json``) mirrors the bare
    root: its help on stdout, exit 0 -- except that an explicit JSON request
    (``-o json`` at the root, or a bare ``--json`` here) keeps the one-line
    ``usage`` envelope on stderr, exit 2, so ``-o json`` never renders text.
    An invalid root ``--output`` value stays a usage error even beside
    ``--help``/``--version``: e.g. ``rebrew -o bogus --help`` exits 2 rather
    than printing help for a format that will never be honored. The scan
    still sees values only where the root option takes them (root prefix
    before the command word, skipping values of known value options) so a
    command's own ``-o <path>`` is never mistaken for the root format.
    """

    @override
    def parse_args(self, ctx: TyperContext, args: list[str]) -> list[str]:
        if not ctx.resilient_parsing:
            self._reject_missing_root_output(args, ctx)
            self._reject_bad_root_output(args, ctx)
            if not args or (
                _only_global_tokens(args)
                and not _json_requested(list(args), ctx=ctx)
                and self._root_format(ctx) != "json"
            ):
                args = [*args, "--help"]
        return super().parse_args(ctx, args)

    @staticmethod
    def _reject_missing_root_output(args: list[str], ctx: TyperContext) -> None:
        """Report a trailing valueless root ``-o``/``--output`` as missing, not invalid.

        The bare-group help append below would otherwise lend ``--help`` as
        the value (``must be auto, text, or json``). Only this group's own
        prefix matters: stop at the command word like the sibling scan.
        """
        index = 0
        while index < len(args):
            arg = args[index]
            if arg in ("--output", "-o") or bundled_short(arg)[2]:
                if index + 1 >= len(args):
                    raise typer.BadParameter(f"Option '{arg}' requires an argument.", ctx=ctx)
                index += 2
                continue
            if arg == "--" or not arg.startswith("-"):
                break
            index += 1

    @staticmethod
    def _reject_bad_root_output(args: list[str], ctx: TyperContext) -> None:
        """Raise a usage error for an invalid root-prefix ``--output`` value."""
        value_options = _invocation_value_names(ctx)
        index = 0
        while index < len(args):
            arg = args[index]
            if arg in ("--output", "-o") or bundled_short(arg)[2]:
                value = args[index + 1] if index + 1 < len(args) else None
                if value is not None and value not in _OUTPUT_FORMAT_CHOICES:
                    raise typer.BadParameter(f"must be auto, text, or json, got {value!r}", ctx=ctx)
                index += 2
                continue
            if arg.startswith("--output="):
                if arg.removeprefix("--output=") not in _OUTPUT_FORMAT_CHOICES:
                    raise typer.BadParameter(
                        f"must be auto, text, or json, got {arg.removeprefix('--output=')!r}",
                        ctx=ctx,
                    )
            elif (attached := attached_output_value(arg)) is not None:
                if attached not in _OUTPUT_FORMAT_CHOICES:
                    raise typer.BadParameter(
                        f"must be auto, text, or json, got {attached!r}", ctx=ctx
                    )
            elif arg in value_options:
                index += 2
                continue
            elif arg == "--" or not arg.startswith("-"):
                break
            index += 1

    @classmethod
    def _root_format(cls, ctx: TyperContext) -> str | None:
        root_ctx = ctx
        while root_ctx.parent is not None:
            root_ctx = root_ctx.parent
        choice = argv_format_choice(ctx=root_ctx)
        if choice is not None:
            return choice
        param = (root_ctx.params or {}).get("output_format")
        return param if isinstance(param, str) else None

    @override
    def get_command(self, ctx: TyperContext, name: str) -> TyperBaseCommand | None:  # ty: ignore[lost-keyword-for-regular-parameter] -- click override; positional name matches BaseCommand
        """Resolve *name*, injecting shared global options into the command."""
        cmd = super().get_command(ctx, name)
        return None if cmd is None else add_global_options(cmd)


def run_standalone(main: Any) -> None:
    """Run a module's ``main`` callback as a plain command on a fresh app.

    The group-style ``invoke_without_command`` callback fails to parse
    positional-then-option invocations (``python -m rebrew.compare.diff ARG --opt`` — click
    treats the positional as a command name), while the umbrella's command
    registration parses both orderings.
    """
    module = _calling_module(main)
    markup: Literal["markdown", "rich"] | None = getattr(
        getattr(module, "app", None), "rich_markup_mode", "rich"
    )
    _standalone = typer.Typer(rich_markup_mode=markup)
    _standalone.command(**_standalone_command_kwargs(main))(main)
    run_cli(_standalone)


def _json_requested(argv: list[str] | None = None, *, ctx: TyperContext | None = None) -> bool:
    """True when the invocation passed the exact ``--json`` token.

    ``--json=true`` is not a JSON request: the flag takes no value, so
    click/typer rejects ``--json=<anything>`` as a usage error before the
    command runs. Treating only the rejected ``--json=true`` spelling as
    JSON made that one invalid spelling report its usage error as a JSON
    envelope while ``--json=false``/``--json=1`` reported the same error
    as text.

    A substring scan would match a file named ``x--json.c`` or
    ``--cflags "--json"``. Tokens consumed as option values and tokens after
    ``--`` are operands (e.g. compiler flags for ``build driver``), not rebrew
    options.
    """
    args = sys.argv if argv is None else argv
    if ctx is None:
        ctx = typer_click_globals.get_current_context(silent=True)
    value_options = _invocation_value_names(ctx)
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "--":
            break
        if arg in value_options:
            index += 2
            continue
        if arg == "--json":
            return True
        index += 1
    return False


def _stdout_is_fifo() -> bool:
    try:
        return stat.S_ISFIFO(os.fstat(sys.stdout.fileno()).st_mode)
    except OSError, ValueError:  # stdout replaced by an in-memory stream
        return False


def _stdout_pipe_closed(stdout_was_fifo: bool) -> bool:
    """True when a library swallowed an EPIPE on stdout into ``exit(1)``.

    click/typer swap ``sys.stdout`` for a ``PacifyFlushWrapper``; Rich's
    ``Console.on_broken_pipe`` dups ``/dev/null`` over the stdout fd.  Either
    is the only sign distinguishing a closed pipe from a real
    ``EXIT_MISMATCH``.
    """
    if type(sys.stdout).__name__.endswith("PacifyFlushWrapper"):
        return True
    return stdout_was_fifo and not _stdout_is_fifo()


def exit_130_on_interrupt(cmd: TyperBaseCommand) -> TyperBaseCommand:
    """Make *cmd* report Ctrl+C as :data:`EXIT_INTERRUPTED` instead of click's 1.

    click's standalone handler catches ``KeyboardInterrupt``, converts it to
    ``Abort`` and calls ``sys.exit(1)`` — the same code a byte mismatch
    returns, so a shell cannot tell "you stopped it" from "it did not match".
    :data:`SystemExit` is a ``BaseException`` that none of click's handlers
    match, so raising it from ``invoke`` reaches the shell untouched.
    """
    original = cmd.invoke

    def invoke(ctx: TyperContext) -> Any:
        try:
            return original(ctx)
        except KeyboardInterrupt:
            _report_interrupt()
            raise SystemExit(EXIT_INTERRUPTED) from None

    cmd.invoke = invoke
    return cmd


def honor_force_color_off() -> None:
    """Un-force color for ``FORCE_COLOR=0`` (and friends), once per process.

    Rich/Typer treat any non-empty ``FORCE_COLOR`` as force-on, and Typer
    caches that verdict at import; a shared console may already have cached
    its color system. Honor the conventional off spellings so a pipe never
    gains ANSI from ``FORCE_COLOR=0``.
    """
    global _rich_force_terminal_off
    if os.environ.get("FORCE_COLOR", "").casefold() not in {"0", "false", "no", "off"}:
        return
    with process_env_locked():
        del os.environ["FORCE_COLOR"]
    with _invocation_lock:
        _rich_force_terminal_off = True
    ru: Any = sys.modules.get("typer.rich_utils")
    if ru is not None:
        ru.FORCE_TERMINAL = False
    # Rich detects the color system at construction; redetect the shared
    # console (owners of other prebuilt consoles redetect their own).
    console.redetect_color_system()


def _remap_completion_exit() -> None:
    """Wrap typer's completion entry so protocol errors exit 2, not 1.

    Typer exits 1 for an unknown shell, an unknown instruction, and a bare
    instruction with no ``_`` — all usage errors here, where 1 is reserved
    for the mismatch outcome. Fish's ``is-args`` probe also exits 1 to mean
    "no completions, fall back to files"; that one must stay 1, so only the
    error messages typer already printed are remapped.

    A ``complete_*`` instruction whose shell env (``COMP_WORDS`` /
    ``COMP_CWORD``) is missing or unparsable is not a user error a shell
    can act on: click raises ``KeyError``/``ValueError`` from inside
    ``complete()``, which reaches the terminal as a bare ``error: 'COMP_WORDS'``
    line during completion. Swallow it as an empty completion list
    (exit 0, nothing on stderr) — the shell shows no candidates, same as
    a query with no matches. Protocol errors typer itself reports
    (unknown shell/instruction) keep the remap to exit 2 above.
    """
    import typer.completion as _completion

    original = _completion.shell_complete

    def shell_complete(*args: Any, **kwargs: Any) -> int:
        # Typer echoes its protocol error to stderr itself before returning
        # 1; capture that write to tell a protocol error from Fish's probe.
        import io

        instruction = str(kwargs.get("instruction") or (args[4] if len(args) > 4 else ""))
        captured = io.StringIO()
        real_stderr = sys.stderr
        sys.stderr = captured
        try:
            rv = original(*args, **kwargs)
        except KeyError, ValueError:
            sys.stderr = real_stderr
            if instruction.startswith("complete_") or instruction == "complete":
                return 0
            raise
        finally:
            sys.stderr = real_stderr
        message = captured.getvalue()
        if message:
            real_stderr.write(message)
            real_stderr.flush()
        if rv == 1 and message:
            # Claim the error slot so run_cli does not append a second,
            # content-free envelope for this deliberately reported error.
            with _invocation_lock:
                globals()["_error_written"] = True
            return EXIT_ERROR
        return rv

    _completion.shell_complete = shell_complete  # ty: ignore[invalid-assignment] -- click completion hook seam


def sanitize_columns_env() -> None:
    """Drop a ``COLUMNS`` Rich cannot render, once per process.

    Typer/Rich read ``COLUMNS`` unbounded: a forged huge width makes
    ``status --help`` allocate a giant line and overflow (exit 1,
    traceback), while root help and rebrew's own consoles already cap
    it. Keep only a plain ASCII width in 1..10000; delete the rest so
    terminal-size detection falls back to the tty/80 default.
    """
    raw = os.environ.get("COLUMNS")
    if raw is None:
        return
    significant = raw.lstrip("0") if raw.isascii() else raw
    if raw.isascii() and raw.isdigit() and len(significant) <= 5:
        width = int(significant or "0")
        if 0 < width <= 10000:
            return
    with process_env_locked():
        del os.environ["COLUMNS"]


def _argv_no_color(argv: list[str]) -> bool:
    """True when *argv* carries a bare ``--no-color`` before ``--``.

    Help rendering happens before eager option callbacks run, so the flag
    must take effect from argv in :func:`run_cli` to strip help/error color.
    Tokens after ``--`` are operands (compiler flags), not rebrew options.
    """
    head = argv[: argv.index("--")] if "--" in argv else argv
    return "--no-color" in head


def run_cli(app: Callable[[], Any], *, skip_metadata: bool = False) -> None:
    """Run a Typer *app* as a process entry point with rebrew's exit contract.

    - reader closed the pipe early (``rebrew ... --json | head``): exit
      ``EXIT_SIGPIPE`` silently, never click's ``1`` (which reads as
      ``EXIT_MISMATCH``) or Python's ``120``
    - ``error_exit`` raised outside click (plain entry functions): its code
    - an uncaught ``ValueError`` / ``OSError`` / ``KeyError`` / ``RuntimeError``:
      one-line error (JSON envelope under ``--json``) and ``EXIT_ERROR``
    - Ctrl+C: ``EXIT_INTERRUPTED``
    - ``ConfigWarning`` stays out of Python's warning display: ``config_warn``
      already printed it to stderr

    A :class:`typer.Typer` argument is converted to its click command first so
    every entry point — umbrella, flat tool, group subcommand — gets the
    shared ``--version``/``--verbose``/``--quiet`` flags from
    :func:`add_global_options`.
    """
    global \
        _error_written, \
        _invocation_args_json, \
        _invocation_help_choice, \
        _invocation_help_unknown, \
        _invocation_json_mode, \
        _invocation_leaf_ctx, \
        _invocation_no_input, \
        _invocation_root_choice, \
        _invocation_root_ctx, \
        _invocation_root_seen, \
        _invocation_value_options
    # Typer registers completion classes only on --show-completion (skipped by
    # add_completion=False); without this the entry point exits 1 with "Shell
    # bash not supported". Register them when a shell asks. Typer's own
    # protocol errors (unknown shell/instruction) exit 1, which this CLI
    # reserves for the mismatch outcome: remap those to the usage code 2 so
    # 1 never means both. Valid completions still exit 0.
    if os.environ.get("_REBREW_COMPLETE"):
        from typer._completion_classes import completion_init

        completion_init()
        _remap_completion_exit()
    honor_force_color_off()
    # NO_COLOR (any value, per no-color.org) counts as --no-color.
    if "NO_COLOR" in os.environ:
        disable_color()
    sanitize_columns_env()
    if _argv_no_color(sys.argv[1:]):
        disable_color()
    if not skip_metadata:
        warnings.simplefilter("ignore", ConfigWarning)
    reset_verbosity()
    with _invocation_lock:
        _error_written = False
        _invocation_json_mode = None
        _invocation_value_options = frozenset()
        _invocation_root_choice = None
        _invocation_root_ctx = None
        _invocation_root_seen = False
        _invocation_leaf_ctx = None
        _invocation_help_unknown = False
        _invocation_help_choice = None
        _invocation_args_json = False
        _invocation_no_input = False

    def _argv_requests_help(argv: list[str]) -> bool:
        for tok in argv:
            if tok == "--":
                return False
            if tok in ("--help", "-h"):
                return True
        return False

    def entry() -> None:
        if skip_metadata or _argv_requests_help(sys.argv[1:]):
            if isinstance(app, typer.Typer):
                add_global_options(exit_130_on_interrupt(typer.main.get_command(app)))()
            else:
                app()
            return
        from rebrew.metadata.bindings import binding_conflicts, report_skipped_records
        from rebrew.metadata.sqlite import reading

        # One command is one call: a record its source disagrees with is logged once,
        # and, under an op, the skipped records go to the file the op names. Its
        # metadata reads share one connection per database (`rebrew status` on
        # guild-rebrew opened 11,322, one per read).
        with report_skipped_records(), binding_conflicts(), reading():
            if isinstance(app, typer.Typer):
                add_global_options(exit_130_on_interrupt(typer.main.get_command(app)))()
            else:
                app()

    stdout_was_fifo = _stdout_is_fifo()
    try:
        try:
            entry()
        except SystemExit as exc:
            if exc.code == EXIT_MISMATCH and _stdout_pipe_closed(stdout_was_fifo):
                raise BrokenPipeError from None
            with _invocation_lock:
                _already_written = _error_written
            if exc.code == EXIT_INTERRUPTED and not _already_written:
                _report_interrupt()
            _close_unreported_failure(exc.code)
            raise
        finally:
            # Flush here so a closed pipe raises in this handler, not as
            # "Exception ignored" at exit. A closed-pipe flush may raise
            # ValueError ("I/O operation on closed file"); re-raise both as
            # BrokenPipeError so the outer handler exits 141, not EXIT_ERROR.
            # Flush stderr too (Rich's shared console), else a closed stderr
            # pipe surfaces at shutdown as exit 120.
            for stream in (sys.stdout, sys.stderr):
                try:
                    stream.flush()
                except ValueError as exc:
                    raise BrokenPipeError from exc
    except BrokenPipeError:
        for stream in (sys.stdout, sys.stderr):
            try:
                devnull_fd = os.open(os.devnull, os.O_WRONLY)
                try:
                    os.dup2(devnull_fd, stream.fileno())
                finally:
                    os.close(devnull_fd)
            except OSError, ValueError:
                pass
        raise SystemExit(EXIT_SIGPIPE) from None
    except typer.Exit as e:
        # error_exit() outside click's handler: the message is already out.
        _close_unreported_failure(e.exit_code)
        raise SystemExit(e.exit_code) from None
    except SystemExit:
        # Handle normal exits (--help, --version, sys.exit) before evaluating
        # lazy exception classes like BindingConflictError below.
        raise
    except KeyboardInterrupt:
        _report_interrupt()
        raise SystemExit(EXIT_INTERRUPTED) from None
    except BindingConflictError as e:
        if _active_json_mode():
            _write_error(
                BINDING_CONFLICT_KIND,
                _binding_conflict_message(e.module, e.va),
                _BINDING_CONFLICT_HINT,
            )
        else:
            console.print(
                f"[red bold]error:[/red bold] {error_text(untrusted_text(str(e)))}\n[bold]hint:[/bold] {_BINDING_CONFLICT_HINT}",
                soft_wrap=not console.is_terminal,
            )
        raise SystemExit(EXIT_ERROR) from None
    except (ValueError, OSError, KeyError, RuntimeError, TypeError, AttributeError) as e:
        if _active_json_mode():
            _write_error("failure", str(e), "")
        else:
            console.print(
                f"[red bold]error:[/red bold] {error_text(untrusted_text(redact_log_personal_data(str(e))))}",
                soft_wrap=not console.is_terminal,
            )
        raise SystemExit(EXIT_ERROR) from None


def option_default(value: Any, default: Any) -> Any:
    """Coerce a possibly-leaked typer option back to its declared default.

    Direct Python calls to a typer callback (the unit-test convention in this
    codebase) pass ``typer.models.OptionInfo`` as the value of **omitted**
    parameters — typer's wrapper does not resolve the declared default for
    non-CLI invocations.  An ``OptionInfo`` object is truthy and not a
    ``Path``/``str``, so ``if x is not None`` and ``Path(x)`` both misbehave
    (this crashed ``rebrew init --link-tools-from`` when tests omitted the
    new option, and leaked a truthy profile-sweep option into ``match``'s
    watch re-test).

    Callbacks that unit tests invoke directly must guard every new option::

        if toolchain_dir is not None and not isinstance(toolchain_dir, Path):
            toolchain_dir = None

    or, equivalently and self-documenting::

        toolchain_dir = option_default(toolchain_dir, None)

    See docs/contributing/DEVELOPMENT.md ("Typer behavior in tests") for the full convention.
    """
    return default if isinstance(value, OptionInfo) else value


def parse_va(va_str: str, *, json_mode: bool = False) -> int:
    """Parse a hexadecimal virtual-address string, exiting on invalid input.

    Always interprets as base-16 (with or without ``0x`` prefix).  A bad
    argument is a usage error — exit ``EXIT_ERROR`` (2), not ``EXIT_MISMATCH``
    (1), so scripts can distinguish "bad invocation" from "needs code work".

    A value past the signed-64-bit VA bound (``VA_MAX``) is likewise a
    usage error: downstream stores clamp or reject past it, so accepting
    ``0x1_0000_0000_0000_0000`` here would invent an address no consumer
    can hold.  Significant digits are bounded before ``int()`` so a
    5000-digit hex string exits as a bad VA instead of tripping the
    interpreter's digit limit inside ``parse_int_literal``.
    """
    stripped = va_str.strip()
    digits = stripped[1:] if stripped.startswith(("+", "-")) else stripped
    if digits[:2].lower() == "0x":
        digits = digits[2:]
    if len(digits.lstrip("0")) > 16:
        va = -1
    else:
        try:
            va = parse_int_literal(va_str, base=16)
        except ValueError:
            va = -1
    if va > VA_MAX:
        va = -1
    if va < 0:
        error_exit(
            f"Invalid hex VA: {va_str!r}",
            json_mode=json_mode,
            code=EXIT_ERROR,
            kind="usage",
        )
    return va


def stdin_is_tty() -> bool:
    """True when stdin is an interactive terminal.

    Closed or replaced stdin counts as non-interactive, so a caller that
    prompts can refuse instead of blocking on a pipe.
    """
    try:
        return sys.stdin.isatty()
    except AttributeError, ValueError, OSError:  # stdin closed or replaced
        return False


def no_input_requested() -> bool:
    """Whether the caller disabled interactivity (before or after the command)."""
    with _invocation_lock:
        if _invocation_no_input:
            return True
    ctx = typer_click_globals.get_current_context(silent=True)
    return ctx is not None and bool(ctx.find_root().params.get("no_input"))


def ensure_watch_terminal(*, json_mode: bool = False) -> None:
    """Refuse ``--watch`` when stdin is not a terminal.

    A watch loop runs until Ctrl+C.  Without a terminal it hangs forever in
    CI/scripts, so it exits ``EXIT_ERROR`` instead.  ``--json`` is the other
    refusal (already in the callers); this covers the text path.
    """
    if no_input_requested():
        error_exit(
            "--watch cannot run with --no-input",
            json_mode=json_mode,
            kind=TTY_REQUIRED_KIND,
            hint="Remove --no-input to run --watch on an interactive terminal.",
        )
    if not stdin_is_tty():
        error_exit(
            "--watch requires a terminal (stdin is not a terminal)",
            json_mode=json_mode,
            kind=TTY_REQUIRED_KIND,
            hint="Run --watch only from an interactive terminal.",
        )


def confirm_abort(prompt: str, *, skip_flag: str = "--force") -> None:
    """Ask *prompt* on stderr for a destructive action, aborting on "no".

    Non-terminal stdin is rejected before any read. An open pipe would block,
    and a piped answer would approve the action. Call sites pass ``--force``
    to skip the prompt.

    An abort is a usage error, not a mismatch. ``typer.confirm`` raises on EOF,
    and Click reports that as exit 1, the code rebrew reserves for "the code
    needs work". A declined prompt and a missing terminal both exit
    ``EXIT_ERROR``. A missing terminal names *skip_flag*.
    """
    # typer.confirm raises typer's own Abort on EOF; click's Abort is a
    # sibling class, not a base of it.
    from click.exceptions import Abort as ClickAbort

    reason = "--no-input was set" if no_input_requested() else None
    if reason is None and not stdin_is_tty():
        reason = "stdin is not a terminal"
    if reason is not None:
        error_exit(
            f"aborted: {prompt} ({reason}; pass {skip_flag})",
            kind="confirmation_required",
            hint=f"Pass {skip_flag} to skip the prompt.",
        )
    question = textwrap.fill(
        f"{prompt} [y/N]:", console.width - 2, break_long_words=False, break_on_hyphens=False
    )
    try:
        answer = typer.confirm(question, err=True, show_default=False, prompt_suffix=" ")
    except typer.Abort, ClickAbort, EOFError, OSError:
        answer = False
    if answer:
        return
    error_exit(f"aborted: {prompt}")


def resolve_binary_arg(
    binary: Path | None,
    *,
    target: str | None,
    json_mode: bool,
) -> Path:
    """Return *binary*, or the project target when the argument is omitted.

    A missing project target exits with ``target binary missing``; a path
    that was passed but does not exist exits with ``binary not found``.
    """
    if binary is None:
        cfg = require_config(target=target, json_mode=json_mode)
        binary = Path(cfg.target_binary)
        if not binary.is_file():
            error_exit(
                f"target binary missing: {binary}",
                json_mode=json_mode,
                code=EXIT_ERROR,
            )
        return binary
    if not binary.exists():
        error_exit(f"binary not found: {binary}", json_mode=json_mode)
    if binary.is_dir():
        error_exit(f"binary is a directory: {binary}", json_mode=json_mode)
    return binary


def resolve_source_arg(cfg: ProjectConfig, source_arg: str) -> Path:
    """Resolve a source argument to an existing source file path.

    Accepts a direct file path, a symbol name (file stem or stored function
    identity, tolerating compiler decoration), or a hex VA (e.g. ``0x01006364``,
    matched against function annotations).  Returns *source_arg* unchanged
    when nothing matches — the caller then reports the failure with context.
    """
    import contextlib

    p = Path(source_arg)
    if p.is_file():
        return p

    # Defensive access: a config without a source tree (e.g. a minimal mock)
    # cannot be scanned: return the argument unchanged, as documented.
    src_dir = getattr(cfg, "reversed_dir", None)
    if src_dir is None:
        return p

    va_int: int | None = None
    stripped = source_arg.strip().lower()
    if stripped.startswith("0x"):
        with contextlib.suppress(ValueError):
            va_int = int(stripped, 16)

    # One directory walk, reused by the VA scan and every stem pass below.
    sources = iter_sources(src_dir, cfg)

    # Snapshot both stores once for the whole scan: passing no snapshot made
    # each read_source_bindings below re-resolve and re-fingerprint them.
    _func_entries: dict[tuple[str, int], dict[str, Any]] | None = None
    _data_entries: dict[tuple[str, int], dict[str, Any]] | None = None
    _needed = va_int is not None
    metadata_root = getattr(cfg, "metadata_dir", None)
    if _needed and metadata_root:
        from rebrew.metadata.data import load_data_metadata as _ld
        from rebrew.metadata.functions import load_metadata as _lm

        _func_entries = _lm(metadata_root, deepcopy=False)
        _data_entries = _ld(metadata_root, deepcopy=False)

    if va_int is not None:
        tm = target_module(cfg)
        from rebrew.function_providers import bind_compiled_source
        from rebrew.utils import preset_module_key, resolved_path

        tm_key = preset_module_key(tm or "")
        src_path = Path(src_dir)
        identities = _func_entries or {}
        for (module, address), identity in identities.items():
            if (
                address == va_int
                and preset_module_key(module) == tm_key
                and identity.get("kind") in {"FUNCTION", "LIBRARY"}
                and identity.get("file")
            ):
                bound = bind_compiled_source(
                    cfg, SourceBinding(va=address, module=module), identity
                )
                candidate = resolved_path(src_path / bound.filepath)
                if candidate.is_file():
                    return candidate
        inventory = _source_identities(cfg, sources, metadata_root, _func_entries)
        if inventory is not None:
            for src, annos in inventory:
                if any(a.va == va_int for a in annos):
                    return src
            sources_left: list[Path] = []
        else:
            sources_left = sources
        for src in sources_left:
            try:
                annos = read_source_bindings(
                    src,
                    target_name=tm,
                    metadata_dir=metadata_root,
                    project_root=getattr(cfg, "root", None),
                    function_entries=_func_entries,
                    data_entries=_data_entries,
                )
            except Exception:  # per-file parse noise in a scan
                # WARNING, not DEBUG (hidden by default): the scan then falls
                # through to stem matching, which can bind the wrong file
                # (see the stem passes below) with no log of the skip.
                log.warning(
                    "Skipping %s during source resolution (VA match may be missed)",
                    src,
                    exc_info=True,
                )
                continue
            for a in annos:
                if a.va == va_int:
                    return src

    # Symbol name: match against the file stem, tolerating the MSVC leading
    # underscore on either side (``_foo.c`` for symbol ``foo``, ``foo.c`` for
    # ``_foo``).  The EXACT stem must win over an underscore variant: comparing
    # both sides stripped made `__foo.c`/`_foo.c` (path order 0x5F) beat
    # `foo.c`, so the wrong file was compiled and its VA got the STATUS write.
    # ASCII paths are already NFC: skip normalize on the common per-source walk.
    def _nfc(value: str) -> str:
        return value if value.isascii() else unicodedata.normalize("NFC", value)

    arg_norm = _nfc(source_arg)
    arg_p = Path(arg_norm)
    target_stem = arg_p.stem if arg_norm.casefold().endswith((".c", ".cpp", ".cxx")) else arg_norm
    arg_stem = target_stem.lstrip("_")
    # One pass, priority preserved: a full or source-root-relative path
    # beats a bare file name beats an exact stem beats an underscore stem.
    # First match per tier wins (sources is pre-sorted).
    arg_name = _nfc(arg_p.name)
    _path: Path | None = None
    _name: Path | None = None
    _stem: Path | None = None
    _under: Path | None = None
    is_posix = os.sep == "/"
    src_prefix = f"{str(src_dir).rstrip('/')}/"
    for src in sources:
        if _path is None:
            src_str = str(src)
            if _nfc(src_str) == arg_norm or (not is_posix and _nfc(src.as_posix()) == arg_norm):
                _path = src
                break
            # Outside the source root: only the full path spellings apply.
            if is_posix:
                if src_str.startswith(src_prefix) and _nfc(src_str[len(src_prefix) :]) == arg_norm:
                    _path = src
                    break
            else:
                try:
                    _rel = src.relative_to(src_dir)
                except ValueError, TypeError:
                    pass
                else:
                    if arg_norm in (_nfc(str(_rel)), _nfc(_rel.as_posix())):
                        _path = src
                        break
        if _name is None and _nfc(src.name) in (arg_norm, arg_name):
            _name = src
        if _stem is None or _under is None:
            src_stem_nfc = _nfc(src.stem)
            if _stem is None and src_stem_nfc == target_stem:
                _stem = src
            if _under is None and src_stem_nfc.lstrip("_") == arg_stem:
                _under = src
    for found in (_path, _name, _stem, _under):
        if found is not None:
            return found

    if va_int is None:
        from rebrew.source.c_rename import c_name_from_symbol
        from rebrew.utils import fold_ident

        want = fold_ident(arg_norm.strip())
        tm = target_module(cfg)
        if _func_entries is None and metadata_root:
            from rebrew.metadata.data import load_data_metadata as _ld2
            from rebrew.metadata.functions import load_metadata as _lm2

            _func_entries = _lm2(metadata_root, deepcopy=False)
            if _data_entries is None:
                _data_entries = _ld2(metadata_root, deepcopy=False)

        def _named(annos: list[SourceBinding]) -> bool:
            return any(
                name and fold_ident(name.strip()) == want
                for ann in annos
                if ann.is_function
                for name in (ann.name, ann.symbol, c_name_from_symbol(ann.symbol))
            )

        inventory = _source_identities(cfg, sources, metadata_root, _func_entries)
        if inventory is not None:
            return next((src for src, annos in inventory if _named(annos)), p)
        for src in sources:
            try:
                annos = read_source_bindings(
                    src,
                    target_name=tm,
                    metadata_dir=metadata_root,
                    project_root=getattr(cfg, "root", None),
                    function_entries=_func_entries,
                    data_entries=_data_entries,
                )
            except OSError, ValueError:
                # WARNING, as in the VA branch: a skipped file can send the
                # lookup to stem matching (wrong-file hazard).
                log.warning(
                    "Skipping %s during source resolution (name match may be missed)",
                    src,
                    exc_info=True,
                )
                continue
            if _named(annos):
                return src

    return p


def _source_identities(
    cfg: ProjectConfig,
    sources: list[Path],
    metadata_dir: Path | None,
    function_entries: dict[tuple[str, int], dict[str, Any]] | None,
) -> list[tuple[Path, list[SourceBinding]]] | None:
    """Stored and anchored identities of *sources* in order, or None when one is refused.

    The caller then reads file by file, naming each source it skips.
    """
    from rebrew.metadata.bindings import iter_source_bindings

    try:
        return iter_source_bindings(
            sources,
            target=target_module(cfg),
            metadata_dir=metadata_dir,
            project_root=getattr(cfg, "root", None),
            inventory_only=True,
            function_entries=function_entries,
        )
    except Exception:  # the per-file read reports it
        return None


def require_source_arg(cfg: ProjectConfig, source_arg: str, *, json_mode: bool = False) -> Path:
    """Resolve *source_arg* to an existing source file, exiting when it is missing.

    :func:`resolve_source_arg` returns the argument unchanged when nothing
    matches, so every caller that forgets the existence check reports a
    downstream symptom instead (``Could not derive symbol…``, ``No annotations
    found in …``).  One wording and one exit code for the condition.
    """
    path = Path(resolve_source_arg(cfg, source_arg))
    if not path.is_file():
        exit_missing_source(str(path), json_mode=json_mode)
    return path


def exit_missing_source(source_arg: str, *, json_mode: bool = False) -> NoReturn:
    """Exit for a source argument that names no file: a path, a symbol or an address."""
    if re.fullmatch(r"0[xX]\w*", source_arg):
        known = re.fullmatch(r"0[xX][0-9a-fA-F]+", source_arg)
        error_exit(
            f"no source file has a function at {source_arg}"
            if known
            else f"{source_arg} is not an address: write 0x and hexadecimal digits",
            json_mode=json_mode,
            code=EXIT_ERROR,
            hint="'rebrew todo' lists the functions of the target." if known else "",
        )
    error_exit(f"Source file not found: {source_arg}", json_mode=json_mode, code=EXIT_ERROR)


def require_positive_size(size: int, *, json_mode: bool = False) -> int:
    """Return *size* when it is a positive byte count, exiting when it is not.

    A negative size otherwise reaches ``bytes[:-4]`` (dropping the last four
    bytes instead of none) and the ``matched / size * 100`` percent, which
    reports a negative match percentage with no error.  Zero is the same
    defect: every slice is empty.
    """
    if size <= 0:
        error_exit(
            f"Invalid size {size}: pass a positive byte count", json_mode=json_mode, kind="usage"
        )
    return size


def require_non_negative(value: int, flag: str, *, json_mode: bool = False) -> int:
    """Return *value* when it is zero or positive, exiting when it is negative.

    The "how many rows" options (``--count``, ``--limit``) reach
    Python as plain ints and end in a slice, where a negative value silently
    keeps everything *but* the last N rows and still exits 0.  A script that
    trusts the exit code then stores a truncated report as if it were the
    whole one.  ``0`` stays legal: several commands spell it "no cap".
    """
    if value < 0:
        error_exit(
            f"{flag} must be zero or positive, got {value}", json_mode=json_mode, kind="usage"
        )
    return value


def page_truncated(total: int, offset: int, page_len: int) -> bool:
    """True when *page_len* rows at *offset* leave rows of *total* unshown."""
    return total - offset - page_len > 0


def page_window(offset: Any, limit: Any, *, json_mode: bool = False) -> tuple[int, int | None]:
    """Validated ``(offset, limit)`` pair for a paged listing.

    ``option_default`` first: a direct callback call leaks ``OptionInfo``
    for an omitted ``--limit``, and ``is not None`` would coerce it to 0
    and page an empty list. Omitted limit stays ``None`` (unlimited).
    """
    limit = option_default(limit, None)
    offset_val = require_non_negative(option_default(offset, 0), "--offset", json_mode=json_mode)
    limit_val = (
        require_non_negative(limit, "--limit", json_mode=json_mode) if limit is not None else None
    )
    return offset_val, limit_val


_DEFAULT_TRUNCATED_HINT = "increase --limit or omit it for all"


def truncated_notice(
    shown: int, total: int, offset: int, limit: int | None, *, hint: str = _DEFAULT_TRUNCATED_HINT
) -> str:
    """Dim list notice naming the unshown remainder; *hint* is the remedy."""
    return f"[dim]Showing {shown:,} of {total:,} (offset {offset}, limit {limit}); {hint}[/dim]"


def print_truncated_notice(
    shown: int, total: int, offset: int, limit: int | None, *, hint: str = _DEFAULT_TRUNCATED_HINT
) -> None:
    """Print :func:`truncated_notice` on the shared stderr console."""
    console.print(truncated_notice(shown, total, offset, limit, hint=hint))


def print_truncated_if(
    truncated: bool,
    shown: int,
    total: int,
    offset: int,
    limit: int | None,
    *,
    hint: str = _DEFAULT_TRUNCATED_HINT,
) -> None:
    """Print the truncated notice when *truncated* holds."""
    if truncated:
        print_truncated_notice(shown, total, offset, limit, hint=hint)


def select_annotation(
    cfg: ProjectConfig, source_arg: str, va: str | None, *, json_mode: bool = False
) -> tuple[Path, SourceBinding, int | None]:
    """Resolve *source_arg* and pick its annotation, exiting when either is missing.

    Returns ``(path, annotation, va)``. An explicit ``--va`` or positional
    hex VA selects that entry in the active target; a missing entry errors.
    Without a VA, select the requested symbol or the file's first entry.
    """
    path = require_source_arg(cfg, source_arg, json_mode=json_mode)

    annos = read_source_bindings(
        path,
        target_name=target_module(cfg),
        metadata_dir=cfg.metadata_dir,
        project_root=getattr(cfg, "root", None),
    )
    if not annos:
        error_exit("No function binding found in the source", json_mode=json_mode)
    requested_va = va
    if (
        requested_va is None
        and source_arg.strip().lower().startswith("0x")
        and not Path(source_arg).is_file()
    ):
        requested_va = source_arg
    if requested_va is not None:
        want = parse_va(requested_va, json_mode=json_mode)
        selected = next((a for a in annos if a.va == want), None)
        if selected is None:
            error_exit(f"No function annotation at 0x{want:x} in {path}", json_mode=json_mode)
        return path, selected, want
    if not source_arg.strip().lower().startswith("0x") and not Path(source_arg).exists():
        matched = find_source_binding_by_symbol(annos, source_arg)
        if matched is not None:
            return path, matched, matched.va
    return path, annos[0], annos[0].va


__all__ = [
    "ALL_ITEMS_HELP_SUFFIX",
    "ALL_TARGETS_HELP",
    "BUILT_IMAGE_HELP",
    "BUILT_IMAGE_REQUIRED_HELP",
    "CACHE_STATS_FIELDS",
    "CFLAGS_HELP",
    "COMPILER_NOT_OFFERED_KIND",
    "CONFLICTING_EXTERNS_KIND",
    "CREATE_MISSING_HELP",
    "DECOMPILER_NOT_AVAILABLE_KIND",
    "DECOMPME_CONTEXT_CHANGED_KIND",
    "DIR_HELP",
    "EXIT_ERROR",
    "EXIT_INTERRUPTED",
    "EXIT_MISMATCH",
    "EXIT_OK",
    "EXIT_SIGPIPE",
    "EXPECTED_DIGEST_HELP",
    "GLOBAL_SHORT_FLAGS",
    "GRADED_HELP",
    "JOBS_HELP",
    "LINK_MAP_HELP",
    "MIN_STRING_LEN_HELP",
    "MIN_TABLE_LEN_HELP",
    "MODULE_HELP",
    "NO_CACHE_HELP",
    "NO_COLOR_HELP",
    "NO_FUNCTIONS_KIND",
    "NO_INPUT_HELP",
    "QUIET_HELP",
    "SIZE_HELP",
    "SOURCE_HELP",
    "SOURCE_TARGETS_HELP",
    "TIER_HELP",
    "TOOLCHAIN_REJECTED_KIND",
    "TTY_REQUIRED_KIND",
    "VERBOSE_HELP",
    "VERSION_HELP",
    "WATCH_FILE_HELP",
    "WATCH_TREE_HELP",
    "AllTargetsOption",
    "CommandExit",
    "RootOption",
    "SourceTargetsOption",
    "TargetOption",
    "VersionedGroup",
    "add_global_options",
    "all_items_option",
    "all_targets_run",
    "argv_format_choice",
    "attached_output_value",
    "bundled_short",
    "capture_invocation_args",
    "configure_logging",
    "configured_target_names",
    "confirm_abort",
    "console",
    "disable_color",
    "effective_log_level",
    "ensure_watch_terminal",
    "error_exit",
    "error_text",
    "exit_130_on_interrupt",
    "exit_missing_source",
    "honor_force_color_off",
    "in_json_target_sweep",
    "json_mode_active",
    "json_print",
    "no_input_requested",
    "option_default",
    "page_truncated",
    "page_window",
    "parse_va",
    "print_report",
    "print_truncated_if",
    "print_truncated_notice",
    "refusal_kind",
    "refuse_reference_binary_output",
    "report_scalar_text",
    "report_text",
    "require_config",
    "require_non_negative",
    "require_positive_size",
    "require_root",
    "require_source_arg",
    "reset_verbosity",
    "resolve_binary_arg",
    "resolve_source_arg",
    "run_cli",
    "run_for_each_target",
    "run_standalone",
    "sanitize_columns_env",
    "select_annotation",
    "select_output_fields",
    "source_targets_run",
    "stdin_is_tty",
    "truncated_notice",
    "untrusted_ident",
    "untrusted_literal",
    "untrusted_text",
]
