"""app/main.py — umbrella CLI entry point for rebrew.

The ``rebrew`` app is composed from components.  Every built-in tool is a
:class:`rebrew.app.plugin.CliComponent` in
:data:`rebrew.app.builtins.BUILTIN_COMPONENTS`; third-party components come from the ``rebrew.commands`` and
``rebrew.multicommands`` entry-point groups.  Both mount through the same
:func:`rebrew.app.plugin.activate` call, so built-ins hold no privileged path and a
component's declared service dependencies decide activation order.

The full app is composed on first access. :func:`main` can mount just the
invoked built-in or a directly invoked pure-domain subcommand. A root-only
version request needs no command mounts.
"""

from __future__ import annotations

import contextlib
import threading
from typing import TYPE_CHECKING, Any, override
lazy import atexit
lazy import copy
lazy import gc
lazy import inspect
lazy import os
lazy import sys
lazy from collections.abc import Callable, Generator, Iterator

lazy import typer
lazy from typer._click.core import Context as TyperContext
lazy from typer._click.exceptions import UsageError

lazy from rebrew import telemetry
lazy from rebrew.app.builtins import (
    BUILTIN_COMPONENTS,
    domain_subcommand,
    is_domain_subcommand,
    single_domain_app,
)
lazy from rebrew.app.plugin import (
    CLI_SERVICE,
    CONSOLE_SERVICE,
    CliComponent,
    CoeffectScope,
    Context,
    activate,
    entry_point_components,
)
lazy from rebrew.cache_scope import AT_COMMAND_END, PERSISTENT_CACHES
lazy from rebrew.cli import (
    NO_COLOR_HELP,
    NO_INPUT_HELP,
    QUIET_HELP,
    VERBOSE_HELP,
    VERSION_HELP,
    VersionedGroup,
    add_global_options,
    argv_format_choice,
    attached_output_value,
    bundled_short,
    capture_invocation_args,
    configure_logging,
    console,
    disable_color,
    honor_force_color_off,
    run_cli,
)
lazy from rebrew.theme import RICH_STYLES
lazy from rebrew.utils import make_stdout_console, process_env_locked, try_parse_int

if TYPE_CHECKING:
    from typer.core import TyperCommand, TyperGroup

_OUTPUT_FORMATS = frozenset({"auto", "text", "json"})
_STDOUT_CONSOLE: Any = None
#: Guards the lazy stdout console: concurrent first uses (``--version`` on
#: one thread while another command path materializes piped output) must
#: register one console, not two that both keep color after ``--no-color``.
_STDOUT_CONSOLE_LOCK = threading.Lock()
_ROOT_GROUP_CLS: type[Any] | None = None
#: Same concurrent-first-use hazard as :data:`_STDOUT_CONSOLE_LOCK`: two
#: threads materializing a root must share one ``_RootGroup`` class.
_ROOT_GROUP_CLS_LOCK = threading.Lock()
_GLOBAL_OPTIONS_FN: Callable[..., None] | None = None
#: Guards the lazy root callback: parallel first uses would publish two
#: option closures and register duplicate eager callbacks on separate roots.
_GLOBAL_OPTIONS_FN_LOCK = threading.Lock()


def _get_stdout_console() -> Any:
    """Return the lazily created stdout console."""
    global _STDOUT_CONSOLE
    with _STDOUT_CONSOLE_LOCK:
        if _STDOUT_CONSOLE is None:
            _STDOUT_CONSOLE = make_stdout_console()
        return _STDOUT_CONSOLE


def _root_help_requested(argv: list[str]) -> bool:
    """Whether *argv* asks for help: ``--help``/``-h`` or a bundled short with ``h``.

    Bundles stop at ``o`` (its value follows), so only tokens made solely
    of root boolean shorts count, mirroring :func:`_asks_only_version`.
    """
    for token in argv:
        if token in ("--help", "-h"):
            return True
        if (
            token.startswith("-")
            and not token.startswith("--")
            and "h" in token[1:]
            and all(ch in "vqhV" for ch in token[1:])
        ):
            return True
    return False


def _get_root_group_cls() -> type[Any]:
    """Build ``_RootGroup`` on first use so importing ``app.main`` avoids ``rebrew.cli``."""
    global _ROOT_GROUP_CLS
    with _ROOT_GROUP_CLS_LOCK:
        if _ROOT_GROUP_CLS is not None:
            return _ROOT_GROUP_CLS

        class _RootGroup(VersionedGroup):
            """Render root help and resolve explicit help paths."""

            @override
            def parse_args(self, ctx: TyperContext, args: list[str]) -> list[str]:
                capture_invocation_args(ctx, args)
                if not ctx.resilient_parsing:
                    # A trailing value-less ``-o``/``--output`` must be reported
                    # before ``--help`` is appended for the bare root, or the
                    # appended flag becomes its value (``must be auto...``).
                    _bare_root_missing_value(args)
                    _validate_root_output(args, ctx)
                    if not args or (
                        _root_command_index(args) is None
                        and _only_root_options(args)
                        and not _root_help_requested(list(args))
                        and argv_format_choice(args) != "json"
                    ):
                        # Bare root (``rebrew`` or only global options): help on
                        # stdout, exit 0 -- except an explicit JSON request
                        # with no ``--help`` token, which mirrors a bare group:
                        # one ``usage`` envelope on stderr, exit 2, so ``-o
                        # json`` never renders text. Explicit ``--help`` still
                        # prints text help in every format.
                        args = [*args, "--help"]
                    elif (
                        _root_command_index(args) is None
                        and _only_root_options(args)
                        and not _root_help_requested(list(args))
                        and not _asks_only_version(list(args))
                        and argv_format_choice(args) == "json"
                    ):
                        # Report it here, not via click's missing-command
                        # path: ``super().parse_args`` would re-append
                        # ``--help`` from a ``sys.argv`` scan that misses
                        # in-process invocations. ``UsageError`` renders
                        # the one-line JSON envelope, exit 2, exactly as
                        # a bare group does.
                        raise UsageError("Missing command.", ctx)
                    elif _before_command(args) == "--":
                        raise UsageError(
                            "Unexpected argument '--'. Root options go before the command; use -- only after a command that takes trailing arguments.",
                            ctx,
                        )
                    elif (index := _root_command_index(args)) is not None and args[index] == "help":
                        route = args[index + 1 :]
                        if route and route[-1] in ("--help", "-h"):
                            route = route[:-1]
                        # `rebrew help help` asks for help on the help verb
                        # itself: show root help, which documents the syntax.
                        if route == ["help"]:
                            args = ["--help"]
                        else:
                            import difflib

                            command: TyperGroup | TyperCommand | None = self
                            for position, name in enumerate(route):
                                siblings = getattr(command, "commands", {}) or {}
                                parent = command
                                command = siblings.get(name)
                                if command is None or command.hidden:
                                    message = f"No such command {' '.join(route)!r}."
                                    match = difflib.get_close_matches(name, sorted(siblings), n=1)
                                    if match:
                                        corrected = " ".join(
                                            [*route[:position], match[0], *route[position + 1 :]]
                                        )
                                        message += f" Did you mean {corrected!r}?"
                                    # Bind to the deepest resolved group so
                                    # the usage line names it (`rebrew binary`)
                                    # rather than the root, matching a direct
                                    # `rebrew binary bogus` invocation.
                                    if parent is not self:
                                        usage_ctx = parent.make_context(
                                            " ".join(route[:position]),
                                            [],
                                            parent=ctx,
                                            resilient_parsing=True,
                                        )
                                        raise UsageError(message, usage_ctx)
                                    raise UsageError(message, ctx)
                            args = [*route, "--help"]
                return super().parse_args(ctx, args)

        _ROOT_GROUP_CLS = _RootGroup
        return _ROOT_GROUP_CLS


def _accept_output_format(value: str) -> str:
    """Keep a root format of auto, text, or json."""
    # Click passes glued ``-o=json`` as ``=json``; strip one leading ``=``
    # like the long attached form and ``_validate_root_output``.
    value = value.removeprefix("=")
    if value not in _OUTPUT_FORMATS:
        raise typer.BadParameter(f"must be auto, text, or json, got {value!r}")
    return value


def _bare_root_missing_value(args: list[str]) -> None:
    """Reject a root ``-o``/``--output`` with no following value, before help appends.

    Only the bare-root shape (no command word) reaches the appended
    ``--help``; with a command present, ``_validate_root_output`` already
    reports the missing value and click reports the rest.
    """
    if _root_command_index(args) is not None:
        return
    tokens = iter(args)
    for token in tokens:
        if token in _ROOT_VALUE_OPTIONS and next(tokens, None) is None:
            raise typer.BadParameter(f"Option '{token}' requires an argument.")


def _validate_root_output(args: list[str], ctx: TyperContext) -> None:
    """Reject an invalid root ``--output`` before eager ``--version`` runs.

    Click runs eager callbacks in command-line order, so ``--version -o
    bogus`` exited 0 while ``-o bogus status`` exits 2. Scan only the root
    prefix (before the subcommand word); the eager callback on the option
    still validates the normal path.
    """
    tokens = iter(args)
    for token in tokens:
        if token in ("--output", "-o"):
            value = next(tokens, None)
            if value is None:
                # A missing value is not an invalid one: name the option, like
                # click's ``Option '--limit' requires an argument``. Click never
                # reaches its own check because this pre-scan runs first. The
                # bare-root path appends ``--help`` after this scan, so a
                # trailing ``-o``/``--output`` here has no value to validate.
                raise typer.BadParameter(f"Option '{token}' requires an argument.", ctx=ctx)
            if value not in _OUTPUT_FORMATS:
                raise typer.BadParameter(f"must be auto, text, or json, got {value!r}", ctx=ctx)
        elif token.startswith("--output="):
            if token.removeprefix("--output=") not in _OUTPUT_FORMATS:
                raise typer.BadParameter(
                    f"must be auto, text, or json, got {token.removeprefix('--output=')!r}", ctx=ctx
                )
        elif (attached := attached_output_value(token)) is not None:
            if attached not in _OUTPUT_FORMATS:
                raise typer.BadParameter(f"must be auto, text, or json, got {attached!r}", ctx=ctx)
        elif bundled_short(token)[2]:
            # Bundled trailing -o (-vo json): validate its separate value.
            value = next(tokens, None)
            if value is None:
                raise typer.BadParameter("Option '-o' requires an argument.", ctx=ctx)
            if value not in _OUTPUT_FORMATS:
                raise typer.BadParameter(f"must be auto, text, or json, got {value!r}", ctx=ctx)
        elif not token.startswith("-"):
            break


def _new_root() -> typer.Typer:
    """An umbrella app with the global options and no commands mounted."""
    root = typer.Typer(
        cls=_get_root_group_cls(),
        help="Compiler-in-the-loop decompilation workbench for binary-matching reversing.",
        rich_markup_mode="rich",
        context_settings={"help_option_names": ["--help", "-h"]},
        epilog=_ROOT_EPILOG,
        # Typer's --install-completion/--show-completion detect the shell
        # via parent processes (shellingham) and exit 1 (reserved for
        # mismatches) under a non-shell parent. Completion scripts come from
        # `rebrew init --write-completions` (docs/CONFIG.md), so hide the flags.
        add_completion=False,
    )
    root.callback()(_get_global_options_fn())
    return root


_ROOT_HELP = "Compiler-in-the-loop decompilation workbench for binary-matching reversing."
_ROOT_OUTPUT_HELP = (
    "Format before the subcommand: auto, text, or json. auto stays text."
    " A command's own -o is a path."
)

_ROOT_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  # Create a project\n"
    "  rebrew init\n\n"
    "  # See reversing progress\n"
    "  rebrew status\n\n"
    "  # Choose the next function\n"
    "  rebrew todo\n\n"
    "  # Generate C source at an address\n"
    "  rebrew skeleton 0x401000\n\n"
    "  # Compile, compare, and record the verdict\n"
    "  rebrew test src/game/f.c\n\n"
    "  # Verify the project and report regressions\n"
    "  rebrew verify --compare\n\n"
    "  # Search for a byte match\n"
    "  rebrew match run src/game/f.c\n\n"
    "  # Machine-readable command document\n"
    "  rebrew schema\n\n"
    "test checks one function. test --all rechecks every file in the selected target without saved verdicts. verify covers every function and reuses cached verdicts unless --no-cache. --all-targets repeats a command for every configured target. Use test --no-promote to measure without recording metadata.\n\n"
    "Use rebrew help <command> or rebrew <command> --help for inputs and examples. Commands with --target use the project default unless you select another target; a final --target lists configured targets.\n\n"
    "Documentation in the rebrew repo https://github.com/maci0/rebrew/blob/main/docs/CLI.md\n\n"
    "Issues https://github.com/maci0/rebrew/issues\n\n"
    "The schema command prints the clispec 0.3 document and stays JSON under -o text. Before any other subcommand, -o or --output selects auto, text, or json; auto stays text. "
    "--help always prints text help on stdout, in every format. Text reports, status, and errors go to stderr; JSON and data exports go to stdout. After a command that writes a file, -o remains the destination path.\n\n"
    "Exit codes: 0 success; 1 mismatch or failed check; 2 usage/config/build error; 130 interrupted; 141 output pipe closed."
)


# ---------------------------------------------------------------------------
# Global options callback
# ---------------------------------------------------------------------------


def _version_callback(value: bool) -> None:
    """Print version and exit.

    Use the package's ``__version__`` attribute so an editable checkout reports
    its current version even if its installed metadata is stale.
    An explicit ``-o json`` before the version flag selects one
    JSON document on stdout, like every other command; text stays the default.
    """
    if value:
        from rebrew import __version__
        from rebrew.cli import json_mode_active, json_print

        # ``-O`` strips asserts repo-wide; report the build mode so standard
        # (shipped) output is distinguishable.
        build_mode = "optimized" if sys.flags.optimize else "standard"
        if json_mode_active():
            json_print({"name": "rebrew", "version": __version__, "build_mode": build_mode})
        else:
            _get_stdout_console().print(f"rebrew {__version__} \\[{build_mode}]")
        raise typer.Exit


def _get_global_options_fn() -> Callable[..., None]:
    """Build the root callback lazily so importing ``app.main`` avoids ``typer``."""
    global _GLOBAL_OPTIONS_FN
    with _GLOBAL_OPTIONS_FN_LOCK:
        if _GLOBAL_OPTIONS_FN is not None:
            return _GLOBAL_OPTIONS_FN

        def _global_options(
            # --output first and eager: validate before eager --version fires, or
            # `-o bogus --version` exits 0 ignoring the format (others exit 2).
            output_format: str = typer.Option(
                "auto",
                "--output",
                "-o",
                callback=_accept_output_format,
                is_eager=True,
                help=_ROOT_OUTPUT_HELP,
                rich_help_panel="Global options",
            ),
            version: bool = typer.Option(
                False,
                "--version",
                "-V",
                callback=_version_callback,
                is_eager=True,
                help=VERSION_HELP,
                rich_help_panel="Global options",
            ),
            verbose: int = typer.Option(
                0,
                "--verbose",
                "-v",
                count=True,
                metavar="",
                show_default=False,
                help=VERBOSE_HELP,
                rich_help_panel="Global options",
            ),
            # Logging only (default WARNING), so it cancels --verbose. Command tables
            # stay; `lint --quiet` is a different flag.
            quiet: bool = typer.Option(
                False,
                "--quiet",
                "-q",
                help=QUIET_HELP,
                rich_help_panel="Global options",
            ),
            no_input: bool = typer.Option(
                False,
                "--no-input",
                help=NO_INPUT_HELP,
                rich_help_panel="Global options",
            ),
            no_color: bool = typer.Option(
                False,
                "--no-color",
                help=NO_COLOR_HELP,
                rich_help_panel="Global options",
            ),
        ) -> None:
            """Compiler-in-the-loop decompilation workbench."""
            del version  # eager callback prints and exits; value unused here
            del output_format  # read from the click context by cli._apply_output_choice
            del no_input  # read from the click context by cli.no_input_requested
            if no_color:
                disable_color()
            configure_logging(verbose, quiet=quiet)

        _GLOBAL_OPTIONS_FN = _global_options
        return _GLOBAL_OPTIONS_FN


# ---------------------------------------------------------------------------
# Composition
# ---------------------------------------------------------------------------


def cli_components() -> tuple[list[CliComponent], list[str]]:
    """The packaged components plus every third-party CLI plugin.

    Built-in names are registered first; a plugin that collides with one is
    ignored with a warning rather than shadowing it (Typer's command map is
    name-keyed, so last registration would otherwise win).  Warnings come
    back as data: discovery runs before any context exists, so the caller
    prints them through CONSOLE_SERVICE.
    """
    components = list(BUILTIN_COMPONENTS)
    discovered, warnings = entry_point_components({"help", *(c.name for c in components)})
    components.extend(discovered)
    return components, warnings


def _cli_context(root: typer.Typer) -> Context:
    """A context providing *root* as the CLI service and the shared console."""
    ctx = Context()
    ctx.provide(CLI_SERVICE, root)
    ctx.provide(CONSOLE_SERVICE, console)
    return ctx


#: The umbrella app; :func:`compose` mounts every component on it.
_UMBRELLA: typer.Typer | None = None
#: Guards the lazy umbrella: concurrent first uses must share one Typer root
#: (a second ``_new_root`` would leave an orphaned app that never receives
#: mounts from :func:`compose`). Separate from :data:`_COMPOSE_LOCK` so
#: ``__getattr__`` can hold that lock while calling :func:`compose` without
#: re-entering a non-reentrant lock here.
_UMBRELLA_LOCK = threading.Lock()
_COMPOSE_LOCK = threading.Lock()


def _get_umbrella() -> typer.Typer:
    """Return the lazily constructed umbrella Typer app."""
    global _UMBRELLA
    with _UMBRELLA_LOCK:
        if _UMBRELLA is None:
            _UMBRELLA = _new_root()
        return _UMBRELLA


#: Cached Click command tree for ``_UMBRELLA``, keyed by its recursive
#: registration identity tuple.  ``typer.main.get_command(app)`` rebuilds all
#: ~228 commands (~155 ms) on every ``CliRunner.invoke(app, ...)`` call;
#: returning a shallow clone keeps each invocation isolated from in-place
#: ``add_global_options`` mutations while skipping repeated ``get_type_hints``
#: reflection.  Leaves ``typer.main.get_command`` and ``typer.testing._get_command``
#: untouched so test harnesses remain compatible.
_UMBRELLA_CLICK_CACHE_LOCK = threading.Lock()
_UMBRELLA_CLICK_CACHE: tuple[tuple[Any, ...], Any] | None = None
_UMBRELLA_GET_GROUP_INSTALLED = False


def _umbrella_registrations(typer_app: Any) -> tuple[Any, ...]:
    """Identity snapshot of *typer_app*'s commands, groups, and callback."""
    return (
        typer_app.info,
        typer_app.registered_callback,
        tuple(typer_app.registered_commands),
        tuple(
            (group, _umbrella_registrations(group.typer_instance))
            if isinstance(group.typer_instance, typer.Typer)
            else (group, None)
            for group in typer_app.registered_groups
        ),
    )


_CLONE_DICT_ONLY_CACHE: dict[type, bool] = {}


def _is_dict_only_type(cls: type) -> bool:
    """True when *cls* has no non-empty ``__slots__`` or custom copy/state hooks."""
    ok = _CLONE_DICT_ONLY_CACHE.get(cls)
    if ok is not None:
        return ok
    ok = all(
        base is object
        or (
            not base.__dict__.get("__slots__")
            and "__copy__" not in base.__dict__
            and "__getstate__" not in base.__dict__
            and "__setstate__" not in base.__dict__
        )
        for base in cls.__mro__
    )
    _CLONE_DICT_ONLY_CACHE[cls] = ok
    return ok


def _fast_shallow_copy(obj: Any) -> Any:
    """Shallow-copy a plain ``__dict__`` Click object without ``copy._reconstruct``."""
    cls = type(obj)
    if _is_dict_only_type(cls):
        cloned = object.__new__(cls)
        cloned.__dict__ = obj.__dict__.copy()
        return cloned
    return copy.copy(obj)


def _clone_click_command(command: Any) -> Any:
    """Shallow-copy a Click command/group tree so in-place mutations stay isolated."""
    cloned = _fast_shallow_copy(command)
    cloned.params = list(command.params)
    children = getattr(command, "commands", None)
    if children:
        cloned.commands = {name: _clone_click_command(child) for name, child in children.items()}
    return cloned


def _install_umbrella_click_cache() -> None:
    """Wrap ``typer.main.get_group`` once to cache ``_UMBRELLA``'s Click tree."""
    global _UMBRELLA_GET_GROUP_INSTALLED
    with _UMBRELLA_CLICK_CACHE_LOCK:
        if _UMBRELLA_GET_GROUP_INSTALLED:
            return
        import typer.main as typer_main

        orig_get_group = typer_main.get_group

        def _cached_umbrella_get_group(typer_instance: Any) -> Any:
            global _UMBRELLA_CLICK_CACHE
            if typer_instance is not _UMBRELLA:
                return orig_get_group(typer_instance)
            key = _umbrella_registrations(typer_instance)
            with _UMBRELLA_CLICK_CACHE_LOCK:
                hit = _UMBRELLA_CLICK_CACHE
                if hit is not None and hit[0] == key:
                    return _clone_click_command(hit[1])
            built = orig_get_group(typer_instance)
            add_global_options(built)
            with _UMBRELLA_CLICK_CACHE_LOCK:
                hit = _UMBRELLA_CLICK_CACHE
                if hit is not None and hit[0] == key:
                    return _clone_click_command(hit[1])
                _UMBRELLA_CLICK_CACHE = (key, built)
            return _clone_click_command(built)

        vars(typer_main)["get_group"] = _cached_umbrella_get_group
        _UMBRELLA_GET_GROUP_INSTALLED = True


def compose() -> tuple[Context, CoeffectScope]:
    """Build the CLI context and activate every component on the umbrella.

    Returns the context and its scope. The scope stays reactive (a service
    provided later still activates its dependents); the caller holds the
    fiber for teardown.
    """
    ctx = _cli_context(_get_umbrella())
    _install_umbrella_click_cache()
    components, warnings = cli_components()
    for warning in warnings:
        ctx.resolve(CONSOLE_SERVICE).print(f"[yellow]warning:[/yellow] {warning}")
    return ctx, activate(components, ctx)


# `app` and `_COMPOSED` compose on first access (module __getattr__): library
# callers introspecting `app` see every command; a CLI run of one built-in
# (main) composes nothing else. The module holds the fiber's inverse
# accumulator (compose()'s contract) for the process lifetime; nothing
# unloads components before interpreter exit.
app: typer.Typer
_COMPOSED: tuple[Context, CoeffectScope]


def __getattr__(name: str) -> object:
    if name not in ("app", "_COMPOSED"):
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    with _COMPOSE_LOCK:
        if "_COMPOSED" not in globals():
            globals()["_COMPOSED"] = compose()
            globals()["app"] = _get_umbrella()
    return globals()[name]


#: Root options that take no value, and those that take the next argument.
_ROOT_FLAGS = frozenset(
    {"--version", "-V", "--verbose", "--quiet", "-q", "--no-input", "--no-color"}
)
_ROOT_VALUE_OPTIONS = frozenset({"--output", "-o"})
_ATTACHED_OUTPUT_OPTIONS = frozenset(
    {f"-o{choice}" for choice in _OUTPUT_FORMATS} | {f"-o={choice}" for choice in _OUTPUT_FORMATS}
)


def _is_verbose_flag(token: str) -> bool:
    """True for ``-v``, ``-vv``, etc."""
    return (
        len(token) >= 2
        and token[0] == "-"
        and not token.startswith("--")
        and all(ch == "v" for ch in token[1:])
    )


def _bundled_root_short_flags(token: str) -> bool:
    """True for a bundled token of root boolean shorts only (``-vq``, ``-qq``).

    Click accepts ``-vq``/``-qq`` as two flags; the bare-root and
    command-index scans must agree or ``rebrew -vq`` reports Missing
    command while ``rebrew -v -q`` shows help. ``-o`` ends the bundle
    (its value is the rest of the token or the next argv), so a token
    containing ``o`` is not all-boolean and stays out.
    """
    return (
        len(token) > 2
        and token[0] == "-"
        and token[1] != "-"
        and all(ch in "vqhV" for ch in token[1:])
    )


_GLOBAL_SHORT_FLAGS = frozenset("vqhV")


def _bundled_short_fast(token: str) -> tuple[bool, str | None, bool]:
    """Pure-Python twin of ``rebrew.cli.bundled_short`` that avoids importing ``rebrew.cli``."""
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
        if char not in _GLOBAL_SHORT_FLAGS:
            return (False, None, False)
        if char in "hV":
            break
    return (True, attached, consumes_next)


def _attached_output_value_fast(token: str) -> str | None:
    """Pure-Python twin of ``rebrew.cli.attached_output_value``."""
    if token.startswith("-o") and len(token) > 2 and not token.startswith("--"):
        return token[2:].removeprefix("=")
    known, attached, _ = _bundled_short_fast(token)
    return attached if known else None


def _before_command(args: list[str]) -> str | None:
    """First token that is not a root option: ``--``, a command, or None.

    Mirrors ``_root_command_index`` scanning so a ``--`` after root options
    (``rebrew -o json -- status``) is caught, not only a leading ``--``.
    """
    tokens = iter(args)
    for token in tokens:
        if (
            token in _ROOT_VALUE_OPTIONS
            or _bundled_short_fast(token)[2]
            or _bundled_before_output(token)
        ):
            next(tokens, None)
        elif _inline_root_option(token) or _output_inline_form(token):
            continue
        else:
            return token
    return None


def _inline_root_option(token: str) -> bool:
    """Recognize root options whose value is in the same token, if any."""
    return (
        token in _ROOT_FLAGS
        or token in _ATTACHED_OUTPUT_OPTIONS
        or token.startswith("--output=")
        or _is_verbose_flag(token)
        or _attached_output_value_fast(token) in _OUTPUT_FORMATS
        or _bundled_short_fast(token)[0]
        or _bundled_root_short_flags(token)
    )


def _output_inline_form(token: str) -> bool:
    """True when *token* carries a valid root output value inline.

    ``-ojson`` is the plain attached form; ``-vojson`` bundles root
    boolean shorts before the ``o``, and Click still reads the value
    after it. Only a valid format counts, so ``-ov``/``-vo`` stay
    usage errors rather than being read as a command position.
    """
    if token.startswith("--output="):
        return token.removeprefix("--output=") in _OUTPUT_FORMATS
    if not token.startswith("-") or token.startswith("--"):
        return False
    # Walk the bundle: boolean shorts, then a final ``o`` whose remainder
    # (optionally ``=``-prefixed) is the value; a bare trailing ``o``
    # takes the next argv, so it is not inline.
    index = 1
    while index < len(token):
        ch = token[index]
        if ch == "o":
            rest = token[index + 1 :]
            return bool(rest) and rest.removeprefix("=") in _OUTPUT_FORMATS
        if ch not in "vqhV":
            return False
        index += 1
    return False


def _bundled_before_output(token: str) -> bool:
    """True for a bundled token ending in a bare ``o`` (``-vo``, ``-qvo``).

    The ``o`` takes the next argv as its value, so scanners that skip
    one token per option must consume that value too.
    """
    return (
        len(token) >= 3
        and token[0] == "-"
        and token[1] != "-"
        and token[-1] == "o"
        and all(ch in "vqhV" for ch in token[1:-1])
    )


def _root_option_ok(token: str, tokens: Iterator[str]) -> bool:
    """True when *token* is a valid root option, consuming its value token.

    Shared by the root-only scans, which differ only in how they treat
    ``--help``/``--version`` before delegating here. An invalid
    ``--output`` value stays a usage error, so only values the root
    accepts count; a following value token is consumed for the forms
    that take one.
    """
    if (
        token in _ROOT_VALUE_OPTIONS
        or _bundled_short_fast(token)[2]
        or _bundled_before_output(token)
    ):
        return next(tokens, None) in _OUTPUT_FORMATS
    if token.startswith("--output="):
        return token.removeprefix("--output=") in _OUTPUT_FORMATS
    if _output_inline_form(token):
        return True
    attached = _attached_output_value_fast(token)
    return not (
        (attached is not None and attached not in _OUTPUT_FORMATS) or not _inline_root_option(token)
    )


def _only_root_options(argv: list[str]) -> bool:
    """Whether *argv* is only root options (values included), no command.

    An invalid ``--output`` value stays a usage error, so only values the
    root accepts count here; attached ``-o<value>`` forms are in
    ``_ATTACHED_OUTPUT_OPTIONS`` and ``--output=<value>`` must name one too.
    """
    tokens = iter(argv)
    return all(_root_option_ok(token, tokens) for token in tokens)


def _root_command_index(argv: list[str]) -> int | None:
    tokens = iter(enumerate(argv))
    for index, token in tokens:
        if (
            token in _ROOT_VALUE_OPTIONS
            or _bundled_short_fast(token)[2]
            or _bundled_before_output(token)
        ):
            next(tokens, None)
        elif _inline_root_option(token) or _output_inline_form(token):
            continue
        elif token.startswith("-"):
            return None
        else:
            return index
    return None


def _invoked_builtin(argv: list[str]) -> CliComponent | None:
    """The built-in component *argv* runs, when only root options precede its name.

    ``None`` for anything else (no command, ``--help``, a plugin or unknown
    name, an option this scan does not know): the caller mounts the whole
    umbrella, which handles every invocation. A plugin cannot take a built-in
    name, so a built-in name always selects that built-in.
    """
    index = _root_command_index(argv)
    if index is None:
        return None
    return next((c for c in BUILTIN_COMPONENTS if c.name == argv[index]), None)


def _asks_only_version(argv: list[str]) -> bool:
    """Whether *argv* is root options only, ``--version`` or ``-V`` among them.

    The eager version option exits before a command is resolved, so a root
    with nothing mounted prints the same answer as the whole umbrella.
    """
    asked = False
    tokens = iter(argv)
    for token in tokens:
        if (
            token in _ROOT_VALUE_OPTIONS
            or _bundled_short_fast(token)[2]
            or _bundled_before_output(token)
        ):
            next(tokens, None)
        elif token in ("--version", "-V") or (
            token.startswith("-")
            and not token.startswith("--")
            and "V" in token[1:]
            and all(ch in "vqhV" for ch in token[1:])
        ):
            asked = True
        elif _output_inline_form(token) or _inline_root_option(token):
            continue
        elif not _inline_root_option(token):
            return False
    return asked


def _asks_only_root_help(argv: list[str]) -> bool:
    """Whether *argv* only renders top-level root help (no command or version).

    Bare ``rebrew`` (``no_args_is_help=True``) and ``rebrew [root-opts] --help``
    display only the root options and the command summary table. Mounting
    lightweight metadata-only stubs from ``cli_components()`` renders the
    identical help page without importing ~147 built-in command modules.

    An explicit JSON request with no ``--help`` token is not root help: it
    falls through to the full umbrella so the bare root reports the JSON
    ``usage`` envelope (exit 2), mirroring a bare group. Explicit
    ``--help``/``-h`` still renders text help in every format.
    """
    if not argv:
        return True
    if not _root_help_requested(list(argv)) and argv_format_choice(list(argv)) == "json":
        return False
    asked = False
    tokens = iter(argv)
    for token in tokens:
        if token in ("--help", "-h"):
            asked = True
        elif token in ("--version", "-V") or not _root_option_ok(token, tokens):
            return False
    return asked


def _root_help_app() -> typer.Typer:
    """A root Typer with metadata-only stubs for every registered command."""
    root = _new_root()
    components, warnings = cli_components()
    for warning in warnings:
        console.print(f"[yellow]warning:[/yellow] {warning}")

    def _noop() -> None:
        return None

    for comp in components:
        if comp.is_group:
            root.add_typer(
                typer.Typer(help=comp.help),
                name=comp.name,
                help=comp.help,
                rich_help_panel=comp.panel,
            )
        else:
            root.command(
                name=comp.name,
                help=comp.help,
                rich_help_panel=comp.panel,
            )(_noop)
    return root


def _invoked_domain_subcommand(
    argv: list[str], component: CliComponent
) -> tuple[str, CliComponent] | None:
    """Return ``(domain, subcommand)`` when *argv* directly invokes one pure-domain subcommand."""
    if component.module != "rebrew.app.builtins" or not component.attr.endswith("_app"):
        return None
    index = _root_command_index(argv)
    if index is None or index + 1 == len(argv) or argv[index] != component.name:
        return None
    domain = component.attr.removesuffix("_app")
    sub_component = domain_subcommand(domain, argv[index + 1])
    return (domain, sub_component) if sub_component is not None else None


def _single_command_app(
    component: CliComponent,
) -> tuple[typer.Typer, tuple[Context, CoeffectScope]]:
    """A root with the global options and only *component* mounted, and its fiber."""
    root = _new_root()
    ctx = _cli_context(root)
    return root, (ctx, activate([component], ctx))


def _single_domain_command_app(
    component: CliComponent, domain: str, subcommand: CliComponent
) -> tuple[typer.Typer, tuple[Context, CoeffectScope]]:
    """A root with only *component*'s domain and *subcommand* mounted, skipping sibling imports."""
    root = _new_root()
    domain_app, fiber = single_domain_app(domain, subcommand)
    help_text = getattr(domain_app.info, "help", None) or component.help
    root.add_typer(
        domain_app,
        name=component.name,
        help=help_text,
        rich_help_panel=component.panel,
    )
    return root, fiber


_STARTUP_GC_FROZEN = False
#: Serializes the once-only freeze; racing callers could both call
#: ``gc.freeze()``, also freezing the second caller's early allocations.
_STARTUP_GC_FREEZE_LOCK = threading.Lock()

#: Young-generation GC threshold for a CLI run (CPython: 2000). Older
#: generations collect every N young collections, so this also paces full
#: collections traversing every parsed metadata row. On
#: guild-rebrew, ``lint`` ran 2,482/225/17 collections at 2000 and 140/11/1
#: at 20,000: 12% less CPU time, 1.7% fewer instructions, the same peak RSS.
#: ``tools/bench_scaling.py`` mirrors it as ``CLI_GC_YOUNG_THRESHOLD``.
_GC_YOUNG_THRESHOLD = 20_000


def _freeze_exit_objects() -> None:
    """Spare the interpreter's last collections the command's live data.

    nanobind extensions report every object those collections leave on stderr as
    a leak, so a process that loaded LIEF or angr's libraries keeps them.
    """
    if {"lief", "pydemumble", "pypcode", "pyvex"}.isdisjoint(sys.modules):
        gc.freeze()


def _freeze_startup_objects() -> None:
    """Move the import-time CLI graph to the permanent generation, once.

    typer/click/rich and the registries live for the whole process, but a
    command walking thousands of rows triggers full collections that rescan
    them. Frozen objects are not rescanned; later allocations stay
    collectable, so watch and server modes still collect their garbage.
    """
    global _STARTUP_GC_FROZEN
    if _STARTUP_GC_FROZEN:
        return
    with _STARTUP_GC_FREEZE_LOCK:
        if _STARTUP_GC_FROZEN:
            return
        _STARTUP_GC_FROZEN = True
        # No preceding collect (it scanned the import graph for ~30ms).
        # Unreachable startup cycles are retained for the process lifetime,
        # watch/server modes included.
        gc.freeze()
        atexit.register(_freeze_exit_objects)


def _span_name(argv: list[str]) -> str:
    """Span name from validated command words only; positional args never appear.

    A raw second argv word is an operand (home-directory path, VA, name);
    exporting it would send operator text to the collector. Keep only the
    declared command and, for a pure domain, its declared subcommand.
    """
    index = _root_command_index(argv)
    if index is None:
        return "rebrew"
    command = argv[index]
    component = _invoked_builtin(argv)
    if component is None:
        return "rebrew unknown"
    name = command
    if (
        component.module == "rebrew.app.builtins"
        and component.attr.endswith("_app")
        and index + 1 < len(argv)
        and is_domain_subcommand(command, argv[index + 1])
    ):
        name = f"{command} {argv[index + 1]}"
    return f"rebrew {name}"


@contextlib.contextmanager
def _traced_command() -> Generator[None]:
    """Run the command under the caller's trace when it handed one over (``TRACEPARENT``).

    The ops server runs the commands that compile as child processes; the child exports a span of
    its own, named after the command, so the remote compile's client span and the ``traceparent``
    it sends stay in the caller's trace. Without ``TRACEPARENT`` and ``REBREW_OTLP_ENDPOINT``
    nothing changes.

    The span records the process exit code and fails only on a genuine
    error exit (``EXIT_ERROR`` or an uncaught exception): exit 1 is the
    ``verify`` mismatch outcome, and 130/141 are interrupt and closed-pipe
    exits, so failing those would paint a parent trace red for the caller
    going away.  ``run_cli`` rewrites the exit into ``SystemExit`` inside
    this span, so the code is read back off that exception.
    """
    inbound = os.environ.get("TRACEPARENT")
    if not inbound or not telemetry.valid_traceparent(inbound):
        yield
        return
    from rebrew import __version__
    from rebrew.cli import EXIT_ERROR

    stop = telemetry.configure_from_env("relumea-rebrew", __version__)
    try:
        with telemetry.span(_span_name(sys.argv[1:]), traceparent=inbound) as opened:
            try:
                yield
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else 0
                opened.set("rebrew.exit_code", code)
                if code >= EXIT_ERROR and code not in (130, 141):
                    opened.fail(f"exit {code}")
                raise
            except BaseException as exc:
                opened.set("rebrew.exit_code", EXIT_ERROR)
                if not isinstance(exc, KeyboardInterrupt):
                    opened.fail(type(exc).__name__)
                raise
            opened.set("rebrew.exit_code", 0)
    finally:
        stop()


def _plain_box(title: str, body_lines: list[str], width: int) -> list[str]:
    """Render a Rich-style rounded box border in pure Python."""
    inner = width - 4
    dash_count = max(0, width - len(title) - 5)
    top = f"╭─ {title} {'─' * dash_count}╮"
    out = [top]
    for line in body_lines:
        pad = inner - len(line)
        out.append(f"│ {line}{' ' * pad} │" if pad >= 0 else f"│ {line} │")
    out.append(f"╰{'─' * (width - 2)}╯")
    return out


def _wrap_rich_words(text: str, width: int) -> list[str]:
    """Word-wrap *text* to *width* matching Rich's default word wrapping."""
    if not text:
        return [""]
    if width <= 0:
        return [text]
    lines: list[str] = []
    for raw_line in text.split("\n"):
        if not raw_line:
            lines.append("")
            continue
        if len(raw_line) <= width:
            lines.append(raw_line)
            continue
        # Preserve leading indentation on the first line (e.g. epilog examples)
        pos = 0
        n = len(raw_line)
        while pos < n:
            if n - pos <= width:
                lines.append(raw_line[pos:].rstrip())
                break
            split_at = raw_line.rfind(" ", pos, pos + width + 1)
            if split_at <= pos:
                lines.append(raw_line[pos : pos + width])
                pos += width
            else:
                lines.append(raw_line[pos:split_at].rstrip())
                pos = split_at + 1
                while pos < n and raw_line[pos] == " ":
                    pos += 1
    return lines


def _render_root_help_plain(components: list[CliComponent], width: int) -> str:
    """Render root ``--help`` in pure Python without importing ``rich`` or ``typer``."""
    lines: list[str] = []

    def _pad_line(text: str, left: int = 1) -> str:
        s = f"{' ' * left}{text}"
        rem = width - len(s)
        return f"{s}{' ' * rem}" if rem > 0 else s

    lines.append(" " * width)
    for ln in _wrap_rich_words("Usage: rebrew [OPTIONS] COMMAND [ARGS]...", width - 2):
        lines.append(_pad_line(ln, 1))
    lines.append(" " * width)

    # Padding(..., (0, 1, 1, 1)))
    for ln in _wrap_rich_words(_ROOT_HELP, width - 2):
        lines.append(_pad_line(ln, 1))
    lines.append(" " * width)

    inner = width - 4

    # Options panel: 6 cols [--help, -h, "", "", "", help], padding=(0,1,0,0), pad_edge=False
    opt_prefix = "--help -h    "
    opt_help_w = max(1, inner - len(opt_prefix))
    opt_wrapped = _wrap_rich_words("Show this message and exit.", opt_help_w)
    opt_body = [f"{opt_prefix}{opt_wrapped[0]}"] + [
        f"{' ' * len(opt_prefix)}{w}" for w in opt_wrapped[1:]
    ]
    lines.extend(_plain_box("Options", opt_body, width))

    global_specs = [
        ("--output", "-o", "<str>", f"{_ROOT_OUTPUT_HELP} [default: auto]"),
        ("--version", "-V", "", "Show version and exit."),
        ("--verbose", "-v", "", "Increase log verbosity (-v: info, -vv: debug)."),
        ("--quiet", "-q", "", "Cancel --verbose; leave logs at warning."),
        ("--no-input", "", "", "Disable interactive prompts and terminal-only modes."),
        ("--no-color", "", "", "Disable color output (same as NO_COLOR=1)."),
    ]
    w_long = max(len(r[0]) for r in global_specs)
    w_short = max(len(r[1]) for r in global_specs)
    w_meta = max(len(r[2]) for r in global_specs)
    # 6 cols with padding=(0,1,0,0): col0 + 1 + col1 + 1 + (0+1) + (0+1) + col4 + 1 + col5
    g_prefix_w = w_long + 1 + w_short + 3 + w_meta + 1
    g_help_w = max(1, inner - g_prefix_w)
    g_body: list[str] = []
    for long_opt, short_opt, meta, help_str in global_specs:
        prefix = f"{long_opt:<{w_long}} {short_opt:<{w_short}}   {meta:<{w_meta}} "
        wrapped = _wrap_rich_words(help_str, g_help_w)
        g_body.append(f"{prefix}{wrapped[0]}")
        for cont in wrapped[1:]:
            g_body.append(f"{' ' * g_prefix_w}{cont}")
    lines.extend(_plain_box("Global options", g_body, width))

    panels: dict[str, list[CliComponent]] = {}
    max_cmd_len = 0
    for comp in components:
        panel_name = comp.panel or "Commands"
        panels.setdefault(panel_name, []).append(comp)
        max_cmd_len = max(max_cmd_len, len(comp.name))

    ordered_panels: list[tuple[str, list[CliComponent]]] = []
    if "Commands" in panels:
        ordered_panels.append(("Commands", panels["Commands"]))
    for panel_name, cmds in panels.items():
        if panel_name != "Commands":
            ordered_panels.append((panel_name, cmds))

    # Commands table: padding=(0, 1), pad_edge=False -> 2 spaces between col0 and col1
    cmd_prefix_w = max_cmd_len + 2
    cmd_help_w = max(1, inner - cmd_prefix_w)
    for panel_name, cmds in ordered_panels:
        c_body: list[str] = []
        for comp in cmds:
            first_para = (comp.help or "").strip().split("\n\n")[0].strip()
            wrapped = _wrap_rich_words(first_para, cmd_help_w)
            c_body.append(f"{comp.name:<{max_cmd_len}}  {wrapped[0]}")
            for cont in wrapped[1:]:
                c_body.append(f"{' ' * cmd_prefix_w}{cont}")
        if c_body:
            lines.extend(_plain_box(panel_name, c_body, width))

    # Epilog (Padding(..., 1)) — strip [bold]/[/bold] markup in plain text
    epilog_plain = _ROOT_EPILOG.replace("[bold]", "").replace("[/bold]", "")
    epilog_blocks = epilog_plain.split("\n\n")
    epilog_joined = "\n\n".join(block.rstrip() for block in epilog_blocks)
    lines.append(" " * width)
    for ln in _wrap_rich_words(epilog_joined, width - 2):
        lines.append(_pad_line(ln, 1))
    lines.append(" " * width)
    return "\n".join(lines) + "\n\n"


def _render_version_fast(argv: list[str]) -> bool:
    """Answer a version-only argv directly, skipping Typer and ``rebrew.cli``.

    ``_new_root`` still imported ``rebrew.cli`` (utils + rich) to print one
    line. Only when every ``-o``/``--output`` value is a valid format (or
    absent) does the eager callback's answer hold; a missing or invalid
    value falls through so Click reports the usage error. JSON output is
    compact off-TTY and indented on a TTY, mirroring ``json_print``.
    """
    if "_REBREW_COMPLETE" in os.environ or os.environ.get("TRACEPARENT"):
        return False
    # Local scan (not ``_asks_only_version``): that helper reaches
    # ``rebrew.cli`` lazy imports, defeating the fast path.
    choice: str | None = None
    asked = False
    tokens = iter(argv)
    for token in tokens:
        if token in ("-o", "--output"):
            value = next(tokens, None)
            if value not in _OUTPUT_FORMATS:
                return False
            choice = value
        elif token.startswith("--output="):
            value = token.removeprefix("--output=")
            if value not in _OUTPUT_FORMATS:
                return False
            choice = value
        elif token in ("--version", "-V"):
            asked = True
        elif token.startswith("-") and not token.startswith("--") and len(token) > 1:
            chars = token[1:]
            # Bundled shorts: ``vqh`` flags, ``V`` version, trailing ``o``
            # takes next token, ``o<value>`` attached. Anything else is a
            # usage error on the slow path.
            ok = True
            for pos, ch in enumerate(chars):
                if ch == "o":
                    rest = chars[pos + 1 :]
                    if rest:
                        value = rest.removeprefix("=")
                        if value not in _OUTPUT_FORMATS:
                            return False
                        choice = value
                    else:
                        value = next(tokens, None)
                        if value not in _OUTPUT_FORMATS:
                            return False
                        choice = value
                    break
                if ch == "V":
                    asked = True
                    break
                if ch not in "vqh":
                    ok = False
                    break
            if not ok:
                return False
        elif token in ("--verbose", "--quiet", "--no-input", "--no-color"):
            continue
        else:
            return False
    if not asked:
        return False
    import json

    from rebrew import __version__

    build_mode = "optimized" if sys.flags.optimize else "standard"
    try:
        if choice == "json":
            payload = (
                '{"name":"rebrew","version":'
                + json.dumps(__version__, ensure_ascii=False)
                + f',"build_mode":"{build_mode}"'
                + "}"
            )
            if sys.stdout.isatty():
                payload = json.dumps(
                    {"name": "rebrew", "version": __version__, "build_mode": build_mode},
                    indent=2,
                    allow_nan=False,
                )
            sys.stdout.write(payload + "\n")
        else:
            sys.stdout.write(f"rebrew {__version__} [{build_mode}]\n")
        sys.stdout.flush()
    except BrokenPipeError:
        _redirect_stdout_to_devnull()
        sys.exit(141)
    except KeyboardInterrupt:
        sys.exit(130)
    return True


def _render_root_help_fast(argv: list[str]) -> bool:
    """Render top-level root help directly, skipping ``typer`` and ``rich.markdown``.

    ``typer.rich_utils`` imports ``rich.markdown`` + ``markdown_it`` + ``rich.syntax``
    at module load even when ``rich_markup_mode="rich"`` never renders Markdown.
    When color is disabled or stdout is not a TTY, renders plain UTF-8 boxes in
    pure Python without importing ``rich`` at all; when color is active, renders
    with ``rich`` directly.
    """
    prog = sys.argv[0].rsplit(os.sep, 1)[-1] if sys.argv else "rebrew"
    if prog != "rebrew":
        return False

    no_color = "--no-color" in argv or "NO_COLOR" in os.environ
    force_color_env = os.environ.get("FORCE_COLOR")
    # Mirror honor_force_color_off: 0/false/no/off (any case) un-forces.
    force_off = (force_color_env or "").casefold() in {"0", "false", "no", "off"}
    use_color = False
    if no_color or force_off:
        use_color = False
    elif force_color_env:
        use_color = True
    else:
        try:
            use_color = sys.stdout.isatty()
        except OSError:
            use_color = False

    components, warnings = cli_components()
    if warnings:
        for warning in warnings:
            console.print(f"[yellow]warning:[/yellow] {warning}")

    # Typer lists registered_commands before registered_groups; preserve that exact order.
    ordered_components = [c for c in components if not c.is_group] + [
        c for c in components if c.is_group
    ]

    if not use_color and all("[" not in (c.help or "") for c in ordered_components):
        width = 80
        cols_env = os.environ.get("COLUMNS")
        # Bare int() reads ``1_20``/non-ASCII digits as a width nobody set;
        # only a plain ASCII decimal counts. Cap keeps a forged huge width
        # from allocating a giant help line.
        if cols_env and cols_env.isascii() and cols_env.isdigit() and len(cols_env) <= 5:
            parsed_w = int(cols_env)
            if 0 < parsed_w <= 10000:
                width = parsed_w
        if width >= 40:
            try:
                sys.stdout.write(_render_root_help_plain(ordered_components, width))
                sys.stdout.flush()
            except BrokenPipeError:
                _redirect_stdout_to_devnull()
                sys.exit(141)
            except KeyboardInterrupt:
                sys.exit(130)
            return True

    from typing import Literal

    from rich.align import Align
    from rich.console import Console
    from rich.highlighter import RegexHighlighter
    from rich.padding import Padding
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    from rich.theme import Theme

    class _OptionHighlighter(RegexHighlighter):
        highlights = (
            r"(^|\W)(?P<switch>\-\w+)(?![a-zA-Z0-9])",
            r"(^|\W)(?P<option>\-\-[\w\-]+)(?![a-zA-Z0-9])",
            r"(?P<types>\<[^\>]+\>)",
            r"(?P<usage>Usage: )",
        )

    highlighter = _OptionHighlighter()
    force_terminal: bool | None = None
    color_system: Literal["auto"] | None = "auto"
    if no_color:
        force_terminal = False
        color_system = None
    elif force_color_env == "0":
        force_terminal = False
    elif force_color_env:
        force_terminal = True

    out = Console(
        theme=Theme(
            {
                "option": f"bold {RICH_STYLES['blue']}",
                "switch": f"bold {RICH_STYLES['green']}",
                "negative_option": f"bold {RICH_STYLES['red']}",
                "negative_switch": f"bold {RICH_STYLES['red']}",
                "types": f"bold {RICH_STYLES['yellow']}",
                "types_sep": "dim",
                "usage": RICH_STYLES["yellow"],
            }
        ),
        highlighter=highlighter,
        color_system=color_system,
        force_terminal=force_terminal,
    )

    try:
        out.print(
            Padding(highlighter("Usage: rebrew [OPTIONS] COMMAND [ARGS]..."), 1), style="bold"
        )
        out.print(
            Padding(
                Align(highlighter(Text.from_markup(_ROOT_HELP)), pad=False),
                (0, 1, 1, 1),
            )
        )

        opt_table = Table(
            highlight=True,
            show_header=False,
            expand=True,
            box=None,
            pad_edge=False,
            padding=(0, 1, 0, 0),
        )
        opt_table.add_row(
            highlighter("--help"),
            highlighter("-h"),
            "",
            "",
            Text(style=f"bold {RICH_STYLES['yellow']}", overflow="fold"),
            highlighter(Text.from_markup("Show this message and exit.")),
        )
        out.print(
            Panel(
                opt_table,
                border_style="dim",
                title="Options",
                title_align="left",
            )
        )

        global_table = Table(
            highlight=True,
            show_header=False,
            expand=True,
            box=None,
            pad_edge=False,
            padding=(0, 1, 0, 0),
        )
        output_help = highlighter(Text.from_markup(_ROOT_OUTPUT_HELP))
        output_help.append(" ")
        output_help.append("[default: auto]", style="dim")
        global_rows: list[tuple[str, str, str, Text]] = [
            ("--output", "-o", "<str>", output_help),
            ("--version", "-V", "", highlighter(Text.from_markup("Show version and exit."))),
            (
                "--verbose",
                "-v",
                "",
                highlighter(Text.from_markup("Increase log verbosity (-v: info, -vv: debug).")),
            ),
            (
                "--quiet",
                "-q",
                "",
                highlighter(Text.from_markup("Cancel --verbose; leave logs at warning.")),
            ),
            (
                "--no-input",
                "",
                "",
                highlighter(
                    Text.from_markup("Disable interactive prompts and terminal-only modes.")
                ),
            ),
            (
                "--no-color",
                "",
                "",
                highlighter(Text.from_markup("Disable color output (same as NO_COLOR=1).")),
            ),
        ]
        for long_opt, short_opt, metavar, help_text in global_rows:
            global_table.add_row(
                highlighter(long_opt),
                highlighter(short_opt),
                "",
                "",
                Text(metavar, style=f"bold {RICH_STYLES['yellow']}", overflow="fold"),
                help_text,
            )
        out.print(
            Panel(
                global_table,
                border_style="dim",
                title="Global options",
                title_align="left",
            )
        )

        panels: dict[str, list[CliComponent]] = {}
        max_cmd_len = 0
        for comp in ordered_components:
            panel_name = comp.panel or "Commands"
            panels.setdefault(panel_name, []).append(comp)
            max_cmd_len = max(max_cmd_len, len(comp.name))

        ordered_panels: list[tuple[str, list[CliComponent]]] = []
        if "Commands" in panels:
            ordered_panels.append(("Commands", panels["Commands"]))
        for panel_name, cmds in panels.items():
            if panel_name != "Commands":
                ordered_panels.append((panel_name, cmds))

        for panel_name, cmds in ordered_panels:
            cmd_table = Table(
                highlight=False,
                show_header=False,
                expand=True,
                box=None,
                pad_edge=False,
                padding=(0, 1),
            )
            cmd_table.add_column(
                style=f"bold {RICH_STYLES['blue']}", no_wrap=True, width=max_cmd_len
            )
            cmd_table.add_column("Description", justify="left", no_wrap=False, ratio=10)
            for comp in cmds:
                first_para = (comp.help or "").strip().split("\n\n")[0].strip()
                cmd_table.add_row(Text(comp.name), highlighter(Text.from_markup(first_para)))
            if cmd_table.row_count:
                out.print(
                    Panel(
                        cmd_table,
                        border_style="dim",
                        title=panel_name,
                        title_align="left",
                    )
                )

        epilog_lines = _ROOT_EPILOG.split("\n\n")
        epilog_text = "\n\n".join(line.strip() for line in epilog_lines)
        out.print(
            Padding(
                Align(highlighter(Text.from_markup(epilog_text)), pad=False),
                1,
            )
        )
        sys.stdout.write("\n")
        sys.stdout.flush()
    except BrokenPipeError:
        _redirect_stdout_to_devnull()
        sys.exit(141)
    except KeyboardInterrupt:
        sys.exit(130)
    return True


_FAST_SCALAR_METAVARS: dict[str, str] = {
    "bool": "",
    "str": "<str>",
    "str | None": "<str>",
    "None | str": "<str>",
    "int": "<int>",
    "int | None": "<int>",
    "None | int": "<int>",
    "Path": "<Path>",
    "Path | None": "<Path>",
    "None | Path": "<Path>",
}

_LEAF_EXIT_CODES_LINE = (
    "Exit codes: 0 success; 1 mismatch or failed check where applicable; "
    "2 usage/config/build error; 130 interrupted; 141 output pipe closed."
)


def _use_color_for_help(argv: list[str]) -> bool:
    """True when help rendering should emit ANSI color."""
    if "--no-color" in argv or "NO_COLOR" in os.environ:
        return False
    force_color_env = os.environ.get("FORCE_COLOR")
    if (force_color_env or "").casefold() in {"0", "false", "no", "off"}:
        return False
    if force_color_env:
        return True
    try:
        return sys.stdout.isatty()
    except OSError:
        return False


def _plain_help_width() -> int:
    """Resolve plain-help terminal width from ``COLUMNS``, defaulting to 80."""
    cols_env = os.environ.get("COLUMNS")
    if cols_env and cols_env.isascii() and cols_env.isdigit() and len(cols_env) <= 5:
        parsed_w = int(cols_env)
        if 0 < parsed_w <= 10000:
            return parsed_w
    return 80


_SHARED_OPTION_SPECS: dict[str, tuple[str, str, str, str, str]] = {
    "TargetOption": (
        "--target",
        "-t",
        "<str>",
        (
            "Target name from rebrew-project.toml (default: project default target); "
            "a final --target lists targets."
        ),
        "Project options",
    ),
    "AllTargetsOption": (
        "--all-targets",
        "",
        "",
        (
            "Repeat this command for every configured target. "
            "Does not change which items each target selects. Excludes --target."
        ),
        "Project options",
    ),
    "SourceTargetsOption": (
        "--source-targets",
        "",
        "",
        (
            "Repeat this command for every configured target that owns the given source file. "
            "Excludes --target and --all-targets."
        ),
        "Project options",
    ),
}


def _ast_str_value(node: Any, str_consts: dict[str, str]) -> str | None:
    """Resolve a string literal or top-level string constant name from an AST node."""
    import ast

    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return str_consts.get(node.id)
    return None


def _extract_static_subcommand_help(
    module_name: str, fallback_help: str
) -> tuple[str, str, list[tuple[str, str, str, str, str | None]]] | None:
    """Extract ``(help_text, epilog_raw, option_specs)`` from a command's source AST.

    Avoids importing ``typer``, ``rebrew.cli``, ``rebrew.utils``, and ``rich``
    for simple single-command built-ins (such as ``rebrew status --help``).
    Returns ``None`` on any non-literal expression or unsupported option shape
    so the caller falls back to live module inspection.
    """
    import ast
    import importlib.util
    from pathlib import Path

    spec = importlib.util.find_spec(module_name)
    if spec is None or not spec.origin or not spec.origin.endswith(".py"):
        return None
    try:
        tree = ast.parse(Path(spec.origin).read_text(encoding="utf-8"))
    except OSError, SyntaxError:
        return None

    str_consts: dict[str, str] = {}
    app_call: Any = None
    main_def: Any = None
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target = stmt.targets[0]
            if isinstance(target, ast.Name):
                if isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                    str_consts[target.id] = stmt.value.value
                elif target.id == "app" and isinstance(stmt.value, ast.Call):
                    app_call = stmt.value
        elif isinstance(stmt, ast.FunctionDef) and stmt.name == "main":
            main_def = stmt

    if app_call is None or main_def is None:
        return None
    func = app_call.func
    if not (
        isinstance(func, ast.Attribute)
        and func.attr == "Typer"
        and isinstance(func.value, ast.Name)
        and func.value.id == "typer"
    ):
        return None

    help_text = fallback_help
    epilog_raw = ""
    for kw in app_call.keywords:
        if kw.arg == "help":
            val = _ast_str_value(kw.value, str_consts)
            if val is None:
                return None
            help_text = val
        elif kw.arg == "epilog":
            val = _ast_str_value(kw.value, str_consts)
            if val is None:
                return None
            epilog_raw = val

    args = main_def.args
    if args.posonlyargs or args.kwonlyargs or args.vararg or args.kwarg:
        return None
    if len(args.defaults) != len(args.args):
        return None

    option_specs: list[tuple[str, str, str, str, str | None]] = []
    for arg, default_node in zip(args.args, args.defaults, strict=True):
        if isinstance(default_node, ast.Name) and default_node.id in _SHARED_OPTION_SPECS:
            option_specs.append(_SHARED_OPTION_SPECS[default_node.id])
            continue
        if not isinstance(default_node, ast.Call):
            return None
        dfunc = default_node.func
        if not (
            isinstance(dfunc, ast.Attribute)
            and dfunc.attr == "Option"
            and isinstance(dfunc.value, ast.Name)
            and dfunc.value.id == "typer"
        ):
            return None
        if not default_node.args:
            return None
        first_arg = default_node.args[0]
        default_int: int | None = None
        if isinstance(first_arg, ast.Constant):
            if first_arg.value is None or first_arg.value is False:
                pass
            elif isinstance(first_arg.value, int) and not isinstance(first_arg.value, bool):
                default_int = first_arg.value
            else:
                return None
        else:
            return None
        decls: list[str] = []
        for decl_node in default_node.args[1:]:
            if not (isinstance(decl_node, ast.Constant) and isinstance(decl_node.value, str)):
                return None
            decls.append(decl_node.value)
        if not decls:
            decls = [f"--{arg.arg.replace('_', '-')}"]
        opt_help = ""
        panel: str | None = None
        for kw in default_node.keywords:
            if kw.arg == "help":
                val = _ast_str_value(kw.value, str_consts)
                if val is None:
                    return None
                opt_help = val
            elif kw.arg == "rich_help_panel":
                val = _ast_str_value(kw.value, str_consts)
                if val is None:
                    return None
                panel = val
            else:
                return None
        if arg.annotation is None:
            return None
        ann_key = ast.unparse(arg.annotation)
        meta = _FAST_SCALAR_METAVARS.get(ann_key)
        if meta is None or "[" in opt_help:
            return None
        if default_int is not None:
            suffix = f"[default: {default_int}]"
            opt_help = f"{opt_help} {suffix}" if opt_help else suffix
        long_opt = ""
        short_opt = ""
        for decl in decls:
            if "/" in decl:
                return None
            if decl.startswith("--"):
                if long_opt:
                    return None
                long_opt = decl
            elif decl.startswith("-"):
                if short_opt:
                    return None
                short_opt = decl
            else:
                return None
        if not long_opt:
            return None
        option_specs.append((long_opt, short_opt, meta, opt_help, panel))

    return help_text.strip(), epilog_raw, option_specs


def _render_subcommand_help_fast(argv: list[str], component: CliComponent) -> bool:
    """Render plain help for a single-command built-in without ``typer._adapters`` or ``rich``.

    Handles ``rebrew [valid-root-opts] <cmd> --help|-h`` when color is off,
    preferring static AST extraction (zero ``typer``/``rebrew.cli``/``rich``
    imports) and falling back to live module inspection or the full Typer/Rich
    pipeline for any complex option shape, positional argument, custom markup,
    or color output.
    """
    if component.is_group or component.attr:
        return False
    prog = sys.argv[0].rsplit(os.sep, 1)[-1] if sys.argv else "rebrew"
    if prog != "rebrew":
        return False
    if _use_color_for_help(argv):
        return False
    width = _plain_help_width()
    if width < 40:
        return False

    cmd_idx = _root_command_index(argv)
    if cmd_idx is None or cmd_idx + 2 != len(argv) or argv[cmd_idx + 1] not in ("--help", "-h"):
        return False
    prefix = argv[:cmd_idx]
    if prefix:
        if any(tok in ("--version", "-V") for tok in prefix):
            return False
        if not _only_root_options(prefix):
            return False

    static = _extract_static_subcommand_help(component.module, component.help or "")
    panel_rows: dict[str, list[tuple[str, str, str, str]]] = {"Options": []}
    declared_flags: set[str] = {"--help", "-h"}

    if static is not None:
        help_text, epilog_raw, raw_specs = static
        if "[" in help_text:
            return False
        epilog_plain = (
            epilog_raw.replace("[bold]", "")
            .replace("[/bold]", "")
            .replace("[dim]", "")
            .replace("[/dim]", "")
        )
        if "[" in epilog_plain:
            return False
        for long_opt, short_opt, meta, opt_help, panel in raw_specs:
            flags = {d for d in (long_opt, short_opt) if d}
            declared_flags.update(flags)
            if panel is None:
                if flags & {"--root", "--target", "--all-targets"}:
                    panel = "Project options"
                elif flags & {"--json", "--output", "--dry-run", "--apply"}:
                    panel = "Output options"
                else:
                    panel = "Options"
            panel_rows.setdefault(panel, []).append((long_opt, short_opt, meta, opt_help))
    else:
        import importlib

        try:
            mod = importlib.import_module(component.module)
        except Exception:
            return False
        module_app = getattr(mod, "app", None)
        main_fn = getattr(mod, "main", None)
        if not isinstance(module_app, typer.Typer) or not callable(main_fn):
            return False

        help_text = (getattr(module_app.info, "help", None) or component.help or "").strip()
        if "[" in help_text:
            return False
        epilog_raw = getattr(module_app.info, "epilog", None) or ""
        epilog_plain = (
            epilog_raw.replace("[bold]", "")
            .replace("[/bold]", "")
            .replace("[dim]", "")
            .replace("[/dim]", "")
        )
        if "[" in epilog_plain:
            return False

        from typer.models import OptionInfo

        sig = inspect.signature(main_fn)
        for param in sig.parameters.values():
            default = param.default
            if not isinstance(default, OptionInfo):
                return False
            if (
                default.hidden
                or default.min is not None
                or default.max is not None
                or default.metavar is not None
                or default.envvar is not None
                or default.callback is not None
                or default.is_eager
                or default.prompt is not False
                or default.default not in (None, False)
            ):
                return False
            ann = param.annotation
            ann_key = ann if isinstance(ann, str) else getattr(ann, "__name__", "")
            meta = _FAST_SCALAR_METAVARS.get(ann_key)
            if meta is None:
                return False
            opt_help = default.help or ""
            if "[" in opt_help:
                return False
            decls = default.param_decls or (f"--{param.name.replace('_', '-')}",)
            long_opt = ""
            short_opt = ""
            for decl in decls:
                if "/" in decl:
                    return False
                if decl.startswith("--"):
                    if long_opt:
                        return False
                    long_opt = decl
                elif decl.startswith("-"):
                    if short_opt:
                        return False
                    short_opt = decl
                else:
                    return False
            if not long_opt:
                return False
            flags = {d for d in (long_opt, short_opt) if d}
            declared_flags.update(flags)
            panel = default.rich_help_panel
            if panel is None:
                if flags & {"--root", "--target", "--all-targets"}:
                    panel = "Project options"
                elif flags & {"--json", "--output", "--dry-run", "--apply"}:
                    panel = "Output options"
                else:
                    panel = "Options"
            panel_rows.setdefault(panel, []).append((long_opt, short_opt, meta, opt_help))

    panel_rows.setdefault("Options", []).append(("--help", "-h", "", "Show this message and exit."))

    global_specs = [
        ("--version", "-V", "", "Show version and exit."),
        ("--verbose", "-v", "", "Increase log verbosity (-v: info, -vv: debug)."),
        ("--quiet", "-q", "", "Cancel --verbose; leave logs at warning."),
        ("--no-color", "", "", "Disable color output (same as NO_COLOR=1)."),
        ("--no-input", "", "", "Disable interactive prompts and terminal-only modes."),
    ]
    global_rows = [row for row in global_specs if not ({row[0], row[1]} - {""} & declared_flags)]
    if global_rows:
        panel_rows.setdefault("Global options", []).extend(global_rows)

    panel_order = {"Options": 0, "Output options": 1, "Project options": 2, "Global options": 3}
    ordered_panels = sorted(
        panel_rows.items(),
        key=lambda item: panel_order.get(item[0], 0),
    )

    inner = width - 4

    def _pad_line(text: str, pad: int = 1) -> str:
        raw = (" " * pad) + text
        return raw + (" " * max(0, width - len(raw)))

    lines: list[str] = [" " * width]
    lines.append(_pad_line(f"Usage: rebrew {component.name} [OPTIONS]", 1))
    lines.append(" " * width)
    if help_text:
        for ln in _wrap_rich_words(help_text, width - 2):
            lines.append(_pad_line(ln, 1))
        lines.append(" " * width)

    for panel_name, rows in ordered_panels:
        if not rows:
            continue
        w_long = max(len(r[0]) for r in rows)
        w_short = max(len(r[1]) for r in rows)
        w_meta = max(len(r[2]) for r in rows)
        prefix_w = w_long + 1 + w_short + 3 + w_meta + 1
        help_w = max(1, inner - prefix_w)
        body: list[str] = []
        for long_opt, short_opt, meta, opt_help in rows:
            prefix_str = f"{long_opt:<{w_long}} {short_opt:<{w_short}}   {meta:<{w_meta}} "
            wrapped = _wrap_rich_words(opt_help, help_w) if opt_help else [""]
            body.append(f"{prefix_str}{wrapped[0]}")
            for cont in wrapped[1:]:
                body.append(f"{' ' * prefix_w}{cont}")
        lines.extend(_plain_box(panel_name, body, width))

    if "Exit codes:" not in epilog_plain:
        epilog_plain = (epilog_plain.rstrip() + "\n\n" + _LEAF_EXIT_CODES_LINE).lstrip("\n")
    else:
        epilog_plain = epilog_plain.rstrip()
    epilog_blocks = epilog_plain.split("\n\n")
    epilog_joined = "\n\n".join(block.rstrip() for block in epilog_blocks)
    lines.append(" " * width)
    for ln in _wrap_rich_words(epilog_joined, width - 2):
        lines.append(_pad_line(ln, 1))
    lines.append(" " * width)

    try:
        sys.stdout.write("\n".join(lines) + "\n\n")
        sys.stdout.flush()
    except BrokenPipeError:
        _redirect_stdout_to_devnull()
        sys.exit(141)
    except KeyboardInterrupt:
        sys.exit(130)
    return True


def _stderr_pipe_closed() -> bool:
    """True when a flush of stderr fails because its reader is gone.

    Rich's stderr console turns an EPIPE into ``SystemExit(1)``; a flush
    here re-raises the same EPIPE only when the pipe is actually closed,
    which distinguishes it from a genuine mismatch exit 1.
    """
    try:
        sys.stderr.flush()
    except BrokenPipeError, ValueError, OSError:
        return True
    return False


def _redirect_stdout_to_devnull() -> None:
    """Point stdout's fd at /dev/null so interpreter shutdown stays quiet after EPIPE."""
    with contextlib.suppress(OSError):
        devnull = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull, sys.stdout.fileno())
        finally:
            os.close(devnull)


def _silence_stdout_pipe() -> None:
    """Dup /dev/null over stdout/stderr fds and drop pending buffered output.

    ``print`` to a closed pipe buffers first: the EPIPE surfaces only at
    interpreter shutdown (exit 120 plus an "Exception ignored" line), so
    catching it around the command is not enough. Discarding the buffer
    (``sys.stdout.close()`` detaches it without flushing) and pointing fd 1
    at /dev/null makes shutdown a no-op. Text reports go to the shared
    stderr console, so fd 2 needs the same treatment or a closed stderr
    pipe still exits 120 after a text ``status``/``todo``/``lint``.
    """
    # Best-effort at shutdown: a failure here only costs the 141 we already chose.
    with contextlib.suppress(Exception):
        sys.stdout.close()
    with contextlib.suppress(Exception):
        sys.stderr.close()
    for fd in (1, 2):
        with contextlib.suppress(Exception):
            devnull = os.open(os.devnull, os.O_WRONLY)
            try:
                os.dup2(devnull, fd)
            finally:
                os.close(devnull)


def _fast_prepare_run() -> None:
    """Mirror ``run_cli``'s prelude for fast dispatch, without importing Typer.

    ``config_warn`` already prints each config warning to stderr, so the
    Python-level ``ConfigWarning`` must stay out of the warning display or
    fast commands (``status --json``) show it twice. ``FORCE_COLOR=0`` (and
    friends) and ``NO_COLOR`` likewise disable color here: ``main`` only
    honors them on the ``run_cli`` path, so a fast text report piped to a
    file would otherwise gain ANSI from a cached color verdict.
    """
    import contextlib
    import warnings

    # ``run_cli`` installs the logging handler through the root callback;
    # fast dispatch never parses it, so warnings fell back to logging's
    # bare ``lastResort`` handler (no timestamp/level/logger name, no
    # redaction) unless a root token such as ``-o`` forced the full parse.
    # ``-v``/``-q`` cannot appear here (the fast scanner rejects them), so
    # the defaults apply, including ``REBREW_LOG_LEVEL``.
    with contextlib.suppress(Exception):
        _import_mod("rebrew.cli_logging").configure_logging()
    constants = sys.modules.get("rebrew.config.constants")
    if constants is None:
        try:
            constants = _import_mod("rebrew.config.constants")
        except Exception:
            constants = None
    if constants is not None:
        warnings.simplefilter("ignore", constants.ConfigWarning)
    force_off = os.environ.get("FORCE_COLOR", "").casefold() in {"0", "false", "no", "off"}
    if force_off:
        with process_env_locked():
            del os.environ["FORCE_COLOR"]
    # Mirror cli.sanitize_columns_env without importing cli on this path.
    _cols = os.environ.get("COLUMNS")
    if _cols is not None:
        _sig = _cols.lstrip("0") if _cols.isascii() else _cols
        if not (
            _cols.isascii() and _cols.isdigit() and len(_sig) <= 5 and 0 < int(_sig or "0") <= 10000
        ):
            with process_env_locked():
                del os.environ["COLUMNS"]
    if force_off or "NO_COLOR" in os.environ:
        utils = sys.modules.get("rebrew.utils")
        if utils is None:
            try:
                utils = _import_mod("rebrew.utils")
            except Exception:
                utils = None
        if utils is not None:
            utils.console.disable_color()
            for stdout_console in utils.snapshot_stdout_consoles():
                stdout_console.disable_color()


def _fast_write_error(kind: str, message: str, hint: str = "") -> None:
    """Write one clispec error object as the next stderr line (fast path).

    Redact personal data like ``cli._write_error``: ``str(exc)`` here carries
    a home path, email, or URL query from the failing command verbatim into
    retained stderr.
    """
    import json

    utils = sys.modules.get("rebrew.utils")
    if utils is not None:
        message = utils.redact_log_personal_data(message)
        hint = utils.redact_log_personal_data(hint)
    sys.stderr.write(
        json.dumps(
            {"error": {"kind": kind, "message": message, "hint": hint}},
            separators=(",", ":"),
        )
        + "\n"
    )
    sys.stderr.flush()


def _run_fast_callable(fn: Callable[[], None], *, json_mode: bool = False) -> None:
    """Run *fn* with the same GC freeze and exit-code contract as ``run_cli``."""
    _freeze_startup_objects()
    gc.set_threshold(_GC_YOUNG_THRESHOLD, *gc.get_threshold()[1:])
    _fast_prepare_run()
    try:
        try:
            fn()
        except SystemExit as exc:
            # Rich's stderr console turns an EPIPE into SystemExit(1) (its
            # on_broken_pipe), indistinguishable from a mismatch exit;
            # run_cli flips that to 141 when stdout was a fifo at entry.
            # Fast text reports (status/todo/lint) hit exactly this on a
            # closed stderr pipe. Only the mismatch code reached _silence
            # below is a genuine exit, so no real 1 is lost.
            if exc.code == 1 and _stderr_pipe_closed():
                raise BrokenPipeError from None
            raise
        finally:
            # Flush here so a buffered EPIPE raises in this handler, not
            # at shutdown as exit 120. Text reports print to the stderr
            # console, so flush it too (mirrors run_cli's finally).
            for stream in (sys.stdout, sys.stderr):
                try:
                    stream.flush()
                except ValueError as exc:
                    raise BrokenPipeError from exc
    except KeyboardInterrupt:
        if json_mode:
            _fast_write_error("interrupted", "Interrupted by user")
        else:
            utils = sys.modules.get("rebrew.utils")
            if utils is not None:
                utils.console.print("[red]error:[/red] Interrupted by user")
        sys.exit(130)
    except BrokenPipeError:
        _silence_stdout_pipe()
        sys.exit(141)
    except SystemExit:
        raise
    except BaseException as exc:
        # typer.Exit is a Click Exit (inherits from RuntimeError, not SystemExit)
        exit_code = getattr(exc, "exit_code", None)
        if type(exit_code) is int:
            sys.exit(exit_code)
        is_binding_conflict = type(exc).__name__ == "BindingConflictError" and hasattr(
            exc, "module"
        )
        binding_module = getattr(exc, "module", "")
        binding_va = getattr(exc, "va", 0)
        if is_binding_conflict or isinstance(
            exc, (ValueError, OSError, KeyError, RuntimeError, TypeError, AttributeError)
        ):
            # Mirror run_cli: one-line failure (JSON envelope under --json),
            # exit 2 -- never a traceback with exit 1. The binding-conflict
            # kind is matched by name so the fast path need not import the
            # bindings layer on success.
            if is_binding_conflict:
                hint = (
                    "rebrew doctor lists such records; re-running rebrew intake "
                    "repairs a generated stub"
                )
                message = (
                    f"the function record {binding_module}.0x{binding_va:08x} names another "
                    "function than its source's address anchor"
                )
            else:
                hint = ""
                message = str(exc)
            if json_mode:
                kind = "binding_conflict" if is_binding_conflict else "failure"
                _fast_write_error(kind, message, hint)
            else:
                utils = sys.modules.get("rebrew.utils")
                if utils is not None:
                    suffix = f"\n  {hint}" if hint else ""
                    utils.console.print(
                        f"[red]error:[/red] {utils.untrusted_text(message)}{suffix}",
                        soft_wrap=not utils.console.is_terminal,
                    )
            sys.exit(2)
        raise


def _import_mod(module_name: str) -> Any:
    """Load a module dynamically (matching plugin activation)."""
    import importlib

    return importlib.import_module(module_name)


def _load_cmd_main(module_name: str, attr: str = "main") -> Callable[..., Any]:
    """Load a built-in command callable dynamically (matching plugin activation)."""
    return getattr(_import_mod(module_name), attr)


def _fast_json_print(data: dict[str, Any]) -> None:
    """Zero-Typer equivalent of ``rebrew.cli.json_print``."""
    import json

    if sys.stdout.isatty():
        text = json.dumps(data, indent=2, allow_nan=False)
    else:
        text = json.dumps(data, separators=(",", ":"), allow_nan=False)
    print(text)


def _fast_data_status_json(target: str | None) -> bool:
    """Run ``rebrew data status --json`` without importing ``typer`` or ``rebrew.cli``."""
    cfg_mod = _import_mod("rebrew.config")
    try:
        cfg = cfg_mod.load_config(target=target)
    except Exception:
        return False
    proj_stat = _cmake_stat_tuple(os.fspath(cfg.root / "rebrew-project.toml"))
    data_tok = _cmake_store_token(cfg.metadata_dir / "rebrew-data.toml")
    cache_path: Any = None
    cache_key: dict[str, Any] | None = None
    if proj_stat is not None and data_tok is not None:
        cache_key = {
            "v": _CMAKE_CACHE_VERSION,
            "target": cfg.target_name,
            "module": cfg.module,
            "proj": proj_stat,
            "data": data_tok,
        }
        slug = _cmake_cache_slug(cfg.target_name)
        cache_path = cfg.root / ".rebrew" / "metadata-doc" / f"data-status.{slug}.json"
        cached = _fast_payload_cache_hit(cache_path, cache_key)
        if cached is not None:
            _fast_json_print(cached)
            return True

    try:
        data_mod = _import_mod("rebrew.metadata.data")
        rows = data_mod.load_data_metadata(cfg.metadata_dir, deepcopy=False)
    except Exception:
        return False
    floor_pct = _load_cmd_main("rebrew.utils", "floor_pct")
    try:
        meaningful, generated, unnamed = data_mod.data_name_counts(rows, data_mod.target_scope(cfg))
    except ValueError:
        return False
    total = meaningful + generated + unnamed
    percent = floor_pct(meaningful, total)
    payload = {
        "target": cfg.target_name,
        "total": total,
        "meaningful": meaningful,
        "generated": generated,
        "unnamed": unnamed,
        "meaningful_percent": percent,
    }
    if cache_path is not None and cache_key is not None and total >= _CMAKE_CACHE_MIN_SOURCES:
        _fast_payload_cache_write(cache_path, cache_key, [], payload)
    _fast_json_print(payload)
    return True


_CMAKE_CACHE_MIN_SOURCES = 64
_CMAKE_CACHE_VERSION = 1


def _cmake_stat_tuple(path_str: str) -> list[Any] | None:
    """Return ``[ino, mtime_ns, ctime_ns, size]`` for *path_str*, or ``None``.

    Inside the racily-clean window the stat alone cannot tell a same-size
    rewrite apart, so the tuple gains a content-hash suffix (the lint /
    inventory rule): fresh and aged forms differ in length, which is a
    miss, never a wrong hit.
    """
    from pathlib import Path

    path = Path(path_str)
    try:
        st = path.stat()
    except OSError:
        return None
    result: list[Any] = [st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size]
    try:
        racy = _load_cmd_main("rebrew.utils", "is_racy_stat")(st.st_mtime_ns)
    except Exception:
        # Fail closed like is_racy_stat itself and _cache_doc_if_fresh:
        # an unreadable clock must not certify a same-tick rewrite as
        # stable, so fall through to the content-hash suffix below.
        racy = True
    if racy:
        try:
            digest = _load_cmd_main("rebrew.utils", "sha256_file_or_none")(path, _st=st)
        except Exception:
            digest = None
        result.append(digest or "unreadable")
    return result


def _cmake_store_token(store_path: Any) -> Any:
    """Return ``[fingerprint, cache_digest]`` for a TOML-only metadata store, else ``None``."""
    store = _load_cmd_main("rebrew.metadata.storage", "metadata_store")(store_path)
    is_toml = getattr(store, "is_toml_only", None)
    if not (store.name == "toml" or (callable(is_toml) and is_toml())):
        return None
    fp = store.fingerprint()
    if fp is None:
        return None
    digest = _load_cmd_main("rebrew.metadata.files", "metadata_cache_digest")(store_path)
    return [[list(item) if isinstance(item, tuple) else item for item in fp], digest]


def _cmake_libs_fingerprint(source_strs: list[str], root_str: str) -> list[list[Any]]:
    """Return sorted ``[path, stat]`` pairs for all ``rebrew-libraries.toml`` along source parents."""
    sep = os.sep
    checked: set[str] = set()
    found: list[list[Any]] = []
    root_norm = root_str.rstrip(sep) or sep
    for src_str in source_strs:
        cur = src_str.rpartition(sep)[0]
        while cur and cur not in checked:
            checked.add(cur)
            cand = (
                f"{cur}{sep}rebrew-libraries.toml" if cur != sep else f"{sep}rebrew-libraries.toml"
            )
            st = _cmake_stat_tuple(cand)
            if st is not None:
                found.append([cand, st])
            if cur == root_norm:
                break
            parent = cur.rpartition(sep)[0]
            if parent == cur:
                break
            cur = parent
    if root_norm not in checked:
        cand = f"{root_norm}{sep}rebrew-libraries.toml"
        st = _cmake_stat_tuple(cand)
        if st is not None:
            found.append([cand, st])
    found.sort()
    return found


def _cmake_cache_slug(name: str) -> str:
    """Filesystem-safe slug for a CMake dry-run cache filename."""
    return "".join(ch if (ch.isalnum() or ch in "._-") else "_" for ch in name) or "default"


def _cache_doc_if_fresh(cache_path: Any, key: dict[str, Any]) -> dict[str, Any] | None:
    """Return the cache document when *cache_path* matches *key* and extra file stats."""
    try:
        raw = cache_path.read_bytes()
    except OSError:
        return None
    try:
        import msgspec

        doc = msgspec.json.decode(raw)
    except Exception:
        return None
    if not isinstance(doc, dict) or doc.get("key") != key:
        return None
    stamp = doc.get("stamp")
    if type(stamp) is not int:
        # Entries written before the stamp existed (or hand-edited to
        # drop it) carry no freshness proof.  A stat tuple alone cannot
        # tell a same-size, same-mtime rewrite apart from the bytes the
        # entry was computed from, so an unstamped entry is a miss.
        return None
    # ``stamp`` is the newest watched-input stamp at compute time (for
    # extra_stats files; status-class keys carry their file stats in
    # the key itself, scanned below).  An entry computed from inputs
    # still inside the racy window cannot be trusted yet: miss so the
    # caller recomputes (and rewrites the entry), rather than serve
    # bytes a same-stat rewrite may have superseded.  ``stamp == 0``
    # means no extra file was watched and no key stat was found: fall
    # through to the stat checks, which still gate the hit.
    key_stamp = stamp
    for _k, _v in key.items():
        _rows: list[Any] = []
        if _k in ("proj", "inv") and isinstance(_v, list):
            _rows = [_v]
        elif isinstance(_v, list):
            _rows = _v
        for _row in _rows:
            if (
                isinstance(_row, list)
                and len(_row) >= 3
                and type(_row[1]) is int
                and type(_row[2]) is int
            ):
                key_stamp = max(key_stamp, _row[1], _row[2])
    # Wall-clock age alone certifies a same-tick rewrite after a forward
    # NTP/manual step (+1h ages a fresh stamp past the window);
    # ``is_racy_stat``'s monotonic anchor keeps post-step stamps racy
    # and fails closed on a broken clock, like the digest memo in
    # ``metadata/files.py``.
    if key_stamp:
        try:
            if _load_cmd_main("rebrew.utils", "is_racy_stat")(key_stamp):
                return None
        except Exception:
            return None
    extra_stats = doc.get("extra_stats")
    if not isinstance(extra_stats, list):
        return None
    for entry in extra_stats:
        if (
            not isinstance(entry, list)
            or len(entry) != 2
            or type(entry[0]) is not str
            or _cmake_stat_tuple(entry[0]) != entry[1]
        ):
            return None
    return doc


def _cache_doc_write(
    cache_path: Any, key: dict[str, Any], extra_paths: list[str], body: dict[str, Any]
) -> None:
    """Best-effort atomic write of a cache entry with *body* fields merged in.

    A body a strict JSON encoder rejects (a non-finite float) is not cached:
    ``msgspec`` encodes one as ``null``, so a warm hit would print a different
    document than the cold run that raised. The strict ``json`` probe keeps
    the cached payload identical to what :func:`_fast_json_print` prints.
    """
    extra_stats: list[list[Any]] = []
    for p in extra_paths:
        st = _cmake_stat_tuple(p)
        if st is None:
            return
        extra_stats.append([p, st])
    watched_max = 0
    for _path, _stat in extra_stats:
        if isinstance(_stat, list) and len(_stat) >= 3 and type(_stat[1]) is int:
            watched_max = max(watched_max, _stat[1], _stat[2] if type(_stat[2]) is int else 0)
    try:
        import json

        json.dumps(body, allow_nan=False)
        import msgspec

        payload = msgspec.json.encode(
            {"key": key, "extra_stats": extra_stats, "stamp": watched_max, **body}
        )
        atomic_write_bytes = _load_cmd_main("rebrew.utils", "atomic_write_bytes")
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_bytes(cache_path, payload)
    except Exception:
        return


def _cmake_cache_hit(cache_path: Any, key: dict[str, Any]) -> str | None:
    """Return cached CMake text if *cache_path* matches *key* and all extra file stats."""
    doc = _cache_doc_if_fresh(cache_path, key)
    if doc is None:
        return None
    text = doc.get("text")
    return text if type(text) is str else None


def _cmake_cache_write(
    cache_path: Any, key: dict[str, Any], extra_paths: list[str], text: str
) -> None:
    """Best-effort atomic write of a CMake dry-run cache entry."""
    _cache_doc_write(cache_path, key, extra_paths, {"text": text})


def _fast_cmake_sources_dry_run(var: str, target: str | None) -> bool:
    """Run ``rebrew build cmake-sources --dry-run`` without importing ``typer`` or ``rebrew.cli``."""
    import hashlib

    cfg_mod = _import_mod("rebrew.config")
    try:
        cfg = cfg_mod.load_config(target=target)
        target_module_name = cfg_mod.target_module(cfg) or cfg.target_name
    except Exception:
        return False
    iter_source_strs = _load_cmd_main("rebrew.source.discovery", "iter_source_strs")
    try:
        source_strs = iter_source_strs(cfg.reversed_dir, cfg)
    except Exception:
        return False

    cache_path: Any = None
    cache_key: dict[str, Any] | None = None
    if len(source_strs) >= _CMAKE_CACHE_MIN_SOURCES:
        proj_stat = _cmake_stat_tuple(os.fspath(cfg.root / "rebrew-project.toml"))
        func_tok = _cmake_store_token(cfg.metadata_dir / "rebrew-functions.toml")
        data_tok = _cmake_store_token(cfg.metadata_dir / "rebrew-data.toml")
        if proj_stat is not None and func_tok is not None and data_tok is not None:
            src_hash = hashlib.blake2b(
                "\n".join(source_strs).encode("utf-8", errors="surrogateescape"), digest_size=16
            ).hexdigest()
            cache_key = {
                "v": _CMAKE_CACHE_VERSION,
                "target": cfg.target_name,
                "module": target_module_name,
                "var": var,
                "proj": proj_stat,
                "func": func_tok,
                "data": data_tok,
                "srcs": src_hash,
            }
            slug = _cmake_cache_slug(f"{cfg.target_name}_{var}")
            cache_path = cfg.root / ".rebrew" / "metadata-doc" / f"cmake-sources.{slug}.json"
            cached_text = _cmake_cache_hit(cache_path, cache_key)
            if cached_text is not None:
                print(cached_text)
                return True

    unbound: list[str] = []
    try:
        sel_mod = _import_mod("rebrew.source.selection")
        own_strs, _foreign = sel_mod.collect_target_source_strs(
            cfg, target_module_name, source_strs=source_strs, unbound_out=unbound
        )
    except Exception:
        return False
    posix_child = _load_cmd_main("rebrew.utils", "posix_child")
    cs_collect = _import_mod("rebrew.buildsys.cmake_sources_collect")

    root_str = os.fspath(cfg.root)
    root_prefix = (
        (root_str if root_str.endswith("/") else f"{root_str}/")
        if os.sep == "/" and root_str.startswith("/")
        else ""
    )
    root_prefix_len = len(root_prefix)
    if root_prefix:
        rels = [
            p[root_prefix_len:]
            if p.startswith(root_prefix) and "\\" not in p
            else (
                child
                if (child := posix_child(p, root_str)) is not None
                else os.path.relpath(p, root_str).replace(os.sep, "/")
            )
            for p in own_strs
        ]
    else:
        rels = [
            child
            if (child := posix_child(p, root_str)) is not None
            else os.path.relpath(p, root_str).replace(os.sep, "/")
            for p in own_strs
        ]
    text = cs_collect.render_cmake_sources(
        cfg, var, rels, external=cs_collect.external_lib_specs(cfg)
    )
    if cache_path is not None and cache_key is not None:
        _cmake_cache_write(cache_path, cache_key, unbound, text)
    print(text)
    return True


def _fast_cmake_flags_dry_run(
    cmake_target: str | None,
    target: str | None,
    *,
    output_path: str | None = None,
) -> bool:
    """Run ``rebrew build cmake-flags`` without importing ``typer`` or ``rebrew.cli``."""
    import hashlib

    cf_mod = _import_mod("rebrew.buildsys.cmake_flags_collect")
    if cmake_target is not None and cf_mod.CMAKE_TARGET_RE.fullmatch(cmake_target) is None:
        return False
    cfg_mod = _import_mod("rebrew.config")
    try:
        cfg = cfg_mod.load_config(target=target)
    except Exception:
        return False
    iter_source_strs = _load_cmd_main("rebrew.source.discovery", "iter_source_strs")
    try:
        source_strs = iter_source_strs(cfg.reversed_dir, cfg)
    except Exception:
        return False

    def _finish_cmake_flags(text: str, n_files: int | None = None) -> bool:
        if output_path is None:
            print(text)
            return True
        from pathlib import Path

        utils_mod = _import_mod("rebrew.utils")
        utils_mod.atomic_write_text(Path(output_path), text)
        count = (
            n_files
            if n_files is not None
            else (
                text.count("APPEND_STRING\n    PROPERTY COMPILE_FLAGS ")
                if cmake_target is not None
                else text.count('set_source_files_properties("${CMAKE_CURRENT_SOURCE_DIR}/')
            )
        )
        utils_mod.console.print(
            f"[green]cmake-flags:[/green] wrote {output_path} ({count} source files)"
        )
        return True

    cache_path: Any = None
    cache_key: dict[str, Any] | None = None
    if len(source_strs) >= _CMAKE_CACHE_MIN_SOURCES:
        proj_stat = _cmake_stat_tuple(os.fspath(cfg.root / "rebrew-project.toml"))
        func_tok = _cmake_store_token(cfg.metadata_dir / "rebrew-functions.toml")
        if proj_stat is not None and func_tok is not None:
            src_hash = hashlib.blake2b(
                "\n".join(source_strs).encode("utf-8", errors="surrogateescape"), digest_size=16
            ).hexdigest()
            cache_key = {
                "v": _CMAKE_CACHE_VERSION,
                "target": cfg.target_name,
                "module": cfg.module,
                "cmake_target": cmake_target,
                "cflags": cfg.cflags,
                "profile": cfg.compiler_profile,
                "defines": list(cfg.defines),
                "proj": proj_stat,
                "func": func_tok,
                "lib_fp": _cmake_libs_fingerprint(source_strs, os.fspath(cfg.root)),
                "srcs": src_hash,
            }
            slug = _cmake_cache_slug(f"{cfg.target_name}_{cmake_target or ''}")
            cache_path = cfg.root / ".rebrew" / "metadata-doc" / f"cmake-flags.{slug}.json"
            cached_text = _cmake_cache_hit(cache_path, cache_key)
            if cached_text is not None:
                return _finish_cmake_flags(cached_text)

    unindexed: list[str] = []
    try:
        files_str, problems, notes = cf_mod.collect_str(
            cfg, cfg.module, source_strs=source_strs, unindexed_out=unindexed
        )
    except Exception:
        return False
    if problems or notes:
        return False
    posix_child = _load_cmd_main("rebrew.utils", "posix_child")
    emit: dict[str, str] = {}
    root_str = os.fspath(cfg.root)
    for path_str, flags in files_str.items():
        child = posix_child(path_str, root_str)
        emit[
            child if child is not None else os.path.relpath(path_str, root_str).replace(os.sep, "/")
        ] = flags
    text = cf_mod.render_cmake_flags(emit, cfg.defines, cmake_target=cmake_target)
    if cache_path is not None and cache_key is not None:
        _cmake_cache_write(cache_path, cache_key, unindexed, text)
    return _finish_cmake_flags(text, n_files=len(emit))


def _fast_payload_cache_hit(cache_path: Any, key: dict[str, Any]) -> dict[str, Any] | None:
    """Return cached JSON payload dict if *cache_path* matches *key* and all extra file stats."""
    doc = _cache_doc_if_fresh(cache_path, key)
    if doc is None:
        return None
    payload = doc.get("payload")
    return payload if isinstance(payload, dict) else None


def _fast_payload_cache_write(
    cache_path: Any, key: dict[str, Any], extra_paths: list[str], payload: dict[str, Any]
) -> None:
    """Best-effort atomic write of a fast JSON command cache entry."""
    _cache_doc_write(cache_path, key, extra_paths, {"payload": payload})


def _fast_status_json(target: str | None) -> bool:
    """Run ``rebrew status --json`` without importing ``typer`` or ``rebrew.cli``."""
    import hashlib
    from pathlib import Path

    cfg_mod = _import_mod("rebrew.config")
    try:
        cfg = cfg_mod.load_config(target=target)
    except Exception:
        return False
    scan_file_strs = _load_cmd_main("rebrew.source.discovery", "scan_file_strs")
    try:
        tree_strs = scan_file_strs(cfg.reversed_dir)
    except Exception:
        return False

    cache_path: Any = None
    cache_key: dict[str, Any] | None = None
    if len(tree_strs) >= _CMAKE_CACHE_MIN_SOURCES:
        inventory_path_for = _load_cmd_main("rebrew.config.schema", "inventory_path_for")
        proj_stat = _cmake_stat_tuple(os.fspath(cfg.root / "rebrew-project.toml"))
        func_tok = _cmake_store_token(cfg.metadata_dir / "rebrew-functions.toml")
        data_tok = _cmake_store_token(cfg.metadata_dir / "rebrew-data.toml")
        shared_dir = getattr(cfg, "shared_dir", None)
        shared_strs = scan_file_strs(shared_dir) if shared_dir and Path(shared_dir).is_dir() else []
        if proj_stat is not None and func_tok is not None and data_tok is not None:
            tree_hash = hashlib.blake2b(
                "\n".join((*tree_strs, *shared_strs)).encode("utf-8", errors="surrogateescape"),
                digest_size=16,
            ).hexdigest()
            tbin = getattr(cfg, "target_binary", None)
            tbin_str = os.fspath(tbin) if tbin else ""
            raw_link = getattr(cfg, "raw_link", None)
            raw_link_str = os.fspath(raw_link) if raw_link else ""
            build_cand = os.fspath(cfg.root / "build" / Path(tbin_str).name) if tbin_str else ""
            cache_key = {
                "v": _CMAKE_CACHE_VERSION,
                # Entries from before source watching recorded none; they must miss.
                "watch": "sources",
                "target": cfg.target_name,
                "module": cfg.module,
                "arch": cfg.arch,
                "binary": tbin_str,
                "raw_link": raw_link_str,
                "profile": cfg.compiler_profile,
                "cflags": cfg.cflags,
                "backend": getattr(cfg, "execution_backend", ""),
                "recompile_url": os.environ.get("REBREW_RECOMPILE_URL", ""),
                "proj": proj_stat,
                "func": func_tok,
                "data": data_tok,
                "inv": _cmake_stat_tuple(os.fspath(inventory_path_for(cfg.reversed_dir, cfg))),
                "vcache": _cmake_stat_tuple(os.fspath(cfg.root / ".rebrew" / "verify_cache.toml")),
                "vtargets": _cmake_stat_tuple(os.fspath(cfg.root / ".rebrew" / "targets")),
                "tbin": _cmake_stat_tuple(tbin_str) if tbin_str else None,
                "rlink": _cmake_stat_tuple(raw_link_str) if raw_link_str else None,
                "bimg": _cmake_stat_tuple(build_cand) if build_cand else None,
                "inc": _cmake_stat_tuple(os.fspath(cfg.root / ".rebrew" / "include-closures.json")),
                "lib_fp": _cmake_libs_fingerprint(tree_strs, os.fspath(cfg.root)),
                "tree": tree_hash,
            }
            slug = _cmake_cache_slug(cfg.target_name)
            cache_path = cfg.root / ".rebrew" / "metadata-doc" / f"status.{slug}.json"
            cached = _fast_payload_cache_hit(cache_path, cache_key)
            if cached is not None:
                _fast_json_print(cached)
                return True

    collect_status = _load_cmd_main("rebrew.status.collect", "collect_status")
    include_closure_cache = _load_cmd_main("rebrew.compiler.cache", "include_closure_cache")
    with include_closure_cache(cfg.root / ".rebrew" / "include-closures.json"):
        if getattr(cfg, "target_binary", None) and cfg.target_binary.is_file():
            cache_pe_layouts = _load_cmd_main("rebrew.formats.binary_loader", "cache_pe_layouts")
            with cache_pe_layouts():
                report = collect_status(cfg, tree=tree_strs)
        else:
            report = collect_status(cfg, tree=tree_strs)
    payload = report.to_dict()
    if (
        cache_path is not None
        and cache_key is not None
        and not report.load_error
        and report.verify_info is None
        and not report.similarity
    ):
        # The key hashes source names only; a source-only file read for its
        # anchors changes counts by content, so every scanned file is watched.
        _fast_payload_cache_write(cache_path, cache_key, [*tree_strs, *shared_strs], payload)
    _fast_json_print(payload)
    return True


def _fast_todo_json(
    count: int,
    offset: int,
    fields: str | None,
    category: str | None,
    target: str | None,
) -> bool:
    """Run ``rebrew todo --json`` without importing ``typer`` or ``rebrew.cli``."""
    if count < 0 or offset < 0 or fields is not None or category is not None:
        return False
    import hashlib
    from pathlib import Path

    cfg_mod = _import_mod("rebrew.config")
    try:
        cfg = cfg_mod.load_config(target=target)
        scan_file_strs = _load_cmd_main("rebrew.source.discovery", "scan_file_strs")
        tree = scan_file_strs(cfg.reversed_dir)
    except Exception:
        return False

    cache_path: Any = None
    cache_key: dict[str, Any] | None = None
    if len(tree) >= _CMAKE_CACHE_MIN_SOURCES:
        inventory_path_for = _load_cmd_main("rebrew.config.schema", "inventory_path_for")
        proj_stat = _cmake_stat_tuple(os.fspath(cfg.root / "rebrew-project.toml"))
        func_tok = _cmake_store_token(cfg.metadata_dir / "rebrew-functions.toml")
        data_tok = _cmake_store_token(cfg.metadata_dir / "rebrew-data.toml")
        shared_dir = getattr(cfg, "shared_dir", None)
        shared_strs = scan_file_strs(shared_dir) if shared_dir and Path(shared_dir).is_dir() else []
        if proj_stat is not None and func_tok is not None and data_tok is not None:
            tree_hash = hashlib.blake2b(
                "\n".join((*tree, *shared_strs)).encode("utf-8", errors="surrogateescape"),
                digest_size=16,
            ).hexdigest()
            tbin = getattr(cfg, "target_binary", None)
            tbin_str = os.fspath(tbin) if tbin else ""
            raw_link = getattr(cfg, "raw_link", None)
            raw_link_str = os.fspath(raw_link) if raw_link else ""
            cache_key = {
                "v": _CMAKE_CACHE_VERSION,
                "target": cfg.target_name,
                "module": cfg.module,
                "count": count,
                "offset": offset,
                "proj": proj_stat,
                "func": func_tok,
                "data": data_tok,
                "inv": _cmake_stat_tuple(os.fspath(inventory_path_for(cfg.reversed_dir, cfg))),
                "vcache": _cmake_stat_tuple(os.fspath(cfg.root / ".rebrew" / "verify_cache.toml")),
                "vtargets": _cmake_stat_tuple(os.fspath(cfg.root / ".rebrew" / "targets")),
                "tbin": _cmake_stat_tuple(tbin_str) if tbin_str else None,
                "rlink": _cmake_stat_tuple(raw_link_str) if raw_link_str else None,
                "scratch": _cmake_stat_tuple(os.fspath(cfg.root / ".scratch")),
                "extern": _cmake_stat_tuple(os.fspath(cfg.root / ".rebrew" / "extern-names.json")),
                "tree": tree_hash,
            }
            slug = _cmake_cache_slug(f"{cfg.target_name}_{count}_{offset}")
            cache_path = cfg.root / ".rebrew" / "metadata-doc" / f"todo.{slug}.json"
            cached = _fast_payload_cache_hit(cache_path, cache_key)
            if cached is not None:
                _fast_json_print(cached)
                return True

    try:
        load_metadata = _load_cmd_main("rebrew.metadata.functions", "load_metadata")
        naming_mod = _import_mod("rebrew.naming")
        function_entries = load_metadata(cfg.metadata_dir, deepcopy=False, slim=True)
        loaded = naming_mod.load_data(cfg, tree=tree, metadata=function_entries)
        ghidra_funcs, existing, covered_vas = loaded
        library_vas = naming_mod.external_vas(existing, getattr(cfg, "external_libs", None))
        existing = naming_mod.scope_to_target(existing, cfg)
        pseudo_vas = naming_mod.inside_annotated_vas(ghidra_funcs, existing)
        existing = {va: info for va, info in existing.items() if va not in library_vas}
    except Exception:
        return False
    todo_mod = _import_mod("rebrew.todo")
    all_items = todo_mod.collect_all(
        cfg,
        ghidra_funcs,
        existing,
        covered_vas,
        exclude_vas=library_vas | pseudo_vas,
        scanned=tree,
        metadata=function_entries,
    )
    status_collect = _import_mod("rebrew.status.collect")
    # One validated cache read serves the overlay here and collect_status
    # below; loading twice re-hashed the whole cache file and re-walked
    # every entry.
    verify_raw = status_collect.load_cache_raw(cfg)
    verify_statuses = status_collect.load_verify_statuses(cfg, raw=verify_raw)
    effective_status = status_collect.effective_status
    canonical_status = _load_cmd_main("rebrew.metadata.functions", "canonical_status")
    non_target_markers = todo_mod.NON_TARGET_MARKERS
    status_counts: dict[str, int] = {}
    documented = 0
    for va_int, info in existing.items():
        if va_int in library_vas:
            continue
        ann_status = info.get("status", "STUB")
        s = effective_status(ann_status, verify_statuses.get(va_int))
        if (
            s == "STUB"
            and canonical_status(ann_status or "") == "STUB"
            and any(m in info.get("blocker", "") for m in non_target_markers)
        ):
            documented += 1
        status_counts[s] = status_counts.get(s, 0) + 1
    function_vas = {va for va in existing if va not in library_vas}
    ghidra_vas = {f.va for f in ghidra_funcs}
    total_funcs = len(function_vas | (ghidra_vas - library_vas - pseudo_vas))
    covered = len(function_vas)
    byte_coverage_pct: float | None = None
    binary = Path(getattr(cfg, "target_binary", "") or "")
    if binary.is_file():
        try:
            progress = status_collect.collect_status(
                cfg, tree=tree, data=loaded, verify_raw=verify_raw
            )
        except OSError, ValueError, KeyError:
            progress = None
        else:
            if progress is not None and progress.load_error:
                progress = None
        if progress is not None:
            status_counts = dict(progress.status_counts)
            total_funcs = progress.total_functions
            covered = progress.covered_functions
            if progress.total_text_bytes > 0:
                byte_coverage_pct = progress.byte_coverage_pct
    exact, reloc, proven, matching, stub = todo_mod.coverage_counts(status_counts)
    floor_pct = _load_cmd_main("rebrew.utils", "floor_pct")
    pct = floor_pct(exact + reloc, total_funcs)
    cat_documented = todo_mod.CAT_DOCUMENTED
    all_items = [i for i in all_items if i.category != cat_documented]
    page = all_items[offset:]
    display_items = page[:count]
    truncated = len(page) > count
    payload = todo_mod.coverage_json_payload(
        total_funcs=total_funcs,
        covered=covered,
        exact=exact,
        reloc=reloc,
        proven=proven,
        matching=matching,
        stub=stub,
        documented=documented,
        pct=pct,
        byte_coverage_pct=byte_coverage_pct,
        status_counts=status_counts,
        total_items=len(all_items),
        display_items=display_items,
        truncated=truncated,
        offset=offset,
        count=count,
        selected_fields=None,
        summary_items=all_items,
    )
    if cache_path is not None and cache_key is not None and not verify_statuses:
        iter_source_strs = _load_cmd_main("rebrew.source.discovery", "iter_source_strs")
        earned_statuses = _import_mod("rebrew.workspace.status").EARNED_STATUSES
        matched_files = {
            info["filename"]
            for info in existing.values()
            if canonical_status(str(info.get("status") or "")) in earned_statuses
            and info.get("filename")
        }
        base_root = os.fspath(Path(cfg.reversed_dir)).rstrip("/\\")
        base_prefix = f"{base_root}/" if (os.sep == "/" and base_root) else ""
        base_prefix_len = len(base_prefix)
        unmatched_paths = [
            p
            for p in iter_source_strs(cfg.reversed_dir, cfg, scanned=tree)
            if not (
                base_prefix
                and p.startswith(base_prefix)
                and "\\" not in p
                and p[base_prefix_len:] in matched_files
            )
        ]
        # Refresh extern-names.json stat after caller_counts may have updated it.
        cache_key["extern"] = _cmake_stat_tuple(
            os.fspath(cfg.root / ".rebrew" / "extern-names.json")
        )
        _fast_payload_cache_write(cache_path, cache_key, unmatched_paths, payload)
    _fast_json_print(payload)
    return True


def _fast_walk_up_project_root(start: Any) -> Any:
    """Walk up from *start* to the nearest directory containing ``rebrew-project.toml``."""
    cur = start.resolve()
    while True:
        if (cur / "rebrew-project.toml").is_file():
            return cur
        parent = cur.parent
        if parent == cur:
            return None
        cur = parent


def _fast_rewrite_cl_args(args: list[str], cwd_str: str) -> list[str] | None:
    """Translate POSIX host paths to Wine ``Z:\\`` paths for MSVC ``cl`` without importing ``cmake_tc``.

    Returns ``None`` if any argument uses a response file (``@``) or a source-file
    glob pattern so the caller falls back to ``cmake_tc.driver_main``.
    """
    out: list[str] = []
    for arg in args:
        if arg.startswith("@"):
            return None
        if ("*" in arg or "?" in arg) and arg.lower().endswith((".c", ".cpp", ".cc", ".cxx")):
            return None
        if arg.startswith("/I") and len(arg) > 2:
            d = arg[2:]
            out.append("/IZ:" + d.replace("/", "\\") if d.startswith("/") else arg)
            continue
        if arg.startswith("/Fo"):
            p = arg[3:]
            p_low = p.lower()
            if ".obj" in p_low:
                if p.startswith("/"):
                    p = "Z:" + p.replace("/", "\\")
                elif p_low.endswith(".obj"):
                    p = "Z:" + f"{cwd_str}/{p}".replace("/", "\\")
            out.append("/Fo" + p)
            continue
        if arg.startswith("/Fd"):
            p = arg[3:]
            if p.startswith("/"):
                p = "Z:" + p.replace("/", "\\")
            elif p and p != "-":
                p = "Z:" + f"{cwd_str}/{p}".replace("/", "\\")
            out.append("/Fd" + p)
            continue
        if arg.startswith("/Fe"):
            p = arg[3:]
            out.append("/FeZ:" + p.replace("/", "\\") if p.startswith("/") else arg)
            continue
        if arg.startswith("/Fp"):
            p = arg[3:]
            out.append("/FpZ:" + p.replace("/", "\\") if p.startswith("/") else arg)
            continue
        if arg.startswith("/") and len(arg) > 1 and "/" in arg[1:]:
            out.append("Z:" + arg.replace("/", "\\"))
            continue
        out.append(arg)
    return out


def _fast_driver_error_exit(msg: str) -> bool:
    """Emit a plain ``error: <msg>`` on stderr and exit 2 when color is off; else return False."""
    try:
        is_tty = sys.stderr.isatty()
    except OSError:
        is_tty = False
    if is_tty or os.environ.get("FORCE_COLOR"):
        return False
    sys.stderr.write(f"error: {msg}\n")
    sys.stderr.flush()
    sys.exit(2)


#: Built-in non-withdrawn 32-bit MSVC wine profiles: ``name -> (image, tool_root)``.
#: Lets ``_fast_build_driver`` handle the hot ``unshare`` + ``wibo``/``zine``
#: CMake/Ninja path without importing ``rebrew.compiler.toolchain`` /
#: ``toolchain_data`` / ``toolchain_spec`` (~30 ms). Falls back whenever an
#: overlay exists or ``rebrew.compiler.toolchain`` is already loaded.
_FAST_MSVC_WIN32_PROFILES: dict[str, tuple[str, str]] = {
    "msvc-10.0": ("rebrew/msvc:10.0-win32", "/opt/msvc10.0/VC/bin"),
    "msvc-10.0-sp1": ("rebrew/msvc:10.0-sp1-win32", "/opt/msvc10.0-sp1/VC/bin"),
    "msvc-11.0": ("rebrew/msvc:11.0-win32", "/opt/msvc11.0/VC/bin"),
    "msvc-12.0-u4": ("rebrew/msvc:12.0-u4-win32", "/opt/msvc12.0-u4/msvc12/bin"),
    "msvc-2.0": ("rebrew/msvc:2.0-win32", "/opt/msvc2.0/bin"),
    "msvc-2.1": ("rebrew/msvc:2.1-win32", "/opt/msvc2.1/bin"),
    "msvc-4.0": ("rebrew/msvc:4.0-win32", "/opt/msvc4.0/BIN"),
    "msvc-4.1": ("rebrew/msvc:4.1-win32", "/opt/msvc4.1/bin"),
    "msvc-4.2": ("rebrew/msvc:4.2-win32", "/opt/msvc4.2/bin"),
    "msvc-5.0": ("rebrew/msvc:5.0-win32", "/opt/msvc5.0/bin"),
    "msvc-5.0-sp1": ("rebrew/msvc:5.0-sp1-win32", "/opt/msvc5.0-sp1/bin"),
    "msvc-5.0-sp2": ("rebrew/msvc:5.0-sp2-win32", "/opt/msvc5.0-sp2/bin"),
    "msvc-5.0-sp3": ("rebrew/msvc:5.0-sp3-win32", "/opt/msvc5.0-sp3/bin"),
    "msvc-6.0": ("rebrew/msvc:6.0-win32", "/opt/msvc6.0/VC98/Bin"),
    "msvc-6.0-sp1": ("rebrew/msvc:6.0-sp1-win32", "/opt/msvc6.0-sp1/VC98/bin"),
    "msvc-6.0-sp2": ("rebrew/msvc:6.0-sp2-win32", "/opt/msvc6.0-sp2/VC98/bin"),
    "msvc-6.0-sp3": ("rebrew/msvc:6.0-sp3-win32", "/opt/msvc6.0-sp3/VC98/Bin"),
    "msvc-6.0-sp4": ("rebrew/msvc:6.0-sp4-win32", "/opt/msvc6.0-sp4/VC98/bin"),
    "msvc-6.0-sp5": ("rebrew/msvc:6.0-sp5-win32", "/opt/msvc6.0-sp5/VC98/Bin"),
    "msvc-6.0-sp5-crt": ("rebrew/msvc:6.0-sp5-crt-win32", "/opt/msvc6.0-sp5-crt/VC98/Bin"),
    "msvc-6.0-sp5-pp": ("rebrew/msvc:6.0-sp5-pp-win32", "/opt/msvc6.0-sp5-pp/VC98/Bin"),
    "msvc-6.0-sp6": ("rebrew/msvc:6.0-sp6-win32", "/opt/msvc6.0-sp6/VC98/Bin"),
    "msvc-6.0-win9x": ("rebrew/msvc:6.0-win9x-win32", "/opt/msvc6.0-win9x/Bin"),
    "msvc-7.0": ("rebrew/msvc:7.0-win32", "/opt/msvc7.0/Vc7/bin"),
    "msvc-7.0-rtm": ("rebrew/msvc:7.0-rtm-win32", "/opt/msvc7.0-rtm/Vc7/bin"),
    "msvc-7.0-sp1": ("rebrew/msvc:7.0-sp1-win32", "/opt/msvc7.0-sp1/Vc7/bin"),
    "msvc-7.1": ("rebrew/msvc:7.1-win32", "/opt/msvc7.1/Vc7/bin"),
    "msvc-7.1-sp1": ("rebrew/msvc:7.1-sp1-win32", "/opt/msvc7.1-sp1/Vc7/bin"),
    "msvc-8.0": ("rebrew/msvc:8.0-win32", "/opt/msvc8.0/VC/bin"),
    "msvc-8.0-portable": ("rebrew/msvc:8.0-portable-win32", "/opt/msvc8.0-portable/bin"),
    "msvc-8.0-sp1": ("rebrew/msvc:8.0-sp1-win32", "/opt/msvc8.0-sp1/VC/bin"),
    "msvc-9.0": ("rebrew/msvc:9.0-win32", "/opt/msvc9.0/VC/bin"),
}
_HEX_LOWER = frozenset("0123456789abcdef")
_FAST_NOT_RUN_CODES = frozenset({126, 127, 137, -9})


def _is_sha256_image_id(text: str) -> bool:
    """True when *text* is ``sha256:`` plus 64 lowercase hex digits."""
    return len(text) == 71 and text.startswith("sha256:") and all(c in _HEX_LOWER for c in text[7:])


def _fast_recorded_image_id(image: str) -> str:
    """Stdlib-only twin of ``unshare.recorded_image_id`` (avoids ``msgspec``/``utils``)."""
    import json
    from pathlib import Path

    xdg = os.environ.get("XDG_CACHE_HOME", "").strip()
    base = Path(xdg) if xdg else Path.home() / ".cache"
    root = base / "rebrew" / "experimental-unshare"
    try:
        tags_raw = (root / "image-tags.json").read_bytes()
    except OSError:
        return ""
    try:
        tags = json.loads(tags_raw)
    except ValueError:
        return ""
    if not isinstance(tags, dict):
        return ""
    image_id = tags.get(image, "")
    if not isinstance(image_id, str) or not _is_sha256_image_id(image_id):
        return ""
    directory = root / "images-v2" / image_id.removeprefix("sha256:")
    try:
        info = json.loads((directory / "image.json").read_bytes())
    except OSError, ValueError:
        return ""
    if (
        isinstance(info, dict)
        and info.get("Id") == image_id
        and image in (info.get("RepoTags") or [])
        and (directory / "rootfs").is_dir()
    ):
        return image_id
    return ""


def _fast_unshare_image_id(image: str) -> str | None:
    """Admit *image* without importing ``rebrew.utils`` or ``msgspec``.

    Returns the admitted ``sha256:...`` id, ``""`` when no image can be
    admitted, or ``None`` when the caller should fall back to
    ``rebrew.compiler.toolchain.unshare_image_id`` (custom runtime, new tag
    recording needed, or long session socket path).
    """
    address = os.environ.get("REBREW_UNSHARE_SESSIONS", "")
    if address:
        if len(address) < 100 and hasattr(sys.modules.get("socket") or object, "__name__"):
            import json
            import socket

            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
                    conn.settimeout(30.0)
                    conn.connect(address)
                    conn.send(json.dumps({"admit_image": image}).encode("utf-8"))
                    answer = conn.recv(65536)
                reply = json.loads(answer) if answer else {}
                if isinstance(reply, dict):
                    digest = reply.get("image_id")
                    if isinstance(digest, str) and _is_sha256_image_id(digest):
                        return digest
            except OSError, TimeoutError, ValueError:
                pass
        else:
            return None

    rt_env = os.environ.get("REBREW_CONTAINER_RUNTIME", "").strip()
    if rt_env not in ("", "docker", "podman"):
        return None
    runtime = rt_env or "docker"

    import subprocess

    digest = ""
    try:
        r = subprocess.run(
            [runtime, "image", "inspect", "--format", "{{.Id}}", image],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
        )
        if r.returncode == 0:
            candidate = r.stdout.strip()
            if _is_sha256_image_id(candidate):
                digest = candidate
    except OSError, subprocess.TimeoutExpired:
        digest = ""

    recorded = _fast_recorded_image_id(image)
    if not digest:
        return recorded
    if recorded != digest:
        return None
    return digest


def _fast_build_driver(mode_str: str, tool_args: list[str]) -> bool:
    """Zero-Typer fast path for ``rebrew build driver <cl|link|lib> -- <args>``.

    Avoids importing ``typer``, ``rebrew.cli``, ``rich``, and ``cmake_tc`` on the
    hot CMake/Ninja ``unshare`` ``cl`` path and on missing-project-root errors.
    Falls back to ``cmake_tc.driver_main`` for Docker/Podman, response files,
    non-MSVC families, ``SOURCE_DATE_EPOCH``, or any error requiring formatted
    diagnostics.
    """
    from pathlib import Path, PurePosixPath

    cwd_path = Path.cwd()
    root_path = _fast_walk_up_project_root(cwd_path)
    if root_path is None:
        return _fast_driver_error_exit(
            "rebrew build driver: no rebrew-project.toml found above the cwd — run "
            "CMake from inside the project (build dir under the project root)"
        )

    if mode_str != "cl" or os.environ.get("SOURCE_DATE_EPOCH"):
        return False

    argv: list[str] = []
    pinned: str | None = None
    for a in tool_args:
        if a.startswith(("/REBREW_TOOLCHAIN:", "-REBREW_TOOLCHAIN:")):
            pinned = a.split(":", 1)[1]
        else:
            argv.append(a)

    rewritten = _fast_rewrite_cl_args(argv, str(cwd_path))
    if rewritten is None:
        return False

    import tomllib

    try:
        with (root_path / "rebrew-project.toml").open("rb") as handle:
            project = tomllib.load(handle)
    except OSError, tomllib.TOMLDecodeError:
        return False

    compiler_sec = project.get("compiler", {})
    if not isinstance(compiler_sec, dict) or compiler_sec.get("execution_backend") != "unshare":
        return False
    override = os.environ.get("REBREW_EXECUTION_BACKEND", "").strip()
    if override and override != "unshare":
        return False

    name = pinned or os.environ.get("REBREW_TOOLCHAIN", "").strip()
    if not name:
        raw_profile = compiler_sec.get("profile")
        name = (
            raw_profile.strip()
            if isinstance(raw_profile, str) and raw_profile.strip()
            else "msvc-6.0"
        )

    # Hot wibo/zine unshare path: avoid importing rebrew.compiler.toolchain,
    # toolchain_data, toolchain_spec, rebrew.utils, and msgspec when resolving
    # built-in MSVC win32 profiles without overlays.
    runner_raw = os.environ.get("REBREW_RUNNER", "").strip().lower().removesuffix(".exe")
    if (
        runner_raw in ("wibo", "zine")
        and name in _FAST_MSVC_WIN32_PROFILES
        and not os.environ.get("REBREW_TOOLCHAIN_OVERLAY_DIR")
        and not (root_path / "rebrew-toolchains.toml").exists()
        and "rebrew.compiler.toolchain" not in sys.modules
    ):
        image, tool_root = _FAST_MSVC_WIN32_PROFILES[name]
        admitted = _fast_unshare_image_id(image)
        if admitted == "":
            return _fast_driver_error_exit(
                "--experimental-unshare requires an admitted immutable image id"
            )
        if admitted is not None:
            unshare_mod = _import_mod("rebrew.compiler.unshare")
            tool = (PurePosixPath(tool_root) / "CL.EXE").as_posix()
            root_posix = PurePosixPath(tool_root).parent
            env = {
                "INCLUDE": "Z:" + (root_posix / "Include").as_posix().replace("/", "\\"),
                "LIB": "Z:" + (root_posix / "Lib").as_posix().replace("/", "\\"),
                "LC_ALL": "C",
                "TZ": "UTC0",
                "ZERO_AR_DATE": "1",
                "REBREW_RUNNER": runner_raw,
            }
            command = ["-c", 'exec "${REBREW_PE_RUNNER:-wibo}" "$@"', "sh", tool, *rewritten]
            session: list[str] | None = (
                ["/bin/true"]
                if (os.environ.get(unshare_mod.SESSIONS_ENV) or unshare_mod.in_warm_session_scope())
                else None
            )
            try:
                root_path.mkdir(parents=True, exist_ok=True)
                res = unshare_mod.run_unshare(
                    admitted,
                    command,
                    entrypoint="/bin/sh",
                    workdir=root_path,
                    mounts=[],
                    env=env,
                    timeout=3600,
                    project_cwd=cwd_path,
                    session=session,
                )
            except (unshare_mod.UnshareError, OSError) as exc:
                return _fast_driver_error_exit(str(exc))
            except Exception:
                return False
            if res.returncode in _FAST_NOT_RUN_CODES:
                line = next(
                    (t.strip() for t in res.stderr.splitlines() if t.strip()),
                    "no output",
                )
                return _fast_driver_error_exit(
                    f"unshare did not run the compiler (exit {res.returncode}): {line[:300]}"
                )
            sys.stdout.write((res.stdout + res.stderr).replace("\r", ""))
            sys.stdout.flush()
            sys.exit(int(res.returncode))

    tc_mod = _import_mod("rebrew.compiler.toolchain")
    spec = tc_mod.TOOLCHAINS.get(name)
    if (
        spec is None
        or spec.withdrawn
        or spec.runtime == "host"
        or spec.family == "borland"
        or not spec.image
        or not spec.tool_root
    ):
        return False

    from dataclasses import replace as dc_replace

    unshare_mod = _import_mod("rebrew.compiler.unshare")
    wine = tc_mod.image_uses_wine(spec)
    tool = (PurePosixPath(spec.tool_root) / "CL.EXE").as_posix()
    if wine:
        entrypoint = "/usr/bin/wine"
        base_cmd = [tool]
        session = ["/usr/bin/wineserver", "-p"]
    else:
        entrypoint = "/bin/sh"
        base_cmd = ["-c", 'exec "${REBREW_PE_RUNNER:-wibo}" "$@"', "sh", tool]
        session = (
            ["/bin/true"]
            if (os.environ.get(unshare_mod.SESSIONS_ENV) or unshare_mod.in_warm_session_scope())
            else None
        )

    command = [*base_cmd, *rewritten]

    def _run_unshare(image_id: str | None = None) -> int:
        res = tc_mod.run_toolchain(
            dc_replace(spec, image_entrypoint=entrypoint),
            command,
            workdir=root_path,
            project_cwd=cwd_path,
            image_id=image_id or tc_mod.unshare_image_id(spec.image),
            execution_backend="unshare",
            timeout=3600,
            session=session,
        )
        sys.stdout.write((res.stdout + res.stderr).replace("\r", ""))
        sys.stdout.flush()
        return int(res.returncode)

    errors_mod = _import_mod("rebrew.errors")
    try:
        if wine:
            cmake_cache_mod = _import_mod("rebrew.buildsys.cmake_cache")
            rc = cmake_cache_mod.run_cached_cl(
                root_path,
                spec,
                argv,
                lambda image: _run_unshare(image if image else None),
            )
        else:
            rc = _run_unshare()
    except (errors_mod.ConfigError, tc_mod.ToolchainError) as exc:
        return _fast_driver_error_exit(str(exc))
    except Exception:
        return False
    sys.exit(rc)


def _fast_target_value(rest: list[str], i: int) -> tuple[str, int] | None:
    """``--target`` value at *rest[i]* (separate or ``=`` form), else ``None``.

    ``None`` means fall back to the full CLI: missing value, empty
    ``--target=``, or a separate value starting with ``-`` (a flag, not a
    target name). The ``=`` form accepts a dash-leading value, matching
    Typer/click, which only special-cases the separate form.
    """
    tok = rest[i]
    if tok in ("--target", "-t"):
        if i + 1 >= len(rest) or rest[i + 1].startswith("-"):
            return None
        return rest[i + 1], i + 1
    if tok.startswith("--target="):
        value = tok.removeprefix("--target=")
        return (value, i) if value else None
    return None


def _clispec_cache_key() -> str | None:
    """Return a content-addressed cache key for the full compact clispec document.

    Hashes the Python version, every ``*.py`` file's ``(path, size, mtime_ns)``
    under the ``rebrew`` package root, and any ``entry_points.txt`` on
    ``sys.path`` mentioning ``[rebrew.``.
    """
    import hashlib
    from pathlib import Path

    pkg_root = Path(__file__).resolve().parent.parent
    h = hashlib.blake2b(digest_size=16)
    h.update(f"py:{sys.version}\nroot:{pkg_root}\n".encode())
    py_entries: list[str] = []
    stack = [str(pkg_root)]
    try:
        while stack:
            cur = stack.pop()
            with os.scandir(cur) as it:
                for entry in it:
                    if entry.is_dir(follow_symlinks=False):
                        if entry.name != "__pycache__":
                            stack.append(entry.path)
                    elif entry.name.endswith(".py"):
                        st = entry.stat(follow_symlinks=False)
                        py_entries.append(f"{entry.path}:{st.st_size}:{st.st_mtime_ns}\n")
    except OSError:
        return None
    py_entries.sort()
    for item in py_entries:
        h.update(item.encode())

    ep_entries: list[bytes] = []
    for p in sys.path:
        if not p or not Path(p).is_dir():
            continue
        try:
            with os.scandir(p) as it:
                for entry in it:
                    if entry.name.endswith((".dist-info", ".egg-info")):
                        ep_path = Path(entry.path) / "entry_points.txt"
                        if ep_path.is_file():
                            raw = ep_path.read_bytes()
                            if b"[rebrew." in raw:
                                ep_entries.append(str(ep_path).encode() + b"\n" + raw + b"\n")
        except OSError:
            continue
    ep_entries.sort()
    for blob in ep_entries:
        h.update(blob)
    return h.hexdigest()


def _fast_schema_json() -> bool:
    """Serve bare ``rebrew schema`` from a keyed XDG cache when stdout is not a TTY."""
    try:
        if sys.stdout.isatty():
            return False
    except OSError, ValueError:
        return False
    if not PERSISTENT_CACHES.get():
        return False
    from pathlib import Path

    xdg = os.environ.get("XDG_CACHE_HOME", "").strip()
    if xdg and not Path(xdg).is_absolute():
        return False

    cache_base = Path(xdg) if xdg else Path.home() / ".cache"
    cache_path = cache_base / "rebrew" / "clispec-schema.cache"
    key = _clispec_cache_key()
    if key is None:
        return False
    key_header = key.encode("ascii") + b"\n"
    try:
        cached = cache_path.read_bytes()
    except OSError:
        cached = b""
    if cached.startswith(key_header):
        payload = cached[len(key_header) :]
        try:
            sys.stdout.buffer.write(payload)
            sys.stdout.buffer.flush()
        except BrokenPipeError:
            sys.exit(141)
        return True

    import json

    build_schema = _import_mod("rebrew.clispec").build_schema

    document = build_schema(sys.modules[__name__].app)
    try:
        payload = (
            json.dumps(document, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode(
                "ascii"
            )
            + b"\n"
        )
    except ValueError, TypeError:
        return False
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = cache_path.with_name(f".{cache_path.name}.{os.getpid()}.tmp")
        tmp_path.write_bytes(key_header + payload)
        tmp_path.replace(cache_path)
    except OSError:
        pass
    try:
        sys.stdout.buffer.write(payload)
        sys.stdout.buffer.flush()
    except BrokenPipeError:
        sys.exit(141)
    return True


_HELP_CACHE_ENV_KEYS = (
    "COLUMNS",
    "LINES",
    "NO_COLOR",
    "TERM",
    "CLICOLOR",
    "CLICOLOR_FORCE",
    "FORCE_COLOR",
    "PY_COLORS",
    "REBREW_SKILLS_DIR",
)


def _help_cache_target(argv: list[str]) -> tuple[Any, bytes] | None:
    """Return ``(cache_path, key_header)`` for a cacheable ``--help`` invocation.

    Mirrors :func:`_fast_schema_json`'s safety rules: skips when stdout is a
    TTY or lacks a binary buffer, tracing or shell completion is active,
    ``XDG_CACHE_HOME`` is relative, or ``sys.argv[0]`` is not ``rebrew``.
    """
    if len(argv) < 2 or argv[-1] not in ("--help", "-h"):
        return None
    prog = sys.argv[0].rsplit(os.sep, 1)[-1] if sys.argv else "rebrew"
    if prog != "rebrew":
        return None
    if os.environ.get("TRACEPARENT") or os.environ.get("_REBREW_COMPLETE"):
        return None
    if not hasattr(sys.stdout, "buffer"):
        return None
    try:
        if sys.stdout.isatty():
            return None
    except OSError, ValueError:
        return None
    cmd_idx = _root_command_index(argv)
    if cmd_idx is None:
        return None
    if not PERSISTENT_CACHES.get() and argv[cmd_idx] not in _UNBOUNDED_IMAGE_COMMANDS:
        return None
    prefix = argv[:cmd_idx]
    if prefix and (
        any(tok in ("--version", "-V") for tok in prefix) or not _only_root_options(prefix)
    ):
        return None
    tail = argv[cmd_idx + 1 : -1]
    if any(tok.startswith("-") for tok in tail):
        return None

    import hashlib
    from pathlib import Path

    xdg = os.environ.get("XDG_CACHE_HOME", "").strip()
    if xdg and not Path(xdg).is_absolute():
        return None
    base_key = _clispec_cache_key()
    if base_key is None:
        return None

    env_h = hashlib.blake2b(digest_size=16)
    for token in argv:
        env_h.update(token.encode("utf-8", errors="surrogateescape"))
        env_h.update(b"\0")
    env_h.update(b"\1")
    for env_name in _HELP_CACHE_ENV_KEYS:
        val = os.environ.get(env_name)
        env_h.update(env_name.encode("ascii"))
        env_h.update(
            b"=\0" if val is None else b"=\1" + val.encode("utf-8", errors="surrogateescape")
        )
        env_h.update(b"\0")

    argv_h = hashlib.blake2b(
        b"\0".join(tok.encode("utf-8", errors="surrogateescape") for tok in argv),
        digest_size=8,
    ).hexdigest()
    slug = (
        "-".join(
            "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in tok)
            for tok in argv[cmd_idx:-1]
        )[:48]
        or "cmd"
    )
    cache_base = Path(xdg) if xdg else Path.home() / ".cache"
    cache_path = cache_base / "rebrew" / "help" / f"{slug}-{argv_h}.cache"
    key_header = f"{base_key}:{env_h.hexdigest()}\n".encode("ascii")
    return cache_path, key_header


def _help_cache_hit(cache_path: Any, key_header: bytes) -> bool:
    """Write cached ``--help`` bytes to stdout when *cache_path* matches *key_header*."""
    try:
        cached = cache_path.read_bytes()
    except OSError:
        return False
    if not cached.startswith(key_header):
        return False
    payload = cached[len(key_header) :]
    try:
        sys.stdout.buffer.write(payload)
        sys.stdout.buffer.flush()
    except BrokenPipeError:
        sys.exit(141)
    return True


@contextlib.contextmanager
def _capture_and_cache_help(target: tuple[Any, bytes] | None) -> Generator[None]:
    """Capture rendered ``--help`` stdout and persist it to cache on clean exit."""
    if target is None:
        yield
        return
    import io

    cache_path, key_header = target
    real_stdout = sys.stdout
    buf = io.BytesIO()
    encoding = getattr(real_stdout, "encoding", None) or "utf-8"
    capture = io.TextIOWrapper(buf, encoding=encoding, errors="replace", newline="")
    sys.stdout = capture
    exit_code: int | str | None = 0
    try:
        yield
    except SystemExit as exc:
        exit_code = exc.code
        raise
    except BaseException:
        exit_code = 1
        raise
    finally:
        with contextlib.suppress(OSError, ValueError):
            capture.flush()
        sys.stdout = real_stdout
        payload = buf.getvalue()
        if payload:
            if exit_code in (None, 0):
                try:
                    cache_path.parent.mkdir(parents=True, exist_ok=True)
                    tmp_path = cache_path.with_name(f".{cache_path.name}.{os.getpid()}.tmp")
                    tmp_path.write_bytes(key_header + payload)
                    tmp_path.replace(cache_path)
                except OSError:
                    pass
            try:
                real_stdout.buffer.write(payload)
                real_stdout.buffer.flush()
            except BrokenPipeError:
                sys.exit(141)


def _fast_dispatch(argv: list[str]) -> bool:
    """Direct dispatch for hot built-in commands, avoiding ``typer._adapters`` / ``pydantic``.

    ``typer.main.get_command`` builds Pydantic ``TypeAdapter``s for every parameter
    on every invocation (~250-310ms CPU). For clean invocations of hot read-only /
    generator commands with known flags, parse the flags directly and call the
    command's zero-Typer runner or ``main()`` function. Any unknown flag, help/version
    flag, bare ``--target``, or root option returns ``False`` and falls back to ``run_cli``.
    """
    if not argv or argv[0].startswith("-") or os.environ.get("TRACEPARENT"):
        return False
    # A completion probe must never run the command it is completing:
    # ``_REBREW_COMPLETE=complete_bash rebrew status`` (argv present)
    # would otherwise execute ``status`` and print its warnings instead
    # of candidates. The full-app path below already excludes this.
    if os.environ.get("_REBREW_COMPLETE"):
        return False
    cmd = argv[0]
    rest = argv[1:]

    if cmd == "schema" and not rest:
        if _fast_schema_json():
            sys.exit(0)
        return False

    if cmd == "status":
        json_output = False
        target: str | None = None
        all_targets = False
        i = 0
        n = len(rest)
        while i < n:
            tok = rest[i]
            if tok == "--json":
                json_output = True
            elif tok == "--all-targets":
                all_targets = True
            elif (tv := _fast_target_value(rest, i)) is not None:
                target, i = tv
            else:
                return False
            i += 1

        def _run_status() -> None:
            if json_output and not all_targets and _fast_status_json(target):
                return
            status_main = _load_cmd_main("rebrew.status.cli")
            if json_output and all_targets:
                # Each target reuses its single-target payload cache; the
                # sweep captures and nests every target's JSON as before.
                all_targets_run = _load_cmd_main("rebrew.cli", "all_targets_run")
                all_targets_run(
                    target=target,
                    all_targets=True,
                    json_mode=True,
                    run_one=lambda name: (
                        _fast_status_json(name)
                        or status_main(json_output=True, target=name, all_targets=False)
                    ),
                )
                return
            status_main(json_output=json_output, target=target, all_targets=all_targets)

        _run_fast_callable(_run_status, json_mode=json_output)
        return True

    if cmd == "todo":
        count = 20
        offset = 0
        fields: str | None = None
        category: str | None = None
        stats = False
        json_output = False
        target = None
        all_targets = False
        i = 0
        n = len(rest)
        while i < n:
            tok = rest[i]
            if tok == "--json":
                json_output = True
            elif tok in ("--stats", "-s"):
                stats = True
            elif tok == "--all-targets":
                all_targets = True
            elif tok in ("--limit", "-n"):
                if i + 1 >= n or not (rest[i + 1].isascii() and rest[i + 1].isdigit()):
                    return False
                parsed = try_parse_int(rest[i + 1])
                if parsed is None:
                    return False
                count = parsed
                i += 1
            elif tok == "--offset":
                if i + 1 >= n or not (rest[i + 1].isascii() and rest[i + 1].isdigit()):
                    return False
                parsed = try_parse_int(rest[i + 1])
                if parsed is None:
                    return False
                offset = parsed
                i += 1
            elif tok == "--fields":
                if i + 1 >= n:
                    return False
                fields = rest[i + 1]
                i += 1
            elif tok in ("--category", "-c"):
                if i + 1 >= n:
                    return False
                category = rest[i + 1]
                i += 1
            elif (tv := _fast_target_value(rest, i)) is not None:
                target, i = tv
            else:
                return False
            i += 1

        def _run_todo() -> None:
            if json_output and not all_targets:
                # As ``rebrew.todo.cli``: the PE layout cache spares a LIEF parse.
                cache_pe_layouts = _load_cmd_main(
                    "rebrew.formats.binary_loader", "cache_pe_layouts"
                )
                with cache_pe_layouts():
                    if _fast_todo_json(count, offset, fields, category, target):
                        return
            _load_cmd_main("rebrew.todo.cli")(
                count=count,
                offset=offset,
                fields=fields,
                category=category,
                stats=stats,
                json_output=json_output,
                target=target,
                all_targets=all_targets,
            )

        _run_fast_callable(_run_todo, json_mode=json_output)
        return True

    if cmd == "build" and rest and rest[0] == "cmake-flags":
        sub = rest[1:]
        output_str = "build/rebrew-cflags.cmake"
        sources_file_str: str | None = None
        cmake_target: str | None = None
        dry_run = False
        json_output = False
        target = None
        i = 0
        n = len(sub)
        while i < n:
            tok = sub[i]
            if tok == "--dry-run":
                dry_run = True
            elif tok == "--json":
                json_output = True
            elif tok in ("--output", "-o"):
                if i + 1 >= n:
                    return False
                output_str = sub[i + 1]
                i += 1
            elif tok == "--sources-file":
                if i + 1 >= n:
                    return False
                sources_file_str = sub[i + 1]
                i += 1
            elif tok == "--cmake-target":
                if i + 1 >= n:
                    return False
                cmake_target = sub[i + 1]
                i += 1
            elif (tv := _fast_target_value(sub, i)) is not None:
                target, i = tv
            else:
                return False
            i += 1

        def _run_cmake_flags() -> None:
            if (
                not json_output
                and sources_file_str is None
                and _fast_cmake_flags_dry_run(
                    cmake_target,
                    target,
                    output_path=None if dry_run else output_str,
                )
            ):
                return
            from pathlib import Path

            sources_file_arg: Any = Path(sources_file_str) if sources_file_str is not None else None
            _load_cmd_main("rebrew.buildsys.cmake_flags")(
                output=Path(output_str),
                sources_file=sources_file_arg,
                cmake_target=cmake_target,
                dry_run=dry_run,
                json_output=json_output,
                target=target,
            )

        _run_fast_callable(_run_cmake_flags, json_mode=json_output)
        return True

    if cmd == "build" and rest and rest[0] == "cmake-sources":
        sub = rest[1:]
        output_str = "build/rebrew-sources.cmake"
        var = "REBREW_SOURCES"
        dry_run = False
        json_output = False
        target = None
        i = 0
        n = len(sub)
        while i < n:
            tok = sub[i]
            if tok == "--dry-run":
                dry_run = True
            elif tok == "--json":
                json_output = True
            elif tok in ("--output", "-o"):
                if i + 1 >= n:
                    return False
                output_str = sub[i + 1]
                i += 1
            elif tok == "--var":
                if i + 1 >= n:
                    return False
                var = sub[i + 1]
                i += 1
            elif (tv := _fast_target_value(sub, i)) is not None:
                target, i = tv
            else:
                return False
            i += 1

        def _run_cmake_sources() -> None:
            if dry_run and not json_output and _fast_cmake_sources_dry_run(var, target):
                return
            from pathlib import Path

            _load_cmd_main("rebrew.buildsys.cmake_sources")(
                output=Path(output_str),
                var=var,
                dry_run=dry_run,
                json_output=json_output,
                target=target,
            )

        _run_fast_callable(_run_cmake_sources, json_mode=json_output)
        return True

    if cmd == "build" and rest and rest[0] == "driver":
        sub = rest[1:]
        if not sub or sub[0] not in ("cl", "link", "lib"):
            return False
        mode_str = sub[0]
        tail = sub[1:]
        if not tail:
            tool_args: list[str] = []
        elif tail[0] == "--":
            tool_args = tail[1:]
        elif any(tok.startswith("-") for tok in tail):
            return False
        else:
            tool_args = tail

        if _fast_build_driver(mode_str, tool_args):
            return True

        def _run_build_driver() -> None:
            cmake_tc_mod = _import_mod("rebrew.buildsys.cmake_tc")
            cmake_tc_mod.driver_main(mode=cmake_tc_mod.ToolMode(mode_str), args=tool_args)

        _run_fast_callable(_run_build_driver, json_mode=False)
        return True

    if cmd == "build" and rest and rest[0] == "objdiff-driver":
        sub = rest[1:]
        json_output = False
        pos_args: list[str] = []
        for tok in sub:
            if tok == "--json":
                json_output = True
            elif tok.startswith("-"):
                return False
            else:
                pos_args.append(tok)
        if len(pos_args) != 2:
            return False
        target_name, base_obj_str = pos_args

        def _run_objdiff_driver() -> None:
            from pathlib import Path

            _load_cmd_main("rebrew.buildsys.objdiff", "build_main")(
                target_name=target_name,
                base_object=Path(base_obj_str),
                json_output=json_output,
            )

        _run_fast_callable(_run_objdiff_driver, json_mode=json_output)
        return True

    if cmd == "data" and rest and rest[0] == "status":
        sub = rest[1:]
        json_output = False
        target = None
        all_targets = False
        i = 0
        n = len(sub)
        while i < n:
            tok = sub[i]
            if tok == "--json":
                json_output = True
            elif tok == "--all-targets":
                all_targets = True
            elif (tv := _fast_target_value(sub, i)) is not None:
                target, i = tv
            else:
                return False
            i += 1

        def _run_data_status() -> None:
            if json_output and not all_targets and _fast_data_status_json(target):
                return
            _load_cmd_main("rebrew.data.cli", "data_status")(
                json_output=json_output,
                target=target,
                all_targets=all_targets,
            )

        _run_fast_callable(_run_data_status, json_mode=json_output)
        return True

    if cmd == "data" and rest and rest[0] == "list":
        sub = rest[1:]
        json_output = False
        target = None
        i = 0
        n = len(sub)
        while i < n:
            tok = sub[i]
            if tok == "--json":
                json_output = True
            elif (tv := _fast_target_value(sub, i)) is not None:
                target, i = tv
            else:
                return False
            i += 1
        if not json_output:
            return False

        def _run_data_list() -> None:
            cfg_mod = _import_mod("rebrew.config")
            try:
                cfg = cfg_mod.load_config(target=target)
            except (FileNotFoundError, KeyError, ValueError) as exc:
                _fast_write_error("config_error", str(exc))
                sys.exit(2)
            run_data_list = _load_cmd_main("rebrew.data.runner", "run_data_list_json")
            try:
                payload = run_data_list(cfg)
            except (OSError, ValueError) as exc:
                _fast_write_error("error", str(exc))
                sys.exit(2)
            if not sys.stdout.isatty():
                try:
                    import msgspec

                    raw = msgspec.json.encode(payload)
                except ImportError, TypeError, ValueError:
                    raw = b""
                if raw and raw.isascii():
                    sys.stdout.buffer.write(raw)
                    sys.stdout.buffer.write(b"\n")
                    sys.stdout.buffer.flush()
                    return
            _fast_json_print(payload)

        _run_fast_callable(_run_data_list, json_mode=True)
        return True

    if cmd == "data" and rest and rest[0] == "bss":
        sub = rest[1:]
        json_output = False
        target = None
        i = 0
        n = len(sub)
        while i < n:
            tok = sub[i]
            if tok == "--json":
                json_output = True
            elif (tv := _fast_target_value(sub, i)) is not None:
                target, i = tv
            else:
                return False
            i += 1
        if not json_output:
            return False

        def _run_data_bss() -> None:
            cfg_mod = _import_mod("rebrew.config")
            try:
                cfg = cfg_mod.load_config(target=target)
            except (FileNotFoundError, KeyError, ValueError) as exc:
                _fast_write_error("config_error", str(exc))
                sys.exit(2)
            bl_mod = _import_mod("rebrew.formats.binary_loader")
            disc_mod = _import_mod("rebrew.source.discovery")
            scan_mod = _import_mod("rebrew.data.scan")
            utils_mod = _import_mod("rebrew.utils")
            src_dir = cfg.reversed_dir
            bin_path = cfg.target_binary
            bin_exists = bin_path is not None and bin_path.exists()
            with bl_mod.cache_pe_layouts():
                tree = disc_mod.scan_files(src_dir) if src_dir.exists() else []
                scan = scan_mod.scan_globals(src_dir, cfg=cfg, scanned=tree)
                sections: dict[str, dict[str, Any]] = {}
                if bin_exists and bin_path is not None:
                    try:
                        sec_mod = _import_mod("rebrew.binary.sections")
                        bin_info = bl_mod.load_binary(bin_path)
                        sections = sec_mod.sections_from_info(bin_info)
                    except (ImportError, OSError, KeyError, ValueError) as exc:
                        utils_mod.console.print(
                            f"[yellow]warning:[/yellow] cannot read sections from "
                            f"{utils_mod.untrusted_ident(bin_path)} ({utils_mod.untrusted_ident(exc)}); "
                            "global sections, the out-of-range VA check and the BSS layout "
                            "report are omitted"
                        )
                        sections = {}
                    scan_mod.enrich_with_sections(scan, sections)
                    if any(s.get("va") is not None and s.get("size") for s in sections.values()):
                        out_of_range = [
                            (name, g.va)
                            for name, g in scan.globals.items()
                            if g.has_address and not g.section
                        ]
                        if out_of_range:
                            utils_mod.console.print(
                                f"[yellow]warning:[/yellow] {len(out_of_range)} annotated global(s) "
                                "fall outside every PE section range: "
                                + ", ".join(
                                    f"{utils_mod.untrusted_ident(n)}@0x{va:x}"
                                    for n, va in out_of_range[:8]
                                )
                            )
                bss_report = scan_mod.verify_bss_layout(scan, sections)
                _fast_json_print(bss_report.to_dict())

        _run_fast_callable(_run_data_bss, json_mode=True)
        return True

    if cmd == "doctor":
        json_output = False
        target = None
        i = 0
        n = len(rest)
        while i < n:
            tok = rest[i]
            if tok == "--json":
                json_output = True
            elif (tv := _fast_target_value(rest, i)) is not None:
                target, i = tv
            else:
                return False
            i += 1
        if not json_output:

            def _run_doctor_text() -> None:
                doctor_int = _import_mod("rebrew.doctor.integrations")
                report = doctor_int.run_doctor(target=target)
                doctor_int.render_doctor(report)
                if not report.passed:
                    sys.exit(2)

            _run_fast_callable(_run_doctor_text, json_mode=False)
            return True

        def _run_doctor_json() -> None:
            run_doctor = _load_cmd_main("rebrew.doctor.integrations", "run_doctor")
            report = run_doctor(target=target)
            _fast_json_print(report.to_dict())
            if not report.passed:
                sys.exit(2)

        _run_fast_callable(_run_doctor_json, json_mode=True)
        return True

    if cmd == "lint":
        fix = False
        dry_run = False
        quiet = False
        pedantic = False
        summary = False
        warnings_as_errors = False
        json_output = False
        target = None
        all_targets = False
        file_args: list[str] = []
        i = 0
        n = len(rest)
        while i < n:
            tok = rest[i]
            if tok == "--fix":
                fix = True
            elif tok == "--dry-run":
                dry_run = True
            elif tok in ("--quiet", "-q"):
                quiet = True
            elif tok == "--pedantic":
                pedantic = True
            elif tok == "--summary":
                summary = True
            elif tok == "--warnings-as-errors":
                warnings_as_errors = True
            elif tok == "--json":
                json_output = True
            elif tok == "--all-targets":
                all_targets = True
            elif (tv := _fast_target_value(rest, i)) is not None:
                target, i = tv
            elif tok.startswith("-"):
                return False
            else:
                file_args.append(tok)
            i += 1

        def _run_lint() -> None:
            from pathlib import Path

            files_arg = [Path(f) for f in file_args] if file_args else None
            _load_cmd_main("rebrew.lint", "run_lint")(
                fix=fix,
                dry_run=dry_run,
                quiet=quiet,
                pedantic=pedantic,
                files=files_arg,
                summary=summary,
                warnings_as_errors=warnings_as_errors,
                json_output=json_output,
                target=target,
                all_targets=all_targets,
            )

        _run_fast_callable(_run_lint, json_mode=json_output)
        return True

    if cmd == "coverage" and rest and rest[0] == "catalog":
        summary = False
        export_ghidra_labels = False
        json_output = False
        target = None
        root_arg: str | None = None
        i = 1
        n = len(rest)
        while i < n:
            tok = rest[i]
            if tok == "--json":
                json_output = True
            elif tok == "--summary":
                summary = True
            elif tok == "--export-ghidra-labels":
                export_ghidra_labels = True
            elif tok == "--root" and i + 1 < n and not rest[i + 1].startswith("-"):
                root_arg = rest[i + 1]
                i += 1
            elif tok.startswith("--root="):
                root_arg = tok.split("=", 1)[1]
            elif (tv := _fast_target_value(rest, i)) is not None:
                target, i = tv
            else:
                return False
            i += 1

        def _run_coverage_catalog() -> None:
            from pathlib import Path

            cfg_mod = _import_mod("rebrew.config")
            load_config = cfg_mod.load_config
            root_path = Path(root_arg) if root_arg is not None else None
            try:
                cfg = load_config(root=root_path, target=target)
            except (FileNotFoundError, KeyError, ValueError) as exc:
                if json_output:
                    _fast_write_error("config_error", str(exc))
                else:
                    sys.stderr.write(f"error: {exc}\n")
                sys.exit(2)
            run_catalog = _load_cmd_main("rebrew.catalog.runner", "run_catalog")
            try:
                payload = run_catalog(
                    cfg,
                    summary=summary,
                    export_ghidra_labels=export_ghidra_labels,
                    fix_sizes=False,
                    json_output=json_output,
                )
            except ValueError as exc:
                if json_output:
                    _fast_write_error("error", str(exc))
                else:
                    sys.stderr.write(f"error: {exc}\n")
                sys.exit(2)
            if json_output:
                _fast_json_print(payload)

        _run_fast_callable(_run_coverage_catalog, json_mode=json_output)
        return True

    if cmd == "coverage" and rest and rest[0] == "export":
        output_arg: str | None = None
        root_arg_exp: str | None = None
        target = None
        json_output = False
        i = 1
        n = len(rest)
        while i < n:
            tok = rest[i]
            if tok == "--json":
                json_output = True
            elif tok in ("--output", "-o") and i + 1 < n and not rest[i + 1].startswith("-"):
                output_arg = rest[i + 1]
                i += 1
            elif tok.startswith("--output="):
                output_arg = tok.split("=", 1)[1]
            elif tok == "--root" and i + 1 < n and not rest[i + 1].startswith("-"):
                root_arg_exp = rest[i + 1]
                i += 1
            elif tok.startswith("--root="):
                root_arg_exp = tok.split("=", 1)[1]
            elif (tv := _fast_target_value(rest, i)) is not None:
                target, i = tv
            else:
                return False
            i += 1
        if output_arg is None:
            return False

        def _run_coverage_export() -> None:
            from pathlib import Path

            ws_cfg = _import_mod("rebrew.workspace.config")
            db_mod = _import_mod("rebrew.coverage.db")
            errors_mod = _import_mod("rebrew.errors")
            if root_arg_exp is not None:
                root_dir = Path(root_arg_exp).resolve()
                if not (root_dir / "rebrew-project.toml").is_file():
                    msg = f"No rebrew-project.toml found in {root_dir}."
                    if json_output:
                        _fast_write_error("config_error", msg)
                    else:
                        sys.stderr.write(f"error: {msg}\n")
                    sys.exit(2)
            else:
                root_found = ws_cfg.walk_up_to_root(Path.cwd().resolve())
                if root_found is None:
                    msg = "No rebrew-project.toml found in current or parent directories."
                    if json_output:
                        _fast_write_error("config_error", msg)
                    else:
                        sys.stderr.write(f"error: {msg}\n")
                    sys.exit(2)
                root_dir = root_found
            try:
                db_mod.write_coverage(
                    root_dir, Path(output_arg), target=target, json_output=json_output
                )
            except (OSError, ValueError, KeyError, TypeError, errors_mod.RebrewError) as exc:
                if json_output:
                    _fast_write_error("error", str(exc))
                else:
                    sys.stderr.write(f"error: {exc}\n")
                sys.exit(2)

        _run_fast_callable(_run_coverage_export, json_mode=json_output)
        return True

    if (
        cmd == "cfg"
        and len(rest) == 3
        and rest[0] == "target"
        and rest[1] == "list"
        and rest[2] == "--json"
    ):

        def _run_cfg_target_list_json() -> None:
            from pathlib import Path

            ws_cfg = _import_mod("rebrew.workspace.config")
            cfg_mod = _import_mod("rebrew.config")
            start = Path.cwd().resolve()
            root = ws_cfg.walk_up_to_root(start)
            if root is None:
                _fast_write_error(
                    "error", "No rebrew-project.toml found in current or parent directories."
                )
                sys.exit(2)
            toml_path = root / "rebrew-project.toml"
            if not toml_path.exists():
                _fast_write_error("error", f"{toml_path} not found.")
                sys.exit(2)
            try:
                doc = cfg_mod.load_project_toml(toml_path)
            except Exception as exc:
                if type(exc).__name__ == "ConfigError":
                    _fast_write_error("error", f"Config error: {exc}")
                    sys.exit(2)
                raise
            targets = doc.get("targets", {})
            if not targets:
                _fast_json_print({"items": [], "total": 0})
                return
            project = doc.get("project", {})
            default_target = project.get("default_target") if isinstance(project, dict) else None
            effective_default = default_target or next(iter(targets))
            result = [
                {
                    "name": name,
                    "binary": tgt.get("binary", "?"),
                    "arch": tgt.get("arch", "?"),
                    "default": name == effective_default,
                }
                for name, tgt in targets.items()
            ]
            _fast_json_print({"items": result, "total": len(result)})

        _run_fast_callable(_run_cfg_target_list_json, json_mode=True)
        return True

    if cmd == "library" and rest and rest[0] == "list":
        json_output = False
        root_arg_lib: str | None = None
        i = 1
        n = len(rest)
        while i < n:
            tok = rest[i]
            if tok == "--json":
                json_output = True
            elif not tok.startswith("-") and root_arg_lib is None:
                root_arg_lib = tok
            else:
                return False
            i += 1
        if not json_output:
            return False

        def _run_library_list_json() -> None:
            from pathlib import Path

            ws_cfg = _import_mod("rebrew.workspace.config")
            storage_mod = _import_mod("rebrew.metadata.storage")
            start = Path(root_arg_lib if root_arg_lib is not None else ".").resolve()
            base = ws_cfg.walk_up_to_root(start) or start
            lib_file = "rebrew-libraries.toml"
            stores = {
                store.path
                for store in storage_mod.project_metadata_stores(base, recursive=True)
                if store.path.name == lib_file
            }
            found = []
            if stores:
                fn_mod = _import_mod("rebrew.metadata.functions")
                for p in sorted(stores):
                    meta = fn_mod.parse_library_metadata(p)
                    merged, presets = fn_mod.apply_library_presets(meta)
                    found.append(
                        {
                            "file": str(p),
                            "library": str(merged.get("library", "")),
                            "toolchain": str(merged.get("toolchain", "")),
                            "cflags": str(merged.get("cflags", "")),
                            "presets": list(presets),
                        }
                    )
            _fast_json_print(
                {
                    "items": found,
                    "total": len(found),
                    "offset": 0,
                    "limit": None,
                    "truncated": False,
                }
            )

        _run_fast_callable(_run_library_list_json, json_mode=True)
        return True

    if cmd == "toolchain" and len(rest) == 2 and rest[0] == "list" and rest[1] == "--json":

        def _run_toolchain_list_json() -> None:
            tc_mod = _import_mod("rebrew.compiler.toolchain")
            rows = tc_mod.list_toolchains()
            payload = {
                "items": rows,
                "toolchains": rows,
                "total": len(rows),
                "offset": 0,
                "limit": None,
                "truncated": False,
                "docker_available": tc_mod.docker_available(),
            }
            is_tty = False
            try:
                is_tty = sys.stdout.isatty()
            except AttributeError, ValueError, OSError:
                is_tty = False
            if not is_tty:
                import msgspec

                raw = msgspec.json.encode(payload)
                if raw.isascii():
                    sys.stdout.buffer.write(raw + b"\n")
                    sys.stdout.buffer.flush()
                    return
            _fast_json_print(payload)

        _run_fast_callable(_run_toolchain_list_json, json_mode=True)
        return True

    if cmd == "toolchain" and len(rest) == 1 and rest[0] == "list":
        is_tty = False
        try:
            is_tty = sys.stderr.isatty()
        except AttributeError, ValueError, OSError:
            is_tty = False
        if not is_tty and not os.environ.get("FORCE_COLOR") and not os.environ.get("COLUMNS"):

            def _run_toolchain_list_text() -> None:
                tc_mod = _import_mod("rebrew.compiler.toolchain")
                rows = tc_mod.list_toolchains()
                show_origin = any(r.get("origin", "packaged") != "packaged" for r in rows)
                headers = ["Name", "Image", "Binary", "Runtime", "Flags", "Obj"]
                if show_origin:
                    headers.append("Origin")
                headers.append("Withdrawn")
                width = 80
                label_width = max(len(h) for h in headers)
                value_width = width - label_width - 2
                records: list[list[str]] = []
                plain = value_width > 0
                for r in rows:
                    vals = [
                        r["name"],
                        r["image"] or "host-only",
                        r["binary"],
                        r["runtime"],
                        r["flags_style"],
                        r["obj_ext"],
                    ]
                    if show_origin:
                        vals.append(r.get("origin", "packaged"))
                    vals.append(r["withdrawn"] or "")
                    for v in vals:
                        if (
                            not isinstance(v, str)
                            or not v.isascii()
                            or "[" in v
                            or "\n" in v
                            or "\r" in v
                            or "\t" in v
                        ):
                            plain = False
                            break
                    if not plain:
                        break
                    records.append(vals)
                if not plain:
                    tc_cli = _import_mod("rebrew.toolchain_cli")
                    tc_cli.list_cmd(json_output=False, offset=0, limit=None, fields=None)
                    return
                labels = [f"{h:<{label_width}}  " for h in headers]
                cont_prefix = " " * (label_width + 2)
                blank = " " * width
                out: list[str] = ["Toolchains".center(width)]
                if not records:
                    for lbl in labels:
                        out.append(f"{lbl}{'':<{value_width}}")
                else:
                    for idx, vals in enumerate(records):
                        if idx:
                            out.append(blank)
                        for lbl, val in zip(labels, vals, strict=True):
                            if len(val) <= value_width:
                                out.append(f"{lbl}{val:<{value_width}}")
                            else:
                                import textwrap

                                chunks = textwrap.wrap(
                                    val,
                                    width=value_width,
                                    break_long_words=True,
                                    break_on_hyphens=False,
                                )
                                for chunk_idx, chunk in enumerate(chunks):
                                    prefix = lbl if chunk_idx == 0 else cont_prefix
                                    out.append(f"{prefix}{chunk:<{value_width}}")
                status = "available" if tc_mod.docker_available() else "NOT available"
                out.append(f"container runtime: {status}")
                sys.stderr.write("\n".join(out) + "\n")
                sys.stderr.flush()

            _run_fast_callable(_run_toolchain_list_text, json_mode=False)
            return True

    if cmd == "cfg" and len(rest) == 1 and rest[0] == "path":

        def _run_cfg_path_text() -> None:
            from pathlib import Path

            ws_cfg = _import_mod("rebrew.workspace.config")
            start = Path.cwd().resolve()
            root = ws_cfg.walk_up_to_root(start)
            if root is None:
                _fast_write_error(
                    "error", "No rebrew-project.toml found in current or parent directories."
                )
                sys.exit(2)
            print(str(root / "rebrew-project.toml"))

        _run_fast_callable(_run_cfg_path_text, json_mode=False)
        return True

    if cmd == "cfg" and len(rest) == 2 and rest[0] == "path" and rest[1] == "--json":

        def _run_cfg_path_json() -> None:
            from pathlib import Path

            ws_cfg = _import_mod("rebrew.workspace.config")
            start = Path.cwd().resolve()
            root = ws_cfg.walk_up_to_root(start)
            if root is None:
                _fast_write_error(
                    "error", "No rebrew-project.toml found in current or parent directories."
                )
                sys.exit(2)
            _fast_json_print({"path": str(root / "rebrew-project.toml")})

        _run_fast_callable(_run_cfg_path_json, json_mode=True)
        return True

    if cmd == "cfg" and len(rest) == 1 and rest[0] == "show":

        def _run_cfg_show_text() -> None:
            from pathlib import Path

            ws_cfg = _import_mod("rebrew.workspace.config")
            cfg_mod = _import_mod("rebrew.config")
            redact_mod = _import_mod("rebrew.binary.cfg_redact")
            tomlkit_mod = _import_mod("tomlkit")
            start = Path.cwd().resolve()
            root = ws_cfg.walk_up_to_root(start)
            if root is None:
                _fast_write_error(
                    "error", "No rebrew-project.toml found in current or parent directories."
                )
                sys.exit(2)
            toml_path = root / "rebrew-project.toml"
            if not toml_path.exists():
                _fast_write_error("error", f"{toml_path} not found.")
                sys.exit(2)
            try:
                doc = cfg_mod.load_project_toml(toml_path)
            except Exception as exc:
                if type(exc).__name__ == "ConfigError":
                    _fast_write_error("error", f"Config error: {exc}")
                    sys.exit(2)
                raise
            print(tomlkit_mod.dumps(redact_mod.plain_redacted(doc)))

        _run_fast_callable(_run_cfg_show_text, json_mode=False)
        return True

    if cmd == "cfg" and len(rest) == 2 and rest[0] == "show" and rest[1] == "--json":

        def _run_cfg_show_json() -> None:
            from pathlib import Path

            ws_cfg = _import_mod("rebrew.workspace.config")
            cfg_mod = _import_mod("rebrew.config")
            redact_mod = _import_mod("rebrew.binary.cfg_redact")
            start = Path.cwd().resolve()
            root = ws_cfg.walk_up_to_root(start)
            if root is None:
                _fast_write_error(
                    "error", "No rebrew-project.toml found in current or parent directories."
                )
                sys.exit(2)
            toml_path = root / "rebrew-project.toml"
            if not toml_path.exists():
                _fast_write_error("error", f"{toml_path} not found.")
                sys.exit(2)
            try:
                doc = cfg_mod.load_project_toml(toml_path)
            except Exception as exc:
                if type(exc).__name__ == "ConfigError":
                    _fast_write_error("error", f"Config error: {exc}")
                    sys.exit(2)
                raise
            _fast_json_print(redact_mod.plain_redacted(doc))

        _run_fast_callable(_run_cfg_show_json, json_mode=True)
        return True

    if cmd == "skills" and len(rest) == 2 and rest[0] == "list" and rest[1] == "--json":

        def _run_skills_list_json() -> None:
            skills_mod = _import_mod("rebrew.skills_list")
            _fast_json_print(skills_mod.list_skills_json())

        _run_fast_callable(_run_skills_list_json, json_mode=True)
        return True

    if cmd == "types" and rest and rest[0] == "check":
        sub = rest[1:]
        json_output = False
        target = None
        i = 0
        n = len(sub)
        while i < n:
            tok = sub[i]
            if tok == "--json":
                json_output = True
            elif (tv := _fast_target_value(sub, i)) is not None:
                target, i = tv
            else:
                return False
            i += 1
        if not json_output:
            return False

        def _run_types_check_json() -> None:
            cfg_mod = _import_mod("rebrew.config")
            try:
                cfg = cfg_mod.load_config(target=target)
            except (FileNotFoundError, KeyError, ValueError) as exc:
                _fast_write_error("config_error", str(exc))
                sys.exit(2)
            disc_mod = _import_mod("rebrew.source.discovery")
            utils_mod = _import_mod("rebrew.utils")
            tree_strs = disc_mod.scan_file_strs(cfg.reversed_dir)
            if any(p.casefold().endswith(".dec.c") for p in tree_strs):
                _load_cmd_main("rebrew.c_syntax.types_cli", "check")(
                    compile_layouts=False, json_output=True, target=target
                )
                return
            import msgspec

            cache_path = cfg.metadata_dir / ".rebrew" / "type-structs.json"
            try:
                payload = msgspec.json.decode(cache_path.read_bytes())
            except OSError, TypeError, ValueError:
                payload = None
            cached_files = (
                payload.get("files")
                if type(payload) is dict and payload.get("version") == 1
                else None
            )
            if type(cached_files) is not dict or os.name != "posix":
                _load_cmd_main("rebrew.c_syntax.types_cli", "check")(
                    compile_layouts=False, json_output=True, target=target
                )
                return
            is_racy = utils_mod.is_racy_stat
            lstat = os.lstat
            seen_keys: set[str] = set()
            struct_names: set[str] = set()
            for raw_path in disc_mod.iter_source_strs(cfg.reversed_dir, cfg, scanned=tree_strs):
                try:
                    lst = lstat(raw_path)
                except OSError:
                    _load_cmd_main("rebrew.c_syntax.types_cli", "check")(
                        compile_layouts=False, json_output=True, target=target
                    )
                    return
                if (lst.st_mode & 0o170000) == 0o120000 or is_racy(lst.st_mtime_ns):
                    _load_cmd_main("rebrew.c_syntax.types_cli", "check")(
                        compile_layouts=False, json_output=True, target=target
                    )
                    return
                hit = cached_files.get(raw_path)
                if type(hit) is not dict or hit.get("stamp") != [
                    lst.st_mtime_ns,
                    lst.st_size,
                    lst.st_ino,
                    lst.st_ctime_ns,
                ]:
                    _load_cmd_main("rebrew.c_syntax.types_cli", "check")(
                        compile_layouts=False, json_output=True, target=target
                    )
                    return
                raw_structs = hit.get("structs")
                if type(raw_structs) is not dict:
                    _load_cmd_main("rebrew.c_syntax.types_cli", "check")(
                        compile_layouts=False, json_output=True, target=target
                    )
                    return
                seen_keys.add(raw_path)
                struct_names.update(raw_structs)
            if len(seen_keys) != len(cached_files):
                _load_cmd_main("rebrew.c_syntax.types_cli", "check")(
                    compile_layouts=False, json_output=True, target=target
                )
                return
            tmeta_mod = _import_mod("rebrew.c_syntax.type_metadata")
            bindings = tmeta_mod.check_types(cfg, compile_layouts=False)
            _fast_json_print(
                {"structs": len(struct_names), "findings": [], "type_findings": bindings}
            )
            if bindings:
                sys.exit(1)

        _run_fast_callable(_run_types_check_json, json_mode=True)
        return True

    if cmd == "orphans" and rest and rest[0] == "list":
        sub = rest[1:]
        json_output = False
        target = None
        i = 0
        n = len(sub)
        while i < n:
            tok = sub[i]
            if tok == "--json":
                json_output = True
            elif (tv := _fast_target_value(sub, i)) is not None:
                target, i = tv
            else:
                return False
            i += 1
        if not json_output:
            return False

        def _run_orphans_list_json() -> None:
            import unicodedata

            cfg_mod = _import_mod("rebrew.config")
            try:
                cfg = cfg_mod.load_config(target=target)
            except (FileNotFoundError, KeyError, ValueError) as exc:
                _fast_write_error("config_error", str(exc))
                sys.exit(2)

            inv_path = cfg_mod.inventory_path_for(cfg.reversed_dir, cfg)
            inventory_missing = not inv_path.is_file()

            loaders_mod = _import_mod("rebrew.catalog.loaders")
            fn_mod = _import_mod("rebrew.metadata.functions")
            data_mod = _import_mod("rebrew.metadata.data")
            prov_mod = _import_mod("rebrew.metadata.source_provenance")
            disc_mod = _import_mod("rebrew.source.discovery")
            utils_mod = _import_mod("rebrew.utils")

            known_vas: set[int] = set()
            if not inventory_missing:
                try:
                    known_vas = {func.va for func in loaders_mod.load_function_structure(inv_path)}
                except OSError, ValueError, KeyError, TypeError, AttributeError:
                    _load_cmd_main("rebrew.orphans", "manage_orphans")(
                        json_output=True, target=target
                    )
                    return

            export_vas: set[int] = set()
            for va in getattr(cfg, "dll_exports", {}) or {}:
                parsed = utils_mod.try_parse_int(va)
                if parsed is not None:
                    export_vas.add(parsed)
            known_vas |= export_vas

            target_module_name = cfg_mod.target_module(cfg)
            target_key = (
                utils_mod.preset_module_key(target_module_name) if target_module_name else None
            )
            mod_keys: dict[str, str] = {}

            def _matches_target(module: str) -> bool:
                if target_key is None or module == target_module_name:
                    return True
                mkey = mod_keys.get(module)
                if mkey is None:
                    mkey = utils_mod.preset_module_key(module)
                    mod_keys[module] = mkey
                return mkey == target_key

            fn_entries = fn_mod.load_metadata(cfg.metadata_dir, deepcopy=False, slim=True)
            data_entries = data_mod.load_data_metadata(cfg.metadata_dir, deepcopy=False)

            has_fn_cand = any(
                va not in known_vas
                and (target_key is None or module == target_module_name or _matches_target(module))
                for (module, va) in fn_entries
            )
            has_data_cand = any(
                va not in export_vas
                and (target_key is None or module == target_module_name or _matches_target(module))
                and str(row.get("section") or "") not in (".idata", ".edata")
                for (module, va), row in data_entries.items()
            )
            if has_fn_cand or has_data_cand:
                metadata_root_str = os.fspath(utils_mod.resolved_path(cfg.metadata_dir))
                project_root = getattr(cfg, "root", None)
                project_root_str = (
                    os.fspath(utils_mod.resolved_path(project_root))
                    if project_root is not None
                    else metadata_root_str
                )
                same_roots = project_root_str == metadata_root_str
                dir_cache: dict[str, str] = {}
                meta_rel_cache: dict[str, str] = {}
                proj_rel_cache: dict[str, str] = {}
                norm_nfc = unicodedata.normalize

                def _rels(path_str: str) -> tuple[str, str]:
                    res_parent, fname = utils_mod.resolved_parent_str(path_str, dir_cache)
                    fname_nfc = fname if fname.isascii() else norm_nfc("NFC", fname)
                    mrel = (
                        utils_mod.posix_dir_prefix(res_parent, metadata_root_str, meta_rel_cache)
                        + fname_nfc
                    )
                    if same_roots:
                        return mrel, mrel
                    prel = (
                        utils_mod.posix_dir_prefix(res_parent, project_root_str, proj_rel_cache)
                        + fname_nfc
                    )
                    return mrel, prel

                scanned_strs = (
                    disc_mod.scan_file_strs(cfg.reversed_dir)
                    if has_fn_cand and cfg.reversed_dir.exists()
                    else None
                )
                src_meta_rels: set[str] = set()
                src_proj_rels: set[str] = set()
                for p_str in disc_mod.iter_source_strs(cfg.reversed_dir, cfg, scanned=scanned_strs):
                    mrel, prel = _rels(p_str)
                    src_meta_rels.add(mrel)
                    if not same_roots:
                        src_proj_rels.add(prel)
                if same_roots:
                    src_proj_rels = src_meta_rels

                lib_meta_rels: set[str] = set()
                lib_proj_rels: set[str] = set()
                if has_fn_cand:
                    for h_str in disc_mod.iter_library_header_strs(
                        cfg.reversed_dir, cfg, scanned=scanned_strs
                    ):
                        mrel, prel = _rels(h_str)
                        lib_meta_rels.add(mrel)
                        if not same_roots:
                            lib_proj_rels.add(prel)
                    if same_roots:
                        lib_proj_rels = lib_meta_rels

                str_type = str
                if has_fn_cand:
                    for (module, va), row in fn_entries.items():
                        if va in known_vas:
                            continue
                        if (
                            target_key is not None
                            and module != target_module_name
                            and not _matches_target(module)
                        ):
                            continue
                        raw_f = row.get("file")
                        if not raw_f or type(raw_f) is not str_type:
                            _load_cmd_main("rebrew.orphans", "manage_orphans")(
                                json_output=True, target=target
                            )
                            return
                        stored = (
                            raw_f
                            if "\\" not in raw_f and raw_f.isascii()
                            else norm_nfc("NFC", raw_f.replace("\\", "/"))
                        )
                        if row.get("kind") == "LIBRARY":
                            if (
                                stored not in src_proj_rels
                                and stored not in lib_proj_rels
                                and stored not in lib_meta_rels
                            ):
                                _load_cmd_main("rebrew.orphans", "manage_orphans")(
                                    json_output=True, target=target
                                )
                                return
                        elif stored not in src_meta_rels:
                            _load_cmd_main("rebrew.orphans", "manage_orphans")(
                                json_output=True, target=target
                            )
                            return

                if has_data_cand:
                    bind_mod = _import_mod("rebrew.metadata.bindings")
                    fn_kinds = bind_mod.FUNCTION_KINDS
                    for (module, va), row in data_entries.items():
                        if va in export_vas:
                            continue
                        if (
                            target_key is not None
                            and module != target_module_name
                            and not _matches_target(module)
                        ):
                            continue
                        sec = row.get("section")
                        if sec and str(sec) in (".idata", ".edata"):
                            continue
                        fn_row = fn_entries.get((module, va))
                        if fn_row is not None and fn_row.get("kind", "") not in fn_kinds:
                            rf = fn_row.get("file")
                            if rf and type(rf) is str_type:
                                st_fn = (
                                    rf
                                    if "\\" not in rf and rf.isascii()
                                    else norm_nfc("NFC", rf.replace("\\", "/"))
                                )
                                if st_fn in src_meta_rels:
                                    continue
                        df = row.get("file")
                        if df and type(df) is str_type:
                            st_d = (
                                df
                                if "\\" not in df and df.isascii()
                                else norm_nfc("NFC", df.replace("\\", "/"))
                            )
                            if st_d in src_meta_rels:
                                continue
                        _load_cmd_main("rebrew.orphans", "manage_orphans")(
                            json_output=True, target=target
                        )
                        return

            try:
                src_records = prov_mod.load_source_files(cfg.metadata_dir)
            except OSError, ValueError:
                src_records = None
            if src_records:
                _load_cmd_main("rebrew.orphans", "manage_orphans")(json_output=True, target=target)
                return

            payload: dict[str, Any] = {
                "items": [],
                "total": 0,
                "count": 0,
                "offset": 0,
                "limit": None,
                "truncated": False,
                "orphans": [],
                "support_files": [],
                "pruned": 0,
            }
            if inventory_missing:
                payload["inventory_missing"] = True
                payload["warning"] = (
                    "function inventory missing; orphan classification is unmeasured "
                    "(prune refuses until it exists)"
                )
            _fast_json_print(payload)

        _run_fast_callable(_run_orphans_list_json, json_mode=True)
        return True

    return False


#: Commands that may load any number of temporary images (request uploads, link
#: sweeps). Persistent PE caches keep one entry per path, so these opt out.
_UNBOUNDED_IMAGE_COMMANDS = frozenset({"build", "ops"})


def _keeps_caches(argv: list[str]) -> bool:
    """Whether the command in *argv* loads a bounded set of images."""
    if _UNBOUNDED_IMAGE_COMMANDS.isdisjoint(argv):
        return True
    return "build" in argv and argv[argv.index("build") + 1 :][:1] == ["round-trip"]


@contextlib.contextmanager
def _command_scope() -> Generator[None]:
    """Persistent caches for one command, and what it saves when it ends."""
    persistent = PERSISTENT_CACHES.set(_keeps_caches(sys.argv[1:]))
    try:
        yield
    finally:
        while AT_COMMAND_END:
            AT_COMMAND_END.pop()()
        PERSISTENT_CACHES.reset(persistent)


def main() -> None:
    """Run the selected command or compose the full CLI when needed."""
    # As a decorator the scope would import inspect in every command.
    with _command_scope():
        argv = sys.argv[1:]
        if _fast_dispatch(argv):
            return
        if _render_version_fast(argv):
            return
        component = _invoked_builtin(argv)
        domain_sub = _invoked_domain_subcommand(argv, component) if component else None
        version_only = not component and _asks_only_version(argv)
        # Shell completion runs with no argv too; it needs the full command tree.
        completing = bool(os.environ.get("_REBREW_COMPLETE"))
        root_help_only = (
            not component and not version_only and not completing and _asks_only_root_help(argv)
        )
        help_cache_target = (
            _help_cache_target(argv)
            if component and not completing and not os.environ.get("TRACEPARENT")
            else None
        )
        if help_cache_target is not None and _help_cache_hit(*help_cache_target):
            return
        if (
            component
            and not domain_sub
            and not completing
            and not os.environ.get("TRACEPARENT")
            and _render_subcommand_help_fast(argv, component)
        ):
            return
        if root_help_only and not os.environ.get("TRACEPARENT") and _render_root_help_fast(argv):
            return
        PERSISTENT_CACHES.set(component is not None and _keeps_caches([component.name, *argv]))
        honor_force_color_off()
        # Only redetect when a peer already published the console (e.g. an
        # eager ``--version`` path). Take the lock so a concurrent first
        # publish cannot leave us calling redetect on a half-assigned slot.
        with _STDOUT_CONSOLE_LOCK:
            stdout_console = _STDOUT_CONSOLE
        if stdout_console is not None:
            stdout_console.redetect_color_system()
        # _fiber holds the single command's scope until the command returns. The
        # module attribute (not a global lookup) reaches the lazy `app`.
        entry, _fiber = (
            _single_domain_command_app(component, *domain_sub)
            if component and domain_sub
            else _single_command_app(component)
            if component
            else (_new_root(), None)
            if version_only
            else (_root_help_app(), None)
            if root_help_only
            else (sys.modules[__name__].app, None)
        )
        # Freeze the startup graph before commands allocate their working data.
        _freeze_startup_objects()
        gc.set_threshold(_GC_YOUNG_THRESHOLD, *gc.get_threshold()[1:])
        with _traced_command(), _capture_and_cache_help(help_cache_target):
            run_cli(entry, skip_metadata=version_only or root_help_only)


if __name__ == "__main__":
    main()
