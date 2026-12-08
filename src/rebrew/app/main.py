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
from typing import TYPE_CHECKING, override
lazy import gc
lazy import os
lazy import re
lazy import sys
lazy import threading
lazy from collections.abc import Generator

import typer
lazy from typer._click.core import Context as TyperContext
lazy from typer._click.exceptions import UsageError

from rebrew.cli import (
    NO_COLOR_HELP,
    NO_INPUT_HELP,
    QUIET_HELP,
    VERBOSE_HELP,
    VERSION_HELP,
    VersionedGroup,
    capture_invocation_args,
    configure_logging,
    console,
    disable_color,
    honor_force_color_off,
    run_cli,
)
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
lazy from rebrew.utils import make_stdout_console

if TYPE_CHECKING:
    from typer.core import TyperCommand, TyperGroup

_stdout_console = make_stdout_console()
_OUTPUT_FORMATS = frozenset({"auto", "text", "json"})


class _RootGroup(VersionedGroup):
    """Render root help and resolve explicit help paths."""

    @override
    def parse_args(self, ctx: TyperContext, args: list[str]) -> list[str]:
        capture_invocation_args(ctx, args)
        if not ctx.resilient_parsing:
            _validate_root_output(args, ctx)
            if not args or (_root_command_index(args) is None and _only_root_options(args)):
                # Bare root (``rebrew`` or only global options) shows help on
                # stdout, exit 0, in every format: help is not a command
                # result, so ``-o json`` alone must not turn it into a
                # Missing-command error envelope.
                args = [*args, "--help"]
            elif (index := _root_command_index(args)) is not None and args[index] == "help":
                route = args[index + 1 :]
                if route and route[-1] in ("--help", "-h"):
                    route = route[:-1]
                command: TyperGroup | TyperCommand | None = self
                for name in route:
                    command = getattr(command, "commands", {}).get(name)
                    if command is None or command.hidden:
                        raise UsageError(f"No such command {' '.join(route)!r}.", ctx)
                args = [*route, "--help"]
        return super().parse_args(ctx, args)


def _accept_output_format(value: str) -> str:
    """Keep a root format of auto, text, or json."""
    # Click passes the glued value of ``-o=json`` verbatim (``=json``);
    # strip one leading ``=`` like the long attached form and
    # ``_validate_root_output`` already do.
    value = value.removeprefix("=")
    if value not in _OUTPUT_FORMATS:
        raise typer.BadParameter("must be auto, text, or json")
    return value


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
            if value is not None and value not in _OUTPUT_FORMATS:
                raise typer.BadParameter("must be auto, text, or json", ctx=ctx)
        elif token.startswith("--output="):
            if token.removeprefix("--output=") not in _OUTPUT_FORMATS:
                raise typer.BadParameter("must be auto, text, or json", ctx=ctx)
        elif token.startswith("-o") and len(token) > 2 and not token.startswith("--"):
            if token[2:].removeprefix("=") not in _OUTPUT_FORMATS:
                raise typer.BadParameter("must be auto, text, or json", ctx=ctx)
        elif not token.startswith("-"):
            break


def _new_root() -> typer.Typer:
    """An umbrella app with the global options and no commands mounted."""
    root = typer.Typer(
        cls=_RootGroup,
        help="Compiler-in-the-loop decompilation workbench for binary-matching reversing.",
        rich_markup_mode="rich",
        context_settings={"help_option_names": ["--help", "-h"]},
        epilog=_ROOT_EPILOG,
        # Typer's --install-completion/--show-completion detect the shell
        # by walking parent processes (shellingham); under a non-shell
        # parent they fail with exit 1, a code the root exit map reserves
        # for mismatch outcomes. Project completion scripts come from
        # `rebrew init --write-completions` (docs/CONFIG.md), so do not
        # advertise flags that cannot work here.
        add_completion=False,
    )
    root.callback()(_global_options)
    return root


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
    "The schema command prints the clispec 0.3 document and stays JSON under -o text. Before any other subcommand, -o or --output selects auto, text, or json; auto stays text. After a command that writes a file, -o remains the destination path.\n\n"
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

        # ``-O`` strips asserts repo-wide; name the build mode beside
        # the version so shipped (standard) output is distinguishable.
        build_mode = "optimized" if sys.flags.optimize else "standard"
        if json_mode_active():
            json_print({"name": "rebrew", "version": __version__, "build_mode": build_mode})
        else:
            _stdout_console.print(f"rebrew {__version__} \\[{build_mode}]")
        raise typer.Exit


def _global_options(
    # --output first and eager: its value must be validated before the eager
    # --version callback fires, or `-o bogus --version` would exit 0 and
    # silently ignore the invalid format (every other route exits 2).
    output_format: str = typer.Option(
        "auto",
        "--output",
        "-o",
        callback=_accept_output_format,
        is_eager=True,
        help=(
            "Format before the subcommand: auto, text, or json. auto stays text."
            " A command's own -o is a path."
        ),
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
    # Logging only. Command tables stay; `lint --quiet` is a different flag.
    # The default level is already WARNING, so this exists to cancel --verbose.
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
_UMBRELLA = _new_root()
_COMPOSE_LOCK = threading.Lock()


def compose() -> tuple[Context, CoeffectScope]:
    """Build the CLI context and activate every component on the umbrella.

    Returns the context and its scope: the scope stays reactive, so a
    service provided later still activates its dependents — and the
    caller holds the fiber for teardown instead of dropping it.
    """
    ctx = _cli_context(_UMBRELLA)
    components, warnings = cli_components()
    for warning in warnings:
        ctx.resolve(CONSOLE_SERVICE).print(f"[yellow]warning:[/yellow] {warning}")
    return ctx, activate(components, ctx)


# `app` and `_COMPOSED` are composed on first access (module __getattr__), so
# library callers that introspect `app` see every command while a CLI run of
# one built-in (main) composes nothing else. The module owns the fiber, so the
# inverse accumulator is held instead of dropped (compose()'s contract).
# Lifetime is the process: nothing unloads the components before interpreter
# exit, so no earlier teardown point exists.
app: typer.Typer
_COMPOSED: tuple[Context, CoeffectScope]


def __getattr__(name: str) -> object:
    if name not in ("app", "_COMPOSED"):
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    with _COMPOSE_LOCK:
        if "_COMPOSED" not in globals():
            globals()["_COMPOSED"] = compose()
            globals()["app"] = _UMBRELLA
    return globals()[name]


#: Root options that take no value, and those that take the next argument.
_ROOT_FLAGS = frozenset(
    {"--version", "-V", "--verbose", "--quiet", "-q", "--no-input", "--no-color"}
)
_ROOT_VALUE_OPTIONS = frozenset({"--output", "-o"})
_ATTACHED_OUTPUT_OPTIONS = frozenset(
    {f"-o{choice}" for choice in _OUTPUT_FORMATS} | {f"-o={choice}" for choice in _OUTPUT_FORMATS}
)


def _inline_root_option(token: str) -> bool:
    """Recognize root options whose value is in the same token, if any."""
    return (
        token in _ROOT_FLAGS
        or token in _ATTACHED_OUTPUT_OPTIONS
        or token.startswith("--output=")
        or _VERBOSE.fullmatch(token) is not None
    )


def _only_root_options(argv: list[str]) -> bool:
    """Whether *argv* is only root options (values included), no command.

    An invalid ``--output`` value stays a usage error, so only values the
    root accepts count here; attached ``-o<value>`` forms are in
    ``_ATTACHED_OUTPUT_OPTIONS`` and ``--output=<value>`` must name one too.
    """
    tokens = iter(argv)
    for token in tokens:
        if token in _ROOT_VALUE_OPTIONS:
            if next(tokens, None) not in _OUTPUT_FORMATS:
                return False
        elif token.startswith("--output="):
            if token.removeprefix("--output=") not in _OUTPUT_FORMATS:
                return False
        elif not _inline_root_option(token):
            return False
    return True


def _root_command_index(argv: list[str]) -> int | None:
    tokens = iter(enumerate(argv))
    for index, token in tokens:
        if token in _ROOT_VALUE_OPTIONS:
            next(tokens, None)
        elif _inline_root_option(token):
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


_VERBOSE = re.compile(r"-v+")


def _asks_only_version(argv: list[str]) -> bool:
    """Whether *argv* is root options only, ``--version`` or ``-V`` among them.

    The eager version option exits before a command is resolved, so a root
    with nothing mounted prints the same answer as the whole umbrella.
    """
    asked = False
    tokens = iter(argv)
    for token in tokens:
        if token in _ROOT_VALUE_OPTIONS:
            next(tokens, None)
        elif token in ("--version", "-V"):
            asked = True
        elif not _inline_root_option(token):
            return False
    return asked


def _asks_only_root_help(argv: list[str]) -> bool:
    """Whether *argv* only renders top-level root help (no command or version).

    Bare ``rebrew`` (``no_args_is_help=True``) and ``rebrew [root-opts] --help``
    display only the root options and the command summary table. Mounting
    lightweight metadata-only stubs from ``cli_components()`` renders the
    identical help page without importing ~147 built-in command modules.
    """
    if not argv:
        return True
    asked = False
    tokens = iter(argv)
    for token in tokens:
        if token in ("--help", "-h"):
            asked = True
        elif token in ("--version", "-V"):
            return False
        elif token in _ROOT_VALUE_OPTIONS:
            if next(tokens, None) not in _OUTPUT_FORMATS:
                return False
        elif token.startswith("--output="):
            if token.removeprefix("--output=") not in _OUTPUT_FORMATS:
                return False
        elif not _inline_root_option(token):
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
#: Serializes the once-only freeze: two callers racing the flag could both
#: call ``gc.freeze()``, freezing the second caller's early allocations too.
_STARTUP_GC_FREEZE_LOCK = threading.Lock()

#: Young-generation collection threshold for a CLI run (CPython's is 2000).
#: Older generations are collected every N young collections, so this also
#: paces the full collections that traverse every parsed metadata row. On
#: guild-rebrew, ``lint`` ran 2,482/225/17 collections at 2000 and 140/11/1
#: at 20,000: 12% less CPU time, 1.7% fewer instructions, the same peak RSS.
_GC_YOUNG_THRESHOLD = 20_000


def _freeze_startup_objects() -> None:
    """Move the import-time CLI graph to the permanent generation, once.

    typer/click/rich and the registries are live for the whole process, but a
    command that walks thousands of rows triggers full collections that
    rescan them. Frozen objects are not rescanned; everything allocated after
    this point stays collectable, so watch and server modes keep collecting
    their own garbage.
    """
    global _STARTUP_GC_FROZEN
    if _STARTUP_GC_FROZEN:
        return
    with _STARTUP_GC_FREEZE_LOCK:
        if _STARTUP_GC_FROZEN:
            return
        _STARTUP_GC_FROZEN = True
        # Freeze without a preceding collect: the collect scanned the whole
        # import graph for ~30ms. Unreachable startup cycles are retained
        # for the process lifetime, including watch/server modes; later
        # allocations stay collectable.
        gc.freeze()


def _span_name(argv: list[str]) -> str:
    """Span name from validated command words only; positional args never appear.

    A raw second argv word is a path, address, or other operand; exporting it
    would send operator-supplied text (a home-directory path, a VA, a name)
    to the collector. Keep only the declared command and, for a pure domain,
    its declared subcommand.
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


def main() -> None:
    """Run the selected command or compose the full CLI when needed."""
    honor_force_color_off()
    _stdout_console.redetect_color_system()
    component = _invoked_builtin(sys.argv[1:])
    domain_sub = _invoked_domain_subcommand(sys.argv[1:], component) if component else None
    version_only = not component and _asks_only_version(sys.argv[1:])
    root_help_only = not component and not version_only and _asks_only_root_help(sys.argv[1:])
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
    with _traced_command():
        run_cli(entry, skip_metadata=version_only or root_help_only)


if __name__ == "__main__":
    main()
