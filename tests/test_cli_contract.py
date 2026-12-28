"""CLI surface contract (AGENTS.md conventions), enforced across every command.

Shared options are identical everywhere: `--json` help is exactly
"Output results as JSON", `--dry-run` help exactly "Preview changes
without writing", and the `--target` option describes selecting a
`rebrew-project.toml` target.  `main_entry` carries one docstring.  New
commands inherit all of this from `TargetOption`/`AllTargetsOption` and
`rebrew.cli.run_standalone` — a drift here is a grep-level regression.
`--va` help belongs to one of three semantic families (disambiguation,
direct VA selection, kept-distinct scoping), enumerated literally in
`VA_HELP_ALLOWED`.  A group's help is a landing page with no place else to
show a workflow, so every group app carries an `epilog` with an
`Examples:` section.

The rules bind *options* only: positionals (e.g. a function reference as
a C file, symbol, or hex VA) are a different concept and legitimately
precede the options in the signature.
"""

from __future__ import annotations

import ast
import functools
import importlib
import inspect
import re
import shlex
from pathlib import Path
from typing import Any

import pytest
import typer
from parse_util import package_py_files, package_py_text
from route_help import composed_route_help
from typer.models import OptionInfo

from rebrew.app.builtins import BUILTIN_COMPONENTS
from rebrew.cli import (
    ALL_ITEMS_HELP_SUFFIX,
    ALL_TARGETS_HELP,
    BUILT_IMAGE_HELP,
    BUILT_IMAGE_REQUIRED_HELP,
    CREATE_MISSING_HELP,
    EXPECTED_DIGEST_HELP,
    JOBS_HELP,
    MIN_STRING_LEN_HELP,
    NO_CACHE_HELP,
    WATCH_FILE_HELP,
    WATCH_TREE_HELP,
)

ROOT = Path(__file__).resolve().parent.parent
PACKAGE_ROOT = ROOT / "src" / "rebrew"


@functools.cache
def _package_py_files() -> tuple[Path, ...]:
    """Packaged ``*.py`` paths; import-contract scans re-walk the same tree."""
    return package_py_files(PACKAGE_ROOT)


@functools.cache
def _pyproject_text() -> str:
    """``pyproject.toml`` body; script-dispatch scan re-reads it per test."""
    return (ROOT / "pyproject.toml").read_text(encoding="utf-8")


_SCRIPT_RE = re.compile(r'^([\w-]+) = "([\w.]+):(\w+)"$', re.MULTILINE)

CANONICAL_MAIN_ENTRY_DOC = "Run the Typer CLI application."
JSON_HELP = "Output results as JSON"
DRY_RUN_HELP = "Preview changes without writing"
TARGET_HELP_PREFIX = "Target name"
VA_HELP_ALLOWED = frozenset(
    {
        # Class A: pick which function inside a file/function reference.
        "Disambiguate VA in a multi-function file (hex)",
        # Class B: direct VA selection, default from the file's annotation.
        "Target VA in hex (default: from metadata)",
        "Target VA in hex (default: from metadata). Excludes --all.",
        # Class C: kept distinct (bulk/artifact scoping, not target selection).
        "VA in hex (e.g. 0x10009310)",
        "Check a single function VA (hex) instead of the whole .text",
        "Check a single VA (hex) instead of every reversed function.",
        "Restrict to one destination VA (hex, e.g. 0x401000)",
        # import-related: repeatable only with a read-only preview flag.
        "Destination VA to check: with --same-va-preview or --interior-preview, every hex VA may be repeated (e.g. 0x401000); otherwise one VA restricts the import to a single destination",
        "Extract a single function by VA (hex) into its own file",
    }
)


@functools.cache
def _command_functions() -> tuple[tuple[str, str, Any], ...]:
    """``(component, command, fn)`` for every registered command function.

    Built once per process: building every component's click group re-inspects
    every callback, and a dozen tests read the same callbacks.
    """
    out = []

    def collect(component: str, command: Any, path: str = "main") -> None:
        if command.callback is not None:
            out.append((component, path, inspect.unwrap(command.callback)))
        for name, child in getattr(command, "commands", {}).items():
            collect(component, child, name if path == "main" else f"{path} {name}")

    for comp in BUILTIN_COMPONENTS:
        module = importlib.import_module(comp.module)
        if comp.is_group:
            app = getattr(module, comp.attr or "app", None)
            if app is not None:
                collect(comp.name, typer.main.get_group(app))
        else:
            fn = getattr(module, comp.attr or "main", None)
            if fn is not None:
                out.append((comp.name, "main", fn))
    return tuple(out)


@functools.cache
def _component_option_names() -> tuple[tuple[str, frozenset[str]], ...]:
    """``(component, option spellings)`` of each component group after global injection."""
    from typer_command_cache import cached_command

    from rebrew.app.main import app
    from rebrew.cli import add_global_options

    root = add_global_options(cached_command(app))
    out = []
    for comp in BUILTIN_COMPONENTS:
        cmd = root.commands[comp.name]
        out.append((comp.name, frozenset(opt for param in cmd.params for opt in param.opts)))
    return tuple(out)


def _options(fn) -> dict[str, OptionInfo]:
    return {
        name: p.default
        for name, p in inspect.signature(fn).parameters.items()
        if isinstance(p.default, OptionInfo)
    }


class TestSharedOptionHelp:
    def test_every_runtime_callback_is_covered(self) -> None:
        from typer_command_cache import cached_command

        from rebrew.app.main import app

        # Read-only walk (callbacks/commands only): the cached clone pays one
        # build per process instead of a fresh umbrella build (~90-300 ms).
        umbrella = cached_command(app)
        context = typer._click.core.Context(umbrella)
        pending = [
            (umbrella.get_command(context, component.name), component.name)
            for component in BUILTIN_COMPONENTS
        ]
        expected = set()
        while pending:
            command, path = pending.pop()
            assert command is not None, path
            if command.callback is not None:
                expected.add(path)
            if hasattr(command, "list_commands"):
                context = typer._click.core.Context(command)
                for name in command.list_commands(context):
                    pending.append((command.get_command(context, name), f"{path} {name}"))
        covered = {
            component if command == "main" else f"{component} {command}"
            for component, command, _ in _command_functions()
        }
        assert covered == expected

    def test_jobs_keeps_its_short_form(self) -> None:
        bad = []
        for component, command, fn in _command_functions():
            for name, option in _options(fn).items():
                if "--jobs" in (option.param_decls or []) and "-j" not in option.param_decls:
                    bad.append((component, command, name))
        assert not bad, f"--jobs must keep its -j short form: {bad}"

    def test_selection_flags_keep_one_meaning(self) -> None:
        """``--all``, ``--all-targets``, and ``--no-cache`` each name one axis.

        clispec asks for one flag name per idea. ``--all`` is every eligible
        item in the selected target. ``--all-targets`` repeats the command.
        ``verify --no-cache`` skips saved verdicts for functions already selected.
        """
        item_bad = []
        target_bad = []
        full_bad = []
        cache_bad = []
        for comp, cmd, fn in _command_functions():
            for opt in _options(fn).values():
                decls = set(opt.param_decls or [])
                help_text = opt.help or ""
                where = (comp, cmd, help_text)
                if "--all" in decls and not (
                    help_text.startswith("Every ") and help_text.endswith(ALL_ITEMS_HELP_SUFFIX)
                ):
                    item_bad.append(where)
                if "--all-targets" in decls and help_text != ALL_TARGETS_HELP:
                    target_bad.append(where)
                if "--full" in decls:
                    full_bad.append(where)
                if "--no-cache" in decls and help_text != NO_CACHE_HELP:
                    cache_bad.append(where)
        assert not item_bad, f"--all help drifted: {item_bad}"
        assert not target_bad, f"--all-targets help drifted: {target_bad}"
        assert not full_bad, f"--full is not a selection flag: {full_bad}"
        assert not cache_bad, f"--no-cache help drifted: {cache_bad}"

    def test_no_cache_help_distinguishes_result_and_object_caches(self) -> None:
        """Fresh verification can reuse compiled objects; help must say so."""
        assert "verification-result cache" in NO_CACHE_HELP
        assert "compiler-object cache" in NO_CACHE_HELP
        assert "Recompile every" not in NO_CACHE_HELP

    def test_repeated_flags_share_one_sentence(self) -> None:
        """The same flag spells the same help when it does the same job."""
        allowed = {
            "--expected-digest": {EXPECTED_DIGEST_HELP},
            "--create-missing": {CREATE_MISSING_HELP},
            "--jobs": {
                JOBS_HELP,
                f"{JOBS_HELP}. Requires --all",
                f"{JOBS_HELP}. Requires --flags",
            },
            "--built": {BUILT_IMAGE_HELP, BUILT_IMAGE_REQUIRED_HELP},
            "--watch": {WATCH_FILE_HELP, WATCH_TREE_HELP},
            "--min-len": {MIN_STRING_LEN_HELP},
        }
        bad = []
        for comp, cmd, fn in _command_functions():
            for opt in _options(fn).values():
                for flag, helps in allowed.items():
                    if flag in (opt.param_decls or []) and (opt.help or "") not in helps:
                        bad.append((comp, cmd, flag, opt.help))
        assert not bad, f"shared flag help drifted: {bad}"

    def test_test_scope_flags_require_all(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import json

        import typer

        from rebrew.verify.test import main

        monkeypatch.setattr("rebrew.verify.test.require_config", lambda **_kwargs: object())
        for kwargs, flag in (
            ({"batch_dir": "src"}, "--dir"),
            ({"origin": "GAME"}, "--module"),
            ({"jobs": 2}, "--jobs"),
        ):
            with pytest.raises(typer.Exit) as caught:
                main(
                    source=None,
                    all_sources=False,
                    context=None,
                    watch=False,
                    all_targets=False,
                    source_targets=False,
                    json_output=True,
                    **kwargs,
                )
            assert caught.value.exit_code == 2
            err = capsys.readouterr().err
            assert json.loads(err) == {
                "error": {"kind": "usage", "message": f"{flag} requires --all", "hint": ""}
            }, err

    @pytest.mark.parametrize(
        ("option_key", "expected_help", "flag"),
        [
            ("json_output", JSON_HELP, "--json"),
            ("dry_run", DRY_RUN_HELP, "--dry-run"),
        ],
    )
    def test_option_help_is_uniform(self, option_key: str, expected_help: str, flag: str) -> None:
        bad = []
        for comp, cmd, fn in _command_functions():
            opt = _options(fn).get(option_key)
            if opt is not None and (opt.help or "") != expected_help:
                bad.append((comp, cmd, opt.help))
        assert not bad, f"{flag} help drifted from {expected_help!r}: {bad}"

    def test_target_help_names_the_concept(self) -> None:
        bad = []
        for comp, cmd, fn in _command_functions():
            opt = _options(fn).get("target") or _options(fn).get("target_name")
            if opt is not None and not (opt.help or "").startswith(TARGET_HELP_PREFIX):
                bad.append((comp, cmd, opt.help))
        assert not bad, f"--target help must start with {TARGET_HELP_PREFIX!r}: {bad}"

    def test_json_precedes_target_option_in_signature(self) -> None:
        """Convention: --json before --target, both trailing options."""
        bad = []
        for comp, cmd, fn in _command_functions():
            opts = _options(fn)
            if "json_output" not in opts:
                continue
            target_key = next((k for k in ("target", "target_name") if k in opts), None)
            if target_key is None:
                continue
            names = list(inspect.signature(fn).parameters)
            if names.index("json_output") > names.index(target_key):
                bad.append((comp, cmd))
        assert not bad, f"--json must precede --target in the signature: {bad}"

    def test_output_keeps_its_short_form(self) -> None:
        """``--output`` is the one path-valued option every command spells ``-o``."""
        bad = []
        for comp, cmd, fn in _command_functions():
            for name, opt in _options(fn).items():
                if "--output" not in (opt.param_decls or []):
                    continue
                if "-o" not in (opt.param_decls or []):
                    bad.append((comp, cmd, name))
        assert not bad, f"--output must keep its -o short form: {bad}"

    def test_root_help_is_uniform(self) -> None:
        """``--root`` is the shared :data:`rebrew.cli.RootOption`, so one help string.

        Commands that accept it share help for the same project-root
        resolution behavior.
        """
        from rebrew.cli import RootOption

        bad = []
        for comp, cmd, fn in _command_functions():
            for name, opt in _options(fn).items():
                if "--root" not in (opt.param_decls or []):
                    continue
                if (opt.help or "") != (RootOption.help or ""):
                    bad.append((comp, cmd, name, opt.help))
        assert not bad, f"--root must use the shared RootOption help: {bad}"

    def test_va_help_is_canonical(self) -> None:
        bad = []
        for comp, cmd, fn in _command_functions():
            for name in ("va", "va_override"):
                opt = _options(fn).get(name)
                if opt is not None and (opt.help or "") not in VA_HELP_ALLOWED:
                    bad.append((comp, cmd, name, opt.help))
        assert not bad, f"--va help must be one of the canonical set: {bad}"


class TestEntryPointDocstrings:
    def test_main_entry_docstring_is_uniform(self) -> None:
        bad = []
        for comp in BUILTIN_COMPONENTS:
            module = importlib.import_module(comp.module)
            fn = getattr(module, "main_entry", None)
            if fn is None:
                continue
            doc = (fn.__doc__ or "").strip()
            if doc != CANONICAL_MAIN_ENTRY_DOC:
                bad.append((comp.name, doc))
        assert not bad, f"main_entry docstring must be exactly {CANONICAL_MAIN_ENTRY_DOC!r}: {bad}"

    def test_standalone_app_is_runnable(self) -> None:
        """`python -m <module>` resolves a command and keeps the exit contract."""
        import typer

        bad = []
        for comp in BUILTIN_COMPONENTS:
            module = importlib.import_module(comp.module)
            app = getattr(module, "app", None)
            if app is None:
                continue
            if getattr(module, "main_entry", None) is None:
                bad.append((comp.name, "no main_entry"))
                continue
            try:
                typer.main.get_command(app)
            except RuntimeError as exc:
                bad.append((comp.name, str(exc)))
        assert not bad, f"standalone app not runnable: {bad}"


class TestVersionFlag:
    def test_every_command_offers_version(self) -> None:
        """`--version` works on each tool, not just the `rebrew` group.

        Shared options work after the subcommand name and during direct
        module execution, in addition to the root callback's options.
        """
        bad = [name for name, names in _component_option_names() if "--version" not in names]
        assert not bad, f"command without --version: {bad}"

    def test_umbrella_subcommand_reports_version(self) -> None:
        from typer_command_cache import cached_command, fresh_runner

        from rebrew import __version__
        from rebrew.app.main import app as umbrella

        result = fresh_runner().invoke(cached_command(umbrella), ["diff", "--version"])
        assert result.exit_code == 0
        assert __version__ in result.stdout

    def test_umbrella_short_version_flag_matches_subcommands(self) -> None:
        """`rebrew -V` answers the version, like `rebrew diff -V` does.

        The group declares its own ``--version`` option, so the shared
        ``add_global_options`` injection skips it; before this was pinned the
        group carried the long form only and every subcommand answered
        ``-V``, so the one spelling a script learned from a subcommand
        exited 2 on the group.
        """
        from typer_command_cache import cached_command, fresh_runner

        from rebrew import __version__
        from rebrew.app.main import app as umbrella

        result = fresh_runner().invoke(cached_command(umbrella), ["-V"])
        assert result.exit_code == 0, result.output
        assert __version__ in result.stdout

    def test_version_is_eager_over_a_missing_argument(self) -> None:
        """`rebrew diff --version` reports the version, not a usage error.

        ``diff`` requires SOURCE; an eager flag answers before the parser
        reaches the missing argument, so a script probing the install never
        sees a spurious exit 2.
        """
        from typer_command_cache import cached_command, fresh_runner

        from rebrew import __version__
        from rebrew.app.main import app as umbrella

        result = fresh_runner().invoke(cached_command(umbrella), ["diff", "--version"])
        assert result.exit_code == 0, result.output
        assert "Missing argument" not in result.output
        assert __version__ in result.stdout

    @pytest.mark.parametrize(
        "argv",
        [
            ["-o", "bogus", "--version"],
            ["--version", "-o", "bogus"],
            ["--output=bogus", "-V"],
            ["-V", "--output=bogus"],
            ["-obogus", "--version"],
            ["-vobogus", "--version"],
            ["-vo", "bogus", "--version"],
            ["--version", "-vo", "bogus"],
        ],
    )
    def test_invalid_output_format_rejected_before_version(self, argv: list[str]) -> None:
        """An invalid root ``--output`` exits 2 in either order around ``--version``.

        The eager version callback must not swallow a bad format value:
        ``-o bogus status`` already exits 2, so the version route must too.
        """
        from typer_command_cache import cached_command, fresh_runner

        from rebrew.app.main import app as umbrella

        result = fresh_runner().invoke(cached_command(umbrella), argv)
        assert result.exit_code == 2, result.output
        assert "must be auto, text, or json" in result.output


class TestVerbosityFlags:
    def test_every_command_offers_verbosity_flags(self) -> None:
        """Register `-v` and `-q` on each command so they work after its name.

        Click only parses group-level options before the subcommand name.
        Before injection, `rebrew diff -v` and the former `rebrew-diff -v`
        entry point exited 2 with "No such option: --verbose".
        """
        missing: dict[str, list[str]] = {}
        for name, names in _component_option_names():
            absent = [f for f in ("--verbose", "-v", "--quiet", "-q") if f not in names]
            if absent:
                missing[name] = absent
        assert not missing, f"commands missing verbosity flags: {missing}"

    def test_command_declared_flag_wins_over_injection(self) -> None:
        """`lint --quiet` stays "errors only"; the injector adds only --verbose.

        The shared injection skips a spelling the command already declares, so
        rebrew's own meaning for it survives the global options.
        """

        from typer_command_cache import cached_command

        from rebrew.cli import add_global_options
        from rebrew.lint import app as lint_app

        # Clone, not the shared cache tree: ``add_global_options`` mutates.
        cmd = add_global_options(cached_command(lint_app))
        params = {param.name: param for param in cmd.params}
        assert params["quiet"].help == "Only show errors, suppress warnings"
        assert params["verbose"].help == "Increase log verbosity (-v: info, -vv: debug)."

    def test_subcommand_quiet_reaches_the_log_level(self) -> None:
        """`rebrew diff -q` parses and pins logs at warning.

        The injected callbacks share one recorded state with the umbrella's
        own, so the flag lands wherever it is written.
        """
        import logging

        from typer_command_cache import cached_command, fresh_runner

        from rebrew import cli
        from rebrew.app.main import app as umbrella

        cli.reset_verbosity()
        result = fresh_runner().invoke(cached_command(umbrella), ["diff", "-q", "nosuch.c"])
        assert "No such option" not in result.output
        assert cli.effective_log_level() == logging.WARNING

    def test_group_verbose_survives_subcommand_default(self) -> None:
        """`rebrew -vv diff` is not reset by the subcommand's own copy.

        Both spellings record into one state, so the copy that was not
        written on the command line cannot lower the level the group set.
        """
        import logging

        from typer_command_cache import cached_command, fresh_runner

        from rebrew import cli
        from rebrew.app.main import app as umbrella

        cli.reset_verbosity()
        fresh_runner().invoke(cached_command(umbrella), ["-vv", "diff", "nosuch.c"])
        assert cli.effective_log_level() == logging.DEBUG, cli.effective_log_level()


class TestHelpMarkupEscaping:
    """Bracketed text in help survives rendering: Rich eats an unescaped tag.

    Every app sets ``rich_markup_mode="rich"``, so Rich parses each
    ``[token]`` in a help string or epilog as a markup tag and silently drops
    it.  A TOML table name is the recurring case: ``[link]`` rendered as
    "values from  in rebrew-project.toml".  Escape it (``\\[link]``) or
    reword it.  The candidates come from Rich's own tag pattern and the
    verdict from ``Style.parse``, so the rule tracks Rich rather than a
    hand-kept list of style names.
    """

    @staticmethod
    def _eaten(text: str) -> list[str]:
        """Bracketed tokens in *text* that Rich consumes as markup, not as text.

        ``[<raw-size>:raw_end]`` is left alone: it does not match Rich's tag
        pattern, so it already reaches the reader verbatim.
        """
        from rich import errors
        from rich.markup import RE_TAGS, render
        from rich.style import Style

        eaten = []
        as_is = render(text, style="", emoji=False).plain
        for match in RE_TAGS.finditer(text):
            tag = match.group(0)
            if tag.startswith("\\"):
                continue  # already escaped: the reader sees the literal brackets
            body = tag[1:-1]
            if body.startswith("/") or "=" in body:  # a closing tag or a real [link=url]
                continue
            try:
                Style.parse(body)
            except errors.StyleSyntaxError:
                pass
            else:
                continue  # a style Rich applies, not text a reader needs to see
            # Escaping the one tag is the reference rendering: where the two
            # differ, the tag was markup and the reader never saw its text.
            escaped = render(text.replace(tag, "\\" + tag)).plain
            if as_is != escaped:
                eaten.append(tag)
        return eaten

    def test_option_help_keeps_its_bracketed_text(self) -> None:
        bad = []
        for comp, cmd, fn in _command_functions():
            for name, opt in _options(fn).items():
                for token in self._eaten(str(opt.help or "")):
                    bad.append(f"{comp} {cmd} --{name.replace('_', '-')}: {token}")
        assert not bad, "escape or reword these help strings:\n  " + "\n  ".join(bad)

    def test_app_help_and_epilog_keep_their_bracketed_text(self) -> None:
        bad = []
        for comp in BUILTIN_COMPONENTS:
            app = getattr(importlib.import_module(comp.module), comp.attr or "app", None)
            if comp.attr and not comp.is_group:
                help_info = {"help": comp.help, "epilog": comp.epilog}
            elif app is not None:
                help_info = {field: getattr(app.info, field, None) for field in ("help", "epilog")}
            else:
                continue
            for field, value in help_info.items():
                if not isinstance(value, str):
                    continue
                for token in self._eaten(value):
                    bad.append(f"{comp.name} {field}: {token}")
        assert not bad, "escape or reword these help strings:\n  " + "\n  ".join(bad)


class TestGroupHelpEpilog:
    def test_every_group_help_shows_examples(self) -> None:
        """A group's `--help` is a landing page: it names the common invocations.

        Single-command tools carry their examples in the command help; a group
        has no such place, so the epilog is the only place a reader learns the
        workflow.  An unset `epilog` leaves the group help as a bare command
        list.
        """
        from typer.models import DefaultPlaceholder

        bad = []
        for comp in BUILTIN_COMPONENTS:
            if not comp.is_group:
                continue
            app = getattr(importlib.import_module(comp.module), comp.attr or "app", None)
            if app is None:
                continue
            epilog = getattr(app.info, "epilog", None)
            if epilog is None or isinstance(epilog, DefaultPlaceholder):
                bad.append(comp.name)
                continue
            if "Examples:" not in epilog:
                bad.append(f"{comp.name} (epilog without an Examples section)")
        assert not bad, f"group help without usage examples: {bad}"

    def test_every_command_help_shows_examples(self) -> None:
        """Every single-command tool's `--help` closes with an Examples block.

        The epilog is the only place a reader learns how the tool is actually
        invoked; a tool whose `_EPILOG` is defined but never wired into
        `typer.Typer(epilog=...)` prints the option list and nothing else.
        """
        from typer.models import DefaultPlaceholder

        bad = []
        for comp in BUILTIN_COMPONENTS:
            if comp.is_group:
                continue
            app = getattr(importlib.import_module(comp.module), comp.attr or "app", None)
            if comp.attr:
                epilog = comp.epilog
            elif app is not None:
                epilog = getattr(app.info, "epilog", None)
            else:
                continue
            if epilog is None or isinstance(epilog, DefaultPlaceholder):
                bad.append(comp.name)
                continue
            if "Examples:" not in epilog and "Example:" not in epilog:
                bad.append(f"{comp.name} (epilog without an Examples section)")
        assert not bad, f"command help without usage examples: {bad}"


class TestGroupWithoutSubcommand:
    def test_group_without_subcommand_is_help_on_stdout(self) -> None:
        """A bare group mirrors the bare root: help on stdout, exit 0.

        An explicit JSON request keeps the usage envelope instead:
        ``-o json <group>`` exits 2 with one ``usage`` object on stderr.
        """
        from typer_command_cache import cached_command, fresh_runner

        from rebrew.app.main import app as umbrella

        bad = []
        for comp in BUILTIN_COMPONENTS:
            if not comp.is_group:
                continue
            app = getattr(importlib.import_module(comp.module), comp.attr or "app", None)
            if app is None or app.registered_callback is not None:
                continue  # a group callback may run a default action
            # One cached build, cloned per invoke: fresh_command here
            # rebuilt the 262-node umbrella twice per group (~90 ms each).
            result = fresh_runner().invoke(cached_command(umbrella), [comp.name])
            if result.exit_code != 0 or "Usage:" not in result.stdout or result.stderr:
                bad.append((comp.name, result.exit_code, result.stderr[:80]))
            json_result = fresh_runner().invoke(cached_command(umbrella), ["-o", "json", comp.name])
            if json_result.exit_code != 2 or json_result.stdout:
                bad.append(
                    (f"{comp.name} (-o json)", json_result.exit_code, json_result.stdout[:80])
                )
        assert not bad, f"bare group must print help to stdout with exit 0: {bad}"

    def test_bare_root_without_subcommand(self) -> None:
        """Bare root mirrors a bare group in every format.

        ``-o json`` alone (no ``--help`` token) is a missing command:
        one ``usage`` envelope on stderr, exit 2, no text help on stdout.
        Explicit ``--help`` still prints text help in JSON mode.
        """
        from typer_command_cache import cached_command, fresh_runner

        from rebrew.app.main import app as umbrella

        runner = fresh_runner()
        root = cached_command(umbrella)
        json_result = runner.invoke(root, ["-o", "json"])
        assert json_result.exit_code == 2
        assert not json_result.stdout
        assert '"kind":"usage"' in json_result.stderr
        assert "Missing command" in json_result.stderr
        help_result = runner.invoke(root, ["-o", "json", "--help"])
        assert help_result.exit_code == 0
        assert "Usage:" in help_result.stdout
        bare_result = runner.invoke(root, [])
        assert bare_result.exit_code == 0
        assert "Usage:" in bare_result.stdout

    def test_invalid_root_output_rejected_beside_help(self) -> None:
        """``-o bogus --help`` is a usage error, never help for a bogus format."""
        from typer_command_cache import cached_command, fresh_runner

        from rebrew.app.main import app as umbrella

        for args in (
            ["-o", "bogus", "--help"],
            ["--output=bogus", "--help"],
            ["-o", "bogus", "status"],
        ):
            result = fresh_runner().invoke(cached_command(umbrella), list(args))
            assert result.exit_code == 2, args
            assert not result.stdout, args

    def test_root_output_without_value_reports_the_missing_argument(self) -> None:
        """``rebrew -o`` names the missing argument, not the format choices.

        The bare-root help append used to lend ``--help`` as the value, so
        the error claimed ``must be auto, text, or json`` for a flag that
        was never given one.
        """
        from typer_command_cache import cached_command, fresh_runner

        from rebrew.app.main import app as umbrella

        for args in (["-o"], ["--output"], ["-o", "json", "-o"]):
            result = fresh_runner().invoke(cached_command(umbrella), list(args))
            assert result.exit_code == 2, args
            assert "requires an argument" in result.output, args
            assert "must be auto, text, or json" not in result.output, args


class TestRowCountOptions:
    """A "how many rows" option rejects a negative value with exit 2.

    These options end in a Python slice, where ``-5`` silently keeps every
    row but the last five and still exits 0, so a script storing the report
    never learns that it is a tail.  ``0`` stays legal: several commands
    spell it "no cap".  The list is spelled out so a new such option is
    added here rather than shipped unvalidated.
    """

    #: (component, callback parameter name, flag)
    COUNT_OPTIONS = (
        ("todo", "count", "--limit"),
        ("similarity function", "top", "--limit"),
        ("similarity binary", "low", "--limit"),
        ("build check-data-placement", "limit", "--limit"),
        ("build check-text-placement", "limit", "--limit"),
        ("binary analyze", "top_strings", "--top-strings"),
        ("types recover", "limit", "--limit"),
        ("source import-related", "limit", "--limit"),
        ("source graph", "depth", "--depth"),
        ("match batch", "max_stubs", "--max-stubs"),
        ("skeleton", "batch", "--batch"),
        ("match partitions", "max_compiles", "--max-compiles"),
    )

    def test_negative_row_count_exits_2(self) -> None:
        import typer

        from rebrew.cli import EXIT_ERROR, require_non_negative

        with pytest.raises(typer.Exit) as exc_info:
            require_non_negative(-1, "--count")
        assert exc_info.value.exit_code == EXIT_ERROR
        assert require_non_negative(0, "--count") == 0

    def test_cross_import_rejects_negative_limit_before_loading_config(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import json

        from typer_command_cache import cached_command, fresh_runner

        from rebrew.app.main import app

        monkeypatch.chdir(tmp_path)
        result = fresh_runner().invoke(
            cached_command(app),
            ["source", "import-related", "--from", "OTHER", "--limit", "-1", "--json"],
        )
        assert result.exit_code == 2
        error = json.loads(result.stderr.strip().splitlines()[-1])["error"]
        assert "--limit" in error["message"]

    def test_every_count_option_is_validated(self) -> None:
        callbacks = {
            component if command == "main" else f"{component} {command}": fn
            for component, command, fn in _command_functions()
        }
        bad = []
        for comp, param, flag in self.COUNT_OPTIONS:
            assert comp in callbacks, f"{comp} is not a registered route"
            fn = callbacks[comp]
            info = _options(fn).get(param)
            if info is None or flag not in info.param_decls:
                bad.append((comp, param, flag))
                continue
            body = inspect.getsource(fn)
            if "require_non_negative" not in body and not (info.min is not None and info.min >= 0):
                bad.append((comp, param, "not validated by require_non_negative"))
        assert not bad, f"row-count option without a non-negative check: {bad}"


class TestScriptDispatch:
    """Every ``[project.scripts]`` target dispatches through the exit contract.

    ``run_standalone`` / ``run_cli`` turn SIGPIPE and Ctrl-C into 141/130 and
    a usage error into 2.  A bare ``app()`` skips all three, so the entry
    attribute's body is checked rather than its name; all commands now
    dispatch through the umbrella.
    """

    @staticmethod
    def _targets() -> list[tuple[str, Any]]:
        toml = _pyproject_text()
        out = []
        for script, module, attr in _SCRIPT_RE.findall(toml):
            out.append((script, getattr(importlib.import_module(module), attr)))
        return out

    def test_every_script_dispatches_through_the_exit_contract(self) -> None:
        targets = self._targets()
        assert targets, "no [project.scripts] entries found — the regex is stale"
        bad = []
        for script, fn in targets:
            body = inspect.getsource(fn)
            if "run_standalone(" not in body and "run_cli(" not in body:
                bad.append(f"{script}: {fn.__name__} does not call run_standalone/run_cli")
        assert not bad, (
            "script entry point bypasses the 141/130/2 exit contract:\n  " + "\n  ".join(bad)
        )

    def test_load_config_is_not_imported_from_cli(self) -> None:
        """Import ``load_config`` from ``rebrew.config`` (AGENTS.md, CLI conventions).

        ``rebrew.cli`` imports it to serve ``require_config()``, which leaves
        the name importable from the wrong module; nothing should take it.
        """
        from stmt_walk import iter_statements

        offenders = []
        scanned = 0
        package_files = _package_py_files()
        for path in package_files:
            scanned += 1
            text = package_py_text(path)
            if "load_config" not in text:
                continue
            tree = ast.parse(text)
            for node in iter_statements(tree):
                if isinstance(node, ast.ImportFrom) and node.module == "rebrew.cli":
                    names = [a.name for a in node.names if a.name == "load_config"]
                    if names:
                        offenders.append(f"{path.relative_to(ROOT)}")
        assert scanned > 100, f"scanned only {scanned} modules — the walk is broken"
        assert not offenders, f"import load_config from rebrew.config, not rebrew.cli: {offenders}"


class TestComposedHelp:
    """Nested help and examples must remain usable after route migrations."""

    def test_every_route_renders_help_and_version(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
    ) -> None:
        import contextlib
        import io

        from rebrew.app.main import app

        pages = composed_route_help(tmp_path_factory)
        builds: list[int] = []
        real_get_command = typer.main.get_command

        def _count_builds(typer_instance: Any) -> Any:
            builds.append(1)
            return real_get_command(typer_instance)

        monkeypatch.setattr(typer.main, "get_command", _count_builds)
        command = typer.main.get_command(app)
        pending = [((), command)]
        routes = set()
        while pending:
            path, current = pending.pop()
            routes.add(" ".join(path))
            exit_code, output = pages[" ".join(path)]
            assert exit_code == 0, (path, output)
            assert "\nExamples\n" in output, path
            assert "\nExit codes" in output, path
            out_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf), pytest.raises(SystemExit) as exited:
                command.main([*path, "--version"], prog_name="rebrew")
            assert exited.value.code == 0, (path, out_buf.getvalue())
            assert out_buf.getvalue().startswith("rebrew "), path
            for name, child in getattr(current, "commands", {}).items():
                pending.append(((*path, name), child))
        assert routes == set(pages)
        # Typer rebuilds the click tree and re-inspects callbacks on each
        # CliRunner.invoke; one build serves every route. The count ignores load.
        assert builds == [1]

    def test_help_examples_name_real_operations_flags_and_required_arguments(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rich.markup import render
        from typer_command_cache import cached_command

        from rebrew.app.main import app
        from rebrew.cli import add_global_options

        monkeypatch.chdir(tmp_path)
        # Clone, not the shared cache tree: this test monkeypatches params.
        root = add_global_options(cached_command(app))
        pending = [((), root)]
        commands = []
        while pending:
            path, current = pending.pop()
            commands.append((path, current))
            for name, child in getattr(current, "commands", {}).items():
                pending.append(((*path, name), child))
        # Parse examples without invoking callbacks or requiring their paths to
        # exist; types, choices, option arity and positionals use the real parser.
        for _, current in commands:
            context = typer._click.core.Context(current)
            for param in current.get_params(context):
                monkeypatch.setattr(param, "callback", None)
                if param.type_descriptor.is_path:
                    monkeypatch.setattr(param.type_descriptor.parameter_info, "exists", False)
        failures = []
        for path, current in commands:
            for line in render(current.epilog or "", emoji=False).plain.splitlines():
                line = line.strip()
                if line.startswith(("Examples:", "Example:")):
                    line = line.partition(":")[2].strip()
                if not line.startswith("rebrew "):
                    continue
                example = line.removeprefix("rebrew ").split("·", 1)[0]
                command = root
                words = shlex.split(example, comments=True)
                while words and hasattr(command, "commands") and not words[0].startswith("-"):
                    word = words.pop(0)
                    assert word in command.commands, (path, example, word)
                    command = command.commands[word]
                if set(words) & {"--help", "-h", "--version", "-V"}:
                    continue
                try:
                    with command.make_context("rebrew", words):
                        pass
                except typer._click.exceptions.ClickException as exc:
                    failures.append(f"{path}: rebrew {example}: {exc.format_message()}")
        assert failures == [], "\n".join(failures)
        assert list(tmp_path.iterdir()) == []


class TestStandaloneEvidenceCommands:
    def test_module_execution_registers_complete_commands(self, tmp_path: Path) -> None:
        """Standalone execution must print useful help without project state."""
        import subprocess
        import sys
        from concurrent.futures import ThreadPoolExecutor

        cases = [
            ("c_syntax.types_cli", ["contracts", "reconcile"]),
            ("source.binding", ["retire", "rebind"]),
            ("source.organize", ["review", "check"]),
            ("binary.inventory_repair", ["--reason", "--dry-run"]),
        ]

        def _run(case: tuple[str, list[str]]) -> tuple[str, list[str], Path, Any]:
            module, expected = case
            workdir = tmp_path / module.replace(".", "_")
            workdir.mkdir()
            result = subprocess.run(
                [sys.executable, "-m", f"rebrew.{module}", "--help"],
                cwd=workdir,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            return module, expected, workdir, result

        with ThreadPoolExecutor(max_workers=len(cases)) as pool:
            for module, expected, workdir, result in pool.map(_run, cases):
                assert result.returncode == 0, (module, result.stderr)
                assert all(word in result.stdout for word in expected), (module, result.stdout)
                assert list(workdir.iterdir()) == [], module
