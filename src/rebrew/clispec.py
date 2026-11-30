"""clispec 0.3 document for the rebrew umbrella CLI.

The document is built from the live Typer command tree. It does not read a
project, a credential, or the network. ``schema`` is the only caller.
"""

from __future__ import annotations

lazy from copy import copy
lazy from types import UnionType
lazy from typing import Any, Union, get_args, get_origin

lazy import typer
lazy from rich.errors import MarkupError
lazy from rich.text import Text

lazy from rebrew import __version__
lazy from rebrew.cli import (
    BINDING_CONFLICT_KIND,
    COMPILER_NOT_OFFERED_KIND,
    DECOMPILER_NOT_AVAILABLE_KIND,
    DECOMPME_CONTEXT_CHANGED_KIND,
    QUIET_HELP,
    TOOLCHAIN_REJECTED_KIND,
    TTY_REQUIRED_KIND,
)

# Leaves whose commands only report state. A full path in _WRITING_PATHS
# writes even when its leaf is in this set: the path is the command, not
# the last word. Anything else is non-idempotent unless named in
# _IDEMPOTENT. This tree does not accept an idempotency key, so a retry
# is not declared safe.
_READ_ONLY_LEAVES = frozenset(
    {
        "analyze",
        "check",
        "compare",
        "crypto",
        "describe",
        "diff",
        "doctor",
        "dump",
        "explain",
        "findings",
        "fingerprints",
        "forms",
        "function",
        "functions",
        "info",
        "inspect",
        "lint",
        "list",
        "lookup",
        "ne-compare",
        "pe",
        "preview",
        "query",
        "relocs",
        "review",
        "schema",
        "score",
        "search",
        "show",
        "stats",
        "status",
        "strings",
        "switches",
        "todo",
        "xrefs",
    }
)

# These edits already exit 0 when the requested state is in place and report
# ``changed`` in JSON. Do not add a command here without that field.
_IDEMPOTENT = frozenset(
    {
        "cfg target add",
        "cfg target remove",
        "cfg module add",
        "cfg module remove",
        "types apply",
    }
)

# Full paths that are read-only even though their leaf is not in
# _READ_ONLY_LEAVES: coverage serve only serves read-only metadata.
# cfg path/effective/raw, data bss/dispatch, and similarity binary only
# report state; their leaves (path, effective, raw, bss, dispatch, binary)
# are too generic to list globally.
# Full paths whose commands only report state, have no --output/--dry-run
# write path, and have no fix/write flag. verified against --help for each.
_READ_ONLY_PATHS = frozenset(
    {
        "binsync summary",
        "build check-data-placement",
        "build check-exports",
        "build check-text-placement",
        "build check-tu-data",
        "build order-sources",
        "cfg effective",
        "cfg path",
        "cfg raw",
        "coverage serve",
        "data audit-literals",
        "data bss",
        "data dispatch",
        "data layout audit",
        "dev refactor",
        "diagnose config",
        "diagnose drift",
        "diagnose gap",
        "diagnose probe",
        "diagnose stack",
        "library presence",
        "match history",
        "similarity binary",
        "source organize guards",
        "source security",
        "source units",
        "sync summary",
        "toolchain detect",
        "types contracts",
    }
)

# Full paths that write. Leaf classification called them read_only.
# ``lint --fix`` and ``diff --fix-blocker`` edit metadata or source.
# ``binary extract show`` writes a .bin file. ``binary asm show`` writes
# when invoked as nasm --inline-c --output (the file, and the metadata
# identity). ``binsync diff`` stays read_only: only the path ``diff`` writes.
# ``binary analyze``, ``binary functions``, ``binary resource extract``,
# ``binary unpack-lzexe`` and ``decompile`` write only when --output is
# given; the default is stdout text/JSON. ``coverage serve`` only serves
# read-only metadata, so it stays read_only despite its server name.
# ``diagnose near --fix-blocker`` and ``coverage catalog --fix-sizes``
# write metadata; their --dry-run/--force modes are the preview/bypass.
# ``match solutions --backup`` writes a copy and ``--restore`` replaces the
# GA log; without them it only reads.
_WRITING_PATHS = frozenset(
    {
        "binary analyze",
        "binary asm show",
        "binary extract show",
        "binary functions",
        "binary resource extract",
        "binary unpack-lzexe",
        "build sweep-link-flags",
        "coverage catalog",
        "decompile",
        "diagnose near",
        "diff",
        "lint",
        "match solutions",
    }
)

# Commands that prompt on a terminal and refuse without one unless this flag
# is set. The flag is also what JSON mode requires instead of prompting.
_CONFIRMATION = {
    "source merge": "--force",
    "source split": "--force",
    "cache clear": "--force",
    "cfg target remove": "--force",
    "cfg module remove": "--force",
    "coverage catalog": "--force",
}

_REQUIRES_TTY = frozenset({"sync watch"})

# ``init`` keeps its established split: prompt on a terminal, proceed with
# defaults without one. ``confirmation_bypass_arg`` would promise a refusal
# that this command does not make, so the extension describes the exception.
_TTY_PROMPTS = {"init": "--no-wizard"}

# Established build/wire protocols pass another program's bytes through stdout.
# They cannot be re-encoded as a report without breaking their consumer; the
# global format flag still controls CLI-level error envelopes on stderr.
_OPAQUE_PATHS = {
    "build driver": "text/plain",
    "ops call": "application/json",
}

_RETRY_NOTE = (
    " No idempotency key is accepted, so a retry is not a safe substitute for"
    " knowing whether the first run finished."
)

_HELP_OPTS = frozenset({"--help", "-h"})
# Copied onto every command by add_global_options, with expose_value left
# false. A command that declares the same spelling keeps it: lint --quiet
# suppresses warnings and changes the lint report, and is not this flag.
_INJECTED_LOG_OPTS = frozenset({"--version", "-V", "--verbose", "-v", "--quiet", "-q"})


def build_schema(root: typer.Typer, *, path: str | None = None) -> dict[str, Any]:
    """Return the clispec document, optionally narrowed to *path*."""
    if path and root.registered_callback:
        # Typer reflects every parameter below the root. Keep implicit registrations
        # so Typer still resolves inferred names and flattened plugin groups.
        name = path.partition(" ")[0]
        root = copy(root)
        root.registered_commands = [
            cmd for cmd in root.registered_commands if not cmd.name or cmd.name == name
        ]
        root.registered_groups = [
            group
            for group in root.registered_groups
            if not isinstance(group.name, str) or not group.name or group.name == name
        ]
    click_root = typer.main.get_command(root)
    commands = [_command(name, cmd) for name, cmd in _walk(click_root, "") if _matches(name, path)]
    commands.sort(key=lambda item: item["name"])
    return {
        "clispec": "0.3",
        "name": "rebrew",
        "version": __version__,
        "description": "Compiler-in-the-loop decompilation workbench.",
        "output": {"tty": "text", "piped": "text"},
        "global_args": [
            {
                "name": "--output",
                "short": "-o",
                "type": "string",
                "enum": ["auto", "text", "json"],
                "default": "auto",
                "description": (
                    "Format selected before the subcommand. auto stays text,"
                    " including when stdout is not a terminal. json requests JSON."
                    " A command's own --output after the command name is a destination path."
                    " --json is an argument of the commands that declare it, and is"
                    " rejected before the command. --output text wins over that --json."
                ),
            },
            {
                "name": "--verbose",
                "short": "-v",
                "type": "count",
                "default": 0,
                "description": "Increase log verbosity (-v: info, -vv: debug).",
            },
            {
                "name": "--quiet",
                "short": "-q",
                "type": "boolean",
                "default": False,
                "description": QUIET_HELP,
            },
            {
                "name": "--version",
                "short": "-V",
                "type": "boolean",
                "default": False,
                "description": "Show version and exit.",
            },
        ],
        "commands": commands,
        "errors": [
            {
                "kind": "usage",
                "exit_code": 2,
                "retryable": False,
                "description": "The invocation was rejected before the command ran.",
            },
            {
                "kind": "failure",
                "exit_code": 2,
                "retryable": False,
                "description": "The command could not finish.",
            },
            {
                "kind": BINDING_CONFLICT_KIND,
                "exit_code": 2,
                "retryable": False,
                "description": "A function record and its source anchor name different functions.",
            },
            {
                "kind": COMPILER_NOT_OFFERED_KIND,
                "exit_code": 2,
                "retryable": False,
                "description": "The selected compiler is not offered by the execution service.",
            },
            {
                "kind": DECOMPILER_NOT_AVAILABLE_KIND,
                "exit_code": 2,
                "retryable": False,
                "description": "No configured decompiler backend can run in this environment.",
            },
            {
                "kind": DECOMPME_CONTEXT_CHANGED_KIND,
                "exit_code": 2,
                "retryable": False,
                "description": "The context changed since the preview. Preview it again.",
            },
            {
                "kind": TOOLCHAIN_REJECTED_KIND,
                "exit_code": 2,
                "retryable": False,
                "description": (
                    "The toolchain ran and rejected the source; the message carries "
                    "its diagnostics. A toolchain that could not run is a failure."
                ),
            },
            {
                "kind": "confirmation_required",
                "exit_code": 2,
                "retryable": False,
                "description": "A confirmation prompt had no terminal. The hint names the bypass flag.",
            },
            {
                "kind": TTY_REQUIRED_KIND,
                "exit_code": 2,
                "retryable": False,
                "description": "The command needs a terminal and stdin is not a terminal.",
            },
            {
                "kind": "interrupted",
                "exit_code": 130,
                "retryable": False,
                "description": "The command was interrupted (Ctrl+C).",
            },
            {
                "kind": "sigpipe",
                "exit_code": 141,
                "retryable": False,
                "description": "The output pipe closed before the command finished writing.",
            },
        ],
        "outcomes": [
            {
                "code": 1,
                "name": "mismatch",
                "description": ("A check found a difference or a failed match. Not an error."),
            }
        ],
    }


def _matches(name: str, path: str | None) -> bool:
    if not path:
        return True
    return name == path or name.startswith(path + " ")


def _walk(cmd: Any, prefix: str) -> list[tuple[str, Any]]:
    """Walk invocable commands. Typer groups are not ``click.Group`` instances."""
    from click import Context

    found: list[tuple[str, Any]] = []
    commands = getattr(cmd, "commands", None)
    if isinstance(commands, dict):
        if prefix and getattr(cmd, "invoke_without_command", False):
            found.append((prefix, cmd))
        ctx = Context(cmd, resilient_parsing=True)
        for name in cmd.list_commands(ctx):
            child = cmd.get_command(ctx, name)
            if child is None or getattr(child, "hidden", False):
                continue
            path = f"{prefix} {name}".strip()
            found.extend(_walk(child, path))
        return found
    if prefix:
        found.append((prefix, cmd))
    return found


def _effects(path: str) -> str:
    """What re-running *path* does. Writers are never reported as read_only."""
    if path in _IDEMPOTENT:
        return "idempotent"
    if path in _WRITING_PATHS:
        return "non_idempotent"
    if path in _READ_ONLY_PATHS:
        return "read_only"
    leaf = path.rsplit(maxsplit=1)[-1]
    if leaf in _READ_ONLY_LEAVES:
        return "read_only"
    return "non_idempotent"


def _command(path: str, cmd: Any) -> dict[str, Any]:
    effects = _effects(path)
    description = _plain(str(cmd.help or cmd.short_help or path)) or path
    if effects == "non_idempotent":
        description += _RETRY_NOTE
    entry: dict[str, Any] = {
        "name": path,
        "description": description,
        "effects": effects,
    }
    media_type = _OPAQUE_PATHS.get(path)
    if media_type is not None:
        entry["output_kind"] = "opaque"
        entry["media_type"] = media_type
    elif path == "skills list":
        entry["cardinality"] = "bounded"
        entry["output_fields"] = [
            {"name": "name", "type": "string"},
            {"name": "description", "type": "string"},
            {"name": "origin", "type": "string"},
        ]
    elif path == "todo":
        entry["cardinality"] = "unbounded"
        entry["pagination"] = {"style": "offset", "offset_arg": "--offset", "limit_arg": "--limit"}
        entry["fields_arg"] = "--fields"
        entry["output_fields"] = [
            {"name": "category", "type": "string"},
            {"name": "roi_score", "type": "number"},
            {"name": "va", "type": "string"},
            {"name": "name", "type": "string"},
            {"name": "size", "type": "integer"},
            {"name": "filename", "type": "string"},
            {"name": "description", "type": "string"},
            {"name": "command", "type": "string"},
            {"name": "byte_delta", "type": "integer"},
            {"name": "difficulty", "type": "integer"},
            {"name": "status", "type": "string"},
            {"name": "match_percent", "type": "number"},
            {"name": "mutations", "type": "array", "items": {"type": "string"}},
            {"name": "blocker", "type": "string"},
            {"name": "impact_bytes", "type": "integer"},
            {"name": "affected_functions", "type": "integer"},
        ]
    elif path == "binary functions":
        entry["cardinality"] = "unbounded"
        entry["pagination"] = {"style": "offset", "offset_arg": "--offset", "limit_arg": "--limit"}
        entry["fields_arg"] = "--fields"
        entry["output_fields"] = [
            {"name": "va", "type": "string"},
            {"name": "size", "type": "integer"},
            {"name": "name", "type": "string"},
        ]
    elif path == "cfg target list":
        entry["cardinality"] = "bounded"
        entry["output_fields"] = [
            {"name": "name", "type": "string"},
            {"name": "binary", "type": "string"},
            {"name": "arch", "type": "string"},
            {"name": "default", "type": "boolean"},
        ]
    else:
        entry["cardinality"] = "single"
        entry["stdout_schema"] = {}
    if path in _REQUIRES_TTY:
        entry["requires_tty"] = True
    if path in _TTY_PROMPTS:
        entry["x-rebrew-interaction"] = {
            "tty": "prompt",
            "non_tty": "proceed",
            "bypass_arg": _TTY_PROMPTS[path],
        }
    args = _args(cmd)
    if args:
        entry["args"] = args
    bypass = _CONFIRMATION.get(path)
    if bypass is not None and _has_flag(cmd, bypass):
        entry["confirmation_bypass_arg"] = bypass
    return entry


def _plain(text: str) -> str:
    try:
        plain = Text.from_markup(text).plain
    except MarkupError:
        plain = text
    return " ".join(plain.split())


def _has_flag(cmd: Any, flag: str) -> bool:
    return any(flag in getattr(param, "opts", ()) for param in getattr(cmd, "params", ()))


def _injected_log_flag(param: Any, opts: list[str]) -> bool:
    """True when *param* is the umbrella log flag, not the command's own."""
    if getattr(param, "expose_value", True):
        return False
    return any(opt in _INJECTED_LOG_OPTS for opt in opts)


def _args(cmd: Any) -> list[dict[str, Any]]:
    rendered: list[dict[str, Any]] = []
    for param in getattr(cmd, "params", ()):
        opts = list(getattr(param, "opts", ()) or ())
        secondary = list(getattr(param, "secondary_opts", ()) or ())
        if opts and all(opt in _HELP_OPTS for opt in opts):
            continue
        if _injected_log_flag(param, opts):
            continue
        name = opts[0] if opts else (param.name or "arg")
        spec: dict[str, Any] = {"name": name, "type": _arg_type(param)}
        shorts = [
            opt
            for opt in opts[1:]
            if len(opt) == 2 and opt.startswith("-") and opt not in _HELP_OPTS
        ]
        if shorts:
            spec["short"] = shorts[0]
        negatives = [opt for opt in secondary if opt not in opts and opt not in _HELP_OPTS]
        if len(negatives) == 1:
            spec["negative"] = negatives[0]
        elif negatives:
            spec["negative"] = negatives
        if getattr(param, "required", False):
            spec["required"] = True
        default = _json_default(getattr(param, "default", None))
        if default is not _OMIT:
            spec["default"] = default
        choices = getattr(getattr(param, "type", None), "choices", None)
        descriptor = getattr(param, "type_descriptor", None)
        if descriptor is not None and descriptor.choices is not None:
            choices = descriptor.choices
        if choices:
            spec["enum"] = [choice for choice in choices if _json_default(choice) is not _OMIT]
        help_text = _plain(str(getattr(param, "help", "") or ""))
        if help_text:
            spec["description"] = help_text
        rendered.append(spec)
    return rendered


def _arg_type(param: Any) -> str:
    scalar = _scalar_type(param)
    multiple = bool(getattr(param, "multiple", False))
    nargs = getattr(param, "nargs", 1)
    if multiple or (isinstance(nargs, int) and nargs < 0):
        return f"{scalar}[]"
    return scalar


def _scalar_type(param: Any) -> str:
    if getattr(param, "is_flag", False):
        return "boolean"
    type_name = type(getattr(param, "type", None)).__name__.lower()
    if "bool" in type_name:
        return "boolean"
    if "int" in type_name:
        return "integer"
    if "float" in type_name:
        return "number"
    if "path" in type_name or "file" in type_name:
        return "path"
    # Typer 0.29 builds its Click-compatible parameter lazily, so ``param.type``
    # does not exist while the schema is introspected. Read the same resolved
    # annotation Typer coerces with instead of declaring every value as string.
    descriptor = getattr(param, "type_descriptor", None)
    if descriptor is None:
        return "string"
    if descriptor.is_path:
        return "path"
    annotation = descriptor.annotation
    origin = get_origin(annotation)
    if origin is list and (args := get_args(annotation)):
        annotation = args[0]
        origin = get_origin(annotation)
    if origin in (Union, UnionType):
        non_null = tuple(arg for arg in get_args(annotation) if arg is not type(None))
        if len(non_null) == 1:
            annotation = non_null[0]
            origin = get_origin(annotation)
    if annotation is bool:
        return "boolean"
    if annotation is int:
        return "integer"
    if annotation is float:
        return "number"
    if isinstance(annotation, type):
        if issubclass(annotation, bool):
            return "boolean"
        if issubclass(annotation, int):
            return "integer"
        if issubclass(annotation, float):
            return "number"
    return "string"


#: Identity sentinel telling :func:`_json_default`'s callers to omit a field.
_OMIT = object()


def _json_default(value: Any) -> Any:
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return _OMIT
