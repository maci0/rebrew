"""clispec 0.3 document for the rebrew umbrella CLI.

The document is built from the live Typer command tree. It does not read a
project, a credential, or the network. ``schema`` is the only caller.
"""

from __future__ import annotations

import functools
lazy from copy import copy, deepcopy
lazy from types import UnionType
lazy from typing import Any, Union, get_args, get_origin

lazy import typer
lazy from rich.errors import MarkupError
lazy from rich.text import Text

lazy from rebrew import __version__
lazy from rebrew.cli import (
    BINDING_CONFLICT_KIND,
    CACHE_STATS_FIELDS,
    COMPILER_NOT_OFFERED_KIND,
    CONFLICTING_EXTERNS_KIND,
    DECOMPILER_NOT_AVAILABLE_KIND,
    DECOMPME_CONTEXT_CHANGED_KIND,
    NO_COLOR_HELP,
    NO_FUNCTIONS_KIND,
    NO_INPUT_HELP,
    QUIET_HELP,
    TOOLCHAIN_REJECTED_KIND,
    TTY_REQUIRED_KIND,
)

_OFFSET_PAGINATION = {"style": "offset", "offset_arg": "--offset", "limit_arg": "--limit"}

# Only verified full paths may be declared read-only. This includes cache fills
# but excludes optional writes such as binary forms --pack-res. Plugin commands
# cannot inherit retry or auto-approval guarantees from a familiar leaf name.
_READ_ONLY_PATHS = frozenset(
    {
        "binary crypto",
        "binary extract list",
        "binary fingerprints",
        "binary function",
        "binary imports list",
        "binary ne-compare",
        "binary pdb show",
        "binary pe",
        "binary preview-extents",
        "binary relocs",
        "binary resource compare",
        "binary score",
        "binary strings",
        "binary switches",
        "binary xrefs",
        "binsync diff",
        "blocker show",
        "build check",
        "build check-data-placement",
        "build check-exports",
        "build check-text-placement",
        "build check-tu-data",
        "build compare-objects",
        "build link-providers",
        "build order-sources",
        "cache stats",
        "cfg detect-crt show",
        "cfg effective",
        "cfg path",
        "cfg raw",
        "cfg show",
        "cfg target list",
        "coverage serve",
        "data audit-literals",
        "data bss",
        "data dispatch",
        "data layout audit",
        "data list",
        "data resolve",
        "data status",
        "dev refactor",
        "diagnose config",
        "diagnose drift",
        "diagnose gap",
        "diagnose probe",
        "diagnose stack",
        "doctor",
        "library inspect",
        "library list",
        "library presence",
        "library show",
        "metadata checkpoint",
        "match history",
        "orphans list",
        "schema",
        "similarity binary",
        "similarity function",
        "skills list",
        "skills show",
        "source check-readability",
        "source check-symbol-rewrites",
        "source findings",
        "source organize check",
        "source organize guards",
        "source organize review",
        "source security",
        "source units",
        "status",
        "sync summary",
        "todo",
        "toolchain check-updates",
        "toolchain detect",
        "toolchain list",
        "toolchain status",
        "types check",
        "types contracts",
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
        "source rehome",
        "types apply",
        "source rename",
        "binary repair-extents",
        "data move",
        "library remove",
        "orphans drop",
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
    # ``export decompme`` prompts for consent before anything leaves the
    # machine; ``--publish`` is that consent (``--dry-run`` never uploads).
    "export decompme": "--publish",
}

# ``coverage catalog`` prompts only for its opt-in ``--fix-sizes`` metadata
# write; the plain catalog read proceeds unattended in every mode, so a
# blanket ``confirmation_bypass_arg`` would promise a refusal that never
# happens. The conditional split is declared instead.
_CONDITIONAL_CONFIRMATION = {
    "coverage catalog": {"arg": "--fix-sizes", "bypass_arg": "--force"},
}

_REQUIRES_TTY = frozenset({"sync watch"})

# --watch modes run until interrupted on a terminal. Without one they refuse
# with tty_required (ensure_watch_terminal); with JSON they refuse the same
# way, since a watch loop has no single JSON document.
_WATCH_REQUIRES_TTY = frozenset({"test", "verify", "diff", "prove", "match run"})

# ``init`` keeps its established split: prompt on a terminal, proceed with
# defaults without one. ``confirmation_bypass_arg`` would promise a refusal
# that this command does not make, so the extension describes the exception.
_TTY_PROMPTS = {"init": "--no-wizard"}

# Established build/wire protocols pass another program's bytes through stdout.
# They cannot be re-encoded as a report without breaking their consumer; the
# global format flag still controls CLI-level error envelopes on stderr.
_OPAQUE_PATHS = {
    "build driver": "text/plain",
    "build warm-sessions": "application/octet-stream",
    "coverage progress-svg": "image/svg+xml",
    "ops call": "application/json",
    "ops serve": "application/octet-stream",
    "sync watch": "application/octet-stream",
    "toolchain execute-action": "application/json",
}

_REPORT_FIELDS = {
    "cfg path": {"path": "string"},
    "coverage serve": {"url": "string", "coverage_source": "string"},
    "metadata checkpoint": {
        "base": "string",
        "items": "array",
        "total": "integer",
        "failed": "integer",
        "unmeasured": "integer",
    },
    "skills show": {
        "name": "string",
        "description": "string",
        "path": "string",
        "origin": "string",
        "content": "string",
    },
    "types apply": {
        "file": "string",
        "function": "string",
        "param": "integer",
        "type": "string",
        "changed": "boolean",
        "dry_run": "boolean",
    },
}

_DATA_STATUS_OUTPUT = {
    "type": "object",
    "required": ["target", "total", "meaningful", "generated", "unnamed", "meaningful_percent"],
    "properties": {
        "target": {"type": "string"},
        "total": {"type": "integer"},
        "meaningful": {"type": "integer"},
        "generated": {"type": "integer"},
        "unnamed": {"type": "integer"},
        "meaningful_percent": {"type": "number"},
    },
}

_STATUS_OUTPUT = {
    "type": "object",
    "required": ["target", "binary", "arch", "functions", "status", "data"],
    "properties": {
        "target": {"type": "string"},
        "binary": {"type": "string"},
        "arch": {"type": "string"},
        "functions": {
            "type": "object",
            "properties": {"total": {"type": "integer"}, "covered": {"type": "integer"}},
            "required": ["total", "covered"],
        },
        "status": {"type": "object", "additionalProperties": {"type": "integer"}},
        "data": {"type": "object"},
        "embedded_data_bytes": {"type": "integer"},
        "embedded_data_matched_bytes": {"type": "integer"},
        "padding_bytes": {"type": ["integer", "null"]},
        "unattributed_bytes": {"type": ["integer", "null"]},
        "unattributed_ranges": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {"va": {"type": "string"}, "size": {"type": "integer"}},
                "required": ["va", "size"],
            },
        },
    },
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


def _prune_typer(app: typer.Typer, wanted: list[str], prefix: str = "") -> typer.Typer:
    """Shallow-copy *app* keeping only branches that can match *wanted*."""
    pruned = copy(app)
    kept_cmds = []
    for cmd in app.registered_commands:
        name = cmd.name
        if not name:
            kept_cmds.append(cmd)
            continue
        full = f"{prefix} {name}" if prefix else name
        if any(_matches(full, item) for item in wanted):
            kept_cmds.append(cmd)
    pruned.registered_commands = kept_cmds

    kept_groups = []
    for group in app.registered_groups:
        name = group.name
        sub = group.typer_instance
        if not isinstance(name, str) or not name or sub is None:
            kept_groups.append(group)
            continue
        full = f"{prefix} {name}" if prefix else name
        # Keep if any wanted path is inside this group, equals it, or is a prefix of it.
        if any(_matches(full, item) or item.startswith(full + " ") for item in wanted):
            if any(item.startswith(full + " ") for item in wanted) and not any(
                _matches(full, item) for item in wanted
            ):
                new_group = copy(group)
                new_group.typer_instance = _prune_typer(sub, wanted, full)
                kept_groups.append(new_group)
            else:
                kept_groups.append(group)
    pruned.registered_groups = kept_groups
    return pruned


def build_schema(
    root: typer.Typer, *, path: str | None = None, paths: list[str] | None = None
) -> dict[str, Any]:
    """Return the clispec document, optionally narrowed to one or more paths."""
    wanted = [path] if path else (paths or [])
    if wanted and root.registered_callback:
        # Typer reflects every parameter below the root. Keep implicit registrations
        # so Typer still resolves inferred names and flattened plugin groups.
        root = _prune_typer(root, wanted)
    click_root = typer.main.get_command(root)
    desc_cache: dict[Any, tuple[str, Any]] = {}
    # Filter before _command: building every entry then dropping most
    # wasted the per-command args/help work on commands a narrowed
    # ``--path`` schema never returns.
    commands = [
        _command(name, cmd, desc_cache=desc_cache)
        for name, cmd in _walk(click_root, "")
        if not wanted or any(_matches(name, item) for item in wanted)
    ]
    commands.sort(key=lambda item: item["name"])
    return {
        "clispec": "0.3",
        "name": "rebrew",
        "version": __version__,
        "description": "Compiler-in-the-loop decompilation workbench.",
        "output": {
            "tty": "text",
            "piped": "text",
            "streams": "text reports to stderr; JSON and data exports to stdout",
        },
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
            {
                "name": "--no-input",
                "type": "boolean",
                "default": False,
                "description": NO_INPUT_HELP,
            },
            {
                "name": "--no-color",
                "type": "boolean",
                "default": False,
                "description": NO_COLOR_HELP,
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
                "kind": "conflict",
                "exit_code": 2,
                "retryable": False,
                "description": "Existing configuration differs from the requested configuration.",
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
                "kind": NO_FUNCTIONS_KIND,
                "exit_code": 2,
                "retryable": False,
                "description": "Intake's discoverers found no function in the binary.",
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
                "kind": CONFLICTING_EXTERNS_KIND,
                "exit_code": 2,
                "retryable": False,
                "description": (
                    "A plain source merge was refused because the merged output "
                    "would carry incompatible prototype declarations for one "
                    "symbol. Nothing was written."
                ),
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


def _collect_typer_names(app: typer.Typer, prefix: str, out: set[str]) -> None:
    """Collect visible command paths from *app*, falling back to Click on implicit nodes."""
    if prefix and (
        getattr(app.registered_callback, "invoke_without_command", False)
        or getattr(app.info, "invoke_without_command", False)
    ):
        out.add(prefix)
    for cmd_info in app.registered_commands:
        if cmd_info.hidden:
            continue
        name = cmd_info.name
        if not name:
            click_cmd = typer.main.get_command(app)
            for path, _ in _walk(click_cmd, prefix):
                out.add(path)
            return
        out.add(f"{prefix} {name}" if prefix else name)
    for grp_info in app.registered_groups:
        if grp_info.hidden:
            continue
        name = grp_info.name
        sub = grp_info.typer_instance
        if not isinstance(name, str) or not name or sub is None:
            click_cmd = typer.main.get_command(app)
            for path, _ in _walk(click_cmd, prefix):
                out.add(path)
            return
        sub_prefix = f"{prefix} {name}" if prefix else name
        if getattr(grp_info, "invoke_without_command", False):
            out.add(sub_prefix)
        _collect_typer_names(sub, sub_prefix, out)


def command_names(root: typer.Typer) -> set[str]:
    """Every command path in *root*, without building any _command entry.

    The multi-path fallback in rebrew.schema_cmd needs only the name
    set to segment words; a full build_schema there paid a whole
    tree reflection per unmatched multi-word call.
    """
    names: set[str] = set()
    _collect_typer_names(root, "", names)
    return names


def _matches(name: str, path: str | None) -> bool:
    if not path:
        return True
    return name == path or name.startswith(path + " ")


def _walk(cmd: Any, prefix: str) -> list[tuple[str, Any]]:
    """Walk invocable commands. Typer groups are not ``click.Group`` instances."""
    from click import Context

    found: list[tuple[str, Any]] = []
    _walk_into(cmd, prefix, found, Context)
    return found


def _walk_into(cmd: Any, prefix: str, found: list[tuple[str, Any]], context_cls: Any) -> None:
    commands = getattr(cmd, "commands", None)
    if isinstance(commands, dict):
        if prefix and getattr(cmd, "invoke_without_command", False):
            found.append((prefix, cmd))
        ctx = context_cls(cmd, resilient_parsing=True)
        for name in cmd.list_commands(ctx):
            child = cmd.get_command(ctx, name)
            if child is None or getattr(child, "hidden", False):
                continue
            path = f"{prefix} {name}" if prefix else name
            _walk_into(child, path, found, context_cls)
        return
    if prefix:
        found.append((prefix, cmd))


def _effects(path: str) -> str:
    """What re-running *path* does. Writers are never reported as read_only."""
    if path in _IDEMPOTENT:
        return "idempotent"
    if path in _READ_ONLY_PATHS:
        return "read_only"
    return "non_idempotent"


# Unbounded collections: offset pagination plus a field selector. Each
# entry lists the projected fields in declaration order; the two
# placement checks paginate without projecting (empty stdout_schema).
_PAGINATED_FIELDS: dict[str, tuple[tuple[Any, ...], ...]] = {
    "binary extract list": (
        ("va", "string"),
        ("size", "integer"),
        ("name", "string"),
    ),
    "binary functions": (
        ("va", "string"),
        ("size", "integer"),
        ("name", "string"),
    ),
    "binary imports list": (
        ("dll", "string"),
        ("name", "string"),
        ("iat_va", "string"),
        ("ordinal", ("integer", "null")),
        ("hint_name_rva", ("string", "null")),
    ),
    "binary preview-extents": (
        ("va", "string"),
        ("size", ("integer", "null")),
        ("old_size", ("integer", "null")),
        ("state", "string"),
        ("add_missing", "boolean"),
        ("updates", "object"),
        ("retire", "array", {"type": "string"}),
    ),
    "binary strings": (
        ("va", "integer"),
        ("section", "string"),
        ("kind", "string"),
        ("size", "integer"),
        ("text", "string"),
        ("xrefs", "array", {"type": "object"}),
    ),
    "binary switches": (
        ("va", "string"),
        ("name", "string"),
        ("dispatches", "integer"),
        ("cases", "integer"),
    ),
    "binary xrefs": (
        ("kind", "string"),
        ("from_va", "integer"),
        ("instruction", ("string", "null")),
    ),
    "data list": (
        ("name", "string"),
        ("va", "string"),
        ("type", "string"),
        ("section", "string"),
    ),
    "diagnose config": (
        ("source", "string"),
        ("functions", "array", {"type": "object"}),
    ),
    "library crt-match": (
        ("module", "string"),
        ("name", "string"),
        ("file", "string"),
        ("line", "integer"),
        ("is_asm", "boolean"),
    ),
    "library identify": (
        ("va", "string"),
        ("name", "string"),
        ("module", "string"),
        ("kind", "string"),
        ("confidence", "number"),
        ("modules", "array"),
        ("more_modules", "integer"),
        ("names", "array"),
        ("source_ref", "string"),
    ),
    "library inspect": (
        ("member", "string"),
        ("kind", "string"),
        ("dll", "string"),
        ("symbol", "string"),
        ("type", "string"),
        ("import_name", "string"),
        ("ordinal", "integer"),
        ("hint", "integer"),
        ("defines", "array"),
        ("sections", "array"),
        ("defined", "array"),
        ("common", "array"),
        ("aliases", "array"),
        ("undefined", "array"),
        ("how", "string"),
    ),
    "library list": (
        ("cflags", "string"),
        ("file", "string"),
        ("library", "string"),
        ("presets", "array", {"type": "string"}),
        ("toolchain", "string"),
    ),
    "library presence": (
        ("symbol", "string"),
        ("verdict", "string"),
        ("va", ("string", "null")),
        ("ratio", ("number", "null")),
        ("fixed_matched", "integer"),
        ("fixed_total", "integer"),
    ),
    "match solutions": (
        ("target", "string"),
        ("symbol", "string"),
        ("size", "integer"),
        ("cflags", "string"),
        ("score", ("number", "null")),
        ("solved_at", "string"),
        ("va", "string"),
        ("matched", "boolean"),
        ("ts", "string"),
        ("generations", "integer"),
        ("source_file", "string"),
    ),
    "orphans list": (
        ("module", "string"),
        ("va", "string"),
        ("store", "string"),
        ("status", "string"),
    ),
    "recommend": (
        ("kind", "string"),
        ("cluster_id", "integer"),
        ("confidence", "number"),
        ("command", "string"),
        ("files", "array", {"type": "string"}),
        ("functions", "array", {"type": "object"}),
        ("evidence", "array", {"type": "string"}),
        ("applyable", "boolean"),
    ),
    "skills list": (
        ("name", "string"),
        ("description", "string"),
        ("origin", "string"),
    ),
    "source check-symbol-rewrites": (
        ("file", "string"),
        ("state", "string"),
        ("detail", "string"),
        ("symbol", "string"),
        ("target", "string"),
    ),
    "source findings": (
        ("doc", "string"),
        ("line", "integer"),
        ("va", "array", {"type": "string"}),
        ("section", "string"),
        ("text", "string"),
        ("context", "array", {"type": "object"}),
    ),
    "source security": (
        ("rule", "string"),
        ("cwe", "string"),
        ("severity", "string"),
        ("confidence", "string"),
        ("file", "string"),
        ("line", "integer"),
        ("function", "string"),
        ("snippet", "string"),
        ("message", "string"),
    ),
    "source units": (
        ("path", "string"),
        ("string_va", "integer"),
        ("section", "string"),
        ("references", "array", {"type": "object"}),
    ),
    "todo": (
        ("category", "string"),
        ("roi_score", "number"),
        ("va", "string"),
        ("name", "string"),
        ("size", "integer"),
        ("filename", "string"),
        ("description", "string"),
        ("command", "string"),
        ("byte_delta", "integer"),
        ("difficulty", "integer"),
        ("status", "string"),
        ("match_percent", "number"),
        ("mutations", "array", {"type": "string"}),
        ("blocker", "string"),
        ("impact_bytes", "integer"),
        ("affected_functions", "integer"),
    ),
    "toolchain list": (
        ("binary", "string"),
        ("description", "string"),
        ("docker", "boolean"),
        ("flags_style", "string"),
        ("host_path", ("string", "null")),
        ("image", "string"),
        ("name", "string"),
        ("obj_ext", "string"),
        ("origin", "string"),
        ("runtime", "string"),
        ("withdrawn", ("string", "null")),
    ),
}
_PAGINATED_NO_FIELDS = frozenset(["build check-data-placement", "build check-text-placement"])


def _output_fields(spec: tuple[tuple[Any, ...], ...]) -> list[dict[str, Any]]:
    fields: list[dict[str, Any]] = []
    for item in spec:
        field: dict[str, Any] = {"name": item[0], "type": item[1]}
        if len(item) > 2:
            field["items"] = item[2]
        fields.append(field)
    return fields


def _command(
    path: str, cmd: Any, *, desc_cache: dict[Any, tuple[str, Any]] | None = None
) -> dict[str, Any]:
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
        # A stream is neither a single document nor an unbounded
        # collection; declare that instead of omitting cardinality.
        entry["cardinality"] = "stream"
    elif path in _PAGINATED_FIELDS:
        entry["cardinality"] = "unbounded"
        entry["pagination"] = dict(_OFFSET_PAGINATION)
        entry["fields_arg"] = "--fields"
        entry["output_fields"] = _output_fields(_PAGINATED_FIELDS[path])
    elif path in _PAGINATED_NO_FIELDS:
        entry["cardinality"] = "unbounded"
        entry["pagination"] = dict(_OFFSET_PAGINATION)
        entry["fields_arg"] = "--fields"
        entry["stdout_schema"] = {}
    elif path == "cfg target list":
        entry["cardinality"] = "bounded"
        entry["output_fields"] = [
            {"name": "name", "type": "string"},
            {"name": "binary", "type": "string"},
            {"name": "arch", "type": "string"},
            {"name": "default", "type": "boolean"},
        ]
    elif path == "cache stats":
        entry["cardinality"] = "single"
        entry["fields_arg"] = "--fields"
        entry["output_fields"] = [
            {"name": name, "type": kind} for name, kind in CACHE_STATS_FIELDS.items()
        ]
    elif path in _REPORT_FIELDS:
        entry["cardinality"] = "single"
        entry["output_fields"] = [
            {"name": name, "type": kind} for name, kind in _REPORT_FIELDS[path].items()
        ]
    elif path in {"status", "data status"}:
        # Deepcopy: the returned document must not alias the module-level
        # schema dicts, or a caller mutating its copy (or a concurrent
        # reader racing that mutation) corrupts every later build.
        report = deepcopy(_STATUS_OUTPUT if path == "status" else _DATA_STATUS_OUTPUT)
        entry["cardinality"] = "single"
        entry["stdout_schema"] = {
            "anyOf": [
                report,
                {
                    "type": "object",
                    "required": ["targets"],
                    "properties": {
                        "targets": {
                            "type": "object",
                            "additionalProperties": {
                                "anyOf": [
                                    report,
                                    {"type": "object", "required": ["error"]},
                                    {"type": "null"},
                                ],
                            },
                        },
                    },
                },
                {
                    "type": "object",
                    "required": ["items", "total", "default_target"],
                    "properties": {
                        "items": {"type": "array", "items": {"type": "string"}},
                        "total": {"type": "integer"},
                        "default_target": {"type": "string"},
                    },
                },
            ],
        }
    elif path == "schema":
        entry["cardinality"] = "single"
        properties = {
            "clispec": {"const": "0.3"},
            "name": {"const": "rebrew"},
            "version": {"type": "string"},
            "output": {"type": "object"},
            "global_args": {"type": "array"},
            "commands": {"type": "array"},
            "errors": {"type": "array"},
            "outcomes": {"type": "array"},
        }
        entry["stdout_schema"] = {
            "type": "object",
            "properties": properties,
            "required": list(properties),
        }
    else:
        entry["cardinality"] = "single"
        entry["stdout_schema"] = {}
    params = getattr(cmd, "params", ())
    if path in _REQUIRES_TTY:
        entry["requires_tty"] = True
    elif path in _WATCH_REQUIRES_TTY and any("--watch" in getattr(p, "opts", ()) for p in params):
        entry["x-rebrew-watch-tty"] = {
            "arg": "--watch",
            "tty": "run",
            "non_tty": "refuse",
            "error_kind": TTY_REQUIRED_KIND,
        }
    if path in _TTY_PROMPTS:
        entry["x-rebrew-interaction"] = {
            "tty": "prompt",
            "non_tty": "proceed",
            "bypass_arg": _TTY_PROMPTS[path],
        }
    args = _args(cmd, params=params, desc_cache=desc_cache)
    if args:
        entry["args"] = args
    bypass = _CONFIRMATION.get(path)
    if bypass is not None and any(bypass in getattr(p, "opts", ()) for p in params):
        entry["confirmation_bypass_arg"] = bypass
    conditional = _CONDITIONAL_CONFIRMATION.get(path)
    if conditional is not None and any(
        conditional["arg"] in getattr(p, "opts", ()) for p in params
    ):
        entry["x-rebrew-conditional-confirmation"] = dict(conditional)
    return entry


@functools.lru_cache(maxsize=512)
def _plain(text: str) -> str:
    if not text:
        return ""
    # Most help strings carry no Rich markup; skip Text.from_markup then.
    # Strings without "[" cannot carry Rich tags or escapes, so the
    # characters after whitespace collapse match Text.from_markup(...).plain
    # on the same input (one normalize path for both arms).
    if "[" not in text:
        plain = text
    else:
        try:
            plain = Text.from_markup(text).plain
        except MarkupError:
            plain = text
    return " ".join(plain.split())


def _descriptor_info(
    descriptor: Any, desc_cache: dict[Any, tuple[str, Any]] | None
) -> tuple[str, Any]:
    """Return ``(scalar_type, choices)`` for a Typer ``TypeDescriptor``."""
    cache_key: Any = None
    if desc_cache is not None:
        annotation_raw = descriptor.annotation
        try:
            cache_key = (type(descriptor), annotation_raw)
            cached = desc_cache.get(cache_key)
        except TypeError:
            cache_key = None
            cached = None
        if cached is not None:
            return cached
    if descriptor.is_path:
        scalar = "path"
    else:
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
            scalar = "boolean"
        elif annotation is int:
            scalar = "integer"
        elif annotation is float:
            scalar = "number"
        elif isinstance(annotation, type):
            if issubclass(annotation, bool):
                scalar = "boolean"
            elif issubclass(annotation, int):
                scalar = "integer"
            elif issubclass(annotation, float):
                scalar = "number"
            else:
                scalar = "string"
        else:
            scalar = "string"
    result = (scalar, descriptor.choices)
    if desc_cache is not None and cache_key is not None:
        desc_cache[cache_key] = result
    return result


def _args(
    cmd: Any,
    *,
    params: Any = None,
    desc_cache: dict[Any, tuple[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    rendered: list[dict[str, Any]] = []
    if params is None:
        params = getattr(cmd, "params", ())
    for param in params:
        opts = getattr(param, "opts", ()) or ()
        if opts and all(opt in _HELP_OPTS for opt in opts):
            continue
        # Skip the umbrella log flag (not exposed), not a command's own.
        if not getattr(param, "expose_value", True) and any(
            opt in _INJECTED_LOG_OPTS for opt in opts
        ):
            continue
        name = opts[0] if opts else (param.name or "arg")
        descriptor = getattr(param, "type_descriptor", None)
        desc_info = _descriptor_info(descriptor, desc_cache) if descriptor is not None else None
        spec: dict[str, Any] = {
            "name": name,
            "type": _arg_type(param, desc_scalar=desc_info[0] if desc_info is not None else None),
        }
        if len(opts) > 1:
            for opt in opts[1:]:
                if len(opt) == 2 and opt.startswith("-") and opt not in _HELP_OPTS:
                    spec["short"] = opt
                    break
        secondary = getattr(param, "secondary_opts", ()) or ()
        if secondary:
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
        if desc_info is not None and desc_info[1] is not None:
            choices = desc_info[1]
        if choices:
            spec["enum"] = [choice for choice in choices if _json_default(choice) is not _OMIT]
        raw_help = getattr(param, "help", "")
        if raw_help:
            help_text = _plain(raw_help if isinstance(raw_help, str) else str(raw_help))
            if help_text:
                spec["description"] = help_text
        rendered.append(spec)
    return rendered


def _arg_type(param: Any, *, desc_scalar: str | None = None) -> str:
    scalar = _scalar_type(param, desc_scalar=desc_scalar)
    multiple = bool(getattr(param, "multiple", False))
    nargs = getattr(param, "nargs", 1)
    if multiple or (isinstance(nargs, int) and nargs < 0):
        return f"{scalar}[]"
    return scalar


def _scalar_type(param: Any, *, desc_scalar: str | None = None) -> str:
    if getattr(param, "is_flag", False):
        return "boolean"
    param_type = getattr(param, "type", None)
    if param_type is not None:
        type_name = type(param_type).__name__.lower()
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
    if desc_scalar is not None:
        return desc_scalar
    descriptor = getattr(param, "type_descriptor", None)
    if descriptor is None:
        return "string"
    return _descriptor_info(descriptor, None)[0]


#: Identity sentinel telling :func:`_json_default`'s callers to omit a field.
_OMIT = object()


def _json_default(value: Any) -> Any:
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return _OMIT
