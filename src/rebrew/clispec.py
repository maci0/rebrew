"""clispec 0.3 document for the rebrew umbrella CLI.

The document is built from the live Typer command tree. It does not read a
project, a credential, or the network. ``schema`` is the only caller.
"""

from __future__ import annotations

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


def build_schema(
    root: typer.Typer, *, path: str | None = None, paths: list[str] | None = None
) -> dict[str, Any]:
    """Return the clispec document, optionally narrowed to one or more paths."""
    wanted = [path] if path else (paths or [])
    if wanted and root.registered_callback:
        # Typer reflects every parameter below the root. Keep implicit registrations
        # so Typer still resolves inferred names and flattened plugin groups.
        names = {item.partition(" ")[0] for item in wanted}
        root = copy(root)
        root.registered_commands = [
            cmd for cmd in root.registered_commands if not cmd.name or cmd.name in names
        ]
        root.registered_groups = [
            group
            for group in root.registered_groups
            if not isinstance(group.name, str) or not group.name or group.name in names
        ]
    click_root = typer.main.get_command(root)
    # Filter before _command: building every entry then dropping most
    # wasted the per-command args/help work on commands a narrowed
    # ``--path`` schema never returns.
    commands = [
        _command(name, cmd)
        for name, cmd in _walk(click_root, "")
        if not wanted or any(_matches(name, item) for item in wanted)
    ]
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


def command_names(root: typer.Typer) -> set[str]:
    """Every command path in *root*, without building any _command entry.

    The multi-path fallback in rebrew.schema_cmd needs only the name
    set to segment words; a full build_schema there paid a whole
    tree reflection per unmatched multi-word call.
    """
    click_root = typer.main.get_command(root)
    return {name for name, _cmd in _walk(click_root, "")}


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
    if path in _READ_ONLY_PATHS:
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
        entry["cardinality"] = "unbounded"
        entry["pagination"] = dict(_OFFSET_PAGINATION)
        entry["fields_arg"] = "--fields"
        entry["output_fields"] = [
            {"name": "name", "type": "string"},
            {"name": "description", "type": "string"},
            {"name": "origin", "type": "string"},
        ]
    elif path == "todo":
        entry["cardinality"] = "unbounded"
        entry["pagination"] = dict(_OFFSET_PAGINATION)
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
    elif path == "binary preview-extents":
        # Paginated extent rows: total / count stay the unpaged size while
        # items / offset / limit / truncated describe the page.
        entry["cardinality"] = "unbounded"
        entry["pagination"] = dict(_OFFSET_PAGINATION)
        entry["fields_arg"] = "--fields"
        entry["output_fields"] = [
            {"name": "va", "type": "string"},
            {"name": "size", "type": ["integer", "null"]},
            {"name": "old_size", "type": ["integer", "null"]},
            {"name": "state", "type": "string"},
            {"name": "add_missing", "type": "boolean"},
            {"name": "updates", "type": "object"},
            {"name": "retire", "type": "array", "items": {"type": "string"}},
        ]
    elif path == "binary functions":
        entry["cardinality"] = "unbounded"
        entry["pagination"] = dict(_OFFSET_PAGINATION)
        entry["fields_arg"] = "--fields"
        entry["output_fields"] = [
            {"name": "va", "type": "string"},
            {"name": "size", "type": "integer"},
            {"name": "name", "type": "string"},
        ]
    elif path == "binary strings":
        entry["cardinality"] = "unbounded"
        entry["pagination"] = dict(_OFFSET_PAGINATION)
        entry["fields_arg"] = "--fields"
        entry["output_fields"] = [
            {"name": "va", "type": "integer"},
            {"name": "section", "type": "string"},
            {"name": "kind", "type": "string"},
            {"name": "size", "type": "integer"},
            {"name": "text", "type": "string"},
            {"name": "xrefs", "type": "array", "items": {"type": "object"}},
        ]
    elif path == "binary extract list":
        # Paginated candidate list: count stays the unpaged total while
        # candidates / offset / limit / truncated describe the page.
        entry["cardinality"] = "unbounded"
        entry["pagination"] = dict(_OFFSET_PAGINATION)
        entry["fields_arg"] = "--fields"
        entry["output_fields"] = [
            {"name": "va", "type": "string"},
            {"name": "size", "type": "integer"},
            {"name": "name", "type": "string"},
        ]
    elif path == "binary imports list":
        # Paginated import rows: count stays the unpaged total while imports /
        # offset / limit / truncated describe the page (stubs stay full).
        entry["cardinality"] = "unbounded"
        entry["pagination"] = dict(_OFFSET_PAGINATION)
        entry["fields_arg"] = "--fields"
        entry["output_fields"] = [
            {"name": "dll", "type": "string"},
            {"name": "name", "type": "string"},
            {"name": "iat_va", "type": "string"},
            {"name": "ordinal", "type": ["integer", "null"]},
            {"name": "hint_name_rva", "type": ["string", "null"]},
        ]
    elif path == "binary xrefs":
        # Paginated reference rows: count stays the unpaged total while refs /
        # offset / limit / truncated describe the page.
        entry["cardinality"] = "unbounded"
        entry["pagination"] = dict(_OFFSET_PAGINATION)
        entry["fields_arg"] = "--fields"
        entry["output_fields"] = [
            {"name": "kind", "type": "string"},
            {"name": "from_va", "type": "integer"},
            {"name": "instruction", "type": ["string", "null"]},
        ]
    elif path == "source security":
        # Paginated findings: count / by_severity stay the unpaged filtered
        # totals while findings / offset / limit / truncated describe the page.
        entry["cardinality"] = "unbounded"
        entry["pagination"] = dict(_OFFSET_PAGINATION)
        entry["fields_arg"] = "--fields"
        entry["output_fields"] = [
            {"name": "rule", "type": "string"},
            {"name": "cwe", "type": "string"},
            {"name": "severity", "type": "string"},
            {"name": "confidence", "type": "string"},
            {"name": "file", "type": "string"},
            {"name": "line", "type": "integer"},
            {"name": "function", "type": "string"},
            {"name": "snippet", "type": "string"},
            {"name": "message", "type": "string"},
        ]
    elif path == "data list":
        # Paginated globals inventory: summary.total / count stay the unpaged
        # size while globals / offset / limit / truncated describe the page.
        entry["cardinality"] = "unbounded"
        entry["pagination"] = dict(_OFFSET_PAGINATION)
        entry["fields_arg"] = "--fields"
        entry["output_fields"] = [
            {"name": "name", "type": "string"},
            {"name": "va", "type": "string"},
            {"name": "type", "type": "string"},
            {"name": "section", "type": "string"},
        ]
    elif path == "orphans list":
        # Paginated orphan rows: count stays the unpaged total while orphans /
        # offset / limit / truncated describe the page (support_files stay full).
        entry["cardinality"] = "unbounded"
        entry["pagination"] = dict(_OFFSET_PAGINATION)
        entry["fields_arg"] = "--fields"
        entry["output_fields"] = [
            {"name": "module", "type": "string"},
            {"name": "va", "type": "string"},
            {"name": "store", "type": "string"},
            {"name": "status", "type": "string"},
        ]
    elif path in {"build check-text-placement", "build check-data-placement"}:
        # Paginated mismatch lists: the JSON payload carries offset/limit/
        # truncated and the text list is cut by --limit, so a script paging
        # with --offset must see the declaration.
        entry["cardinality"] = "unbounded"
        entry["pagination"] = dict(_OFFSET_PAGINATION)
        entry["fields_arg"] = "--fields"
        entry["stdout_schema"] = {}
    elif path == "toolchain list":
        entry["cardinality"] = "unbounded"
        entry["pagination"] = dict(_OFFSET_PAGINATION)
        entry["fields_arg"] = "--fields"
        entry["output_fields"] = [
            {"name": "binary", "type": "string"},
            {"name": "description", "type": "string"},
            {"name": "docker", "type": "boolean"},
            {"name": "flags_style", "type": "string"},
            {"name": "host_path", "type": ["string", "null"]},
            {"name": "image", "type": "string"},
            {"name": "name", "type": "string"},
            {"name": "obj_ext", "type": "string"},
            {"name": "origin", "type": "string"},
            {"name": "runtime", "type": "string"},
            {"name": "withdrawn", "type": ["string", "null"]},
        ]
    elif path == "library list":
        entry["cardinality"] = "unbounded"
        entry["pagination"] = dict(_OFFSET_PAGINATION)
        entry["fields_arg"] = "--fields"
        entry["output_fields"] = [
            {"name": "cflags", "type": "string"},
            {"name": "file", "type": "string"},
            {"name": "library", "type": "string"},
            {"name": "presets", "type": "array", "items": {"type": "string"}},
            {"name": "toolchain", "type": "string"},
        ]
    elif path == "library identify":
        # Paginated candidate listing: identified / to_write / written stay the
        # unpaged totals while candidates / offset / limit / truncated describe
        # the page (writes still cover every hit).
        entry["cardinality"] = "unbounded"
        entry["pagination"] = dict(_OFFSET_PAGINATION)
        entry["fields_arg"] = "--fields"
        entry["output_fields"] = [
            {"name": "va", "type": "string"},
            {"name": "name", "type": "string"},
            {"name": "module", "type": "string"},
            {"name": "kind", "type": "string"},
            {"name": "confidence", "type": "number"},
            {"name": "modules", "type": "array"},
            {"name": "more_modules", "type": "integer"},
            {"name": "names", "type": "array"},
        ]
    elif path == "library crt-match":
        # Paginated --index rows: count stays the unpaged total while entries /
        # offset / limit / truncated describe the page (match results stay full).
        entry["cardinality"] = "unbounded"
        entry["pagination"] = dict(_OFFSET_PAGINATION)
        entry["fields_arg"] = "--fields"
        entry["output_fields"] = [
            {"name": "module", "type": "string"},
            {"name": "name", "type": "string"},
            {"name": "file", "type": "string"},
            {"name": "line", "type": "integer"},
            {"name": "is_asm", "type": "boolean"},
        ]
    elif path == "library presence":
        # Paginated symbol rows: counts stay the unpaged totals while symbols /
        # offset / limit / truncated describe the page.
        entry["cardinality"] = "unbounded"
        entry["pagination"] = dict(_OFFSET_PAGINATION)
        entry["fields_arg"] = "--fields"
        entry["output_fields"] = [
            {"name": "symbol", "type": "string"},
            {"name": "verdict", "type": "string"},
            {"name": "va", "type": ["string", "null"]},
            {"name": "ratio", "type": ["number", "null"]},
            {"name": "fixed_matched", "type": "integer"},
            {"name": "fixed_total", "type": "integer"},
        ]
    elif path == "library inspect":
        # Paginated archive members (or --refs/--defines hits): count stays the
        # unpaged total while members / offset / limit / truncated describe the page.
        entry["cardinality"] = "unbounded"
        entry["pagination"] = dict(_OFFSET_PAGINATION)
        entry["fields_arg"] = "--fields"
        entry["output_fields"] = [
            {"name": "member", "type": "string"},
            {"name": "kind", "type": "string"},
            {"name": "dll", "type": "string"},
            {"name": "symbol", "type": "string"},
            {"name": "type", "type": "string"},
            {"name": "import_name", "type": "string"},
            {"name": "ordinal", "type": "integer"},
            {"name": "hint", "type": "integer"},
            {"name": "defines", "type": "array"},
            {"name": "sections", "type": "array"},
            {"name": "defined", "type": "array"},
            {"name": "common", "type": "array"},
            {"name": "aliases", "type": "array"},
            {"name": "undefined", "type": "array"},
            {"name": "how", "type": "string"},
        ]
    elif path == "match solutions":
        # Paginated GA solution / best-run rows: count stays the unpaged total
        # while rows / offset / limit / truncated describe the page.
        entry["cardinality"] = "unbounded"
        entry["pagination"] = dict(_OFFSET_PAGINATION)
        entry["fields_arg"] = "--fields"
        entry["output_fields"] = [
            {"name": "target", "type": "string"},
            {"name": "symbol", "type": "string"},
            {"name": "size", "type": "integer"},
            {"name": "cflags", "type": "string"},
            {"name": "score", "type": ["number", "null"]},
            {"name": "solved_at", "type": "string"},
            {"name": "va", "type": "string"},
            {"name": "matched", "type": "boolean"},
            {"name": "ts", "type": "string"},
        ]
    elif path == "source findings":
        # Paginated document hits: count stays the unpaged total while hits /
        # offset / limit / truncated describe the page.
        entry["cardinality"] = "unbounded"
        entry["pagination"] = dict(_OFFSET_PAGINATION)
        entry["fields_arg"] = "--fields"
        entry["output_fields"] = [
            {"name": "doc", "type": "string"},
            {"name": "line", "type": "integer"},
            {"name": "va", "type": "array", "items": {"type": "string"}},
            {"name": "section", "type": "string"},
            {"name": "text", "type": "string"},
            {"name": "context", "type": "array", "items": {"type": "object"}},
        ]
    elif path == "source units":
        # Paginated path inventory: conflicts / refused / unattributed stay
        # full while paths / offset / limit / truncated describe the page.
        entry["cardinality"] = "unbounded"
        entry["pagination"] = dict(_OFFSET_PAGINATION)
        entry["fields_arg"] = "--fields"
        entry["output_fields"] = [
            {"name": "path", "type": "string"},
            {"name": "string_va", "type": "integer"},
            {"name": "section", "type": "string"},
            {"name": "references", "type": "array", "items": {"type": "object"}},
        ]
    elif path == "source check-symbol-rewrites":
        # Paginated findings: total / count stay the unpaged size while items /
        # offset / limit / truncated describe the page (exit status still
        # covers every finding).
        entry["cardinality"] = "unbounded"
        entry["pagination"] = dict(_OFFSET_PAGINATION)
        entry["fields_arg"] = "--fields"
        entry["output_fields"] = [
            {"name": "file", "type": "string"},
            {"name": "state", "type": "string"},
            {"name": "detail", "type": "string"},
            {"name": "symbol", "type": "string"},
            {"name": "target", "type": "string"},
        ]
    elif path == "recommend":
        # Paginated advice rows: count stays the unpaged total while
        # recommendations / offset / limit / truncated describe the page
        # (--apply still acts on every recommendation).
        entry["cardinality"] = "unbounded"
        entry["pagination"] = dict(_OFFSET_PAGINATION)
        entry["fields_arg"] = "--fields"
        entry["output_fields"] = [
            {"name": "kind", "type": "string"},
            {"name": "cluster_id", "type": "integer"},
            {"name": "confidence", "type": "number"},
            {"name": "command", "type": "string"},
            {"name": "files", "type": "array", "items": {"type": "string"}},
            {"name": "functions", "type": "array", "items": {"type": "object"}},
            {"name": "evidence", "type": "array", "items": {"type": "string"}},
            {"name": "applyable", "type": "boolean"},
        ]
    elif path == "diagnose config":
        # Paginated source traces: count stays the unpaged source total while
        # sources / offset / limit / truncated describe the page (a directory
        # argument can name thousands of TUs).
        entry["cardinality"] = "unbounded"
        entry["pagination"] = dict(_OFFSET_PAGINATION)
        entry["fields_arg"] = "--fields"
        entry["output_fields"] = [
            {"name": "source", "type": "string"},
            {"name": "functions", "type": "array", "items": {"type": "object"}},
        ]
    elif path == "binary switches":
        # Paginated --all hit list: count stays the unpaged total while
        # with_dispatches / offset / limit / truncated describe the page.
        # A single-VA lookup stays a bounded switch list (no pagination).
        entry["cardinality"] = "unbounded"
        entry["pagination"] = dict(_OFFSET_PAGINATION)
        entry["fields_arg"] = "--fields"
        entry["output_fields"] = [
            {"name": "va", "type": "string"},
            {"name": "name", "type": "string"},
            {"name": "dispatches", "type": "integer"},
            {"name": "cases", "type": "integer"},
        ]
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
    if path in _REQUIRES_TTY:
        entry["requires_tty"] = True
    elif path in _WATCH_REQUIRES_TTY and any(
        "--watch" in getattr(p, "opts", ()) for p in getattr(cmd, "params", ())
    ):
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
    args = _args(cmd)
    if args:
        entry["args"] = args
    bypass = _CONFIRMATION.get(path)
    if bypass is not None and any(
        bypass in getattr(p, "opts", ()) for p in getattr(cmd, "params", ())
    ):
        entry["confirmation_bypass_arg"] = bypass
    conditional = _CONDITIONAL_CONFIRMATION.get(path)
    if conditional is not None and any(
        conditional["arg"] in getattr(p, "opts", ()) for p in getattr(cmd, "params", ())
    ):
        entry["x-rebrew-conditional-confirmation"] = dict(conditional)
    return entry


def _plain(text: str) -> str:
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


def _injected_log_flag(param: Any, opts: list[str]) -> bool:
    """True when *param* is the umbrella log flag, not the command's own."""
    if getattr(param, "expose_value", True):
        return False
    return any(opt in _INJECTED_LOG_OPTS for opt in opts)


def _args(cmd: Any) -> list[dict[str, Any]]:
    rendered: list[dict[str, Any]] = []
    for param in getattr(cmd, "params", ()):
        opts: list[str] = list(getattr(param, "opts", ()) or ())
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
