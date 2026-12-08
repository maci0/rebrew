"""rebrew cfg: Programmatic editor for rebrew-project.toml.

Uses tomlkit for format-preserving round-trip editing (comments,
ordering, and whitespace are retained).

Dotted key paths (e.g. ``targets.mygame.arch``) are resolved
using greedy longest-match so TOML keys that contain dots (like
target names) are handled correctly.

Usage:

    rebrew cfg target list
    rebrew cfg show [KEY]
    rebrew cfg set KEY VALUE
    rebrew cfg raw [--format toml]
    rebrew cfg path
    rebrew cfg target add mygame --binary original/mygame
    rebrew cfg target remove old_target
    rebrew cfg module add ZLIB --target mygame
    rebrew cfg module remove ZLIB --target mygame
    rebrew cfg module set-cflags ZLIB "/O3" --target mygame
    rebrew cfg detect-crt show
    rebrew cfg detect-crt apply [--dry-run]
"""

lazy import contextlib
lazy import filecmp
lazy import json
lazy import math
lazy import os
lazy import re
lazy import shutil
lazy from collections.abc import Mapping
lazy from pathlib import Path
lazy from typing import Any, Literal

import typer
lazy import tomlkit

from rebrew.cli import (
    EXIT_ERROR,
    TargetOption,
    confirm_abort,
    console,
    error_exit,
    json_print,
    option_default,
)
from rebrew.config import (
    ARCH_PRESETS,
    KNOWN_PROJECT_KEYS,
    KNOWN_TARGET_KEYS,
    ConfigError,
    env_knob_errors,
    load_project_toml,
    project_default_target,
    project_toml_lock,
    save_project_toml,
    validate_http_url,
    validate_source_directories,
    validate_target_name,
)
lazy from rebrew.config import find_root
lazy from rebrew.utils import (
    COMPILER_EXECUTION_BACKENDS,
    EXECUTION_BACKEND_ERROR,
    parse_int_literal,
    preset_module_key,
)

#: Config key suffixes whose values must never be echoed to the terminal /
#: JSON dumps (shell history and CI logs already see argv; do not double-expose).
#: ``dsn`` covers ``[metadata.pgsql] dsn``, whose value embeds the database
#: password in the URL authority.
_SECRET_KEY_SUFFIXES = ("api_key", "password", "secret", "token", "dsn")


def _is_secret_key(key: str) -> bool:
    """True when *key* (dotted or bare) names a credential field."""
    leaf = key.rsplit(".", 1)[-1].lower()
    if leaf in _SECRET_KEY_SUFFIXES or any(
        leaf.endswith(f"_{suffix}") for suffix in _SECRET_KEY_SUFFIXES
    ):
        return True
    # A segment match (`secret_key`, `tokens`, `api_keys`) names a credential
    # too: a trailing plural ``s`` per segment folds back to the singular.
    segments = [segment.rstrip("s") for segment in leaf.split("_")]
    if any(segment in _SECRET_KEY_SUFFIXES for segment in segments):
        return True
    return any(
        f"{segments[index]}_{segments[index + 1]}" in _SECRET_KEY_SUFFIXES
        for index in range(len(segments) - 1)
    )


def _display_config_value(key: str, value: Any) -> Any:
    """Return *value*, or a redaction marker when *key* holds a secret."""
    if _is_secret_key(key) and value not in (None, ""):
        return "***"
    return value


def _url_config_label(key: str, parts: list[str]) -> str | None:
    """Return a validate_http_url label when *key* is a known HTTP URL field."""
    leaf = parts[-1]
    if leaf == "recompile_url":
        return key
    if leaf == "endpoint" and (len(parts) == 1 or "llm" in parts):
        return key
    return None


#: ``[llm]`` integer fields, mapped to the parser the loader runs on them.
#: ``cfg set`` takes every value as a string, and a mistyped ceiling the
#: loader would refuse then only surfaces at the next config load, naming a
#: value the user wrote minutes earlier.
def _llm_budget_parser(leaf: str, parts: list[str]) -> Any | None:
    """The LLM budget parser for *leaf* under an ``[llm]`` path, or None."""
    from rebrew import config as config_mod

    if "llm" not in parts:
        return None
    return {
        "max_requests": config_mod.llm_max_requests,
        "max_tokens": config_mod.llm_max_tokens,
        "timeout": config_mod.llm_timeout,
    }.get(leaf)


#: Config keys the loader reads as booleans: ``rebrew.config._as_bool`` for
#: ``compiler.recompile_emit_assembly``, the tri-state parser
#: ``link.tsaware`` shares with.  ``cfg set`` takes every value as a string,
#: so a boolean field written as ``yes`` or ``1`` lands in the TOML as a
#: string; the loader then warns and keeps the default, which is how a flag
#: someone just turned on ends up off.  Keep in step with the boolean fields
#: in ``rebrew.config``; ``TestBoolConfigKeysStayInStepWithTheLoader`` fails
#: when one is added there and missed here.
_BOOL_CONFIG_KEYS = frozenset({"recompile_emit_assembly", "tsaware", "check_known_bindings"})


def _redact_secrets(obj: Any) -> Any:
    """Deep-copy *obj* with secret-named dict keys replaced by ``***``."""
    if isinstance(obj, dict):
        return {
            k: ("***" if _is_secret_key(str(k)) and v not in (None, "") else _redact_secrets(v))
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [_redact_secrets(v) for v in obj]
    return obj


def _redact_secrets_value(key: str, value: Any) -> Any:
    """Redact *value* when *key* names a credential, else recurse for nested keys."""
    if _is_secret_key(key) and value not in (None, "", [], {}):
        return "***"
    return _redact_secrets(value)


# ---------------------------------------------------------------------------
# Target-scoped config keys
# ---------------------------------------------------------------------------

#: Keys that live under ``[targets.<name>]``.  Kept in sync with
#: ``config.KNOWN_TARGET_KEYS``; bare ``cfg set <key>`` routes these to the
#: default target automatically (an explicit ``targets.<name>.<key>`` wins).
_TARGET_SCOPED_KEYS: frozenset[str] = frozenset(KNOWN_TARGET_KEYS - {"compiler"})

#: Keys that live under ``[project]``.  Kept in sync with
#: ``config.KNOWN_PROJECT_KEYS``; bare ``cfg set <key>`` routes these to the
#: ``[project]`` table (writing them at the document top level produced keys
#: the config reader rejects with an "unrecognized top-level keys" warning).
_PROJECT_SCOPED_KEYS: frozenset[str] = frozenset(KNOWN_PROJECT_KEYS)


#: One TOML key segment: ``"quoted.literal"`` or a bare run without dots.
_KEY_SEGMENT = re.compile(r'"([^"]*)"|([^".]+)')


def _split_dotted_key(key: str, *, json_mode: bool) -> list[str]:
    """Split *key* on dots outside double quotes; a quoted segment is one literal part."""
    parts: list[str] = []
    pos = 0
    # Each pass consumes at least one segment character plus its trailing
    # dot, so *pos* strictly increases and the pass count is <= len(key).
    while pos < len(key):
        match = _KEY_SEGMENT.match(key, pos)
        if match is None:
            error_exit(f"Malformed key '{key}' at offset {pos}.", json_mode=json_mode)
        parts.append(match.group(match.lastindex or 0))
        pos = match.end()
        if pos == len(key):
            return parts
        if key[pos] != ".":
            error_exit(f"Malformed key '{key}' at offset {pos}.", json_mode=json_mode)
        pos += 1
    # Reached only for an empty key, which has no segments to return.
    error_exit(f"Malformed key '{key}' at offset {pos}.", json_mode=json_mode)
    return parts


def _resolve_dotted_key(
    doc: dict[str, Any], key: str, *, create_missing: bool = False, json_mode: bool = False
) -> tuple[dict[str, Any], str, list[str]]:
    """Resolve a dotted key path against a TOML document, handling keys with dots.

    Try the longest matching key at each level. For example,
    ``targets.server.dll.arch`` prefers a target key named ``server.dll``
    over separate nested ``server`` and ``dll`` keys.

    Args:
        doc: The TOML document (or nested table) to resolve against.
        key: Dot-separated key path, e.g. ``targets.mygame.arch``.
        create_missing: If ``True``, create intermediate tables that don't exist
            (used by ``set``).  If ``False``, error on missing keys.
        json_mode: If ``True``, format error output as JSON.

    Returns:
        ``(parent, final_key, resolved_parts)`` where *parent* is the innermost
        table containing *final_key*, and *resolved_parts* is the decomposed
        key path (for display).

    """
    parts = _split_dotted_key(key, json_mode=json_mode)
    current: Any = doc
    resolved: list[str] = []
    i = 0

    while i < len(parts) - 1:
        if not isinstance(current, dict):
            error_exit(
                f"Key '{'.'.join(resolved)}' is a scalar value, not a section — cannot look up nested keys inside it.",
                json_mode=json_mode,
            )

        # Try longest match first (greedy): combine parts[i..j] and check
        matched = False
        for j in range(len(parts) - 1, i, -1):
            candidate = ".".join(parts[i:j])
            if candidate in current:
                resolved.append(candidate)
                current = current[candidate]
                i = j
                matched = True
                break

        if not matched:
            # Single-part key
            part = parts[i]
            if part in current:
                resolved.append(part)
                current = current[part]
            elif create_missing:
                resolved.append(part)
                current[part] = tomlkit.table()
                current = current[part]
            else:
                error_exit(
                    f"Key '{key}' not found (no match for '{part}' in '{'.'.join(resolved) or '<root>'}').",
                    json_mode=json_mode,
                )
            i += 1

    final_key = parts[-1] if parts else key
    resolved.append(final_key)
    return current, final_key, resolved


def _find_root(*, json_mode: bool = False) -> Path:
    """Walk up from cwd to find rebrew-project.toml; exit with message on failure."""
    try:
        return find_root()
    except FileNotFoundError:
        error_exit(
            "Could not find rebrew-project.toml in any parent directory.\n"
            "Run this command from within a rebrew project, or use 'rebrew init' first.",
            json_mode=json_mode,
        )


def load_toml(
    root: Path | None = None, *, json_mode: bool = False
) -> tuple[tomlkit.TOMLDocument, Path]:
    """CLI-shaped wrapper over :func:`rebrew.config.load_project_toml`.

    A caller that goes on to :func:`save_toml` must do both inside one
    :func:`rebrew.config.project_toml_lock` block.  Each of these commands
    parses the whole document, edits its own keys, and serializes its own
    parse, so two of them interleaving (a ``cfg module add`` in one terminal,
    a splat import's ``arch`` patch in another) each publish the other's parse
    plus their own edit and one side's change vanishes with no error — the
    exact hazard ``project_toml_lock`` exists for, and the reason
    ``rebrew intake``, ``lint --fix`` and ``doctor --fix`` all take it.
    Library code that only needs the parsed document uses
    :func:`rebrew.config.load_project_toml` directly.
    """
    if root is None:
        root = _find_root(json_mode=json_mode)
    toml_path = root / "rebrew-project.toml"
    if not toml_path.exists():
        error_exit(f"{toml_path} not found.", json_mode=json_mode)
    try:
        doc = load_project_toml(toml_path)
    except ConfigError as exc:
        error_exit(f"Config error: {exc}", json_mode=json_mode, code=EXIT_ERROR)
    return doc, toml_path


def _default_target(doc: tomlkit.TOMLDocument, *, json_mode: bool) -> str | None:
    """``[project].default_target``, or an error exit when it is not a non-empty string.

    Checked where it is read, not at load: ``cfg set project.default_target``
    must still be able to replace a wrong value.
    """
    try:
        return project_default_target(doc)
    except ConfigError as exc:
        error_exit(f"Config error: {exc}", json_mode=json_mode, code=EXIT_ERROR)


def save_toml(
    doc: tomlkit.TOMLDocument,
    path: Path,
    *,
    dry_run: bool = False,
    json_mode: bool = False,
) -> None:
    """Write tomlkit document back, preserving formatting.

    With *dry_run*, prints what would change without touching the disk.
    In JSON mode, a write failure emits the standard error object on stderr
    with ``kind``, ``message``, and ``hint`` fields.

    Takes no lock itself: it must be called under the same
    :func:`rebrew.config.project_toml_lock` block as the
    :func:`load_toml` whose document it is serializing, so the read, the edit,
    and this write are one critical section.
    """
    if dry_run:
        console.print(f"[cyan]dry-run:[/cyan] would update {path}")
        return
    try:
        save_project_toml(doc, path)
    except OSError as exc:
        error_exit(
            f"Failed to write {path}: {exc}",
            json_mode=json_mode,
            code=EXIT_ERROR,
        )


def _resolve_target(
    doc: tomlkit.TOMLDocument, target: str | None, *, json_mode: bool = False
) -> str:
    """Resolve a target name: use given name, project default, or first target."""
    targets = doc.get("targets", {})
    if not targets:
        error_exit(
            "No [targets] section in rebrew-project.toml. Add one with 'rebrew cfg target add'.",
            json_mode=json_mode,
        )
    if target is None:
        target = _default_target(doc, json_mode=json_mode) or next(iter(targets))
    if target not in targets:
        error_exit(
            f"Target '{target}' not found. Available: {list(targets)}",
            json_mode=json_mode,
        )
    assert target is not None
    return target


def _detect_format_and_arch(path: Path) -> tuple[str, str | None]:
    """Detect binary format and architecture from file header.

    Covers PE/ELF/Mach-O (LIEF) plus NE/MZ (native probes).  Returns
    ``(format, arch)``; on ``OSError`` prints a warning to stderr and
    defaults to ``("pe", None)`` instead of raising.
    """
    from rebrew.formats.binary_loader import is_mz, is_ne

    try:
        if is_ne(path):
            return "ne", "x86_16"
        if is_mz(path):
            return "mz", "x86_16"
    except OSError:
        console.print(
            f"[yellow]warning:[/yellow] cannot read '{path}' for format detection, defaulting to PE"
        )
        return "pe", None
    try:
        from rebrew.formats.binary_loader import (
            detect_format_and_arch as _bl_detect_format_and_arch,
        )

        return _bl_detect_format_and_arch(path)
    except OSError:
        console.print(
            f"[yellow]warning:[/yellow] cannot read '{path}' for format detection, defaulting to PE"
        )
        return "pe", None
    except ValueError:
        console.print(
            f"[yellow]warning:[/yellow] unrecognized binary format for '{path}', defaulting to PE"
        )
        return "pe", None


# ---------------------------------------------------------------------------
# Typer app
# ---------------------------------------------------------------------------

app = typer.Typer(
    help="Read and edit rebrew-project.toml programmatically.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew cfg show targets.main.binary\n\n"
        "  rebrew cfg effective --json\n\n"
        "  rebrew cfg set compiler.timeout 120\n\n"
        "  rebrew cfg target list --json\n\n"
        "  rebrew cfg raw --format toml\n\n"
        "[dim]show reads stored TOML; effective shows resolved defaults and environment overrides. set edits scalar values through the config writer. Use target/module subcommands to manage structured configuration, and path to locate the project file.[/dim]\n\n"
    ),
)


target_app = typer.Typer(
    help="Manage configured targets.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew cfg target list --json\n\n"
        "  rebrew cfg target add client --binary original/client.exe --dry-run"
    ),
)
module_app = typer.Typer(
    help="Manage source modules and flags.",
    rich_markup_mode="rich",
    epilog="[bold]Examples:[/bold]\n\n  rebrew cfg module add GAME --dry-run\n\n  rebrew cfg module set-cflags GAME /O2 --dry-run",
)
crt_app = typer.Typer(
    help="Detect and import CRT source paths.",
    rich_markup_mode="rich",
    epilog="[bold]Examples:[/bold]\n\n  rebrew cfg detect-crt show --json\n\n  rebrew cfg detect-crt apply --dry-run",
)
app.add_typer(target_app, name="target")
app.add_typer(module_app, name="module")
app.add_typer(crt_app, name="detect-crt")


@target_app.command(
    "list",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew cfg target list --json\n\n"
        "Lists configured targets without modifying the project."
    ),
)
def list_targets(
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """List all targets defined in rebrew-project.toml."""
    doc, _ = load_toml(json_mode=json_output)
    targets = doc.get("targets", {})
    if not targets:
        if json_output:
            json_print({"items": [], "total": 0})
        else:
            console.print("No targets defined.")
        return
    if json_output:
        result = []
        project = doc.get("project", {})
        default_target = project.get("default_target") if isinstance(project, dict) else None
        for name in targets:
            tgt = targets[name]
            result.append(
                {
                    "name": name,
                    "binary": tgt.get("binary", "?"),
                    "arch": tgt.get("arch", "?"),
                    "default": name == (default_target or next(iter(targets))),
                }
            )
        json_print({"items": result, "total": len(result)})
    else:
        project = doc.get("project", {})
        default_target = project.get("default_target") if isinstance(project, dict) else None
        default_target = default_target or next(iter(targets))
        for name in targets:
            tgt = targets[name]
            binary = tgt.get("binary", "?")
            arch = tgt.get("arch", "?")
            marker = "→" if name == default_target else " "
            console.print(f"  {marker} {name}  ({arch}, {binary})")
        console.print("\n  [dim]→ = default target[/dim]")


@app.command(
    "show",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew cfg show --json\n\n"
        "Reads stored configuration; use effective for resolved defaults and environment settings."
    ),
)
def show(
    key: str | None = typer.Argument(
        None, help="Dot-separated key to show, e.g. 'compiler.cflags'"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Show the current config, or a specific key."""
    doc, _ = load_toml(json_mode=json_output)

    if key is None:
        # Redact only after a plain round-trip so credential values never
        # leave the process via stdout (the round-trip also drops comments).
        import tomllib

        raw_doc = tomllib.loads(tomlkit.dumps(doc))
        if json_output:
            json_print(_redact_secrets(raw_doc))
        else:
            print(tomlkit.dumps(_redact_secrets(raw_doc)))
        return

    # Bare scoped keys resolve where `cfg set` writes them.
    if "." not in key and "targets" in doc and key in _TARGET_SCOPED_KEYS:
        key = f"targets.{_resolve_target(doc, target, json_mode=json_output)}.{key}"
    elif "." not in key and key in _PROJECT_SCOPED_KEYS:
        key = f"project.{key}"

    parent, final_key, _ = _resolve_dotted_key(doc, key, json_mode=json_output)
    if not isinstance(parent, dict) or final_key not in parent:
        error_exit(f"Key '{key}' not found.", json_mode=json_output)
    current = parent[final_key]

    if json_output:
        import tomllib

        raw_val = tomllib.loads(tomlkit.dumps(current)) if isinstance(current, dict) else current
        json_print(
            {"key": key, "value": _display_config_value(final_key, _redact_secrets(raw_val))}
        )
    elif isinstance(current, (dict, list)):
        if isinstance(current, dict):
            import tomllib

            print(tomlkit.dumps(_redact_secrets(tomllib.loads(tomlkit.dumps(current)))))
        else:
            print(str(_redact_secrets_value(final_key, current)))
    else:
        print(str(_display_config_value(final_key, current)))


#: Read the REBREW_* names present in the environment directly. Some knobs,
#: including REBREW_TOOLCHAINS_DIR and REBREW_SKILLS_DIR, are read by tools
#: outside load_config.
ENV_VAR_PREFIX = "REBREW_"


def env_vars_present(environ: Mapping[str, str] | None = None) -> list[str]:
    """Sorted names of the ``REBREW_*`` variables set in *environ*.

    Names only, never values: a credential exported as ``REBREW_LLM_API_KEY``
    must not reach the terminal or a CI log through a debugging command.
    """
    env = os.environ if environ is None else environ
    return sorted(name for name in env if name.startswith(ENV_VAR_PREFIX))


@app.command(
    "effective",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew cfg effective --json\n\n"
        "Read-only resolved configuration with credentials redacted and invalid environment settings reported."
    ),
)
def effective(
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Show the config values in force after env and default resolution.

    `cfg show` echoes the TOML file; this resolves it, so an env override, a default, and a typo-rejected value are told apart.  Credentials are redacted, and `env_overrides` names the REBREW_* variables present in the environment, never their values: `\\[llm]` endpoint and model still lose to a set TOML field, so presence alone does not mean the value was used. `env_errors` names the knobs whose value the code that reads them would reject, so a mistyped container runtime or wine-headless flag is reported here rather than as a spawn failure from inside a compile.

    A config that fails to load is itself the finding, so the env report is still printed: several knobs (`REBREW_LLM_MAX_REQUESTS`, `REBREW_LLM_ENDPOINT`, `REBREW_RECOMPILE_URL`, ...) are validated during the load, and aborting on the first one would leave this command unable to report the very error it exists to diagnose.
    """
    from rebrew.config import load_config

    env_overrides = env_vars_present()
    env_errors = env_knob_errors()
    try:
        # load_config, not require_config: the latter turns the failure into
        # its own exit, which is exactly the report this command must print.
        cfg = load_config(target=target)
    except (FileNotFoundError, KeyError, ValueError) as exc:
        if json_output:
            # One document per invocation: error_exit's envelope would be a
            # second JSON object on stdout, so carry the report here instead.
            json_print(
                {
                    "config": None,
                    "env_overrides": env_overrides,
                    "env_errors": env_errors,
                    "error": f"Config error: {exc}",
                    "code": EXIT_ERROR,
                }
            )
            raise typer.Exit(EXIT_ERROR) from exc
        console.print(f"[bold]config error[/bold]: {exc}")
        if env_overrides:
            console.print(
                "[bold]env vars present[/bold] (name only, values stay in the environment): "
                + ", ".join(env_overrides)
            )
        for name, message in env_errors.items():
            console.print(f"[bold]{name}[bold]: {message}")
        error_exit(f"Config error: {exc}", json_mode=json_output)
    resolved: dict[str, Any] = cfg.as_dict()
    payload: dict[str, Any] = {
        "config": resolved,
        "env_overrides": env_overrides,
        "env_errors": env_errors,
    }
    if json_output:
        json_print(payload)
        return
    console.print(f"[bold]config[/bold] ({cfg.target_name or 'no target'})")
    for name, value in resolved.items():
        console.print(f"  {name} = {value}")
    if payload["env_overrides"]:
        console.print(
            "[bold]env vars present[/bold] (name only, values stay in the environment): "
            + ", ".join(payload["env_overrides"])
        )
    for name, message in payload["env_errors"].items():
        console.print(f"[bold]{name}[/bold]: {message}")


@app.command(
    "raw",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew cfg raw --format toml\n\n"
        "Writes redacted project configuration to stdout in the selected format."
    ),
)
def raw(
    fmt: Literal["json", "toml"] = typer.Option(
        "json",
        "--format",
        "-f",
        case_sensitive=False,
        help="Output format: json, toml (toml conflicts with --json)",
        metavar="FORMAT",
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Dump entire rebrew-project.toml as JSON or TOML (raw machine-readable output)."""
    json_output = option_default(json_output, False)
    fmt = option_default(fmt, "json").lower()
    if fmt not in {"json", "toml"}:
        error_exit(f"Unknown format: {fmt}. Use json or toml.", json_mode=json_output)
    if fmt == "toml" and json_output:
        error_exit(
            "--format toml and --json select different output formats; pass one.", json_mode=True
        )
    doc, _ = load_toml(json_mode=json_output)
    import tomllib

    raw_doc = _redact_secrets(tomllib.loads(tomlkit.dumps(doc)))
    if fmt == "toml":
        print(tomlkit.dumps(raw_doc))
    else:
        # Default: JSON — plain dict for serialization; secrets already redacted.
        print(json.dumps(raw_doc, indent=2, default=str))


@app.command(
    "path",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew cfg path --json\n\n"
        "Prints the discovered project configuration path without editing it."
    ),
)
def path_cmd(
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Print the absolute path to rebrew-project.toml."""
    root = _find_root(json_mode=json_output)
    toml_path = str(root / "rebrew-project.toml")
    if json_output:
        json_print({"path": toml_path})
        return
    print(toml_path)


@target_app.command(
    "add",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew cfg target add client --binary original/client.dll --dry-run\n\n"
        "Configuration edits support --dry-run."
    ),
)
def add_target(
    name: str = typer.Argument(..., help="Target name (e.g. 'mygame')"),
    binary: str = typer.Option(
        ...,
        "--binary",
        "-b",
        help="Path to the original binary",
        metavar="<path>",
    ),
    arch: str | None = typer.Option(
        None,
        "--arch",
        "-a",
        help=("Architecture: " + ", ".join(ARCH_PRESETS) + " (auto-detected if omitted)"),
    ),
    fmt: Literal["pe", "elf", "macho", "ne", "mz"] | None = typer.Option(
        None,
        "--format",
        "-f",
        help="Binary format: pe, elf, macho, ne, mz (auto-detected if omitted)",
        metavar="FORMAT",
    ),
    origins: str | None = typer.Option(
        None,
        "--modules",
        help="Comma-separated module list (inherits from project or defaults to GAME)",
    ),
    source_ext: str | None = typer.Option(
        None,
        "--source-ext",
        help="Source file extension (e.g. .c, .cpp). Auto-detected from binary if omitted",
    ),
    copy_binary: bool = typer.Option(True, "--copy/--no-copy", help="Copy binary into original/"),
    force: bool = typer.Option(
        False,
        "--force",
        help="Skip binary existence check; write stanza with default format/arch",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Add a new target section to rebrew-project.toml (idempotent).

    Auto-detects binary format and architecture from file headers when not specified.  Origins and other defaults are inherited from the first existing target in the project if available.

    If the binary does not exist yet, the command refuses with an error unless
    --force is passed (in which case a stanza with default format/arch is
    written and a warning is emitted).
    """
    root = _find_root(json_mode=json_output)
    # Hold the project lock across the full read, edit, and write so another
    # configuration command cannot lose a concurrent update.
    with project_toml_lock(root):
        _add_target_locked(
            root,
            name,
            binary,
            arch=arch,
            fmt=fmt,
            origins=origins,
            source_ext=source_ext,
            copy_binary=copy_binary,
            force=force,
            dry_run=dry_run,
            json_output=json_output,
        )


def _add_target_locked(
    root: Path,
    name: str,
    binary: str,
    *,
    arch: str | None,
    fmt: str | None,
    origins: str | None,
    source_ext: str | None,
    copy_binary: bool,
    force: bool,
    dry_run: bool,
    json_output: bool,
) -> None:
    """``cfg target add`` implementation; the caller holds ``project_toml_lock``."""
    doc, toml_path = load_toml(root, json_mode=json_output)

    # The name becomes src/<name>/ and bin/<name>/ and a durable TOML key.
    try:
        validate_target_name(name)
    except ConfigError as exc:
        error_exit(str(exc), json_mode=json_output)

    targets = doc.get("targets")
    if targets is None:
        targets = tomlkit.table()
        doc["targets"] = targets

    binary_path = Path(binary)
    if name in targets:
        existing = targets[name]
        requested_path = (
            Path("original") / binary_path.name
            if copy_binary and binary_path.is_absolute() and binary_path.exists()
            else binary_path
        )
        requested = {
            "binary": (root / requested_path).resolve(),
            "arch": arch,
            "format": fmt,
            "source_ext": source_ext,
            "origins": None
            if origins is None
            else [o.strip() for o in origins.split(",") if o.strip()],
        }
        present = dict(existing)
        if present.get("binary") is not None:
            present["binary"] = (root / Path(present["binary"])).resolve()
        differences = [
            field
            for field, value in requested.items()
            if value is not None and present.get(field) != value
        ]
        if differences:
            error_exit(
                f"Target {name!r} already exists with different {', '.join(differences)}",
                json_mode=json_output,
                kind="conflict",
                hint="Check rebrew cfg target list and use a different name for a new target.",
            )
        if not dry_run:
            (root / "src" / name).mkdir(parents=True, exist_ok=True)
            (root / "bin" / name).mkdir(parents=True, exist_ok=True)
        if json_output:
            json_print({"target": name, "added": False, "existed": True, "changed": False})
        else:
            console.print(f"[yellow]Target '{name}' already exists (no changes made).[/yellow]")
        return

    resolved = (root / binary_path) if not binary_path.is_absolute() else binary_path

    forced_missing = False
    if not resolved.exists():
        if not force:
            error_exit(
                f"Binary '{resolved}' does not exist.\n"
                "Place the binary first, then re-run — or pass --force to skip detection\n"
                "and write a stanza with default format (pe) and arch (x86_32).",
                json_mode=json_output,
            )
        forced_missing = True
        if not json_output:
            console.print(
                f"[yellow]warning:[/yellow] binary '{resolved}' not found; "
                "writing stanza with default format=pe arch=x86_32 (--force)."
            )

    # Auto-detect format and arch from binary headers.  The LIEF-based
    # detector covers PE/ELF/Mach-O only — probe NE/MZ natively so a
    # 16-bit target is recorded as ne/mz + x86_16 instead of the pe/x86_32
    # default that would mis-disassemble it.
    if resolved.exists():
        detected_fmt, detected_arch = _detect_format_and_arch(resolved)
    else:
        detected_fmt, detected_arch = "pe", None

    if fmt is None:
        fmt = detected_fmt
    if arch is None:
        arch = detected_arch or ("x86_16" if fmt in ("ne", "mz") else "x86_32")

    # Auto-detect source language from binary symbols
    detected_lang = "C"
    if source_ext is None:
        if resolved.exists():
            from rebrew.formats.binary_loader import detect_source_language

            detected_lang, source_ext = detect_source_language(resolved)
        else:
            source_ext = ".c"

    # Inherit defaults from first existing target in the project
    first_target: Any = None
    if targets:
        first_key = next(iter(targets), None)
        if first_key:
            first_target = targets[first_key]

    if origins is None:
        if first_target and "origins" in first_target:
            origins = ",".join(first_target["origins"])
        else:
            origins = "GAME"

    if copy_binary and binary_path.is_absolute() and binary_path.exists():
        original_dir = root / "original"
        dest = original_dir / binary_path.name
        if dest.exists() and not filecmp.cmp(dest, binary_path, shallow=False):
            # Another target's binary of the same name: pointing this one at it
            # would analyse the other file's bytes.
            error_exit(
                f"original/{binary_path.name} already holds a different file",
                json_mode=json_output,
                kind="conflict",
                hint="Rename the binary, or pass --no-copy to reference it in place.",
            )
        if not dry_run:
            original_dir.mkdir(exist_ok=True)
            if not dest.exists():
                shutil.copy2(binary_path, dest)
                if not json_output:
                    console.print(f"  [green]Copied {binary_path.name} → original/[/green]")
        binary = f"original/{binary_path.name}"

    src_dir = root / "src" / name
    bin_dir = root / "bin" / name
    if not dry_run:
        src_dir.mkdir(parents=True, exist_ok=True)
        bin_dir.mkdir(parents=True, exist_ok=True)
    # A second target means one codebase in several binaries: scaffold the
    # shared root (ADR-010) so the workflow is discoverable.  Existing
    # projects with shared_dir disabled keep it disabled — only create the
    # directory, never write config.
    other_targets = [k for k in targets if k != name]
    shared_hint = ""
    if other_targets and not dry_run:
        project = doc.get("project", {})
        shared_raw = (
            project.get("shared_dir", "src/shared") if hasattr(project, "get") else "src/shared"
        )
        if shared_raw and str(shared_raw).strip():
            shared_dir = root / str(shared_raw).strip()
            if not shared_dir.exists():
                shared_dir.mkdir(parents=True, exist_ok=True)
                shared_hint = f"\n[green]  Created {shared_dir.relative_to(root)}/[/green] (shared sources: one file, one address anchor per target)"

    tgt = tomlkit.table()
    tgt.add("binary", binary)
    tgt.add("format", fmt)
    tgt.add("arch", arch)
    tgt.add("reversed_dir", f"src/{name}")
    tgt.add("bin_dir", f"bin/{name}")
    tgt.add("source_ext", source_ext)

    origin_list = [o.strip() for o in origins.split(",") if o.strip()]
    tgt.add("origins", origin_list)

    targets[name] = tgt
    payload = {
        "target": name,
        "binary": binary,
        "format": fmt,
        "arch": arch,
        "source_ext": source_ext,
        "origins": origin_list,
        "added": True,
        "existed": False,
        "dry_run": dry_run,
        "forced_missing_binary": forced_missing,
        "changed": not dry_run,
    }
    if dry_run:
        if json_output:
            json_print(payload)
        else:
            console.print(f'[cyan]dry-run:[/cyan] would add [targets."{name}"]')
            console.print(f"  Format: {fmt}, Arch: {arch}")
            console.print(f"  Language: {detected_lang} ({source_ext})")
        return
    save_toml(doc, toml_path, json_mode=json_output)

    if json_output:
        json_print(payload)
        return
    console.print(f'[green]Added [targets."{name}"] to rebrew-project.toml[/green]')
    console.print(f"[green]  Format: {fmt}, Arch: {arch} (auto-detected)[/green]")
    console.print(f"[green]  Language: {detected_lang} ({source_ext})[/green]")
    console.print(f"[green]  Created src/{name}/ and bin/{name}/[/green]{shared_hint}")
    if shared_hint:
        console.print(
            "[dim]  Shared functions: rebrew source import-related --from "
            f'"{other_targets[0]}" --shared --target "{name}"[/dim]'
        )
    console.print(f'\nNext: rebrew todo --target "{name}" --stats')


@target_app.command(
    "remove",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew cfg target remove my-game --dry-run --json\n\n"
        "Configuration edits support --dry-run."
    ),
)
def remove_target(
    name: str = typer.Argument(..., help="Target name to remove"),
    force: bool = typer.Option(False, "--force", help="Skip confirmation prompt"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Remove a target section from rebrew-project.toml (idempotent)."""
    with project_toml_lock(_find_root(json_mode=json_output)):
        _remove_target_locked(name, force=force, dry_run=dry_run, json_mode=json_output)


def _remove_target_locked(name: str, *, force: bool, dry_run: bool, json_mode: bool) -> None:
    """``cfg target remove`` implementation; the caller holds ``project_toml_lock``.

    Read, edit, and write stay in one critical section: a concurrent writer of
    another target's stanza must not have its edit dropped by the replace here.
    """
    doc, toml_path = load_toml(json_mode=json_mode)
    targets = doc.get("targets", {})
    if name not in targets:
        if json_mode:
            json_print(
                {"removed": False, "target": name, "already_removed": True, "changed": False}
            )
        else:
            console.print(f"[yellow]Target '{name}' not found (already removed).[/yellow]")
        return

    if dry_run:
        if json_mode:
            json_print({"removed": False, "target": name, "dry_run": True, "changed": False})
        else:
            console.print(f'[cyan]dry-run:[/cyan] would remove [targets."{name}"]')
        return
    if not force:
        # Scripted --json requires --force for confirmation.
        if json_mode:
            error_exit(
                f"refusing to remove target '{name}' without --force under --json "
                "(no interactive confirm)",
                json_mode=True,
                kind="confirmation_required",
                hint="Pass --force to skip the prompt.",
            )
        confirm_abort(f"Remove target '{name}' from rebrew-project.toml?")
    del targets[name]
    save_toml(doc, toml_path, json_mode=json_mode)
    if json_mode:
        json_print({"removed": True, "target": name, "changed": True})
        return
    console.print(f'[green]Removed [targets."{name}"] from rebrew-project.toml[/green]')
    console.print("  [dim]Note: src/ and bin/ directories were NOT deleted.[/dim]")


@app.command(
    "set",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew cfg set project.name my-game --dry-run --json\n\n"
        "Configuration edits support --dry-run."
    ),
)
def set_value(
    key: str = typer.Argument(
        ..., help="Dot-separated key, e.g. 'compiler.cflags' or 'targets.mygame.arch'"
    ),
    value: str = typer.Argument(..., help="Value to set"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Set a scalar config key."""
    with project_toml_lock(_find_root(json_mode=json_output)):
        _set_value_locked(key, value, dry_run=dry_run, json_mode=json_output)


def _set_value_locked(key: str, value: str, *, dry_run: bool, json_mode: bool) -> None:
    """``set``'s body; the caller holds ``project_toml_lock``.

    The routing and validation below read the document to decide *where* the
    value lands, so the whole of it stays inside the critical section with the
    write — otherwise a concurrent writer's edit is dropped by the replace.
    """
    doc, toml_path = load_toml(json_mode=json_mode)

    # Route bare target-scoped keys to the default target so `cfg set binary
    # foo.exe` writes [targets.<default>] instead of a top-level key that the
    # config reader ignores (a silent no-op that confused users).  Bare
    # project-scoped keys route to [project] the same way, since the reader
    # rejects a top-level `jobs = 8` as an unrecognized key.
    if "." not in key and "targets" in doc and key in _TARGET_SCOPED_KEYS:
        target = _resolve_target(doc, None, json_mode=json_mode)
        routed = f"targets.{target}.{key}"
        if not json_mode:
            console.print(f"[dim]note: {key} is target-scoped → setting {routed}[/dim]")
        key = routed
    elif "." not in key and key in _PROJECT_SCOPED_KEYS:
        routed = f"project.{key}"
        if not json_mode:
            console.print(f"[dim]note: {key} is project-scoped → setting {routed}[/dim]")
        key = routed

    parent, final_key, parts = _resolve_dotted_key(
        doc, key, create_missing=True, json_mode=json_mode
    )
    # `set` writes scalars: one over a table (or an array of tables) drops
    # every key under it and leaves a project the config reader refuses.
    current = parent.get(final_key)
    if isinstance(current, dict) or (
        isinstance(current, list) and any(isinstance(item, dict) for item in current)
    ):
        error_exit(
            f"{key} is a table; set one of its keys (e.g. {key}.<name>) instead",
            json_mode=json_mode,
        )

    # Secrets on argv land in process listings / shell history.  Refuse any
    # non-empty credential write via CLI; empty clears a committed TOML key
    # without putting a secret on argv.  Prefer REBREW_LLM_API_KEY (etc.).
    if _is_secret_key(final_key) and value != "":
        error_exit(
            f"refusing to set {key} via CLI (secret would appear in argv/history) — "
            "set REBREW_LLM_API_KEY in the environment, or clear with "
            f"`rebrew cfg set {key} ''`",
            code=EXIT_ERROR,
            json_mode=json_mode,
        )

    # Try to coerce value to int/float/bool
    parsed_value: str | int | float | bool = value
    if value.lower() in ("true", "false"):
        parsed_value = value.lower() == "true"
    else:
        try:
            parsed_value = parse_int_literal(value)
        except ValueError:
            with contextlib.suppress(ValueError):
                as_float = float(value)
                # "nan"/"inf"/"1e999" stay strings: a non-finite number would
                # poison every threshold comparison that reads the key.
                if math.isfinite(as_float):
                    parsed_value = as_float

    url_label = _url_config_label(key, parts)
    if url_label is not None:
        try:
            parsed_value = validate_http_url(str(parsed_value), url_label)
        except ValueError as exc:
            error_exit(str(exc), code=EXIT_ERROR, json_mode=json_mode)

    if final_key == "marker":
        error_exit("marker was replaced by module; retain its existing value", json_mode=json_mode)
    if (
        final_key == "execution_backend"
        and "compiler" in parts
        and parsed_value not in COMPILER_EXECUTION_BACKENDS
    ):
        error_exit(EXECUTION_BACKEND_ERROR, json_mode=json_mode)
    if (key == "llm.model" or (final_key == "model" and "llm" in parts)) and parsed_value:
        try:
            from rebrew.config import validate_llm_model

            validate_llm_model(str(parsed_value))
        except ValueError as exc:
            error_exit(str(exc), code=EXIT_ERROR, json_mode=json_mode)

    llm_budget_parser = _llm_budget_parser(final_key, parts)
    if llm_budget_parser is not None and parsed_value != "":
        try:
            llm_budget_parser(str(parsed_value))
        except ValueError as exc:
            # The parser names its env var; the value was typed as a key.
            error_exit(f"{key} = {value!r}: {exc}", code=EXIT_ERROR, json_mode=json_mode)

    if (final_key == "format" or key == "format") and parsed_value:
        from rebrew.config import KNOWN_FORMATS

        if parsed_value not in KNOWN_FORMATS:
            error_exit(
                f"unknown format {parsed_value!r} (known: {', '.join(sorted(KNOWN_FORMATS))})",
                code=EXIT_ERROR,
                json_mode=json_mode,
            )

    if (final_key == "arch" or key == "arch") and parsed_value and parsed_value not in ARCH_PRESETS:
        error_exit(
            f"unknown arch {parsed_value!r} (known: {', '.join(sorted(ARCH_PRESETS))})",
            code=EXIT_ERROR,
            json_mode=json_mode,
        )

    if final_key in _BOOL_CONFIG_KEYS and not isinstance(parsed_value, bool):
        error_exit(
            f"{key} = {value!r} is not a boolean; use 'true' or 'false'",
            code=EXIT_ERROR,
            json_mode=json_mode,
        )

    if (
        (final_key == "ghidra_backend" or key == "ghidra_backend")
        and parsed_value
        and parsed_value not in ("reva", "cli")
    ):
        error_exit(
            f"unknown ghidra_backend {parsed_value!r} (known: reva, cli)",
            code=EXIT_ERROR,
            json_mode=json_mode,
        )

    if (final_key == "backend" and "cache" in parts) and parsed_value:
        from rebrew.compiler.cache import available_cache_backends

        known_backends = available_cache_backends()
        if parsed_value not in known_backends:
            error_exit(
                f"cache.backend = {parsed_value!r} is not a registered backend "
                f"(known: {', '.join(known_backends)})",
                code=EXIT_ERROR,
                json_mode=json_mode,
            )

    parent[final_key] = parsed_value
    if parts == ["project", "shared_dir"] or (
        len(parts) == 3 and parts[0] == "targets" and final_key == "reversed_dir"
    ):
        try:
            validate_source_directories(
                toml_path.parent,
                doc["targets"],
                _resolve_target(doc, None, json_mode=json_mode),
                doc.get("project", {}).get("shared_dir", "src/shared"),
            )
        except ConfigError as exc:
            error_exit(str(exc), code=EXIT_ERROR, json_mode=json_mode)

    shown = _display_config_value(final_key, parsed_value)
    if dry_run:
        if json_mode:
            json_print({"key": key, "value": shown, "dry_run": True})
        else:
            console.print(f"[cyan]dry-run:[/cyan] would set {key} = {shown!r}")
        return
    save_toml(doc, toml_path, json_mode=json_mode)
    if json_mode:
        json_print({"key": key, "value": shown, "path": str(toml_path)})
        return
    console.print(f"[green]Set {key} = {shown!r}[/green]")


@module_app.command(
    "add",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew cfg module add GAME --dry-run\n\n"
        "Configuration edits support --dry-run."
    ),
)
def add_module(
    module: str = typer.Argument(..., help="Module name to add (e.g. 'ZLIB')"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Add a module to a target's origins list."""
    with project_toml_lock(_find_root(json_mode=json_output)):
        _add_module_locked(module, target=target, dry_run=dry_run, json_mode=json_output)


def _add_module_locked(module: str, *, target: str | None, dry_run: bool, json_mode: bool) -> None:
    """``cfg module add`` implementation; the caller holds ``project_toml_lock``.

    The append reads the target's current ``origins`` list, so a concurrent
    append to the same list (or any other edit of this document) is lost
    without the lock.
    """
    doc, toml_path = load_toml(json_mode=json_mode)
    target = _resolve_target(doc, target, json_mode=json_mode)
    targets_table: Any = doc["targets"]
    tgt: Any = targets_table[target]

    origins = tgt.get("origins")
    if origins is None:
        origins = []
        tgt["origins"] = origins

    module_upper = preset_module_key(module)
    if any(preset_module_key(str(item)) == module_upper for item in origins):
        if json_mode:
            json_print(
                {
                    "added": False,
                    "module": module_upper,
                    "target": target,
                    "origins": list(origins),
                    "already_present": True,
                    "changed": False,
                }
            )
        else:
            console.print(f"[yellow]Module '{module_upper}' already exists in {target}.[/yellow]")
        return

    new_origins = list(origins) + [module_upper]
    if dry_run:
        if json_mode:
            json_print(
                {
                    "added": False,
                    "module": module_upper,
                    "target": target,
                    "origins": new_origins,
                    "dry_run": True,
                    "changed": False,
                }
            )
        else:
            console.print(
                f"[cyan]dry-run:[/cyan] would add module '{module_upper}' to {target} "
                f"(Modules: {new_origins})"
            )
        return
    origins.append(module_upper)
    # tomlkit copies plain lists on assignment — re-assign so the mutation
    # is visible to the document that save_toml serializes.
    tgt["origins"] = origins
    save_toml(doc, toml_path, json_mode=json_mode)
    if json_mode:
        json_print(
            {
                "added": True,
                "module": module_upper,
                "target": target,
                "origins": list(origins),
                "changed": True,
            }
        )
        return
    console.print(
        f"[green]Added module '{module_upper}' to {target}. Modules: {list(origins)}[/green]"
    )


@module_app.command(
    "remove",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew cfg module remove GAME --dry-run\n\n"
        "Configuration edits support --dry-run."
    ),
)
def remove_module(
    module: str = typer.Argument(..., help="Module name to remove"),
    force: bool = typer.Option(False, "--force", help="Skip confirmation prompt"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Remove a module from a target's origins list (idempotent)."""
    with project_toml_lock(_find_root(json_mode=json_output)):
        _remove_module_locked(
            module, target=target, force=force, dry_run=dry_run, json_mode=json_output
        )


def _remove_module_locked(
    module: str, *, target: str | None, force: bool, dry_run: bool, json_mode: bool
) -> None:
    """``cfg module remove`` implementation; the caller holds ``project_toml_lock``.

    Reads the target's current ``origins`` to decide presence, then rewrites
    the list: a concurrent append would be dropped by the write without it.
    """
    doc, toml_path = load_toml(json_mode=json_mode)
    target = _resolve_target(doc, target, json_mode=json_mode)
    targets_table: Any = doc["targets"]
    tgt: Any = targets_table[target]

    module_upper = preset_module_key(module)
    origins = tgt.get("origins")
    if origins is None or not any(preset_module_key(str(item)) == module_upper for item in origins):
        if json_mode:
            json_print(
                {
                    "removed": False,
                    "module": module_upper,
                    "target": target,
                    "already_removed": True,
                    "changed": False,
                }
            )
        else:
            console.print(
                f"[yellow]Module '{module_upper}' not in {target} (already removed).[/yellow]"
            )
        return

    remaining = [o for o in origins if preset_module_key(str(o)) != module_upper]
    if dry_run:
        if json_mode:
            json_print(
                {
                    "removed": False,
                    "module": module_upper,
                    "target": target,
                    "origins": remaining,
                    "dry_run": True,
                    "changed": False,
                }
            )
        else:
            console.print(
                f"[cyan]dry-run:[/cyan] would remove module '{module_upper}' from {target} "
                f"(Modules: {remaining})"
            )
        return
    if not force:
        # Scripted --json requires --force for confirmation.
        if json_mode:
            error_exit(
                f"refusing to remove module '{module_upper}' without --force under --json "
                "(no interactive confirm)",
                json_mode=True,
                kind="confirmation_required",
                hint="Pass --force to skip the prompt.",
            )
        confirm_abort(f"Remove module '{module_upper}' from target '{target}'?")
    for item in [o for o in list(origins) if preset_module_key(str(o)) == module_upper]:
        origins.remove(item)
    save_toml(doc, toml_path, json_mode=json_mode)
    if json_mode:
        json_print(
            {
                "removed": True,
                "module": module_upper,
                "target": target,
                "origins": list(origins),
                "changed": True,
            }
        )
        return
    console.print(
        f"[green]Removed module '{module_upper}' from {target}. Modules: {list(origins)}[/green]"
    )


@module_app.command(
    "set-cflags",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew cfg module set-cflags --dry-run -- GAME /O2\n\n"
        "Configuration edits support --dry-run."
    ),
)
def set_cflags(
    module: str = typer.Argument(..., help="Module/preset name (e.g. 'ZLIB', 'GAME')"),
    flags: str = typer.Argument(..., help="Compiler flags string (e.g. '/O3')"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = typer.Option(
        None,
        "--target",
        "-t",
        help="Target name (sets per-target preset). Omit to set global preset",
    ),
) -> None:
    """Set cflags preset for a module."""
    with project_toml_lock(_find_root(json_mode=json_output)):
        _set_cflags_locked(module, flags, target=target, dry_run=dry_run, json_mode=json_output)


def _set_cflags_locked(
    module: str, flags: str, *, target: str | None, dry_run: bool, json_mode: bool
) -> None:
    """``cfg module set-cflags`` implementation; the caller holds ``project_toml_lock``.

    Which table the preset lands in (target-scoped or global) is decided by
    reading the document, so the decision and the write must be one section.
    """
    doc, toml_path = load_toml(json_mode=json_mode)
    preset_key = preset_module_key(module)

    if target is not None:
        # merge_cflags_presets reads per-target presets from the compiler table.
        target = _resolve_target(doc, target, json_mode=json_mode)
        targets_table: Any = doc["targets"]
        tgt: Any = targets_table[target]
        compiler_tbl = tgt.get("compiler")
        if compiler_tbl is None:
            compiler_tbl = tomlkit.table()
            tgt["compiler"] = compiler_tbl
        presets = compiler_tbl.get("cflags_presets")
        if presets is None:
            presets = tomlkit.table()
            compiler_tbl["cflags_presets"] = presets
        presets[preset_key] = flags
        scope = f'targets."{target}".compiler'
    else:
        # Global cflags_presets
        compiler: Any = doc.get("compiler")
        if compiler is None:
            compiler = tomlkit.table()
            doc["compiler"] = compiler
        presets = compiler.get("cflags_presets")
        if presets is None:
            presets = tomlkit.table()
            compiler["cflags_presets"] = presets
        presets[preset_key] = flags
        scope = "compiler"

    if dry_run:
        if json_mode:
            json_print({"scope": scope, "module": preset_key, "cflags": flags, "dry_run": True})
        else:
            console.print(
                f"[cyan]dry-run:[/cyan] would set {scope}.cflags_presets.{preset_key} = {flags!r}"
            )
        return
    save_toml(doc, toml_path)
    if json_mode:
        json_print({"scope": scope, "module": preset_key, "cflags": flags, "path": str(toml_path)})
        return
    console.print(f'[green]Set {scope}.cflags_presets.{preset_key} = "{flags}"[/green]')


@target_app.command(
    "set-compiler",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew cfg target set-compiler server msvc-6.0 --dry-run\n\n"
        "Configuration edits support --dry-run."
    ),
)
def set_compiler(
    target: str = typer.Argument(..., help="Target name (e.g. 'mygame')"),
    profile: str = typer.Argument(
        ...,
        help="Compiler profile to set (e.g. 'msvc-6.0', 'gcc-14.2.0'; run 'rebrew toolchain list' for all)",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Set the compiler profile for a target.

    Writes targets.<TARGET>.compiler.profile plus command/includes/libs from the named profile preset. Existing values for that target are overwritten.

    Run 'rebrew toolchain list' to inspect available compiler profiles.
    """
    from rebrew.init_profiles import profile_defaults, profile_hint, withdrawn_profile_reason

    defaults = profile_defaults()
    if profile not in defaults:
        error_exit(
            f"Unknown compiler profile '{profile}'.\n{profile_hint(profile)}",
            json_mode=json_output,
        )
    withdrawn = withdrawn_profile_reason(profile)
    if withdrawn:
        error_exit(
            f"compiler profile {profile!r} is withdrawn: {withdrawn}; choose another profile",
            json_mode=json_output,
        )

    # The lock covers the load and the write, not the profile lookup above:
    # resolving the target name reads the document, and a concurrent edit of
    # another target's compiler stanza would be dropped by the replace below.
    with project_toml_lock(_find_root(json_mode=json_output)):
        _set_compiler_locked(target, profile, defaults, dry_run=dry_run, json_mode=json_output)


def _set_compiler_locked(
    target: str, profile: str, defaults: dict[str, Any], *, dry_run: bool, json_mode: bool
) -> None:
    """``cfg target set-compiler`` implementation; the caller holds ``project_toml_lock``."""
    doc, toml_path = load_toml(json_mode=json_mode)
    target_name = _resolve_target(doc, target, json_mode=json_mode)

    preset = defaults[profile]

    targets_table: Any = doc["targets"]
    tgt: Any = targets_table[target_name]

    compiler_tbl = tgt.get("compiler")
    if compiler_tbl is None:
        compiler_tbl = tomlkit.table()
        tgt["compiler"] = compiler_tbl

    # `profile` is the routing key every tool reads (load_config →
    # posix_style, toolchain branches, 16-bit gate).  Writing only
    # command/includes/libs would leave `cfg target set-compiler T gcc-14.2.0` on
    # MSVC-style /I /Fo flag routing.
    compiler_tbl["profile"] = profile
    # Image-backed profiles clear the host command and runner. The selected
    # execution backend invokes the compiler from the image.
    from rebrew.compiler.toolchain import TOOLCHAINS

    _spec = TOOLCHAINS.get(profile)
    if _spec is not None and _spec.image is not None:
        compiler_tbl["command"] = ""
        compiler_tbl["runner"] = ""
    else:
        compiler_tbl["command"] = preset["command"]
    compiler_tbl["includes"] = preset["includes"]
    compiler_tbl["libs"] = preset["libs"]

    if dry_run:
        if json_mode:
            json_print({"target": target_name, "profile": profile, "dry_run": True, **preset})
        else:
            console.print(
                f'[cyan]dry-run:[/cyan] would set compiler profile "{profile}" on target "{target_name}".'
            )
        return
    save_toml(doc, toml_path)
    if json_mode:
        json_print(
            {
                "target": target_name,
                "profile": profile,
                "path": str(toml_path),
                "command": compiler_tbl["command"],
                "includes": preset["includes"],
                "libs": preset["libs"],
            }
        )
        return
    console.print(f'[green]Set compiler profile "{profile}" on target "{target_name}".[/green]')
    console.print(f"  profile   = {profile}")
    console.print(f"  command  = {compiler_tbl['command']}")
    console.print(f"  includes = {preset['includes']}")
    console.print(f"  libs     = {preset['libs']}")


def detect_crt(
    write: bool = False, dry_run: bool = False, json_output: bool = False, target: str | None = None
) -> None:
    """Auto-detect CRT source directories from MSVC tools in the project tree."""
    from rebrew.config import detect_crt_sources

    root = _find_root(json_mode=json_output)
    detected = detect_crt_sources(root)

    # --json emits the same data the text path prints, plus what detect-crt
    # apply persisted, so AI agents can script CRT detection end-to-end.
    if json_output:
        result: dict[str, Any] = {
            "crt_sources": [
                {"origin": origin, "path": rel_path}
                for origin, rel_path in sorted(detected.items())
            ]
        }
        if not detected:
            json_print(result)
            return
        if write:
            with project_toml_lock(root):
                doc, toml_path = load_toml(root, json_mode=True)
                target_name = _resolve_target(doc, target, json_mode=True)
                targets_table: Any = doc["targets"]
                tgt: Any = targets_table[target_name]
                crt_sources = tgt.get("crt_sources")
                if crt_sources is None:
                    crt_sources = tomlkit.table()
                    tgt["crt_sources"] = crt_sources
                written = 0
                for origin, rel_path in sorted(detected.items()):
                    if origin not in crt_sources:
                        if not dry_run:
                            crt_sources[origin] = rel_path
                        written += 1
                if written and not dry_run:
                    save_toml(doc, toml_path, json_mode=True)
                result["target"] = target_name
                result["written"] = written
                result["dry_run"] = dry_run
        json_print(result)
        return

    if not detected:
        console.print("[yellow]No CRT source directories found under toolchain/.[/yellow]")
        return

    for origin, rel_path in sorted(detected.items()):
        console.print(f"  {origin} → {rel_path}")

    if dry_run:
        console.print("[cyan]dry-run:[/cyan] would write detected crt_sources entries")
        return
    if write:
        # The load reads the target's existing crt_sources, so the read and
        # the write must be one section; a concurrent writer of another key
        # would have its edit dropped by the replace.
        with project_toml_lock(root):
            doc, toml_path = load_toml(root)
            target_name = _resolve_target(doc, target)
            cfg_targets_table: Any = doc["targets"]
            cfg_tgt: Any = cfg_targets_table[target_name]

            crt_sources = cfg_tgt.get("crt_sources")
            if crt_sources is None:
                crt_sources = tomlkit.table()
                cfg_tgt["crt_sources"] = crt_sources

            written = 0
            for origin, rel_path in sorted(detected.items()):
                if origin not in crt_sources:
                    crt_sources[origin] = rel_path
                    written += 1

            if written:
                save_toml(doc, toml_path)
                console.print(
                    f'[green]Wrote {written} crt_sources entries to [targets."{target_name}"].[/green]'
                )
            else:
                console.print(
                    "[yellow]All detected paths already configured (no changes).[/yellow]"
                )


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


@crt_app.command(
    "show",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew cfg detect-crt show --json\n\n"
        "Reports detected runtime source paths without registering them. Use apply to record missing paths."
    ),
)
def show_crt(
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Show detected CRT paths without changing project configuration."""
    detect_crt(json_output=json_output, target=target)


@crt_app.command(
    "apply",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew cfg detect-crt apply --dry-run --json\n\n"
        "Configuration edits support --dry-run."
    ),
)
def apply_crt(
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Import missing detected CRT paths through the locked config writer."""
    detect_crt(write=True, dry_run=dry_run, json_output=json_output, target=target)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_cli

    run_cli(app)


if __name__ == "__main__":
    main_entry()
