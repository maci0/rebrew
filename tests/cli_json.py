"""Read a CliRunner result that may carry the clispec error envelope on stderr.

Success JSON stays on stdout. A JSON-mode failure leaves stdout empty and puts
``{"error":{"kind","message","hint"}}`` on the last stderr line. Tests written
against the previous ``{"error": "<string>", "code": N}`` stdout document keep
that view through :func:`cli_payload`.
"""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path
from typing import Any

_CLI_MD = Path(__file__).resolve().parents[1] / "docs" / "CLI.md"


def cli_payload(result: Any) -> Any:
    """The command's JSON document, or the legacy error object for an envelope."""
    stdout = (getattr(result, "stdout", None) or "").strip()
    if stdout:
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            data = None
        else:
            legacy = _legacy_error(data, result)
            return data if legacy is None else legacy
    stderr = getattr(result, "stderr", None) or ""
    for line in reversed([item.strip() for item in stderr.splitlines() if item.strip()]):
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        legacy = _legacy_error(data, result)
        if legacy is not None:
            return legacy
        if not stdout:
            return data
        break
    return json.loads(stdout)


def _legacy_error(data: Any, result: Any) -> dict[str, Any] | None:
    if not isinstance(data, dict):
        return None
    error = data.get("error")
    if not isinstance(error, dict):
        return None
    if not {"kind", "message", "hint"} <= set(error):
        return None
    return {"error": error["message"], "code": getattr(result, "exit_code", None)}


@cache
def cli_reference_text() -> str:
    """``docs/CLI.md`` body; shared by reply-shape pins so the suite reads it once."""
    return _CLI_MD.read_text(encoding="utf-8")


@cache
def cli_command_section(command: str) -> str:
    """Body of ``### `rebrew <command>``` through the next ``### `` heading."""
    return cli_reference_text().split(f"### `rebrew {command}`\n", 1)[1].split("\n### ", 1)[0]


def undocumented_members(members: Any, command: str) -> list[str]:
    """Members of a JSON reply that the ``### `rebrew <command>``` section of docs/CLI.md never names."""
    section = cli_command_section(command)
    return [key for key in members if f"`{key}`" not in section]
