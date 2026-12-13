"""ghidra — Sync rebrew annotations with Ghidra.

Field-level sync is BinSync-primary (the state dir + the BinSync Ghidra
plugin); the ReVa MCP surface here covers the structural ops BinSync cannot
express: function creation, bookmarks, and data pulls.

Public names resolve lazily via :func:`__getattr__`, so a caller that needs
only :data:`DEFAULT_MCP_ENDPOINT` does not pull the MCP client, the command
builders and the ``ghidra-cli`` backend in with it.  Resolution reads through
to the defining submodule on every access rather than caching into
``globals()``, so a caller that swaps an attribute on ``rebrew.ghidra.client``
(a test stand-in for the transport) is seen here too.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
lazy from importlib import import_module
lazy from typing import Any

if TYPE_CHECKING:
    # Mirror _LAZY_EXPORTS so type checkers see real signatures, not __getattr__'s ``Any``;
    # tests/test_sdk_surface.py guards drift. Never executed at import.
    from .cli_backend import (
        resolve_ghidra_cli as resolve_ghidra_cli,
    )
    from .client import (
        DEFAULT_MCP_ENDPOINT as DEFAULT_MCP_ENDPOINT,
    )
    from .client import (
        MAX_MCP_PAGES as MAX_MCP_PAGES,
    )
    from .client import (
        MAX_MCP_RESPONSE_BYTES as MAX_MCP_RESPONSE_BYTES,
    )
    from .client import (
        MCP_HEADERS as MCP_HEADERS,
    )
    from .client import (
        MCP_REQUEST_TIMEOUT_S as MCP_REQUEST_TIMEOUT_S,
    )
    from .client import (
        McpApplyAborted as McpApplyAborted,
    )
    from .client import (
        McpApplyResult as McpApplyResult,
    )
    from .client import (
        McpError as McpError,
    )
    from .client import (
        McpErrorKind as McpErrorKind,
    )
    from .client import (
        McpHttpClient as McpHttpClient,
    )
    from .client import (
        McpResponse as McpResponse,
    )
    from .client import (
        apply_commands_via_mcp as apply_commands_via_mcp,
    )
    from .client import (
        elapsed_seconds as elapsed_seconds,
    )
    from .client import (
        end_mcp_session as end_mcp_session,
    )
    from .client import (
        fetch_all_functions as fetch_all_functions,
    )
    from .client import (
        fetch_all_symbols as fetch_all_symbols,
    )
    from .client import (
        fetch_mcp_tool as fetch_mcp_tool,
    )
    from .client import (
        fetch_mcp_tool_raw as fetch_mcp_tool_raw,
    )
    from .client import (
        init_mcp_session as init_mcp_session,
    )
    from .client import (
        is_idempotent_success as is_idempotent_success,
    )
    from .commands import (
        build_bookmark_commands as build_bookmark_commands,
    )
    from .commands import (
        build_new_function_commands as build_new_function_commands,
    )
    from .commands import (
        resolve_program_path as resolve_program_path,
    )

_LAZY_EXPORTS: dict[str, str] = {
    "DEFAULT_MCP_ENDPOINT": ".client",
    "MAX_MCP_PAGES": ".client",
    "MAX_MCP_RESPONSE_BYTES": ".client",
    "MCP_HEADERS": ".client",
    "MCP_REQUEST_TIMEOUT_S": ".client",
    "McpApplyAborted": ".client",
    "McpApplyResult": ".client",
    "McpError": ".client",
    "McpErrorKind": ".client",
    "McpHttpClient": ".client",
    "McpResponse": ".client",
    "apply_commands_via_mcp": ".client",
    "elapsed_seconds": ".client",
    "end_mcp_session": ".client",
    "fetch_all_functions": ".client",
    "fetch_all_symbols": ".client",
    "fetch_mcp_tool": ".client",
    "fetch_mcp_tool_raw": ".client",
    "init_mcp_session": ".client",
    "is_idempotent_success": ".client",
    "build_bookmark_commands": ".commands",
    "build_new_function_commands": ".commands",
    "resolve_program_path": ".commands",
    "resolve_ghidra_cli": ".cli_backend",
}

__all__ = [
    "DEFAULT_MCP_ENDPOINT",
    "MAX_MCP_PAGES",
    "MAX_MCP_RESPONSE_BYTES",
    "MCP_HEADERS",
    "MCP_REQUEST_TIMEOUT_S",
    "McpApplyAborted",
    "McpApplyResult",
    "McpError",
    "McpErrorKind",
    "McpHttpClient",
    "McpResponse",
    "apply_commands_via_mcp",
    "build_bookmark_commands",
    "build_new_function_commands",
    "elapsed_seconds",
    "end_mcp_session",
    "fetch_all_functions",
    "fetch_all_symbols",
    "fetch_mcp_tool",
    "fetch_mcp_tool_raw",
    "init_mcp_session",
    "is_idempotent_success",
    "resolve_ghidra_cli",
    "resolve_program_path",
]


def __getattr__(name: str) -> Any:
    if name in _LAZY_EXPORTS:
        return getattr(import_module(_LAZY_EXPORTS[name], __name__), name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(__all__) | {n for n in globals() if not n.startswith("_")})
