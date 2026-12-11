"""models.py - Data models for Ghidra/ReVa MCP responses and JSON-RPC protocol."""

from dataclasses import dataclass
from typing import Any

lazy from rebrew.utils import try_parse_int


@dataclass(slots=True)
class JsonRpcError:
    """JSON-RPC error payload."""

    code: int
    message: str
    data: Any | None = None

    @classmethod
    def from_dict(cls, d: dict[str, Any] | str | Any) -> JsonRpcError:
        """Build from a decoded error object, a bare message string, or anything else.

        Unrecognized shapes degrade to code -1 rather than raising: the
        caller reports the failure, and a malformed error payload must not
        mask the original RPC failure.
        """
        if isinstance(d, str):
            return cls(code=-1, message=d, data=None)
        if not isinstance(d, dict):
            return cls(code=-1, message="Unknown error format", data=None)
        # try_parse_int: bare int() turns True into 1 and truncates 12.9 to 12,
        # inventing a real-looking JSON-RPC code from corrupt MCP JSON.
        raw_code = d.get("code", -1)
        code = try_parse_int(raw_code)
        if code is None:
            code = -1
        return cls(
            code=code,
            message=str(d.get("message") or "Unknown error"),
            data=d.get("data"),
        )


@dataclass(slots=True)
class JsonRpcResponse:
    """JSON-RPC response payload."""

    jsonrpc: str
    id: int | str | None = None
    result: dict[str, Any] | None = None
    error: JsonRpcError | None = None

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> JsonRpcResponse:
        """Build from a decoded JSON-RPC response object.

        Raises:
            ValueError: *d* is not a JSON object.
        """
        if not isinstance(d, dict):
            raise ValueError("JSON-RPC response must be an object")
        err = d.get("error")
        request_id = d.get("id")
        result = d.get("result")
        # type() rejects bool: isinstance(True, int) would keep JSON true as id 1.
        return cls(
            jsonrpc=str(d.get("jsonrpc") or "2.0"),
            id=request_id if type(request_id) is int or type(request_id) is str else None,
            result=result if isinstance(result, dict) else None,
            # Presence, not truthiness: an empty ``{}`` error is a malformed
            # error reply; ``JsonRpcError`` degrades it to -1 / "Unknown error".
            error=JsonRpcError.from_dict(err) if err is not None else None,
        )


@dataclass(slots=True)
class McpToolContent:
    """Content item within a tool result."""

    type: str
    text: str

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> McpToolContent:
        """Build from one decoded MCP tool-result content item."""
        # ``str(None)`` would leak the literal ``"None"`` for a JSON null
        # field; a null type/text is an absent field, like a missing key.
        return cls(type=str(d.get("type") or ""), text=str(d.get("text") or ""))


@dataclass(slots=True)
class McpToolResult:
    """Result from invoking an MCP tool."""

    content: list[McpToolContent]
    isError: bool = False

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> McpToolResult:
        """Build from a decoded MCP tool result, keeping dict-shaped content items.

        Raises:
            ValueError: its ``content`` is not a list.
        """
        content = d.get("content", [])
        if not isinstance(content, list):
            raise ValueError("MCP tool content must be a list")
        return cls(
            content=[McpToolContent.from_dict(c) for c in content if isinstance(c, dict)],
            isError=bool(d.get("isError")),
        )


__all__ = [
    "JsonRpcError",
    "JsonRpcResponse",
    "McpToolContent",
    "McpToolResult",
]
