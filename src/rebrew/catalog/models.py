"""Data models for function entries and Ghidra data labels.

Provides :class:`FunctionEntry` for discovered function boundaries (from Ghidra,
r2, rizin, or function_structure.json) and :class:`GhidraDataLabel` for data
labels exported from Ghidra.
"""

import re
from dataclasses import dataclass
lazy from collections.abc import Mapping
lazy from typing import Any

lazy from rebrew.utils import try_parse_int, within_char_limit

#: Longest function name an inventory keeps: MSVC truncates decorated names at
#: 4,096 characters, and Ghidra refuses symbol names over 2,000.
MAX_FUNCTION_NAME_CHARS = 4096
_LINE_BREAK_OR_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def function_name_problem(name: str) -> str | None:
    """Why *name* cannot be a function name, or ``None`` when it can."""
    if not name:
        return None
    if not within_char_limit(name, MAX_FUNCTION_NAME_CHARS):
        return f"longer than {MAX_FUNCTION_NAME_CHARS} characters"
    if name.isascii() and name.isprintable():
        return None
    if _LINE_BREAK_OR_CONTROL_RE.search(name):
        return "with a control character or line break"
    return None


def _coerce_str(value: Any) -> str:
    """*value* when it is a string, else the empty string.

    Ghidra export JSON is untrusted: a non-string ``label``/``state`` is
    corrupt input, and letting it through gives callers a dict or int
    where they promise ``str`` (``_classify_ghidra_label`` then raises
    ``AttributeError`` on ``.lower()``).
    """
    return value if isinstance(value, str) else ""


#: Closed set of grid cell states for a data label: ``loaders`` classifies
#: into exactly these two and ``grid`` switches on them; any other
#: ``GhidraDataLabel.state`` is a cell nothing can draw.
GHIDRA_LABEL_STATES = frozenset({"data", "thunk"})


def _coerce_state(value: Any) -> str:
    """*value* when it is a known grid cell state, else ``"data"``.

    A string is not enough: untrusted export JSON carrying ``""`` (or any
    other spelling) otherwise yields a state the grid cannot render.  The
    ``isinstance`` guard comes first, because a JSON array or object is
    unhashable and ``value in frozenset`` would raise on it.
    """
    return value if isinstance(value, str) and value in GHIDRA_LABEL_STATES else "data"


def _parse_int(value: Any) -> int:
    """Parse an integer from various formats (int, hex string, decimal string).

    Finite integral floats (``16.0`` from JSON) are accepted; non-integral
    floats are rejected — ``int(12.9)`` would truncate and invent a size.
    Strings go through :func:`rebrew.utils.parse_int_literal`, so a ``0x``
    prefix selects hex and underscore / non-ASCII digit spellings are rejected.
    """
    parsed = try_parse_int(value)
    if parsed is None:
        raise ValueError(f"Cannot parse integer from {value!r}")
    return parsed


@dataclass(slots=True)
class FunctionEntry:
    """A discovered function boundary from any RE tool (Ghidra, r2, rizin).

    ``va`` and ``size`` are the structural authority.
    ``tool_name`` is an optional hint (e.g. Ghidra's auto-generated label)
    used only for stub filename generation when no source annotation exists.
    """

    va: int
    size: int
    name: str = ""
    tool_name: str = ""

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> FunctionEntry:
        """Build from a dict (e.g. function_structure.json entry).

        Required keys: ``va``, ``size`` (int or hex string).
        Falls back: ``name`` → ``ghidra_name`` → ``tool_name`` (empty string).
        """
        va = d.get("va")
        size = d.get("size")
        if va is None or size is None:
            raise ValueError(
                f"FunctionEntry dict must contain 'va' and 'size': got {', '.join(sorted(d)) or 'nothing'}"
            )
        if type(va) is not int:
            # int() also takes "_" separators and non-ASCII digits, which _parse_int refuses.
            if type(va) is str and va.startswith(("0x", "0X")) and va.isascii() and va.isalnum():
                try:
                    va = int(va, 16)
                except ValueError:
                    va = _parse_int(va)
            else:
                va = _parse_int(va)
        if type(size) is not int:
            size = _parse_int(size)
        if va < 0 or size < 0:
            raise ValueError("FunctionEntry va and size must be non-negative")
        raw_name = d.get("name") or d.get("ghidra_name") or d.get("tool_name", "")
        raw_tool = d.get("tool_name") or d.get("ghidra_name", "")
        return cls(
            va,
            size,
            raw_name if type(raw_name) is str else "",
            raw_tool if type(raw_tool) is str else "",
        )


@dataclass(slots=True)
class GhidraDataLabel:
    """A data label exported from Ghidra (global variable, string, vtable, etc.)."""

    va: int
    size: int
    label: str = ""
    state: str = "data"

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> GhidraDataLabel:
        """Build from a Ghidra export dict. All fields have safe defaults."""
        raw_va = d.get("va")
        va = raw_va if type(raw_va) is int else (try_parse_int(raw_va) or 0)
        raw_size = d.get("size")
        size = raw_size if type(raw_size) is int else (try_parse_int(raw_size) or 0)
        raw_label = d.get("label")
        raw_state = d.get("state")
        return cls(
            va,
            size,
            raw_label if isinstance(raw_label, str) else "",
            raw_state
            if isinstance(raw_state, str) and raw_state in GHIDRA_LABEL_STATES
            else "data",
        )
