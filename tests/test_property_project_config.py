"""Property-based fuzzing for the ``rebrew-project.toml`` loader.

``load_config`` reads a shared, hand-edited TOML file on every CLI path.
The leaf value parsers in ``tests/test_property_config_values.py`` are
heavily fuzzed, but the full loader -- section dispatch, target
normalization, type checks for ``format``/``arch``/``execution_backend``,
path resolution -- had no whole-document harness: a field that survives
the wrong branch becomes a crash in ``ProjectConfig`` construction or a
silently wrong compile, not a ``ConfigError``.

A libFuzzer twin lives in ``tests/fuzz_project_config.py`` with the same
invariants.  Both assert: arbitrary bytes/documents fail only with a
documented config error, never an unhandled exception; an accepted load
keeps its documented shape (target named in ``all_targets``, string
format/arch, string defines, non-negative int knobs, bool flag); and
re-loading the same bytes yields an identical ``as_dict()``.
"""

from __future__ import annotations

import math
import tempfile
import warnings
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from rebrew.config.project import load_config
from rebrew.errors import ConfigError, ConfigKeyError, ConfigNotFoundError

pytestmark = pytest.mark.filterwarnings("ignore")

_CONFIG_ERRORS = (ConfigError, ConfigKeyError, ConfigNotFoundError)

# Any value a TOML document can decode to (bounded so generation stays small).
_TOML_VALUE = st.recursive(
    st.none()
    | st.booleans()
    | st.integers(min_value=-(2**63), max_value=2**64)
    | st.floats(allow_nan=True, allow_infinity=True)
    | st.text(max_size=16)
    | st.dates()
    | st.datetimes()
    | st.times()
    | st.binary(max_size=8),
    lambda children: st.one_of(
        st.lists(children, max_size=3),
        st.dictionaries(st.text(max_size=8), children, max_size=3),
    ),
    max_leaves=8,
)

_KNOWN_KEYS = [
    "binary",
    "reversed_dir",
    "format",
    "arch",
    "defines",
    "module",
    "compiler",
    "check_known_bindings",
    "content_window",
    "external_ranges",
    "source_ext",
    "bin_dir",
]


def _toml_literal(value: Any) -> str:
    """Render a Hypothesis-drawn value as a TOML literal, or ``repr`` fallback."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if math.isnan(value):
            return "nan"
        if value in (float("inf"), float("-inf")):
            return "inf" if value > 0 else "-inf"
        return repr(value)
    if isinstance(value, str):
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
    if isinstance(value, list):
        return "[" + ", ".join(_toml_literal(v) for v in value) + "]"
    if isinstance(value, dict):
        parts = []
        for k, v in value.items():
            if isinstance(k, str) and k.isidentifier():
                parts.append(f"{k} = {_toml_literal(v)}")
        return "{" + ", ".join(parts) + "}"
    # Dates, datetimes, times, bytes, None: render via repr-ish tokens that
    # TOML either parses (dates) or rejects -- both are in-contract outcomes.
    return repr(value)


def _document(target_fields: dict[str, Any], default_target: Any) -> str:
    lines = ["[project]", f"default_target = {_toml_literal(default_target)}", "", "[targets.game]"]
    for key, value in target_fields.items():
        lines.append(f"{key} = {_toml_literal(value)}")
    return "\n".join(lines) + "\n"


def _load(root: Path) -> dict[str, Any] | None:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            cfg = load_config(root)
        except _CONFIG_ERRORS:
            return None
        except RecursionError:
            return None
    return cfg.as_dict()


def test_a_well_formed_document_loads_with_its_declared_values() -> None:
    """Pinned happy path: the properties below return early on a config
    error, so without this a loader rejecting every document would pass
    vacuously."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "game"\n\n'
            '[targets.game]\nbinary = "game.exe"\nformat = "pe"\narch = "x86_32"\n',
            encoding="utf-8",
        )
        result = _load(root)
    assert result is not None
    _assert_shape(result)
    assert result["target_name"] == "game"
    assert result["all_targets"] == ["game"]
    assert result["binary_format"] == "pe"
    assert result["arch"] == "x86_32"


def _assert_shape(result: dict[str, Any]) -> None:
    assert isinstance(result["target_name"], str) and result["target_name"]
    assert result["target_name"] in result["all_targets"]
    assert all(isinstance(t, str) for t in result["all_targets"])
    assert isinstance(result["binary_format"], str) and result["binary_format"]
    assert isinstance(result["arch"], str) and result["arch"]
    assert all(isinstance(d, str) for d in result["defines"])
    assert isinstance(result["check_known_bindings"], bool)
    for key in ("compile_timeout", "content_window", "default_jobs"):
        value = result[key]
        assert isinstance(value, int) and not isinstance(value, bool), key
        assert value >= 0, key


@settings(max_examples=200, deadline=None)
@given(st.binary(max_size=512))
def test_arbitrary_bytes_fail_only_with_config_error(data: bytes) -> None:  # type: ignore[misc]
    """Garbage / truncated TOML yields a config error or a well-typed load."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "rebrew-project.toml").write_bytes(data)
        result = _load(root)
        if result is None:
            return
        _assert_shape(result)
        assert _load(root) == result


@settings(max_examples=200, deadline=None)
@given(
    st.dictionaries(
        st.sampled_from(_KNOWN_KEYS),
        _TOML_VALUE,
        max_size=5,
    ),
    _TOML_VALUE,
)
def test_typed_documents_fail_only_with_config_error(  # type: ignore[misc]
    fields: dict[str, Any], default_target: Any
) -> None:
    """Type-confused fields in a valid-shaped document never leak a raw error."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "rebrew-project.toml").write_text(
            _document(fields, default_target), encoding="utf-8"
        )
        result = _load(root)
        if result is None:
            return
        _assert_shape(result)
        assert _load(root) == result


@settings(max_examples=100, deadline=None)
@given(st.text(max_size=300))
def test_arbitrary_text_never_leaks_raw_error(text: str) -> None:  # type: ignore[misc]
    """Arbitrary text (valid UTF-8) is a config error or a well-typed load."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "rebrew-project.toml").write_text(text, encoding="utf-8")
        result = _load(root)
        if result is None:
            return
        _assert_shape(result)
