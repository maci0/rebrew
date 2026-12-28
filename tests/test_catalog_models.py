"""Tests for catalog/models.py — FunctionEntry / GhidraDataLabel parsing."""

import re

import pytest

from rebrew.catalog.models import (
    MAX_FUNCTION_NAME_CHARS,
    FunctionEntry,
    GhidraDataLabel,
    _parse_int,
    function_name_problem,
)


class TestParseInt:
    @pytest.mark.parametrize(
        ("value", "expected"),
        [(0x1000, 0x1000), ("0x1000", 0x1000), ("4096", 4096)],
    )
    def test_parses_int_and_decimal_and_hex(self, value: object, expected: int) -> None:
        assert _parse_int(value) == expected

    @pytest.mark.parametrize("value", ["not-a-number", "1_0", "١٢"])
    def test_rejects_invalid(self, value: str) -> None:
        with pytest.raises(ValueError, match="Cannot parse integer"):
            _parse_int(value)


class TestFunctionEntryFromDict:
    def test_hex_string_va(self) -> None:
        e = FunctionEntry.from_dict({"va": "0x10001000", "size": 64, "name": "a"})
        assert e.va == 0x10001000
        assert e.size == 64
        assert e.name == "a"

    @pytest.mark.parametrize("va", ["0x1_000", "0x\u0661\u0660", "0x"])
    def test_hex_va_refuses_what_parse_int_refuses(self, va: str) -> None:
        with pytest.raises(ValueError, match="Cannot parse integer"):
            FunctionEntry.from_dict({"va": va, "size": 4})

    @pytest.mark.parametrize("field", ["va", "size"])
    @pytest.mark.parametrize("value", [-1, -1.0, "-0x1"])
    def test_negative_extent_is_rejected(self, field: str, value: float | str) -> None:
        row = {"va": 1, "size": 4, field: value}
        with pytest.raises(ValueError, match="non-negative"):
            FunctionEntry.from_dict(row)

    def test_zero_extent_remains_representable(self) -> None:
        entry = FunctionEntry.from_dict({"va": 0, "size": 0})
        assert (entry.va, entry.size) == (0, 0)

    def test_missing_keys_raise(self) -> None:
        with pytest.raises(
            ValueError, match=re.escape("must contain 'va' and 'size': got name, va")
        ):
            FunctionEntry.from_dict({"va": 1, "name": "f"})

    def test_name_fallbacks(self) -> None:
        e = FunctionEntry.from_dict({"va": 1, "size": 2, "ghidra_name": "g"})
        assert e.name == "g"
        assert e.tool_name == "g"
        e2 = FunctionEntry.from_dict({"va": 1, "size": 2, "tool_name": "t"})
        assert e2.name == "t"

    def test_empty_dict_raises(self) -> None:
        # Pin the message: a bare ValueError also passes if from_dict rejects
        # empty dicts for another reason (e.g. a name check) after losing the
        # missing-va/size guard.
        with pytest.raises(
            ValueError, match=re.escape("must contain 'va' and 'size': got nothing")
        ):
            FunctionEntry.from_dict({})


class TestFunctionNameProblem:
    """The gate ``read_function_structure`` empties names by."""

    def test_empty_and_typical_names_pass(self) -> None:
        assert function_name_problem("") is None
        assert function_name_problem("game_func") is None
        assert function_name_problem("_ZN3Foo3barEv") is None
        assert function_name_problem("caf\u00e9") is None

    def test_length_boundary_is_exactly_the_cap(self) -> None:
        assert function_name_problem("x" * MAX_FUNCTION_NAME_CHARS) is None
        assert (
            function_name_problem("x" * (MAX_FUNCTION_NAME_CHARS + 1))
            == f"longer than {MAX_FUNCTION_NAME_CHARS} characters"
        )

    def test_length_boundary_counts_nfc_characters(self) -> None:
        assert function_name_problem("e\u0301" * MAX_FUNCTION_NAME_CHARS) is None
        assert (
            function_name_problem("e\u0301" * (MAX_FUNCTION_NAME_CHARS + 1))
            == f"longer than {MAX_FUNCTION_NAME_CHARS} characters"
        )

    @pytest.mark.parametrize("bad", ["bad\nname", "tab\tname", "a\x7fb", "a\x85b", "a\u2028b"])
    def test_control_or_line_break_is_named(self, bad: str) -> None:
        assert function_name_problem(bad) == "with a control character or line break"


class TestGhidraDataLabelFromDict:
    def test_full(self) -> None:
        g = GhidraDataLabel.from_dict({"va": 0x1000, "size": 4, "label": "x", "state": "thunk"})
        assert g.va == 0x1000
        assert g.label == "x"
        assert g.state == "thunk"

    @pytest.mark.parametrize("label", [123, {"a": 1}, ["x"], None, True])
    def test_non_string_label_coerces_to_empty(self, label: object) -> None:
        # Corrupt export JSON: a non-string label must not reach callers
        # expecting str (grid classification calls .lower() on it).
        g = GhidraDataLabel.from_dict({"va": 1, "size": 4, "label": label, "state": "thunk"})
        assert g.label == ""
        assert g.state == "thunk"
        assert g.va == 1

    @pytest.mark.parametrize("state", ["bogus", "", 123, ["thunk"], {"s": 1}, None])
    def test_unknown_or_unhashable_state_coerces_to_data(self, state: object) -> None:
        # Only {"data", "thunk"} are drawable; anything else (including
        # unhashable JSON arrays/objects) falls back to "data" without raising.
        g = GhidraDataLabel.from_dict({"va": 1, "size": 4, "label": "x", "state": state})
        assert g.state == "data"
        assert g.label == "x"

    def test_defaults(self) -> None:
        g = GhidraDataLabel.from_dict({})
        assert g.va == 0
        assert g.size == 0
        assert g.label == ""
        assert g.state == "data"
