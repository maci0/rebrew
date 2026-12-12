"""Lossless form streams, candidate scope, and malformed input handling."""

import struct
lazy from pathlib import Path

import pytest
from bin_util import make_ne
from cli_json import cli_payload
from typer.testing import CliRunner

from rebrew.app.main import app
from rebrew.formats.dfm import (
    Binary,
    Bool,
    Component,
    DfmError,
    False_,
    Identifier,
    Int8,
    Int16,
    Int32,
    Reader,
    SetOfIdentifiers,
    Str,
    True_,
    Value,
    encode,
    parse_form,
    parse_forms,
    render,
    roundtrip,
    scan_forms,
)


def _form() -> bytes:
    component = Component(
        "TForm",
        "Main",
        props=[
            ("Small", Int8(-127)),
            ("Width", Int16(1234)),
            ("Long", Int32(-123456)),
            ("Caption", Str("caf\xe9 'test'")),
            ("OnClose", Identifier("FormClose")),
            ("Visible", True_),
            ("Enabled", False_),
            ("Flags", SetOfIdentifiers(["akLeft", "akTop"])),
            ("Picture", Binary(b"TPF0" + bytes(16))),
        ],
        kids=[Component("TButton", "Button", props=[("Caption", Str("Done"))])],
    )
    return b"TPF0" + encode(component)


class TestFormCodec:
    def test_wire_types_property_order_and_children_roundtrip(self) -> None:
        original = _form()
        root, end = parse_form(original)
        assert end == len(original)
        assert encode(root) == original[4:]
        assert root.events() == [("OnClose", "FormClose")]
        assert [c.name for c in root.walk()] == ["Main", "Button"]
        assert roundtrip(original) == (1, [])
        assert len(scan_forms(original)[0]) == 1  # embedded TPF0 is picture data

    @pytest.mark.parametrize("initial", [False, True])
    @pytest.mark.parametrize("output", ["wire", "text"])
    def test_boolean_edits_reach_wire_and_text(self, initial: bool, output: str) -> None:
        value = Bool(initial)
        component = Component("TForm", "Main", props=[("Enabled", value)])
        value.value = not initial
        if output == "wire":
            decoded, _end = parse_form(b"TPF0" + encode(component))
            assert isinstance(decoded.props[0][1], Bool)
            assert decoded.props[0][1].value is not initial
        else:
            assert f"Enabled = {'False' if initial else 'True'}" in render(component)

    def test_decoded_booleans_are_independent(self, monkeypatch: pytest.MonkeyPatch) -> None:
        data = b"TPF0" + encode(
            Component("TForm", "Main", props=[("A", Bool(False)), ("B", Bool(False))])
        )
        first, _end = parse_form(data)
        second, _end = parse_form(data)
        monkeypatch.setattr(first.props[0][1], "value", True)
        assert isinstance(first.props[1][1], Bool)
        assert isinstance(second.props[0][1], Bool)
        assert first.props[1][1].value is False
        assert second.props[0][1].value is False

    @pytest.mark.parametrize("size", [0, 3, 5, 10, 22])
    def test_truncated_values_never_escape_as_index_or_struct_errors(self, size: int) -> None:
        with pytest.raises(DfmError):
            parse_form(_form()[:size])

    def test_unsupported_stream_is_visible_beside_a_valid_stream(self) -> None:
        invalid = b"TPF0\x05TForm\x04Main\x01x\x05" + bytes(10)
        valid = _form()
        forms, errors = scan_forms(invalid + valid)
        assert len(forms) == 1
        assert forms[0][0] == len(invalid)
        assert "unsupported value type" in errors[0]["error"]
        with pytest.raises(DfmError, match="could not be decoded"):
            parse_forms(invalid + valid)

    def test_ne_code_marker_is_not_a_form(self) -> None:
        code = _form()
        image = make_ne(segments=[(code, 0)]) + _form()
        assert len(parse_forms(image)) == 1
        assert parse_forms(image)[0][0] >= len(image) - len(_form())

    def test_ansi_strings_use_cp1252_and_roundtrip_every_byte(self) -> None:
        # Byte 0x93 is a left double quote and 0x80 a euro sign in the
        # system codepage; latin1 decoded them to invisible C1 controls
        # and refused to encode the printed characters at all.
        assert Str("\u201cHi\u201d").encode()[1:] == b"\x93Hi\x94"
        assert Str("\u20ac100").encode()[1:] == b"\x80100"
        raw = bytes(range(256))
        decoded = Reader(bytes([255]) + raw[:255], 0).short_string(ansi=True)
        assert Str(decoded).encode()[1:] == raw[:255]
        assert Reader(b"\x02\x93\x94", 0).short_string(ansi=True) == "\u201c\u201d"
        # Identifiers keep the latin1-only rule.
        with pytest.raises(DfmError, match="Latin-1"):
            Identifier("\u20acx").encode()

    def test_large_binary_length_and_unterminated_set_are_rejected(self) -> None:
        with pytest.raises(DfmError, match="truncated"):
            Reader(struct.pack("<I", 0xFFFFFFFF), 0).value(0x0A)
        with pytest.raises(DfmError, match="truncated"):
            Reader(b"\x01x", 0).value(0x0B)

    def test_excessive_nesting_is_rejected(self) -> None:
        header = b"\x01T\x01x\x00"
        with pytest.raises(DfmError, match="128"):
            parse_form(b"TPF0" + header * 129 + bytes(129))

    def test_encoding_never_truncates_short_strings_or_signed_bytes(self) -> None:
        with pytest.raises(DfmError, match="255"):
            Str("x" * 256).encode()
        with pytest.raises(DfmError, match="signed range"):
            Int8(256).encode()
        bad_values: tuple[Value, ...] = (
            Int8(128),
            Int16(32768),
            Int32(2**31),
            Int8(True),
            Int8(1.5),  # ty: ignore[invalid-argument-type] -- float is the refusal case
            Int16(5.0),  # ty: ignore[invalid-argument-type] -- float is the refusal case
        )
        for bad in bad_values:
            with pytest.raises(DfmError, match="signed range"):
                bad.encode()


class TestFormCommand:
    def test_cli_reports_stream_roundtrip_and_event_names(self, tmp_path: Path) -> None:
        path = tmp_path / "form.dfm"
        path.write_bytes(_form())
        result = CliRunner().invoke(app, ["binary", "forms", str(path), "--json"])
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["unsupported_candidates"] == []
        assert payload["forms"][0]["roundtrip"] is True
        assert payload["forms"][0]["events"][0]["handler"] == "FormClose"

    def test_cli_returns_error_for_unsupported_candidate(self, tmp_path: Path) -> None:
        path = tmp_path / "form.dfm"
        path.write_bytes(b"TPF0\x05TForm\x04Main\x01x\xff")
        result = CliRunner().invoke(app, ["binary", "forms", str(path), "--json"])
        assert result.exit_code == 2, result.output
        assert len(cli_payload(result)["unsupported_candidates"]) == 1


def test_pack_res_keeps_native_payload_and_leaves_input_intact(tmp_path: Path) -> None:
    from rebrew.formats.dfm import parse_forms
    from rebrew.formats.win16_res import encode_resource

    stream = tmp_path / "form.dfm"
    output = tmp_path / "forms.res"
    data = _form()
    stream.write_bytes(data)
    form = parse_forms(data)[0][1]
    runner = CliRunner()
    result = runner.invoke(
        app, ["binary", "forms", str(stream), "--pack-res", str(output), "--json"]
    )
    assert result.exit_code == 0, result.output
    assert (
        output.read_bytes()
        == b"\xff\x0a\0"
        + form.cls.upper().encode()
        + b"\0\x30\x10"
        + len(data).to_bytes(4, "little")
        + data
    )
    assert stream.read_bytes() == data
    result = runner.invoke(
        app, ["binary", "forms", str(stream), "--pack-res", str(stream), "--json"]
    )
    assert result.exit_code == 2
    assert stream.read_bytes() == data
    assert encode_resource(1, b"ICO", 3, 0x1010) == b"\xff\x03\0\xff\x01\0\x10\x10\x03\0\0\0ICO"
    with pytest.raises(ValueError, match="resource name"):
        encode_resource("a\0b", data)
