"""Property-based tests for pure parser/math helpers (hypothesis)."""

import functools
import string
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

import typer
from hypothesis import example, given, settings
from hypothesis import strategies as st

from rebrew.c_syntax.float_const import FLOAT_OPCODES
from rebrew.library.gen_flirt_pat import bytes_to_pat_line

#: Fixture draw pinned by ``@example`` below; read once at import so the
#: per-example equality check does not re-read it for every Hypothesis draw.
_OMF16_FIXTURE = (Path(__file__).parent / "fixtures" / "tg_msvc16.obj").read_bytes()

if TYPE_CHECKING:
    from rebrew.catalog.models import GhidraDataLabel


@functools.cache
def _c_identifier(max_tail: int) -> st.SearchStrategy[str]:
    """C identifiers with up to *max_tail* characters after the first.

    Two draws; ``st.from_regex`` draws every character on its own.
    """
    return st.builds(
        str.__add__,
        st.sampled_from(string.ascii_letters + "_"),
        st.text(string.ascii_letters + string.digits + "_", max_size=max_tail),
    )


@settings(max_examples=200, deadline=None)
@given(
    st.lists(
        st.binary(min_size=1, max_size=16),
        min_size=1,
        max_size=1,
    )
)
def test_bytes_to_pat_line_structure(code: list[bytes]) -> None:
    # min_size=1: an empty body degenerates the line format, and the
    # gen_flirt_pat main loop skips functions shorter than 4 bytes anyway.
    body = code[0]
    line = bytes_to_pat_line("_f", body, set())
    parts = line.split()
    assert parts[-2] == ":0000"
    assert parts[-1] == "_f"
    lead = parts[0]
    assert len(lead) % 2 == 0  # hex pairs
    assert len(lead) == 2 * min(len(body), 32)
    # CRC length field matches the trailing-byte count.
    assert int(parts[1], 16) == min(max(len(body) - min(len(body), 32), 0), 255)


@given(st.binary(min_size=0, max_size=40), st.integers(min_value=0, max_value=7))
def test_bytes_to_pat_line_reloc_masking(code: bytes, reloc_byte: int) -> None:
    # Draw the masked byte inside the body and past its end (and past the
    # 32-byte lead on long bodies) to pin the unmasked branch too: a mask at
    # the wrong offset or on every byte must fail.
    relocs = {reloc_byte} if reloc_byte < len(code) else set()
    line = bytes_to_pat_line("_f", code, relocs)
    lead = line.split()[0]
    # A masked byte yields ".." in the leading hex.
    if reloc_byte < min(len(code), 32):
        idx = reloc_byte * 2
        assert lead[idx : idx + 2] == ".."
    else:
        # Out-of-lead relocs mask nothing: the lead keeps its full hex
        # form (uppercase; an empty body still emits one zero byte).
        assert len(lead) == 2 * max(min(len(code), 32), 1)
        assert all(char in "0123456789ABCDEF" for char in lead)
        assert ".." not in lead


def test_bytes_to_pat_line_reloc_masking_deterministic() -> None:
    # Fixed anchor for the property above: byte 1 of a 4-byte body is
    # masked, its neighbours are not, and a reloc past the 32-byte lead
    # on a long body masks nothing.
    line = bytes_to_pat_line("_f", b"\x00\x11\x22\x33", {1})
    lead = line.split()[0]
    assert lead == "00..2233"
    long_body = bytes(range(40))
    long_lead = bytes_to_pat_line("_f", long_body, {35}).split()[0]
    assert ".." not in long_lead
    assert len(long_lead) == 64


# ---------------------------------------------------------------------------
# FLIRT .pat round-trip through python-flirt (the reader `rebrew library scan-signatures` uses)
# ---------------------------------------------------------------------------


def _check_pat_line_roundtrip_matches(code: bytes, reloc_offsets: list[int]) -> None:
    """A .pat line written by bytes_to_pat_line must be readable and match the
    original function bytes via python-flirt (parse → compile → match).

    Regression: the old non-reflected-0x8005 CRC produced lines that parsed
    but never matched — silent false negatives for the whole FLIRT pipeline.
    """
    import flirt

    relocs = {r for r in reloc_offsets if r < len(code)}
    # Object-file reality: reloc slots hold 0 (the linker fills them later);
    # the writer zeroes them in the CRC window, so the matcher must see 0s.
    zeroed = bytearray(code)
    for r in relocs:
        zeroed[r] = 0
    obj = bytes(zeroed)

    line = bytes_to_pat_line("_f", obj, relocs)
    sigs = flirt.parse_pat(line + "\n---\n")
    matcher = flirt.compile(sigs)
    matches = matcher.match(obj)
    assert len(matches) == 1
    assert matches[0].names[0][0] == "_f"


def _check_pat_line_rejects_tampered_bytes(code: bytes, reloc_offsets: list[int]) -> None:
    """The signature must discriminate: tampering a byte inside the covered
    region (lead or CRC window) makes the match fail."""
    import flirt

    relocs = {r for r in reloc_offsets if r < len(code)}
    obj = bytearray(code)
    for r in relocs:
        obj[r] = 0
    # Covered region: the lead plus the CRC window, which the writer truncates
    # at the first tail relocation.  Bytes beyond it are unprotected by design.
    tail_relocs = [r for r in relocs if r >= 32]
    cover_end = tail_relocs[0] if tail_relocs else len(obj)
    candidates = [i for i in range(min(cover_end, len(obj))) if i not in relocs]
    if not candidates:
        return
    tampered = bytearray(obj)
    tampered[candidates[0]] ^= 0x01

    line = bytes_to_pat_line("_f", bytes(obj), relocs)
    sigs = flirt.parse_pat(line + "\n---\n")
    matcher = flirt.compile(sigs)
    # Baseline first: a signature that never matches even the untampered
    # bytes (broken lead/CRC) would pass the tamper rejection vacuously.
    untampered = matcher.match(bytes(obj))
    assert len(untampered) == 1 and untampered[0].names[0][0] == "_f"
    matches = matcher.match(bytes(tampered))
    assert len(matches) == 0


@settings(max_examples=200, deadline=None)
@given(
    st.binary(min_size=4, max_size=128),
    st.lists(st.integers(min_value=0, max_value=127), max_size=6),
)
def test_pat_line_matches_its_body_only(code: bytes, reloc_offsets: list[int]) -> None:
    """The written line matches its own bytes and no tampered copy."""
    _check_pat_line_roundtrip_matches(code, reloc_offsets)
    _check_pat_line_rejects_tampered_bytes(code, reloc_offsets)


# ---------------------------------------------------------------------------
# c_parser declarator extraction (tree-sitter)
# ---------------------------------------------------------------------------

_RET_TYPES = ["int", "void", "char *", "unsigned int", "short", "unsigned short"]
_PARAM_TYPES = ["int", "char *", "unsigned int", "short", "void *"]
_LOWER_TAIL = string.ascii_lowercase + string.digits + "_"
_FN_NAME = st.builds(
    "fn_{}{}".format, st.sampled_from(string.ascii_lowercase), st.text(_LOWER_TAIL)
)
_RET_TYPE = st.sampled_from(_RET_TYPES)
_PARAM_TYPE = st.sampled_from(_PARAM_TYPES)


@st.composite
def _c_function_def(draw: Any) -> tuple[str, str]:
    """Draw (name, source) for a well-formed C function definition."""
    name = draw(_FN_NAME)
    ret = draw(_RET_TYPE)
    n_params = draw(st.integers(min_value=0, max_value=3))
    params = ", ".join(f"{draw(_PARAM_TYPE)} p{i}" for i in range(n_params))
    body = "{}" if ret == "void" else "{ return 0; }"
    return name, f"{ret} {name}({params}) {body}"


def _check_extract_function_name_roundtrip(data: tuple[str, str]) -> None:
    """The name extracted from a generated definition must round-trip; the
    prototype must keep the name and end at the parameter list."""
    from rebrew.c_syntax.parser import extract_function_name_and_proto

    name, src = data
    result = extract_function_name_and_proto(src)
    assert result is not None
    got_name, proto = result
    assert got_name == name
    assert name in proto
    assert proto.endswith(")")


@settings(max_examples=200, deadline=None)
@given(
    st.lists(_c_function_def(), min_size=1, max_size=8),
)
def test_find_c_function_definitions_all_names(defs: list[tuple[str, str]]) -> None:
    """Every generated definition must be discovered with its own name and a
    strictly increasing 1-based line number."""
    from rebrew.c_syntax.parser import find_c_function_definitions

    # Ensure unique names so the count is deterministic.
    seen: set[str] = set()
    unique_defs: list[tuple[str, str]] = []
    for name, src in defs:
        if name not in seen:
            seen.add(name)
            unique_defs.append((name, src))
    if not unique_defs:
        return
    source = "\n".join(src for _name, src in unique_defs)
    results = find_c_function_definitions(source)
    found = {name for name, _line in results}
    assert found == {name for name, _src in unique_defs}
    lines = [line for _name, line in results]
    assert lines == sorted(lines)
    assert lines[0] >= 1


def _check_extract_function_name_from_line_roundtrip(data: tuple[str, str]) -> None:
    """A single-line definition (as found in decomp .c files) yields the same
    name via the line-based extractor."""
    from rebrew.c_syntax.parser import extract_function_name_from_line

    name, src = data
    line = src.split("{", 1)[0].strip()
    result = extract_function_name_from_line(line)
    assert result is not None
    got_name, proto = result
    assert got_name == name
    assert line in proto or proto == line


@settings(max_examples=200, deadline=None)
@given(_c_function_def())
def test_generated_definition_name_is_extracted(data: tuple[str, str]) -> None:
    """The source and line extractors over the same drawn definition."""
    _check_extract_function_name_roundtrip(data)
    _check_extract_function_name_from_line_roundtrip(data)


# ---------------------------------------------------------------------------
# FLIRT CRC16 (gen_flirt_pat._crc16_flirt)
# ---------------------------------------------------------------------------


def _crc16_independent(buf: bytes) -> int:
    """Independent derivation of IDA's FLIRT CRC16 (reflected poly 0x8408,
    init 0xFFFF, final bitwise invert, byte-swap) written in the standard
    byte-XOR shift-register form — a different formulation than the
    per-bit-input loop in gen_flirt_pat, so a transcription error in either
    derivation shows up as a mismatch."""
    if not buf:
        return 0
    crc = 0xFFFF
    for b in buf:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    crc = (~crc) & 0xFFFF
    return ((crc & 0xFF) << 8) | (crc >> 8)


@settings(max_examples=300, deadline=None)
@given(st.binary(max_size=256))
def test_crc16_flirt_matches_independent_derivation(buf: bytes) -> None:
    from rebrew.library.gen_flirt_pat import _crc16_flirt

    assert _crc16_flirt(buf) == _crc16_independent(buf)


@settings(max_examples=100, deadline=None)
@given(st.binary(max_size=256))
def test_crc16_flirt_domain(buf: bytes) -> None:
    from rebrew.library.gen_flirt_pat import _crc16_flirt

    assert 0 <= _crc16_flirt(buf) <= 0xFFFF


def test_crc16_flirt_known_vectors() -> None:
    """Pinned regression vectors for IDA's FLIRT CRC16 variant."""
    from rebrew.library.gen_flirt_pat import _crc16_flirt

    assert _crc16_flirt(b"") == 0x0
    assert _crc16_flirt(b"\x00") == 0x78F0
    assert _crc16_flirt(b"abc") == 0x259E
    assert _crc16_flirt(b"123456789") == 0x6E90
    assert _crc16_flirt(b"\xff" * 16) == 0xA92D
    assert _crc16_flirt(b"function_code\x00\x00") == 0x77D2


# ---------------------------------------------------------------------------
# C declarator parsing (rebrew.c_syntax.parser)
# ---------------------------------------------------------------------------

_C_KEYWORDS = frozenset(
    {
        "int",
        "void",
        "char",
        "long",
        "short",
        "unsigned",
        "signed",
        "struct",
        "union",
        "enum",
        "return",
        "if",
        "else",
        "for",
        "while",
        "static",
        "const",
    }
)


_SOURCE_RET = st.sampled_from(["int", "void", "char *", "unsigned int", "long", "float"])
_SOURCE_NAME = st.builds(
    str.__add__, st.sampled_from(string.ascii_lowercase), st.text(_LOWER_TAIL, max_size=12)
).filter(lambda n: n not in _C_KEYWORDS)
_SOURCE_PARAMS = st.sampled_from(["void", "int x", "int a, int b", "char *s", "void *ctx", ""])
_SOURCE_BODY = st.sampled_from(["{ return 0; }", "{}", "{ return x; }", "{\n    return 0;\n}"])


@st.composite
def c_function_source(draw: st.DrawFn) -> tuple[str, str]:
    """A C function definition and its expected name."""
    ret = draw(_SOURCE_RET)
    name = draw(_SOURCE_NAME)
    params = draw(_SOURCE_PARAMS)
    body = draw(_SOURCE_BODY)
    return f"{ret} {name}({params}) {body}", name


def _check_extract_function_name_matches(data: tuple[str, str]) -> None:
    from rebrew.c_syntax.parser import extract_function_name_and_proto

    source, expected = data
    result = extract_function_name_and_proto(source)
    assert result is not None, f"no definition parsed from {source!r}"
    name, proto = result
    assert name == expected
    assert proto.strip()


def _check_find_c_function_definitions_contains_name(data: tuple[str, str]) -> None:
    from rebrew.c_syntax.parser import find_c_function_definitions

    source, expected = data
    names = [n for n, _line in find_c_function_definitions(source)]
    assert expected in names, f"{expected!r} not in {names} for {source!r}"


@settings(max_examples=200, deadline=None)
@given(c_function_source())
def test_generated_source_yields_its_definition(data: tuple[str, str]) -> None:
    """The extractor and the finder over the same drawn source."""
    _check_extract_function_name_matches(data)
    _check_find_c_function_definitions_contains_name(data)


# ---------------------------------------------------------------------------
# round_trip._rel32_target — REL32 displacement decoding
# ---------------------------------------------------------------------------


@settings(max_examples=200, deadline=None)
@given(
    st.integers(min_value=0, max_value=2**24),
    st.integers(min_value=0, max_value=2**31 - 1),
    st.integers(min_value=0, max_value=0xFF),
)
def test_rel32_target_roundtrip(disp: int, fn_va: int, b0: int) -> None:
    """Decoding the disp bytes reproduces fn_va + offset + 4 + disp."""
    from rebrew.matching.round_trip import _rel32_target

    # Build a blob with a REL32 field at offset 4: disp as little-endian int32.
    d = disp - (1 << 32) if disp >= (1 << 31) else disp  # allow negative disp
    packed = int(d & 0xFFFFFFFF).to_bytes(4, "little")
    blob = b"\x00" * 4 + packed + bytes([b0])
    assert _rel32_target(blob, 4, fn_va) == fn_va + 4 + 4 + d


@settings(max_examples=50, deadline=None)
@given(st.binary(max_size=64), st.integers(min_value=0, max_value=2**31))
def test_rel32_target_bounds(blob: bytes, fn_va: int) -> None:
    """A field past the end returns None; a complete field decodes to the
    absolute target ``fn_va + 4 + disp`` (next-IP-relative signed disp)."""
    import struct as _struct

    from rebrew.matching.round_trip import _rel32_target

    result = _rel32_target(blob, 0, fn_va)
    if len(blob) < 4:
        assert result is None  # the 4-byte field lies past the end
    else:
        # A bare ``isinstance(result, int)`` passes with the sign flipped,
        # the +4 dropped, or the disp read big-endian: pin the exact value.
        disp = _struct.unpack("<i", blob[:4])[0]
        assert result == fn_va + 4 + disp


# ---------------------------------------------------------------------------
# sections.trim_trailing_padding — padding invariants
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(st.binary(max_size=64))
def test_trim_trailing_padding_invariants(data: bytes) -> None:
    """The stripped suffix is padding. A nonempty retained prefix ends in a nonpadding byte."""
    from rebrew.binary.sections import trim_trailing_padding
    from rebrew.formats.binary_loader import PADDING_BYTES

    n = trim_trailing_padding(data)
    assert 0 <= n <= len(data)
    assert all(b in PADDING_BYTES for b in data[n:])
    if n > 0:
        assert data[n - 1] not in PADDING_BYTES


# ---------------------------------------------------------------------------
# parse_va (rebrew.cli) — the shared hex-VA parser
# ---------------------------------------------------------------------------


def _check_parse_va_hex_roundtrip(va: int) -> None:
    """0x%08x input must parse back to the same int."""
    from rebrew.cli import parse_va

    assert parse_va(f"0x{va:08x}") == va


def _check_parse_va_prefix_invariance(va: int) -> None:
    """Bare hex (no 0x) parses identically — always base 16."""
    from rebrew.cli import parse_va

    bare = f"{va:x}"
    assert parse_va(bare) == va
    assert parse_va("0x" + bare) == va


def _check_parse_va_whitespace_tolerance(va: int) -> None:
    from rebrew.cli import parse_va

    assert parse_va(f"  0x{va:08x}  ") == va


@settings(max_examples=100, deadline=None)
@given(st.text(alphabet="0123456789abcdefABCDEFxX", max_size=20))
@example("7fffffffffffffff")
@example("8000000000000000")
def test_parse_va_invalid_rejects(raw: str) -> None:
    """Accept well-formed hex within the nonnegative signed 64-bit range."""
    import pytest

    from rebrew.cli import parse_va

    try:
        expected = int(raw.strip(), 16)
    except ValueError:
        expected = -1
    if not 0 <= expected <= (1 << 63) - 1:
        with pytest.raises(typer.Exit):
            parse_va(raw)
    else:
        assert parse_va(raw) == expected


# ---------------------------------------------------------------------------
# round_trip COFF .obj extraction helpers — structure-aware fuzz
# helpers: _extract_local_labels, _extract_string_symbols
# ---------------------------------------------------------------------------


_SYMBOL_KIND = st.sampled_from(["$L", "$SG", "??_C@", "plain"])


@st.composite
def coff_obj_spec(draw: st.DrawFn) -> tuple[bytes, str, int, list[tuple[str, int]]]:
    """A valid COFF .obj spec: code, function symbol, its section offset, and
    a set of section-defined symbols (``$L``/``$SG``/``??_C@``/plain names)."""
    code = draw(st.binary(min_size=0, max_size=128))
    func_symbol = draw(_c_identifier(7))
    func_value = draw(st.integers(min_value=0, max_value=len(code)))
    n_syms = draw(st.integers(min_value=0, max_value=5))
    section_symbols: list[tuple[str, int]] = []
    used: set[str] = set()
    for _ in range(n_syms):
        kind = draw(_SYMBOL_KIND)
        if kind == "$L":
            name = f"$L{draw(st.integers(min_value=0, max_value=99999))}"
        elif kind == "$SG":
            name = f"$SG{draw(st.integers(min_value=0, max_value=99999))}"
        elif kind == "??_C@":
            name = f"??_C@_0{draw(st.integers(min_value=0, max_value=99))}@X@t{draw(st.integers(min_value=0, max_value=99999))}@"
        else:
            name = draw(_c_identifier(20))
        if name in used:
            continue
        used.add(name)
        section_symbols.append((name, draw(st.integers(min_value=0, max_value=len(code)))))
    return code, func_symbol, func_value, section_symbols


def _check_extract_local_labels_invariants(
    data: tuple[bytes, str, int, list[tuple[str, int]]],
) -> None:
    """Fuzz: ``_extract_local_labels`` maps every ``$``-prefixed same-section
    label to exactly ``fn_va + (sym.value - fn.value)`` and nothing else."""
    from bin_util import make_coff_obj

    from rebrew.matching.round_trip import _extract_local_labels

    code, func_symbol, func_value, section_symbols = data
    obj = make_coff_obj(
        code,
        func_symbol=func_symbol,
        func_value=func_value,
        section_symbols=section_symbols,
    )
    with tempfile.TemporaryDirectory() as td:
        obj_path = Path(td) / "x.obj"
        obj_path.write_bytes(obj)
        fn_va = 0x10001000
        out = _extract_local_labels(obj_path, func_symbol, fn_va)

    expected = {
        name: fn_va + (value - func_value)
        for name, value in section_symbols
        if name.startswith("$")
    }
    assert out == expected


def _check_extract_string_symbols_content_in_section(
    data: tuple[bytes, str, int, list[tuple[str, int]]],
) -> None:
    """Fuzz: every extracted string's content must appear verbatim in the
    section data at the symbol's own value (never garbage or OOB)."""
    from bin_util import make_coff_obj

    from rebrew.matching.round_trip import _extract_string_symbols

    code, func_symbol, func_value, section_symbols = data
    obj = make_coff_obj(
        code,
        func_symbol=func_symbol,
        func_value=func_value,
        section_symbols=section_symbols,
    )
    with tempfile.TemporaryDirectory() as td:
        obj_path = Path(td) / "x.obj"
        obj_path.write_bytes(obj)
        symbol_names = {name for name, _value in section_symbols}
        out = _extract_string_symbols(obj_path, symbol_names)

    # make_coff_obj pads the section data to 4-byte alignment; the first NUL
    # (and hence the extracted content) may live in that padding.
    padded = code + b"\x00" * ((4 - len(code) % 4) % 4)
    by_value = dict(section_symbols)
    for name, content in out.items():
        value = by_value[name]
        assert content
        assert value + len(content) <= len(padded)
        assert padded[value : value + len(content)] == content
        # Content runs to the section's first NUL at/after value.
        end = padded.find(b"\x00", value)
        expected_len = (len(padded) - value) if end < 0 else end - value + 1
        assert len(content) == expected_len


def _mutate(obj: bytes) -> list[bytes]:
    """Deterministic malformed variants: truncations + single-byte flips."""
    variants: list[bytes] = []
    for k in (0, 1, 2, 5, 8, len(obj) // 2, len(obj) - 1):
        variants.append(obj[:k])
    for pos in range(min(len(obj), 8)):
        flipped = bytearray(obj)
        flipped[pos] ^= 0xFF
        variants.append(bytes(flipped))
    return variants


def _check_obj_helpers_robust_on_malformed(
    data: tuple[bytes, str, int, list[tuple[str, int]]],
) -> None:
    """Fuzz: truncated/corrupted .obj blobs must never make the extraction
    helpers raise, and whatever they return keeps the documented shape.

    - every string key is one the caller asked for;
    - string content is non-empty with at most one NUL, at the end (the
      NUL-terminated form that keeps a target scan from matching a prefix
      of a longer string);
    - every local-label key is a requested ``$``-prefixed compiler label.
    """
    from bin_util import make_coff_obj

    from rebrew.matching.round_trip import _extract_local_labels, _extract_string_symbols

    code, func_symbol, func_value, section_symbols = data
    obj = make_coff_obj(
        code,
        func_symbol=func_symbol,
        func_value=func_value,
        section_symbols=section_symbols,
    )
    requested = {name for name, _v in section_symbols}
    with tempfile.TemporaryDirectory() as td:
        obj_path = Path(td) / "x.obj"
        for variant in _mutate(obj):
            obj_path.write_bytes(variant)
            # Neither helper may raise on adversarial input.
            labels = _extract_local_labels(obj_path, func_symbol, 0x10001000)
            strings = _extract_string_symbols(obj_path, requested)

            assert set(labels) <= {name for name in requested if name.startswith("$")}
            assert set(strings) <= requested
            for content in strings.values():
                assert content
                assert b"\x00" not in content[:-1]


@settings(max_examples=200, deadline=None)
@given(coff_obj_spec())
def test_obj_helpers_on_generated_coff_objects(
    data: tuple[bytes, str, int, list[tuple[str, int]]],
) -> None:
    """Each ``round_trip`` object helper over the same drawn object."""
    _check_extract_local_labels_invariants(data)
    _check_extract_string_symbols_content_in_section(data)
    _check_obj_helpers_robust_on_malformed(data)


# ---------------------------------------------------------------------------
# _name_encoded_va — Ghidra auto-name VA decoding
# ---------------------------------------------------------------------------


def _check_name_encoded_va_roundtrip(va: int) -> None:
    """``_g_<hex>`` with a 6-8 digit suffix decodes back to the same VA."""
    from rebrew.matching.round_trip import _name_encoded_va

    hex_digits = len(f"{va:x}")
    if va >= 0x100000 and 6 <= hex_digits <= 8:
        assert _name_encoded_va(f"_g_{va:x}") == va
    elif va < 0x100000:
        assert _name_encoded_va(f"_g_{va:x}") is None


@settings(max_examples=300, deadline=None)
@given(st.integers(min_value=0, max_value=0xFFFFFFFF))
def test_va_spellings_parse_to_the_same_int(va: int) -> None:
    """Every spelling of the same drawn VA."""
    _check_parse_va_hex_roundtrip(va)
    _check_parse_va_prefix_invariance(va)
    _check_parse_va_whitespace_tolerance(va)
    _check_name_encoded_va_roundtrip(va)


@settings(max_examples=300, deadline=None)
@given(
    st.text(alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_", max_size=64)
)
def test_name_encoded_va_output_domain(raw: str) -> None:
    """The decoder returns None or an int that is actually encoded in the
    suffix — never a value invented from the prefix."""
    from rebrew.matching.round_trip import _name_encoded_va

    out = _name_encoded_va(raw)
    if out is None:
        return
    assert out >= 0x100000
    # The trailing hex digits of the input must equal the decoded VA.
    m = __import__("re").search(r"([0-9a-fA-F]{6,8})$", raw)
    assert m is not None
    assert out == int(m.group(1), 16)


# ---------------------------------------------------------------------------
# catalog.grid — section/label lookup, status counting, grid reorder-invariance
# ---------------------------------------------------------------------------


@st.composite
def section_map(draw: st.DrawFn) -> dict[str, dict[str, int]]:
    """A dict of non-overlapping sections: {name: {va, size, fileOffset}}."""
    n = draw(st.integers(min_value=0, max_value=8))
    sections: dict[str, dict[str, int]] = {}
    cursor = draw(st.integers(min_value=0, max_value=0x1000))
    for i in range(n):
        size = draw(st.integers(min_value=1, max_value=0x2000))
        sections[f".sec{i}"] = {"va": cursor, "size": size, "fileOffset": cursor}
        cursor += size + draw(st.integers(min_value=0, max_value=0x1000))
    return sections


def _ref_lookup_section(
    sections: dict[str, dict[str, int]], va: int
) -> tuple[str, int, int] | None:
    """Reference: linear scan over the section dict."""
    for name, sd in sections.items():
        if sd["va"] <= va < sd["va"] + sd["size"]:
            return name, sd["fileOffset"] + (va - sd["va"]), va - sd["va"]
    return None


@settings(max_examples=200, deadline=None)
@given(section_map(), st.integers(min_value=0, max_value=0x20000))
def test_lookup_section_matches_reference(sections: dict[str, dict[str, int]], va: int) -> None:
    from rebrew.catalog.grid import _build_section_index, _lookup_section

    starts, info = _build_section_index(sections)
    result = _lookup_section(va, starts, info)
    expected = _ref_lookup_section(sections, va)
    assert result == expected, f"va=0x{va:x}: got {result}, want {expected}"


@st.composite
def label_map(draw: st.DrawFn) -> tuple[dict[int, GhidraDataLabel], list[tuple[int, int]]]:
    """Non-overlapping data labels: {va: label} plus their (va, va+size) spans."""
    from rebrew.catalog.models import GhidraDataLabel

    n = draw(st.integers(min_value=0, max_value=8))
    labels: dict[int, GhidraDataLabel] = {}
    spans: list[tuple[int, int]] = []
    cursor = draw(st.integers(min_value=0, max_value=0x1000))
    for i in range(n):
        size = draw(st.integers(min_value=1, max_value=0x200))
        labels[cursor] = GhidraDataLabel(va=cursor, size=size, label=f"L{i}", state="data")
        spans.append((cursor, cursor + size))
        cursor += size + draw(st.integers(min_value=0, max_value=0x1000))
    return labels, spans


@settings(max_examples=200, deadline=None)
@given(label_map(), st.integers(min_value=0, max_value=0x20000))
def test_find_ghidra_data_label_matches_reference(
    data: tuple[dict[int, GhidraDataLabel], list[tuple[int, int]]], va: int
) -> None:
    from rebrew.catalog.grid import _build_label_index, _find_ghidra_data_label

    labels, spans = data
    idx = _build_label_index(labels)
    result = _find_ghidra_data_label(va, idx)
    expected = next((s for s, e in spans if 0 < s <= va < e), None)
    if expected is None:
        assert result is None
    else:
        assert result is not None
        assert result[0] == expected  # the containing label's start VA


_STATUSES = ("STUB", "EXACT", "RELOC", "NEAR_MATCHING", "NEAR_MATCH", "PROVEN", "SKIP")
_STATUS_LIST = st.lists(st.sampled_from(_STATUSES), min_size=1, max_size=3)
_MARKER = st.sampled_from(["FUNCTION", "GLOBAL", "DATA"])


@st.composite
def status_map(draw: st.DrawFn) -> dict[int, list[str]]:
    """{va: [status, ...]} with random statuses and marker types."""
    n = draw(st.integers(min_value=0, max_value=12))
    out: dict[int, list[str]] = {}
    for _ in range(n):
        va = draw(st.integers(min_value=0, max_value=0xFFFF))
        statuses = draw(_STATUS_LIST)
        marker = draw(_MARKER)
        if marker != "FUNCTION":
            statuses = ["STUB"]  # GLOBAL/DATA entries never count
        out[va] = statuses
    return out


@settings(max_examples=200, deadline=None)
@given(status_map())
def test_count_statuses_invariants(statuses: dict[int, list[str]]) -> None:
    """Every VA is counted at most once; EXACT beats STUB; SKIP never counts."""
    from rebrew.catalog.grid import count_statuses

    # Convert to the annotation-dict shape count_statuses expects.
    by_va = {
        va: [{"kind": "FUNCTION", "status": s} for s in slist] for va, slist in statuses.items()
    }
    out = count_statuses(by_va)
    assert set(out) == {"EXACT", "RELOC", "PROVEN", "NEAR_MATCHING", "STUB"}
    assert sum(out.values()) <= len(statuses)
    # EXACT outranks STUB wherever both appear for the same VA.
    for slist in statuses.values():
        if "EXACT" in slist and "STUB" in slist:
            assert out["EXACT"] >= 1
    # Spot-check priority: a VA with EXACT+STUB counts under EXACT.
    probe = {
        0x10: [
            {"kind": "FUNCTION", "status": "EXACT"},
            {"kind": "FUNCTION", "status": "STUB"},
        ]
    }
    assert count_statuses(probe) == {
        "EXACT": 1,
        "RELOC": 0,
        "PROVEN": 0,
        "NEAR_MATCHING": 0,
        "STUB": 0,
    }


@settings(max_examples=20, deadline=None)
@given(
    st.lists(
        st.sampled_from(["STUB", "EXACT", "RELOC", "NEAR_MATCHING", "PROVEN"]),
        min_size=2,
        max_size=2,
    )
)
def test_build_coverage_data_reorder_invariant(statuses: list[str]) -> None:
    """Shuffling the entries/funcs input order must not change the grid output.

    The fixture PE (tests/fixtures/mini_pe.exe) supplies the real .text bytes,
    so the whole cell pipeline (sections, hashes, cells, absorption, summary)
    runs end-to-end without wine.
    """
    import random

    from rebrew.catalog.grid import build_coverage_data
    from rebrew.formats.binary_loader import load_binary
    from rebrew.metadata.bindings import SourceBinding

    fixtures = Path(__file__).parent / "fixtures"
    info = load_binary(fixtures / "mini_pe.exe")
    text = info.sections[".text"]
    text_start = text.va

    # Two functions inside .text with the generated statuses.
    vas = [text_start, text_start + 0x10]
    entries = [
        SourceBinding(
            va=vas[0],
            name="fn_a",
            symbol="_fn_a",
            module="SERVER",
            status=statuses[0],
            size=11,
            kind="FUNCTION",
            filepath="a.c",
            cflags="",
            blocker="",
            blocker_delta=None,
        ),
        SourceBinding(
            va=vas[1],
            name="fn_b",
            symbol="_fn_b",
            module="SERVER",
            status=statuses[1],
            size=10,
            kind="FUNCTION",
            filepath="b.c",
            cflags="",
            blocker="",
            blocker_delta=None,
        ),
    ]
    funcs = [{"va": vas[0], "size": 11}, {"va": vas[1], "size": 10}]
    kwargs = {
        "text_size": text.size,
        "bin_path": fixtures / "mini_pe.exe",
        "registry": None,
        "src_dir": None,
        "root_dir": None,
    }

    base = build_coverage_data(entries, funcs, **kwargs)
    for _ in range(3):
        rng = random.Random(_)
        shuffled_entries = list(entries)
        rng.shuffle(shuffled_entries)
        shuffled_funcs = list(funcs)
        rng.shuffle(shuffled_funcs)
        assert build_coverage_data(shuffled_entries, shuffled_funcs, **kwargs) == base

    # Every entry with a resolvable size inside .text is emitted.
    assert f"0x{vas[0]:08x}" in base["functions"]
    assert f"0x{vas[1]:08x}" in base["functions"]


@settings(max_examples=100, deadline=None)
@given(st.binary(min_size=1, max_size=64), st.booleans())
def test_code_relocs_are_valid_slots(code: bytes, use32: bool) -> None:
    """Every inferred slot fits within the slice and starts after the previous one."""
    from rebrew.formats.omf16 import code_relocs

    widths = {"rel16": 2, "disp16": 2, "far16": 4, "rel32": 4, "disp32": 4, "far32": 6}
    relocs = code_relocs(code, 0, len(code), use32=use32)
    previous_end = 0
    for off, kind in sorted(relocs.items()):
        assert off >= previous_end
        previous_end = off + widths[kind]
        assert previous_end <= len(code)
        if kind in {"rel16", "rel32"}:
            assert code[off - 1] in (0xE8, 0xE9)


def test_code_relocs_reports_each_slot_kind_relative_to_start() -> None:
    """``nop; call rel16; mov ax,[moffs]; lcall ptr16:16`` scanned from byte 1."""
    from rebrew.formats.omf16 import code_relocs

    code = bytes.fromhex("90" + "e80000" + "a13412" + "9a00000000")
    assert code_relocs(code, 1, len(code)) == {1: "rel16", 4: "disp16", 7: "far16"}


# ---------------------------------------------------------------------------
# omf16.parse_omf16 — structure-aware + mutation fuzz on untrusted .obj bytes
# ---------------------------------------------------------------------------


_OMF16_REC_TYPE = st.sampled_from([0x80, 0x88, 0x90, 0x96, 0xA0, 0xC2, 0xCA, 0x8C, 0x9C, 0xFF])


@st.composite
def _omf16_record_stream(draw: st.DrawFn) -> bytes:
    """Plausible MSVC 1.52 OMF: a sequence of typed records with LE lengths."""
    n = draw(st.integers(min_value=0, max_value=16))
    out = bytearray()
    for _ in range(n):
        rec_type = draw(_OMF16_REC_TYPE)
        body = draw(st.binary(min_size=0, max_size=48))
        # OMF length field includes the trailing checksum byte; body here is
        # the full length payload the parser slices as ``data[pos+3:pos+3+ln]``.
        ln = len(body)
        if ln < 1:
            ln = 1
            body = b"\x00"
        out.append(rec_type)
        out += (ln & 0x7FFF).to_bytes(2, "little")
        out += body[:ln]
        if len(body) < ln:
            out += b"\x00" * (ln - len(body))
    # Occasionally truncate mid-record so the length gate must reject cleanly.
    if out and draw(st.booleans()):
        cut = draw(st.integers(min_value=0, max_value=len(out)))
        return bytes(out[:cut])
    return bytes(out)


def _assert_omf16_module_shape(mod: Any) -> None:
    """Invariants on a successfully decoded Omf16Module.

    Beyond types: the parser only keeps printable-ASCII names (a name
    carrying a control byte would garble the symbol table downstream),
    public offsets are 16-bit, and the 0xC2 records form the tail of
    ``code`` (``parse_omf16`` appends them after any 0xA0 code), so a
    decoder that dropped or reordered a record fails here instead of
    passing on ``isinstance`` alone.
    """
    assert isinstance(mod.code, (bytes, bytearray))
    assert isinstance(mod.publics, dict)
    assert isinstance(mod.names, list)
    assert isinstance(mod.code_records, list)
    for name, off in mod.publics.items():
        assert isinstance(name, str) and name.isascii() and name.isprintable(), name
        assert isinstance(off, int) and not isinstance(off, bool)
        assert 0 <= off <= 0xFFFF, off
    for name in mod.names:
        assert isinstance(name, str) and name.isascii() and name.isprintable(), name
    for rec in mod.code_records:
        assert isinstance(rec, (bytes, bytearray))
    assert bytes(mod.code).endswith(b"".join(bytes(r) for r in mod.code_records))


@settings(max_examples=200, deadline=None)
@given(st.binary(min_size=0, max_size=256))
@example(_OMF16_FIXTURE)
def test_parse_omf16_random_bytes_no_crash(blob: bytes) -> None:
    """Arbitrary .obj bytes: parse returns a shaped module or Omf16Error —
    never IndexError/struct.error/UnicodeDecodeError.

    Random draws essentially never carry a 0xA0/0xC2 code record, so the
    committed fixture draw pins the accepted arm; it runs unsuppressed
    below (inside ``suppress`` an always-raising parser passes vacuously).
    """
    from contextlib import suppress

    from rebrew.formats.omf16 import Omf16Error, is_omf16, parse_omf16

    def _check(data: bytes) -> None:
        _assert_omf16_module_shape(parse_omf16(data))
        # A parse that found code must agree is_omf16 saw a code record.
        assert is_omf16(data) is True

    if blob == _OMF16_FIXTURE:
        _check(blob)
        return
    with suppress(Omf16Error):
        _check(blob)


@settings(max_examples=200, deadline=None)
@given(_omf16_record_stream())
# Pin the accepted arm: one 0xA0 code record of length 1 parses.
@example(bytes([0xA0]) + (1).to_bytes(2, "little") + b"\x00")
def test_parse_omf16_structured_records_no_crash(blob: bytes) -> None:
    """Structure-aware OMF record streams exercise the typed branches
    (0xA0/0xC2 code, 0x90 publics, 0x96/0xCA names) without crashing.

    The pinned draw runs unsuppressed below: most structured draws are
    truncated or codeless and raise, inside ``suppress`` an
    always-raising parser would pass vacuously.
    """
    from contextlib import suppress

    from rebrew.formats.omf16 import Omf16Error, is_omf16, parse_omf16

    def _check(data: bytes) -> None:
        mod = parse_omf16(data)
        _assert_omf16_module_shape(mod)
        assert is_omf16(data) is True
        assert isinstance(mod.code, (bytes, bytearray))

    assert isinstance(is_omf16(blob), bool)
    if blob == bytes([0xA0]) + (1).to_bytes(2, "little") + b"\x00":
        _check(blob)
        return
    with suppress(Omf16Error):
        _check(blob)


@settings(max_examples=100, deadline=None)
@given(st.integers(min_value=0, max_value=2), st.binary(min_size=1, max_size=32))
# Pin the accepted arm: (0, b"\x00") flips land past the code record and
# still parse; it runs unsuppressed below.
@example(0, b"\x00")
def test_parse_omf16_fixture_mutation_no_crash(fixture_idx: int, noise: bytes) -> None:
    """Byte-flip / splice mutations of real MSVC 1.52 fixtures must degrade
    cleanly — the same contract as the Quantum PAK harness."""
    import random
    from contextlib import suppress

    from rebrew.formats.omf16 import Omf16Error, is_omf16, parse_omf16

    fixtures = Path(__file__).parent / "fixtures"
    names = ("tg_msvc16.obj", "tg_msvc16_o1.obj", "tg_msvc16_far.obj")
    path = fixtures / names[fixture_idx]
    assert path.is_file(), f"committed omf16 fixture missing: {path}"
    base = bytearray(path.read_bytes())
    rng = random.Random(fixture_idx * 1000 + len(noise))
    # Splice a noise window, then flip a few bytes.
    at = rng.randrange(0, max(1, len(base)))
    end = min(len(base), at + len(noise))
    base[at:end] = noise[: end - at]
    for _ in range(rng.randint(1, 8)):
        base[rng.randrange(len(base))] = rng.randrange(256)
    blob = bytes(base)

    def _check(data: bytes) -> None:
        _assert_omf16_module_shape(parse_omf16(data))
        assert is_omf16(data) is True

    if fixture_idx == 0 and noise == b"\x00":
        _check(blob)
        return
    with suppress(Omf16Error):
        _check(blob)


# ---------------------------------------------------------------------------
# splat_config.parse_yaml_subset — fuzz the hand-rolled YAML subset reader
# ---------------------------------------------------------------------------


def _assert_yaml_tree(val: Any) -> None:
    """Root is dict/list; keys are str; scalars are YAML scalars only.

    Mirrors ``test_splat_config._assert_yaml_subset_value``: a bare
    ``isinstance(out, (dict, list))`` passes for ``{}``/``[]`` from a
    parser that dropped every key/value, so the tree shape is pinned.
    """
    assert type(val) in (dict, list), f"root must be dict/list, got {type(val).__name__}: {val!r}"
    stack = [val]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            for k, v in cur.items():
                assert isinstance(k, str), f"non-str key {k!r}"
                stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)
        else:
            assert cur is None or type(cur) in (str, int, float, bool), f"bad scalar {cur!r}"


@settings(max_examples=200, deadline=None)
@given(st.text(max_size=300))
# Pin the accepted arm: empty text parses to {} (see the known-text
# anchor below). It runs unsuppressed here so an always-raising reader
# cannot pass this fuzz vacuously through suppress.
@example("")
def test_parse_yaml_subset_random_text_no_crash(text: str) -> None:
    """Arbitrary text fed to the splat YAML subset reader must raise
    ValueError or return a dict/list — never an unexpected exception."""
    from contextlib import suppress

    from rebrew.buildsys.splat_config import parse_yaml_subset

    if text == "":
        assert parse_yaml_subset(text) == {}
        return
    with suppress(ValueError):
        out = parse_yaml_subset(text)
        _assert_yaml_tree(out)


def test_parse_yaml_subset_known_text_parses_exactly() -> None:
    """Anchor: a known mapping parses to its exact values.

    The fuzz above returns silently on ``ValueError`` and only checks
    the container type, so a parser returning ``{}`` for every input
    would pass it.  This pins the accepted path to exact values.
    """
    from rebrew.buildsys.splat_config import parse_yaml_subset

    assert parse_yaml_subset("a: 1\nb: [x, y]\n") == {"a": 1, "b": ["x", "y"]}
    assert parse_yaml_subset("") == {}


@settings(max_examples=150, deadline=None)
@given(
    st.lists(
        st.text(
            alphabet=st.characters(min_codepoint=32, max_codepoint=126, blacklist_characters="\t"),
            min_size=1,
            max_size=40,
        ),
        min_size=0,
        max_size=24,
    )
)
@example([])
def test_parse_yaml_subset_line_shaped_no_crash(raw_lines: list[str]) -> None:
    """Near-YAML line soup (printable ASCII, space indents) covers mapping /
    sequence / scalar / comment paths without crashing."""
    from contextlib import suppress

    from rebrew.buildsys.splat_config import parse_yaml_subset

    # Force a mix of indent widths so nested blocks get exercised.
    lines: list[str] = []
    for i, line in enumerate(raw_lines):
        indent = " " * ((i % 4) * 2)
        lines.append(f"{indent}{line}")
    text = "\n".join(lines)
    if not raw_lines:
        # Empty line soup is empty text, which parses to {}: pin the
        # accepted arm unsuppressed (see the random-text fuzz above).
        assert parse_yaml_subset(text) == {}
        return
    with suppress(ValueError):
        out = parse_yaml_subset(text)
        _assert_yaml_tree(out)


# ---------------------------------------------------------------------------
# catalog/grid._build_cells — coverage-cell invariants
# ---------------------------------------------------------------------------


def _contiguous_segments(
    lengths: list[int], states: list[str]
) -> list[tuple[int, int, str, list[Any], None, None]]:
    """Build contiguous (start, end) segments with per-segment states."""
    out = []
    cur = 0
    for ln, state in zip(lengths, states, strict=True):
        out.append((cur, cur + ln, state, [], None, None))
        cur += ln
    return out


@given(
    st.lists(st.integers(min_value=1, max_value=500), min_size=1, max_size=12),
    st.integers(min_value=1, max_value=64),
    st.integers(min_value=1, max_value=16),
)
def test_build_cells_cover_contiguously(lengths: list[int], unit_bytes: int, columns: int) -> None:
    """Cells tile the section exactly: no gaps, no overlap, no overrun."""
    import math

    from rebrew.catalog.grid import _build_cells

    total = sum(lengths)
    states = ["code"] * len(lengths)
    cells = _build_cells(_contiguous_segments(lengths, states), unit_bytes, columns)

    assert cells, "non-empty section must produce cells"
    assert cells[0]["start"] == 0
    for i in range(len(cells) - 1):
        a, b = cells[i], cells[i + 1]
        assert a["end"] == b["start"], "cells must be contiguous"
    assert cells[-1]["end"] == total, "cells must cover the whole section"

    for c in cells:
        assert c["start"] < c["end"]
        expected_span = max(1, math.ceil((c["end"] - c["start"]) / unit_bytes))
        assert c["span"] == expected_span
        assert c["span"] <= columns, "a cell must not exceed the row width"


@given(
    st.lists(st.integers(min_value=1, max_value=300), min_size=1, max_size=10),
    st.lists(
        st.sampled_from(["code", "gap", "padding", "data"]),
        min_size=1,
        max_size=10,
    ),
    st.integers(min_value=1, max_value=32),
    st.integers(min_value=1, max_value=8),
)
def test_build_cells_preserve_segment_state(
    lengths: list[int],
    states: list[str],
    unit_bytes: int,
    columns: int,
) -> None:
    """Every cell keeps the state of the segment it was carved from.

    ``states`` is drawn per segment (not one sampled state for all): with
    a single state an implementation that stamps every cell with the
    first segment's state passes, so a mixed code/data section would be
    mis-coloured while this test stayed green.
    """
    from rebrew.catalog.grid import _build_cells

    # Pad/truncate states to one per segment so lengths stay authoritative.
    states = (states * len(lengths))[: len(lengths)]
    segments = _contiguous_segments(lengths, states)
    cells = _build_cells(segments, unit_bytes, columns)
    assert cells
    for cell in cells:
        seg_start, seg_end, state, _fns, _label, _parent = next(
            seg for seg in segments if seg[0] <= cell["start"] < seg[1]
        )
        assert cell["start"] >= seg_start and cell["end"] <= seg_end
        assert cell["state"] == state, cell


def test_build_cells_mixed_states_exact() -> None:
    """Pinned heterogeneous case: adjacent code/data cells keep their own state."""
    from rebrew.catalog.grid import _build_cells

    cells = _build_cells(
        [(0, 10, "code", [], None, None), (10, 35, "data", [], None, None)],
        10,
        4,
    )
    assert [(c["start"], c["end"], c["state"]) for c in cells] == [
        (0, 10, "code"),
        (10, 35, "data"),
    ]


# ---------------------------------------------------------------------------
# symbol_addrs.parse_symbol_addrs — fuzz splat-style symbol interchange text
# ---------------------------------------------------------------------------


def _assert_symbol_row_shape(row: Any) -> None:
    """Invariants on a row ``parse_symbol_addrs`` accepted from arbitrary text.

    Beyond types: the parser strips the name/kind/detail it keeps, so a
    row still carrying surrounding whitespace means a branch stopped
    stripping (the name would not round-trip through ``format_symbol``);
    ``va``/``size`` must be real ints, not bools, and non-negative (a
    negative VA parses as ``None`` and the line is dropped upstream).
    """
    from rebrew.symbol_addrs import SymbolRow

    assert isinstance(row, SymbolRow)
    assert row.va is None or (
        isinstance(row.va, int) and not isinstance(row.va, bool) and row.va >= 0
    )
    assert isinstance(row.name, str) and row.name and row.name == row.name.strip(), row.name
    assert isinstance(row.kind, str) and row.kind and not any(c.isspace() for c in row.kind), (
        row.kind
    )
    if row.size is not None:
        assert isinstance(row.size, int) and not isinstance(row.size, bool) and row.size >= 0
    assert isinstance(row.detail, str) and row.detail == row.detail.strip(), row.detail


@settings(max_examples=200, deadline=None)
@given(st.text(max_size=400))
def test_parse_symbol_addrs_random_text_no_crash(text: str) -> None:
    """Arbitrary text (Unicode, truncations, control chars) must never raise;
    every accepted row has a well-typed shape."""
    from rebrew.symbol_addrs import SymbolRow, parse_symbol_addrs

    rows = parse_symbol_addrs(text)
    assert isinstance(rows, list)
    for row in rows:
        _assert_symbol_row_shape(row)
    # Non-vacuity: random text may yield no rows, leaving the shape loop
    # above vacuous. A planted well-formed pair must come back exactly.
    planted = parse_symbol_addrs("foo = 0x00001000; // type:func size:0x2A\n0x00002000,bar\n")
    assert planted == [
        SymbolRow(va=0x1000, name="foo", kind="func", size=0x2A),
        SymbolRow(va=0x2000, name="bar", kind="func", size=None),
    ]


_SYMBOL_KIND_NAME = st.sampled_from(["func", "u32", "u8", "u16", "ptr", "ascii"])
_SYMBOL_SIZE = st.one_of(st.none(), st.integers(min_value=0, max_value=0x10000))


@st.composite
def _symbol_addrs_row(draw: st.DrawFn) -> Any:
    """A SymbolRow whose format_symbol output round-trips through the parser."""
    from rebrew.symbol_addrs import SymbolRow

    va = draw(st.integers(min_value=0, max_value=0xFFFFFFFF))
    name = draw(_c_identifier(24))
    kind = draw(_SYMBOL_KIND_NAME)
    size = draw(_SYMBOL_SIZE)
    # Detail must not embed the `` -- `` separator (parser truncates) and must
    # be strip-stable (``_row_from_comment`` calls ``tail.strip()``).
    detail = draw(
        st.text(
            alphabet=st.characters(
                min_codepoint=33,
                max_codepoint=126,
                blacklist_characters="-",
            ),
            max_size=32,
        )
    )
    return SymbolRow(va=va, name=name, kind=kind, size=size, detail=detail)


@settings(max_examples=150, deadline=None)
@given(st.lists(_symbol_addrs_row(), min_size=0, max_size=12))
def test_parse_symbol_addrs_format_roundtrip(rows: list[Any]) -> None:
    """format_symbol → parse_symbol_addrs is identity for well-formed rows
    (pair assertion across the write/read boundary)."""
    from rebrew.symbol_addrs import format_symbol, parse_symbol_addrs

    text = "\n".join(format_symbol(row) for row in rows)
    if text:
        text += "\n"
    assert parse_symbol_addrs(text) == rows


@settings(max_examples=150, deadline=None)
@given(
    st.lists(
        st.tuples(
            st.integers(min_value=0, max_value=0xFFFFFFFF),
            _c_identifier(24),
        ),
        min_size=0,
        max_size=16,
    )
)
def test_parse_symbol_addrs_csv_roundtrip(pairs: list[tuple[int, str]]) -> None:
    """Bare ``0xVA,name`` CSV lines (``--csv`` output) parse back with
    matching VA and name."""
    from rebrew.symbol_addrs import SymbolRow, parse_symbol_addrs

    text = "".join(f"0x{va:08X},{name}\n" for va, name in pairs)
    parsed = parse_symbol_addrs(text)
    assert parsed == [SymbolRow(va=va, name=name) for va, name in pairs]


# ---------------------------------------------------------------------------
# flirt.find_func_size: disassembly over untrusted binary bytes
# ---------------------------------------------------------------------------


@settings(max_examples=200, deadline=None)
@given(
    st.binary(max_size=512),
    st.integers(min_value=-8, max_value=600),
    st.sampled_from(
        ["x86_16", "x86_32", "mips32", "mips64", "arm32", "arm64", "ppc32", "ppc64", "sh2", "?"]
    ),
    st.sampled_from(["", "little", "big"]),
)
def test_find_func_size_within_scan_window(
    code: bytes, offset: int, arch: str, endian: str
) -> None:
    """Size is always inside the bytes left after *offset*, for every arch.

    The bound alone passes an always-zero implementation; the pinned
    exact cases below (ret at start/end, offset past EOF, negative
    offset clamped to 0, no-ret whole window) are what would catch it:
    ``find_func_size(b'\\xc3', 0)`` must be 1, not 0.
    """
    from rebrew.library.flirt import find_func_size

    size = find_func_size(code, offset, arch, endian)
    assert 0 <= size <= max(0, len(code) - max(offset, 0))
    if offset >= len(code):
        assert size == 0, (offset, len(code))
    assert find_func_size(b"\xc3\xcc", 0, "x86_32", "") == 1
    assert find_func_size(b"\x55\x89\xe5\xc3", 0, "x86_32", "") == 4
    assert find_func_size(b"\x90\x90\xc3", 1, "x86_32", "") == 2
    assert find_func_size(b"\x90", 5, "x86_32", "") == 0
    assert find_func_size(b"\x90", -3, "x86_32", "") == 1


# ---------------------------------------------------------------------------
# float_const.find_float_consts: x87 operand scan over untrusted code/data
# ---------------------------------------------------------------------------

_FC_CODE_VA = 0x401000
_FC_DATA_VA = 0x403000
_FLOAT_OPCODE = st.sampled_from(sorted(FLOAT_OPCODES))


@st.composite
def _float_const_image(draw: st.DrawFn) -> tuple[bytes, bytes, int, set[int] | None]:
    """Code seeded with x87 operands pointing near/inside/past a short data blob."""
    data = draw(st.binary(max_size=24))
    region_end = _FC_DATA_VA + draw(st.integers(min_value=0, max_value=32))
    chunks: list[bytes] = []
    for _ in range(draw(st.integers(min_value=0, max_value=6))):
        if draw(st.booleans()):
            op = draw(_FLOAT_OPCODE)
            ptr = _FC_DATA_VA + draw(st.integers(min_value=-4, max_value=36))
            chunks.append(bytes(op) + (ptr & 0xFFFFFFFF).to_bytes(4, "little"))
        else:
            chunks.append(draw(st.binary(max_size=6)))
    code = b"".join(chunks)
    relocs = None
    if draw(st.booleans()):
        relocs = {_FC_CODE_VA + i for i in range(len(code)) if draw(st.booleans())}
    return code, data, region_end, relocs


@settings(max_examples=300, deadline=None)
@given(_float_const_image())
def test_find_float_consts_invariants(data: tuple[bytes, bytes, int, set[int] | None]) -> None:
    """Never raises; each constant is unique, fully in-region, relocated, and read back exactly."""
    import math
    import struct

    from rebrew.c_syntax.float_const import (
        SINGLE_PRECISION_OPCODES,
        find_float_consts,
        find_float_instructions_in_buffer,
    )

    code, blob, region_end, relocs = data

    def read_at(va: int, size: int) -> bytes:
        off = va - _FC_DATA_VA
        return blob[off : off + size] if off >= 0 else b""

    consts = list(
        find_float_consts([(_FC_CODE_VA, code)], [(_FC_DATA_VA, region_end)], read_at, relocs)
    )
    assert len({c.address for c in consts}) == len(consts)

    insts = list(find_float_instructions_in_buffer(code, _FC_CODE_VA))
    for c in consts:
        assert c.address >= _FC_DATA_VA and c.address + c.size <= region_end
        raw = read_at(c.address, c.size)
        (want,) = struct.unpack("<f" if c.size == 4 else "<d", raw)
        assert c.value == want or (math.isnan(c.value) and math.isnan(want))
        assert any(
            i.pointer == c.address
            and (4 if i.opcode in SINGLE_PRECISION_OPCODES else 8) == c.size
            and (relocs is None or i.address + i.disp_offset in relocs)
            for i in insts
        )

    # Every qualifying reference yields its pointer: a filtered-out hit on the
    # same pointer must not mask a later real one.
    for i in insts:
        size = 4 if i.opcode in SINGLE_PRECISION_OPCODES else 8
        if (
            (relocs is None or i.address + i.disp_offset in relocs)
            and i.pointer >= _FC_DATA_VA
            and i.pointer + size <= region_end
            and len(read_at(i.pointer, size)) == size
        ):
            assert i.pointer in {c.address for c in consts}
