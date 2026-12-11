"""Tests for rebrew.formats.pe_headers — PE header field read/patch/parity."""

import random
from functools import cache
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from rebrew.formats.pe_headers import (
    PATCHABLE,
    header_parity,
    patch_pe_headers,
    pe_header,
    read_pe_header_fields,
)

_FIXTURE = Path(__file__).parent / "fixtures" / "mini_pe.exe"


@cache
def _fixture() -> bytes:
    """Fixture bytes, read once per process; callers copy before mutating."""
    return _FIXTURE.read_bytes()


class TestReadFields:
    def test_reads_known_fields(self) -> None:
        fields = read_pe_header_fields(_fixture())
        assert fields is not None
        assert type(fields) is dict
        assert fields.get("stack_reserve") == 0x100000
        assert fields.get("timestamp") == 0

    def test_non_pe_returns_none(self) -> None:
        assert read_pe_header_fields(b"\x00" * 256) is None
        assert read_pe_header_fields(b"MZ" + b"\x00" * 62) is None

    def test_truncated_pe_returns_none(self) -> None:
        assert read_pe_header_fields(b"MZ") is None


class TestPatchHeaders:
    def test_patch_roundtrip(self) -> None:
        data = _fixture()
        patched = patch_pe_headers(data, {"stack_reserve": 0x200000})
        assert read_pe_header_fields(patched).get("stack_reserve") == 0x200000  # type: ignore[union-attr]
        # Original untouched.
        assert read_pe_header_fields(data).get("stack_reserve") == 0x100000  # type: ignore[union-attr]

    def test_characteristics_is_patchable(self) -> None:
        """COFF Characteristics carries DEBUG_STRIPPED (0x0200); a relink that
        drops it is patched to match the reference header."""
        assert "characteristics" in PATCHABLE
        data = _fixture()
        before = read_pe_header_fields(data).get("characteristics")
        assert before is not None
        patched = patch_pe_headers(data, {"characteristics": before | 0x0200})
        assert read_pe_header_fields(patched).get("characteristics") == before | 0x0200

    def test_file_align_not_patchable(self) -> None:
        assert "file_align" not in PATCHABLE
        data = _fixture()
        before = read_pe_header_fields(data).get("file_align")  # type: ignore[union-attr]
        patched = patch_pe_headers(data, {"file_align": 0x1000})
        assert read_pe_header_fields(patched).get("file_align") == before  # type: ignore[union-attr]

    def test_non_pe_passthrough(self) -> None:
        blob = b"\x00" * 64
        assert patch_pe_headers(blob, {"stack_reserve": 1}) == blob

    def test_truncated_optional_header_does_not_raise(self) -> None:
        """A PE cut before the checksum field must not raise struct.error."""
        data = _fixture()
        e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
        truncated = data[: e_lfanew + 0x20]
        assert patch_pe_headers(truncated, {"stack_reserve": 0x200000}) == truncated


class TestPeChecksum:
    def test_large_file_checksum_keeps_the_length_term(self) -> None:
        """The spec ends with folded-sum + FileLength (the value may exceed
        0xFFFF).  An extra fold reduced a 108 KB file's 0x2A492 to 0xA494."""
        from rebrew.formats.pe_headers import _pe_checksum

        data = _fixture() + b"\x00" * 200_000
        # Exact value, not merely >0xFFFF: a checksum that drops or doubles
        # the length term still exceeds 0xFFFF here but is wrong.
        assert _pe_checksum(data) == 260581
        # Length term: appending a zero word changes only FileLength.
        assert _pe_checksum(data + b"\x00\x00") == _pe_checksum(data) + 2

    def test_checksum_wraps_at_u32(self) -> None:
        """Folded sum plus a near-4GiB length wraps as the u32 field does,
        instead of overflowing ``patch_pe_headers``' ``pack_into``."""
        from rebrew.formats.pe_headers import _pe_checksum

        class _HugeLen(bytes):
            def __len__(self) -> int:
                return 0xFFFFFFFF

        base = _fixture()
        folded = _pe_checksum(base) - len(base)
        result = _pe_checksum(_HugeLen(base))
        assert result == (folded + 0xFFFFFFFF) & 0xFFFFFFFF
        assert result <= 0xFFFFFFFF

    def test_checksum_matches_scalar_sum_at_odd_lengths(self) -> None:
        """Every lane of the NumPy word sum equals the spec's scalar sum.

        The implementation pads odd lengths with a zero byte before summing
        ``<u2`` words; a pad or dtype drift changes only odd-length images,
        which the even-length fixtures never touch. Pins the exact value
        against an independent scalar recomputation at odd lengths,
        checksum field zeroed, length term on the original length.
        """
        from rebrew.formats.pe_headers import _pe_checksum, pe_lfanew

        def scalar(data: bytes) -> int:
            lfanew = pe_lfanew(data)
            tmp = bytearray(data)
            if lfanew is not None and lfanew + 0x58 + 4 <= len(tmp):
                tmp[lfanew + 0x58 : lfanew + 0x58 + 4] = bytes(4)
            if len(tmp) & 1:
                tmp.append(0)
            total = sum(int.from_bytes(tmp[i : i + 2], "little") for i in range(0, len(tmp), 2))
            while total >> 16:
                total = (total & 0xFFFF) + (total >> 16)
            return ((total & 0xFFFF) + len(data)) & 0xFFFFFFFF

        rng = random.Random(7)
        for extra in range(8):
            data = _fixture() + rng.randbytes(extra)
            assert _pe_checksum(data) == scalar(data), f"extra={extra} len={len(data)}"
        # Planted fault: flipping the length term by one must fail the exact compare.
        odd = _fixture() + b"\x5a"
        assert _pe_checksum(odd) != scalar(odd) + 1

    def test_checksum_forced_vector_and_fallback_match_scalar(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Forced NumPy and no-numpy word sums equal the scalar checksum.

        ``_pe_checksum`` routes through ``numpy_module`` so tests can force
        each form; the odd-length cases above run whichever lane the probe
        already selected, so a ``<u2`` dtype or odd-byte pad drift in the
        unused lane stays silent. Seeding the probe forces each form on
        even/odd lengths, a nonzero checksum field, and a short last byte;
        flipping the length term by one is a planted fault the compare must
        reject.
        """
        import rebrew.utils as utils
        from rebrew.formats.pe_headers import _pe_checksum, pe_lfanew

        def scalar(data: bytes) -> int:
            lfanew = pe_lfanew(data)
            tmp = bytearray(data)
            if lfanew is not None and lfanew + 0x58 + 4 <= len(tmp):
                tmp[lfanew + 0x58 : lfanew + 0x58 + 4] = bytes(4)
            if len(tmp) & 1:
                tmp.append(0)
            total = sum(int.from_bytes(tmp[i : i + 2], "little") for i in range(0, len(tmp), 2))
            while total >> 16:
                total = (total & 0xFFFF) + (total >> 16)
            return ((total & 0xFFFF) + len(data)) & 0xFFFFFFFF

        rng = random.Random(13)
        cases = [_fixture() + rng.randbytes(extra) for extra in range(9)]
        fielded = bytearray(_fixture() + b"\x5a")
        lfanew = pe_lfanew(bytes(fielded))
        assert lfanew is not None
        fielded[lfanew + 0x58 : lfanew + 0x58 + 4] = b"\x11\x22\x33\x44"
        cases.append(bytes(fielded))

        monkeypatch.setattr(utils, "_NUMPY_CHECKED", True)
        monkeypatch.setattr(utils, "_NUMPY_MOD", None)
        for data in cases:
            assert _pe_checksum(data) == scalar(data)

        np = pytest.importorskip("numpy")
        monkeypatch.setattr(utils, "_NUMPY_MOD", np)
        for data in cases:
            want = scalar(data)
            assert _pe_checksum(data) == want
            assert _pe_checksum(data) != want + 1

    def test_checksum_matches_scalar_sum_at_odd_lfanew(self) -> None:
        """A checksum field at an odd offset zeroes lane-for-lane.

        ``_pe_checksum`` subtracts the 4-byte checksum field from the word
        sum with separate even/odd-offset arithmetic; the fixture's
        ``e_lfanew`` (0x80) puts the field at an even offset, so an
        odd-offset drift (a shifted byte in the subtraction) would zero
        the wrong words on odd-``e_lfanew`` images. Pin the exact value
        against the spec's scalar sum with the field zeroed, at odd
        ``e_lfanew`` and odd total length.
        """
        from rebrew.formats.pe_headers import _pe_checksum, pe_lfanew

        def scalar(data: bytes) -> int:
            lfanew = pe_lfanew(data)
            tmp = bytearray(data)
            if lfanew is not None and lfanew + 0x58 + 4 <= len(tmp):
                tmp[lfanew + 0x58 : lfanew + 0x58 + 4] = bytes(4)
            if len(tmp) & 1:
                tmp.append(0)
            total = sum(int.from_bytes(tmp[i : i + 2], "little") for i in range(0, len(tmp), 2))
            while total >> 16:
                total = (total & 0xFFFF) + (total >> 16)
            return ((total & 0xFFFF) + len(data)) & 0xFFFFFFFF

        base = bytearray(_fixture())
        lfanew = int.from_bytes(base[0x3C:0x40], "little")
        # Odd e_lfanew: move the PE signature (and its checksum field at
        # +0x58) by one byte, keeping the rest of the image lane-equal.
        shifted = bytearray(base[:lfanew])
        shifted.extend(b"\x00")
        shifted.extend(base[lfanew:])
        shifted[0x3C:0x40] = (lfanew + 1).to_bytes(4, "little")
        # Nonzero field bytes: the fixture's checksum field is zero, which
        # would make any odd-offset subtraction drift invisible.
        field = lfanew + 1 + 0x58
        shifted[field : field + 4] = b"\x01\x02\x03\x04"
        data = bytes(shifted)
        assert pe_lfanew(data) == lfanew + 1
        assert (lfanew + 1 + 0x58) & 1
        assert _pe_checksum(data) == scalar(data)
        assert _pe_checksum(data + b"\x5a") == scalar(data + b"\x5a")

    def test_checksum_forced_lanes_match_scalar_on_random_and_edges(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Forced NumPy and no-numpy ``_pe_checksum`` lanes are bit-identical.

        ``_pe_checksum`` sums ``<u2`` words through NumPy when the shared
        probe finds it, else a scalar walk, and its docstring promises
        tests can force the plain form on a machine that has the wide
        one. The tests above pin each lane against an independent scalar
        recomputation on whichever lane the process already selected, so
        a drift in the unused lane (a pad, dtype, or checksum-field
        subtraction error that only bites odd lengths or odd
        ``e_lfanew``) stays silent. Seeding the probe forces each form
        on the same random and edge inputs -- even/odd lengths, odd
        ``e_lfanew`` with a nonzero checksum field, non-PE and truncated
        buffers -- and the exact u32 checksum must agree lane for lane.
        """
        import rebrew.utils as utils
        from rebrew.formats.pe_headers import _pe_checksum

        base = bytearray(_fixture())
        lfanew = int.from_bytes(base[0x3C:0x40], "little")
        shifted = bytearray(base[:lfanew])
        shifted.extend(b"\x00")
        shifted.extend(base[lfanew:])
        shifted[0x3C:0x40] = (lfanew + 1).to_bytes(4, "little")
        field = lfanew + 1 + 0x58
        shifted[field : field + 4] = b"\x01\x02\x03\x04"
        rng = random.Random(42)
        cases: list[bytes] = [
            _fixture(),
            _fixture() + b"\x5a",
            _fixture() + rng.randbytes(7),
            bytes(shifted),
            bytes(shifted) + b"\xa5",
            rng.randbytes(101),
            rng.randbytes(100),
            b"MZ" + bytes(64),
            b"",
            b"\xff",
        ]
        for _i in range(6):
            cases.append(rng.randbytes(rng.randrange(0, 300)))

        def _scan() -> list[int]:
            return [_pe_checksum(data) for data in cases]

        monkeypatch.setattr(utils, "_NUMPY_CHECKED", True)
        monkeypatch.setattr(utils, "_NUMPY_MOD", None)
        scalar = _scan()

        np = pytest.importorskip("numpy")
        monkeypatch.setattr(utils, "_NUMPY_MOD", np)
        vector = _scan()
        assert vector == scalar
        # Planted fault: one lane off by one must fail the lane compare.
        assert [vector[0] + 1, *vector[1:]] != scalar

    def test_checksum_verifies_with_pefile(self) -> None:
        """pefile recomputes the checksum independently; its verifier must
        accept the value patch_pe_headers writes."""
        import pytest

        pefile = pytest.importorskip("pefile")

        from rebrew.formats.pe_headers import _pe_checksum

        data = _fixture() + b"\x00" * 200_000
        patched = patch_pe_headers(data, {"checksum": _pe_checksum(data)})
        assert pefile.PE(data=patched, fast_load=True).verify_checksum() is True


class TestHeaderParity:
    def test_identical_matches(self) -> None:
        data = _fixture()
        rows = header_parity(data, data)
        assert rows
        assert all(r["match"] for r in rows)

    def test_patched_field_mismatches(self) -> None:
        data = _fixture()
        patched = patch_pe_headers(data, {"stack_reserve": 0x200000})
        rows = {r["field"]: r for r in header_parity(data, patched)}
        assert rows["stack_reserve"]["match"] is False
        assert rows["timestamp"]["match"] is True

    def test_non_pe_returns_empty(self) -> None:
        assert header_parity(b"\x00" * 64, _fixture()) == []


class TestPeLayout:
    def test_pe_lfanew_on_fixture(self) -> None:
        from rebrew.formats.pe_headers import pe_lfanew

        e = pe_lfanew(_fixture())
        assert e == 128
        assert _fixture()[e : e + 4] == b"PE\x00\x00"

    def test_pe_lfanew_non_pe(self) -> None:
        from rebrew.formats.pe_headers import pe_lfanew

        assert pe_lfanew(b"\x00" * 256) is None
        assert pe_lfanew(b"MZ" + b"\x00" * 62) is None
        # NE images carry "NE" at e_lfanew, not "PE\0\0".
        ne = bytearray(b"MZ" + b"\x00" * 62)
        ne[0x3C:0x40] = (0x40).to_bytes(4, "little")
        ne[0x40:0x42] = b"NE"
        assert pe_lfanew(bytes(ne)) is None

    def test_pe_layout_geometry(self) -> None:
        from rebrew.formats.pe_headers import SECTION_ENTRY_SIZE, pe_layout

        layout = pe_layout(_fixture())
        assert layout is not None
        assert layout.magic == 0x10B
        assert layout.optional_header_offset == layout.e_lfanew + 0x18
        assert (
            layout.section_table_offset
            == layout.optional_header_offset + layout.size_of_optional_header
        )
        assert len(layout.sections) == layout.number_of_sections
        assert layout.sections
        for index, section in enumerate(layout.sections):
            assert section.header_offset == layout.section_table_offset + SECTION_ENTRY_SIZE * index

    def test_pe_layout_non_pe(self) -> None:
        from rebrew.formats.pe_headers import pe_layout

        assert pe_layout(b"\x00" * 256) is None

    def test_find_section(self) -> None:
        from rebrew.formats.pe_headers import find_section

        data = _fixture()
        first = find_section(data, ".text")
        assert first is not None
        assert first.name == ".text"
        assert find_section(data, ".nope") is None

    def test_sections_at_clips_short_buffer(self) -> None:
        from rebrew.formats.pe_headers import SECTION_ENTRY_SIZE, pe_layout, sections_at

        layout = pe_layout(_fixture())
        assert layout is not None
        assert sections_at(_fixture(), layout.section_table_offset, 0) == ()
        # Only one entry fits before the buffer ends, so a request for more
        # stops there instead of reading past the image.
        truncated = _fixture()[: layout.section_table_offset + SECTION_ENTRY_SIZE]
        assert len(sections_at(truncated, layout.section_table_offset, 5)) == 1


# ---------------------------------------------------------------------------
# Hypothesis fuzz: PE header read/patch on untrusted binary bytes
# ---------------------------------------------------------------------------


def _assert_pe_layout_shape(layout: object) -> None:
    """Invariants on a successfully decoded PeLayout."""
    from rebrew.formats.pe_headers import PeLayout, PeSection

    assert isinstance(layout, PeLayout)
    assert layout.e_lfanew >= 0
    assert layout.number_of_sections >= 0
    assert layout.size_of_optional_header >= 0
    assert layout.optional_header_offset >= 0
    assert layout.section_table_offset >= 0
    assert isinstance(layout.sections, tuple)
    assert len(layout.sections) <= layout.number_of_sections
    for section in layout.sections:
        assert isinstance(section, PeSection)
        assert isinstance(section.name, str)
        assert section.header_offset >= 0
        assert section.virtual_size >= 0
        assert section.virtual_address >= 0
        assert section.size_of_raw_data >= 0
        assert section.pointer_to_raw_data >= 0


def _exercise_pe_headers(blob: bytes) -> None:
    """Run every public pe_headers entry point; assert shaped output or None."""
    from rebrew.formats.pe_headers import (
        _pe_checksum,
        find_section,
        pe_layout,
        pe_lfanew,
        sections_at,
    )

    e_lfanew = pe_lfanew(blob)
    assert e_lfanew is None or e_lfanew >= 0
    # A fitting table must parse, so always-None cannot pass vacuously.
    if e_lfanew is not None and e_lfanew + 0x18 <= len(blob):
        assert pe_layout(blob) is not None

    layout = pe_layout(blob)
    if layout is not None:
        _assert_pe_layout_shape(layout)
        # pe_layout clips to NumberOfSections; re-reading that count must
        # reproduce the table.
        again = sections_at(blob, layout.section_table_offset, layout.number_of_sections)
        assert again == layout.sections
        # find_section agrees with the layout: a listed name is found as the
        # exact entry; an empty name never matches a clipped section.
        for name in (".text", ""):
            hit = find_section(blob, name)
            listed = next((s for s in layout.sections if s.name == name), None)
            assert hit == listed, (name, hit, listed)

    fields = read_pe_header_fields(blob)
    # None exactly without a PE signature, so None-for-valid cannot skip the
    # assertions below.
    assert (fields is None) == (e_lfanew is None)
    if fields is not None:
        assert type(fields) is dict
        for label, value in fields.items():
            assert isinstance(label, str)
            assert isinstance(value, int)
        # Every reported field is a known spec label at its table width, so
        # a width bug (read as 4 bytes regardless) cannot pass on type alone.
        from rebrew.formats.pe_headers import _FIELD_SPECS

        known = {lab: size for _o, size, lab in _FIELD_SPECS}
        for label, value in fields.items():
            assert label in known, f"unknown header field {label!r}"
            assert 0 <= value < (1 << (8 * known[label])), (label, value)

    # Patch must never raise and must preserve length.
    patch_labels = [lab for lab in sorted(PATCHABLE) if lab != "checksum"]
    patch_map = dict.fromkeys(patch_labels[:4], 0x11)
    patched = patch_pe_headers(blob, patch_map)
    assert len(patched) == len(blob)
    if fields is not None:
        assert pe_lfanew(blob) is not None
        again_fields = read_pe_header_fields(patched)
        assert again_fields is not None
        from rebrew.formats.pe_headers import _FIELD_SPECS

        for label in patch_map:
            written = again_fields.get(label)
            assert written is not None
            size = next(s for _o, s, lab in _FIELD_SPECS if lab == label)
            # Patch masks to the field width: a 4-byte write would clobber neighbours.
            assert written == patch_map[label] & ((1 << (8 * size)) - 1)

    # Checksum matches an independent spec computation (16-bit LE words,
    # checksum field zeroed, folded, plus file length), not _pe_checksum twice.
    def _spec_checksum(data: bytes) -> int:
        from rebrew.formats.pe_headers import pe_lfanew

        tmp = bytearray(data)
        lfanew = pe_lfanew(data)
        if lfanew is not None and lfanew + 0x58 + 4 <= len(tmp):
            tmp[lfanew + 0x58 : lfanew + 0x58 + 4] = b"\x00\x00\x00\x00"
        if len(tmp) & 1:
            tmp.append(0)
        total = sum(int.from_bytes(tmp[i : i + 2], "little") for i in range(0, len(tmp), 2))
        while total >> 16:
            total = (total & 0xFFFF) + (total >> 16)
        return (total & 0xFFFF) + len(data)

    assert _pe_checksum(blob) == _spec_checksum(blob)
    patched_fields = read_pe_header_fields(patched)
    # patch_pe_headers recomputes the checksum when the field fits.
    if patched_fields is not None and e_lfanew + 0x58 + 4 <= len(patched):
        assert "checksum" in patched_fields
        assert patched_fields["checksum"] == _spec_checksum(patched)
    rows = header_parity(blob, patched)
    assert isinstance(rows, list)
    # Parity is empty exactly when either side has no readable fields.
    assert (rows == []) == (fields is None or patched_fields is None)
    if fields is not None and patched_fields is not None:
        # Each row's match flag equals a direct comparison of the two maps.
        assert {row["field"] for row in rows} == set(fields) & set(patched_fields)
        for row in rows:
            label = row["field"]  # type: ignore[assignment]
            assert row["original"] == fields[label]  # type: ignore[index]
            assert row["reasm"] == patched_fields[label]  # type: ignore[index]
            assert row["match"] == (fields[label] == patched_fields[label])
    else:
        assert rows == []


@settings(max_examples=200, deadline=None)
@given(st.binary(min_size=0, max_size=768))
def test_pe_headers_random_bytes_no_crash(blob: bytes) -> None:
    """Arbitrary bytes: pe_headers returns shaped data or None — never
    IndexError/struct.error/UnicodeDecodeError."""
    _exercise_pe_headers(blob)


@settings(max_examples=100, deadline=None)
@given(st.binary(min_size=1, max_size=64))
def test_pe_headers_fixture_mutation_no_crash(noise: bytes) -> None:
    """Byte-flip / splice mutations of mini_pe.exe must degrade cleanly."""
    base = bytearray(_fixture())
    rng = random.Random(len(noise) * 31 + noise[0])
    at = rng.randrange(0, max(1, len(base)))
    end = min(len(base), at + len(noise))
    base[at:end] = noise[: end - at]
    for _ in range(rng.randint(1, 8)):
        base[rng.randrange(len(base))] ^= rng.randrange(1, 256)
    _exercise_pe_headers(bytes(base))


@settings(max_examples=80, deadline=None)
@given(
    st.sampled_from(sorted(lab for lab in PATCHABLE if lab != "checksum")),
    st.integers(min_value=0, max_value=0xFFFFFFFF),
)
def test_pe_headers_patch_read_roundtrip(label: str, value: int) -> None:
    """On a valid PE, patching a PATCHABLE field then re-reading must see the
    written value (persistence-boundary pair assertion).

    ``checksum`` is excluded: ``patch_pe_headers`` always recomputes it last.
    """
    data = _fixture()
    before = read_pe_header_fields(data)
    assert before is not None and before.get(label) is not None
    patched = patch_pe_headers(data, {label: value})
    after = read_pe_header_fields(patched)
    assert after is not None
    # Writers mask to the field width; compare the masked form.
    from rebrew.formats.pe_headers import _FIELD_SPECS

    size = next(s for _o, s, lab in _FIELD_SPECS if lab == label)
    expected = value & ((1 << (8 * size)) - 1)
    assert after.get(label) == expected
    # Unrelated non-checksum fields stay put (checksum is always rewritten).
    for other in before:
        if other in (label, "checksum"):
            continue
        assert after.get(other) == before.get(other)


class TestPeImageBase:
    def test_pe32(self) -> None:
        from rebrew.formats.pe_headers import pe_image_base

        assert pe_image_base(_fixture()) == 0x400000

    def test_pe32_plus(self) -> None:
        """A PE32+ base is 8 bytes at offset 24, not 4 bytes at offset 28."""

        from bin_util import make_pe

        from rebrew.formats.pe_headers import pe_image_base

        data = make_pe(b"\x90" * 8, image_base=0x140000000, pe32_plus=True)
        assert pe_image_base(data) == 0x140000000
        assert pe_image_base(make_pe(b"\x90" * 8, image_base=0x400000)) == 0x400000

    def test_non_pe(self) -> None:
        from rebrew.formats.pe_headers import pe_image_base

        assert pe_image_base(b"\x00" * 256) is None


class TestPe32PlusFieldWidths:
    def test_stack_heap_fields_are_eight_bytes(self) -> None:
        """A PE32+ stack/heap size is 8 bytes; the PE32 offsets read 4 of it."""

        from bin_util import make_pe

        from rebrew.formats.pe_headers import header_parity, patch_pe_headers, read_pe_header_fields

        data = make_pe(b"\x90" * 8, image_base=0x140000000, pe32_plus=True)
        fields = read_pe_header_fields(data)
        assert fields is not None
        assert fields["stack_reserve"] == 0x100000
        assert fields["stack_commit"] == 0x1000
        assert fields["heap_reserve"] == 0x100000
        assert fields["heap_commit"] == 0x1000
        patched = patch_pe_headers(data, {"stack_reserve": 0x200000, "heap_commit": 0x2000})
        after = read_pe_header_fields(patched)
        assert after is not None
        assert after["stack_reserve"] == 0x200000
        assert after["heap_commit"] == 0x2000
        # The neighbouring fields the wider writes could clobber stay put.
        assert after["dll_characteristics"] == fields["dll_characteristics"]
        parity = {row["field"]: row["match"] for row in header_parity(data, patched)}
        assert parity["stack_reserve"] is False


class TestPeHeaderBounds:
    @pytest.mark.parametrize("declared_size", [0, 2, 32, 143])
    def test_short_optional_header_is_rejected_with_trailing_bytes(
        self, declared_size: int
    ) -> None:
        data = bytearray(_fixture())
        pe_offset = int.from_bytes(data[0x3C:0x40], "little")
        data[pe_offset + 0x14 : pe_offset + 0x16] = declared_size.to_bytes(2, "little")
        with pytest.raises(ValueError, match="truncated optional header"):
            pe_header(bytes(data))
