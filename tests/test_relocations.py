"""Real linked-image relocation tables, rebuilt with LIEF without executing a fixture."""

from pathlib import Path

import lief
import pytest
from hypothesis import given
from hypothesis import strategies as st

from rebrew.formats.binary_loader import extract_bytes_at_va, load_binary
from rebrew.formats.binary_model import BinaryInfo
from rebrew.formats.relocations import pe_relocation_sites, relocation_spans, spans_in_range

_FIXTURE = Path(__file__).parent / "fixtures" / "mini_pe.exe"


def _image(tmp_path: Path, kind: lief.PE.RelocationEntry.BASE_TYPES) -> BinaryInfo:
    if kind == lief.PE.RelocationEntry.BASE_TYPES.DIR64:
        factory = lief.PE.Factory.create(lief.PE.PE_TYPE.PE32_PLUS)
        assert factory is not None
        section = lief.PE.Section(".text")
        section.content = [0x90] * 16
        section.virtual_size = 16
        section.sizeof_raw_data = 512
        flags = lief.PE.Section.CHARACTERISTICS
        section.characteristics = int(flags.CNT_CODE) | int(flags.MEM_READ) | int(flags.MEM_EXECUTE)
        factory.add_section(section)
        binary = factory.get()
        assert binary is not None
        binary.optional_header.addressof_entrypoint = 0x1000
    else:
        binary = lief.PE.parse(_FIXTURE)
        assert binary is not None
        found = binary.get_section(".text")
        assert found is not None
        found.virtual_size = 16
        section = found
    block = lief.PE.Relocation()
    block.virtual_address = 0x1000
    block.add_entry(lief.PE.RelocationEntry(4, kind))
    binary.add_relocation(block)
    path = tmp_path / "relocations.exe"
    binary.write(path)
    return load_binary(path)


class TestRelocationSpans:
    @pytest.mark.parametrize(
        ("kind", "width"),
        [
            (lief.PE.RelocationEntry.BASE_TYPES.HIGHLOW, 4),
            (lief.PE.RelocationEntry.BASE_TYPES.DIR64, 8),
        ],
    )
    def test_typed_width_and_absolute_address(
        self, tmp_path: Path, kind: lief.PE.RelocationEntry.BASE_TYPES, width: int
    ) -> None:
        info = _image(tmp_path, kind)
        assert info.arch == ("x86_64" if width == 8 else "x86_32")
        assert relocation_spans(info) == [(info.image_base + 0x1004, width)]

    def test_unknown_fixup_refuses_the_entire_map(self, tmp_path: Path) -> None:
        info = _image(tmp_path, lief.PE.RelocationEntry.BASE_TYPES.HIGHADJ)
        with pytest.raises(NotImplementedError, match="unsupported PE relocation"):
            relocation_spans(info)

    @pytest.mark.parametrize("unsupported_first", [False, True])
    def test_conflicting_types_at_one_site_refuse_the_map(
        self, tmp_path: Path, unsupported_first: bool
    ) -> None:
        kinds = lief.PE.RelocationEntry.BASE_TYPES
        info = _image(tmp_path, kinds.HIGH if unsupported_first else kinds.HIGHLOW)
        binary = lief.PE.parse(info.path)
        # Guard, not the test's assertion (the ``pytest.raises`` below is):
        # a parse failure must fail here, not as an AttributeError masking
        # a broken fixture builder.
        assert binary is not None, f"LIEF could not re-parse {info.path}"
        block = next(iter(binary.relocations))
        block.add_entry(
            lief.PE.RelocationEntry(4, kinds.HIGHLOW if unsupported_first else kinds.HIGH)
        )
        binary.write(info.path)
        # Exact site: a map keyed only by the first entry (or reporting
        # the conflict at the wrong RVA) raised a similar message and
        # passed the old substring check.
        with pytest.raises(
            ValueError,
            match=rf"conflicting PE relocation types at {info.image_base + 0x1004:#x}",
        ):
            relocation_spans(load_binary(info.path))

    def test_no_fixups_is_an_empty_map(self) -> None:
        assert relocation_spans(load_binary(_FIXTURE)) == []

    def test_unsupported_format_is_not_an_empty_map(self, tmp_path: Path) -> None:
        with pytest.raises(NotImplementedError, match="unavailable"):
            relocation_spans(BinaryInfo(path=tmp_path / "unused", format="macho", arch="x86_64"))

    def test_mismatched_layout_and_unmapped_fixup_refuse(self, tmp_path: Path) -> None:
        info = _image(tmp_path, lief.PE.RelocationEntry.BASE_TYPES.HIGHLOW)
        info.image_base += 1
        with pytest.raises(ValueError, match="loaded layout"):
            relocation_spans(info)
        info.image_base -= 1
        info.sections.clear()
        with pytest.raises(ValueError, match="file-backed"):
            relocation_spans(info)

    def test_span_limit_refuses_instead_of_truncating(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        info = _image(tmp_path, lief.PE.RelocationEntry.BASE_TYPES.HIGHLOW)
        monkeypatch.setattr("rebrew.formats.relocations._MAX_SPANS", 0)
        with pytest.raises(ValueError, match="limit exceeded"):
            relocation_spans(info)

    def test_rebased_pointer_masks_only_the_declared_field(self, tmp_path: Path) -> None:
        from rebrew.matcher.scoring import normalize_with_reloc_offsets

        info = _image(tmp_path, lief.PE.RelocationEntry.BASE_TYPES.HIGHLOW)
        address, width = relocation_spans(info)[0]
        raw = extract_bytes_at_va(info, info.image_base + 0x1000, 16, trim_padding=False)
        assert raw is not None and len(raw) == 16
        offset = address - (info.image_base + 0x1000)
        assert offset == 4 and width == 4
        rebased = bytearray(raw)
        rebased[offset : offset + width] = (0x12345678).to_bytes(width, "little")
        # Production masking: a wrong width or offset in relocation_spans
        # must surface here, not be re-implemented by the test itself.
        masked = normalize_with_reloc_offsets(bytes(rebased), [4], reloc_widths={4: width})
        expected = bytearray(rebased)
        expected[offset : offset + width] = bytes(width)
        assert masked == bytes(expected)
        assert masked[offset : offset + width] == bytes(width)
        rebased[0] ^= 1
        assert normalize_with_reloc_offsets(bytes(rebased), [4], reloc_widths={4: width}) != masked


class TestElfRelocationSpans:
    def test_real_dynamic_relocation(self, tmp_path: Path) -> None:
        info = _elf_image(tmp_path, lief.ELF.Relocation.TYPE.X86_RELATIVE)
        assert relocation_spans(info) == [(0x401004, 4)]

    def test_unknown_kind_refuses(self, tmp_path: Path) -> None:
        info = _elf_image(tmp_path, lief.ELF.Relocation.TYPE.X86_COPY)
        with pytest.raises(NotImplementedError, match="unsupported ELF relocation"):
            relocation_spans(info)

    def test_empty_linked_image(self) -> None:
        assert relocation_spans(load_binary(_FIXTURE.with_name("mini.elf"))) == []

    def test_layout_and_unmapped_fixup(self, tmp_path: Path) -> None:
        info = _elf_image(tmp_path, lief.ELF.Relocation.TYPE.X86_RELATIVE)
        info.image_base += 1
        with pytest.raises(ValueError, match="loaded layout"):
            relocation_spans(info)
        info.image_base -= 1
        info.sections.clear()
        with pytest.raises(ValueError, match="file-backed"):
            relocation_spans(info)


def _elf_image(tmp_path: Path, kind: lief.ELF.Relocation.TYPE) -> BinaryInfo:
    binary = lief.ELF.parse(_FIXTURE.with_name("mini.elf"))
    assert binary is not None
    section = lief.ELF.Section(".dynamic", lief.ELF.Section.TYPE.DYNAMIC)
    section.content = [0] * 128
    section.flags = int(lief.ELF.Section.FLAGS.ALLOC) | int(lief.ELF.Section.FLAGS.WRITE)
    section.entry_size = 8
    binary.add(section)
    path = tmp_path / "relocations.elf"
    binary.write(path)
    binary = lief.ELF.parse(path)
    assert binary is not None
    found = binary.get_section(".dynamic")
    assert found is not None
    segment = lief.ELF.Segment()
    segment.type = lief.ELF.Segment.TYPE.DYNAMIC
    segment.flags = lief.ELF.Segment.FLAGS.R | lief.ELF.Segment.FLAGS.W
    segment.content = list(found.content)
    segment.virtual_address = found.virtual_address
    segment.physical_address = found.virtual_address
    segment.file_offset = found.offset
    segment.alignment = 4
    binary.add(segment)
    binary.write(path)
    binary = lief.ELF.parse(path)
    assert binary is not None
    tags = lief.ELF.DynamicEntry.TAG
    for tag, value in ((tags.REL, 0), (tags.RELSZ, 8), (tags.RELENT, 8)):
        binary.add(lief.ELF.DynamicEntry(tag, value))
    binary.add_dynamic_relocation(
        lief.ELF.Relocation(0x401004, kind, lief.ELF.Relocation.ENCODING.REL)
    )
    binary.write(path)
    return load_binary(path)


class TestSpansInRange:
    """Every span consumer trusts ``spans_in_range`` bisection: an off-by-one
    at a window edge, or a skipped predecessor span reaching into the window,
    silently masks or invents relocated bytes in function comparisons."""

    @staticmethod
    def _query(spans: list[tuple[int, int]], va: int, size: int) -> list[int]:
        return spans_in_range(spans, [a for a, _ in spans], va, size)

    def test_window_inside_one_span(self) -> None:
        assert self._query([(0x1000, 4)], 0x1000, 4) == [0, 1, 2, 3]

    def test_span_before_window_reaches_in(self) -> None:
        # Bisection lands on the first span start > va; the predecessor
        # walk must still surface the span that starts before va.
        assert self._query([(0xFFC, 8)], 0x1000, 4) == [0, 1, 2, 3]

    def test_wider_earlier_span_reaches_past_a_shorter_one(self) -> None:
        # The DIR64 at 0x1000 still covers 0x1006-0x1007; the HIGHLOW spans after it end before.
        spans = [(0x1000, 8), (0x1001, 4), (0x1002, 4)]
        assert self._query(spans, 0x1006, 2) == [0, 1]

    @given(
        st.sets(st.tuples(st.integers(0, 40), st.sampled_from([4, 8])), max_size=12),
        st.integers(0, 48),
        st.integers(0, 16),
    )
    def test_matches_the_union_of_spans(  # type: ignore[misc]
        self, spans: set[tuple[int, int]], va: int, size: int
    ) -> None:
        ordered = sorted(spans)
        union = {o - va for a, w in ordered for o in range(a, a + w) if va <= o < va + size}
        assert self._query(ordered, va, size) == sorted(union)

    def test_span_ending_exactly_at_window_start_is_excluded(self) -> None:
        assert self._query([(0x1000, 4), (0x1010, 8)], 0x1004, 0xC) == []

    def test_zero_size_window_is_empty(self) -> None:
        assert self._query([(0x1000, 4)], 0x1000, 0) == []

    def test_no_spans(self) -> None:
        assert self._query([], 0x1000, 4) == []

    def test_partial_overlap_at_both_edges(self) -> None:
        spans = [(0x1000, 4), (0x1010, 8), (0x1020, 4)]
        assert self._query(spans, 0x1002, 0x20) == [0, 1, 14, 15, 16, 17, 18, 19, 20, 21, 30, 31]

    def test_overlapping_spans_dedup_offsets(self) -> None:
        assert self._query([(0x1000, 8), (0x1002, 8)], 0x1000, 16) == list(range(10))

    def test_sites_skip_absolute_and_name_type(self, tmp_path: Path) -> None:
        info = _image(tmp_path, lief.PE.RelocationEntry.BASE_TYPES.HIGHLOW)
        sites = pe_relocation_sites(load_binary(info.path))
        assert sites == {info.image_base + 0x1004: "HIGHLOW"}
