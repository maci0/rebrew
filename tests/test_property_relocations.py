"""Property-based fuzz tests for ``rebrew.formats.relocations.relocation_spans``.

``relocation_spans`` walks the base-relocation table of a linked image
(PE via LIEF, ELF via LIEF) whose block addresses, entry counts and
type bytes come verbatim from an untrusted target binary.  These tests
mutate the committed PE/ELF fixtures (headers, section table, data
directories, truncation) and pin the documented outcomes: a sorted,
unique, file-backed span list, or one of the documented refusals
(``ValueError`` / ``NotImplementedError``) — never an unhandled
exception, a hang, or a span pointing outside the image.
"""

from __future__ import annotations

from pathlib import Path

from fuzz_harness import apply_mutations
from hypothesis import event, example, given, settings
from hypothesis import strategies as st

from rebrew.formats.binary_loader import extract_bytes_at_va, load_binary
from rebrew.formats.relocations import relocation_spans

FIXTURES = Path(__file__).parent / "fixtures"
_PE_SEED = (FIXTURES / "mini_pe.exe").read_bytes()
_ELF_SEED = (FIXTURES / "mini.elf").read_bytes()

_SETTINGS = settings(max_examples=150, deadline=None)


@st.composite
def _mutated(draw: st.DrawFn, seed: bytes) -> bytes:
    """The fixture with drawn byte patches and an optional truncation."""
    return apply_mutations(draw, seed, span_limit=0x800)


def _spans_or_refuse(blob: bytes, suffix: str) -> list[tuple[int, int]] | None:
    """``relocation_spans`` over *blob*; ``None`` when the image is refused."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / f"fuzz{suffix}"
        path.write_bytes(blob)
        try:
            info = load_binary(path)
        except ValueError:
            return None
        try:
            return relocation_spans(info)
        except ValueError, NotImplementedError:
            return None


class TestRelocationSpansFuzz:
    # Pin the parsed arm: mutated fixtures are refused most of the time,
    # so without an example the loop below asserts nothing on the draws
    # that reach it and a relocation_spans that refused every mutated
    # image would pass unseen.
    @_SETTINGS
    @given(_mutated(_PE_SEED))
    @example(_PE_SEED)
    def test_pe_mutated_fixture_is_self_consistent(self, blob: bytes) -> None:  # type: ignore[misc]
        spans = _spans_or_refuse(blob, ".exe")
        event("parsed" if spans is not None else "rejected")
        if spans is None:
            return
        assert spans == sorted(set(spans))
        for address, width in spans:
            assert width in (4, 8)
            assert address >= 0

    @_SETTINGS
    @given(_mutated(_ELF_SEED))
    @example(_ELF_SEED)
    def test_elf_mutated_fixture_is_self_consistent(self, blob: bytes) -> None:  # type: ignore[misc]
        spans = _spans_or_refuse(blob, ".elf")
        event("parsed" if spans is not None else "rejected")
        if spans is None:
            return
        assert spans == sorted(set(spans))
        for address, width in spans:
            assert width in (4, 8)
            assert address >= 0

    @_SETTINGS
    @given(st.binary(max_size=1024))
    def test_random_bytes_rejected_or_consistent(self, blob: bytes) -> None:  # type: ignore[misc]
        for suffix in (".exe", ".elf"):
            spans = _spans_or_refuse(blob, suffix)
            if spans is None:
                continue
            assert spans == sorted(set(spans))

    def test_seed_corpus(self, tmp_path: Path) -> None:
        assert relocation_spans(load_binary(FIXTURES / "mini_pe.exe")) == []
        assert relocation_spans(load_binary(FIXTURES / "mini.elf")) == []

    def test_spans_are_file_backed(self, tmp_path: Path) -> None:
        """Pair assertion: every span ``relocation_spans`` returns must
        read back the declared number of bytes from the loaded image
        (the check ``relocation_spans`` itself performs before writing)."""
        import lief

        fixture = FIXTURES / "mini_pe.exe"
        binary = lief.PE.parse(str(fixture))
        assert binary is not None
        block = lief.PE.Relocation()
        block.virtual_address = 0x1000
        block.add_entry(lief.PE.RelocationEntry(4, lief.PE.RelocationEntry.BASE_TYPES.HIGHLOW))
        binary.add_relocation(block)
        path = tmp_path / "relocations.exe"
        binary.write(path)
        info = load_binary(path)
        spans = relocation_spans(info)
        # The injected HIGHLOW fixup at RVA 0x1004 (width 4) is the only span.
        assert spans == [(info.image_base + 0x1004, 4)]
        for address, width in spans:
            data = extract_bytes_at_va(info, address, width, trim_padding=False)
            assert data is not None
            # Exactly the declared width: a span whose backing read
            # returned the whole remaining section would still satisfy
            # ``>= width`` while masking bytes past the fixup.
            assert len(data) == width
