"""Property-based fuzz tests for ``rebrew.formats.coff.load_coff`` and the
archive-member object-arch probe.

``load_coff`` feeds raw archive-member ``.obj`` bytes to LIEF and then
re-reads the symbol table by hand (``_coff_symbol_names``) to recover
names LIEF drops.  ``object_arch`` is the sibling pre-parse probe that
classifies a member as ELF or COFF before any of that.  Both run on
bytes lifted straight out of an untrusted ``.lib``/``.a``: a crafted
member must not crash the host with an unhandled exception or invent
symbols, and the two entry points must agree on the symbols they can
see.

Seed corpus: the committed ``tests/fixtures/mini.obj`` (a real MSVC
COFF object) and ``thumb_arm.o`` (a real ELF object) plus mutated
copies of both, so the success branch is reached by construction.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from rebrew.formats.binary_loader import object_arch
from rebrew.formats.coff import _coff_symbol_names, load_coff

_FIXTURES = Path(__file__).parent / "fixtures"
_MINI_OBJ = _FIXTURES / "mini.obj"
_THUMB_ARM = _FIXTURES / "thumb_arm.o"
# Fixture bytes read once per process; the mutated-seed test copies via bytearray(...).
_MINI_OBJ_BYTES = _MINI_OBJ.read_bytes()
_THUMB_ARM_BYTES = _THUMB_ARM.read_bytes()

_SETTINGS = settings(max_examples=200, deadline=None)


def _mutate(seed: bytes) -> st.SearchStrategy[bytes]:
    """Byte-flip / truncate / extend mutations of a real object file."""
    return st.binary(max_size=len(seed) + 64)


def _load_coff_or_none(data: bytes) -> tuple[object, list[Any], list[str]] | None:
    """Call ``load_coff``; only a ``None`` verdict may escape."""
    result = load_coff(data)
    if result is None:
        return None
    binary, symbols, names = result
    return binary, symbols, names


class TestLoadCoffFuzz:
    @_SETTINGS
    @given(st.binary(max_size=512))
    # Pure random bytes essentially never parse as COFF (0/200 sampled: the
    # machine-type/section-count header fields must line up), so without a
    # pinned accepted example every draw returns at the ``out is None``
    # guard and the name-contract asserts below never run — a ``load_coff``
    # that invented or dropped names on accepted input would pass unseen.
    @example(_MINI_OBJ_BYTES)
    def test_raw_bytes_never_crashes(self, data: bytes) -> None:  # type: ignore[misc]
        out = _load_coff_or_none(data)
        if out is None:
            return
        _binary, symbols, names = out
        assert isinstance(names, list)
        assert all(isinstance(n, str) for n in names)
        # Type-only checks pass a load_coff that invents/drops names on
        # garbage input; the sibling test below pins the same contract
        # against the raw reader, so hold this lane to it too.
        self._assert_names_match_contract(symbols, names, _coff_symbol_names(data))

    @staticmethod
    def _assert_names_match_contract(symbols: list[Any], names: list[str], raw: list[str]) -> None:
        """Per-index ``load_coff`` contract: LIEF's name, or the raw fallback
        when LIEF left it empty and the counts line up, or "" when they do not."""
        assert len(names) == len(symbols), "one canonical name per symbol"
        for i, (sym, name) in enumerate(zip(symbols, names, strict=True)):
            expected = str(sym.name) or (raw[i] if len(raw) == len(symbols) else "")
            assert name == expected, (i, name, expected)

    @_SETTINGS
    @given(st.binary(max_size=512))
    # Same vacuity as ``test_raw_bytes_never_crashes`` above: random bytes
    # essentially never reach the accepted branch, so pin the seed corpus
    # example that does.
    @example(_MINI_OBJ_BYTES)
    def test_names_agree_with_raw_reader(self, data: bytes) -> None:  # type: ignore[misc]
        out = _load_coff_or_none(data)
        if out is None:
            return
        _binary, symbols, names = out
        self._assert_names_match_contract(symbols, names, _coff_symbol_names(data))

    def test_seed_corpus_mini_obj(self) -> None:
        data = _MINI_OBJ_BYTES
        out = _load_coff_or_none(data)
        assert out is not None
        _binary, symbols, names = out
        assert names, "mini.obj must yield at least one symbol name"
        self._assert_names_match_contract(symbols, names, _coff_symbol_names(data))

    def test_named_symbols_skip_the_raw_reader(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def unexpected_raw_read(_data: bytes) -> list[str]:
            pytest.fail("LIEF already supplied every symbol name")

        monkeypatch.setattr("rebrew.formats.coff._coff_symbol_names", unexpected_raw_read)
        out = load_coff(_MINI_OBJ_BYTES)
        assert out is not None
        _binary, symbols, names = out
        assert names and names == [str(sym.name) for sym in symbols]

    def test_seed_corpus_thumb_arm_is_coff_none_but_arch_ok(self) -> None:
        data = _THUMB_ARM_BYTES
        # An ELF object is not a COFF object: load_coff must refuse it,
        # while object_arch still classifies it.
        assert load_coff(data) is None
        assert object_arch(data) == ("arm32", "little")

    @_SETTINGS
    @given(
        st.binary(max_size=256, min_size=1),
        st.integers(min_value=0, max_value=64),
    )
    # Flipping bytes in the header almost always makes load_coff refuse,
    # so the accepted-arm contract asserts rarely run; pin a draw that
    # keeps the object loadable (noise[0]=1 skips truncation, flips=0
    # flips one body byte) as the sibling lanes above do.
    @example(noise=b"\x01", flips=0)
    def test_mutated_mini_obj_never_crashes(self, noise: bytes, flips: int) -> None:  # type: ignore[misc]
        seed = bytearray(_MINI_OBJ_BYTES)
        # Flip a handful of bytes at deterministic pseudo-random offsets
        # derived from the fuzzed noise, plus optionally truncate.
        if seed:
            for i in range(flips % 8 + 1):
                at = (noise[i % len(noise)] * 131 + i * 17) % len(seed)
                seed[at] ^= 0xFF
        if noise and noise[0] % 4 == 0:
            seed = seed[: max(1, len(seed) // 2)]
        out = _load_coff_or_none(bytes(seed))
        if out is None:
            return
        _binary, symbols, names = out
        assert isinstance(names, list)
        assert len(names) == len(symbols)
        # A successful parse must not invent names: per index, the name is
        # LIEF's, or the raw-table fallback when LIEF left it empty and the
        # counts line up, or "" when they do not (``load_coff`` contract).
        self._assert_names_match_contract(symbols, names, _coff_symbol_names(bytes(seed)))


class TestObjectArchFuzz:
    @_SETTINGS
    @given(st.binary(max_size=512))
    def test_raw_bytes_never_crashes(self, data: bytes) -> None:  # type: ignore[misc]
        # Pin the arch to object_arch's documented closed map: a type check
        # passes a mis-map (ARM64 labelled "arm32"). Seed tests above pin
        # the two fixture mappings exactly.
        from rebrew.formats.binary_loader import _arch_maps

        known_arches = set(_arch_maps()[0].values()) | set(_arch_maps()[1].values())
        result = object_arch(data)
        assert result is None or (
            isinstance(result, tuple)
            and len(result) == 2
            and result[0] in known_arches
            and result[1] in ("little", "big")
        )

    def test_bytes_that_name_a_file_are_parsed_as_bytes(self) -> None:
        """LIEF reads a ``bytes`` argument that names an existing path as that file.

        Object bytes spelling ``mini.obj``'s path parsed mini.obj, and ``b"."``
        opened the working directory (``std::bad_alloc`` in CI).
        """
        named = str(_MINI_OBJ.resolve()).encode()
        assert object_arch(named) is None
        assert load_coff(named) is None
        assert object_arch(b".") is None

    def test_seed_corpus(self) -> None:
        assert object_arch(_MINI_OBJ_BYTES) == ("x86_32", "little")
        assert object_arch(_THUMB_ARM_BYTES) == ("arm32", "little")

    @_SETTINGS
    @given(st.binary(max_size=256, min_size=1))
    def test_mutated_seed_never_crashes(self, noise: bytes) -> None:  # type: ignore[misc]
        from rebrew.formats.binary_loader import _arch_maps

        seed = bytearray(_MINI_OBJ_BYTES)
        for i, byte in enumerate(noise[: min(len(noise), 8)]):
            seed[(byte * 31 + i) % len(seed)] ^= 0xFF
        known_arches = set()
        for arch_map in _arch_maps():
            known_arches |= set(arch_map.values())
        result = object_arch(bytes(seed))
        # COFF always little-endian and machine-mapped (object_arch docstring);
        # endian-only let a mis-mapped machine (x86_64 labelled arm32) through.
        assert result is None or (
            isinstance(result, tuple)
            and len(result) == 2
            and result[0] in known_arches
            and result[1] == "little"
        ), result


class TestLoadCoffPair:
    """A fuzzed member that parses must survive the archive round-trip:
    ``parse_archive`` yields the member bytes and ``load_coff`` on those
    exact bytes sees the same symbol count as a direct call."""

    def test_archive_member_round_trip(self, tmp_path: Path) -> None:

        member = _MINI_OBJ_BYTES
        # Build a one-member ar archive around the seed object.
        header = (
            b"mini.obj/       "
            + b"0".ljust(12, b" ")
            + b"0".ljust(6, b" ")
            + b"0".ljust(6, b" ")
            + b"100644".ljust(8, b" ")
            + str(len(member)).encode().ljust(10, b" ")
            + b"`\n"
        )
        archive = b"!<arch>\n" + header + member
        if len(member) % 2 == 1:
            archive += b"\n"
        path = tmp_path / "seed.lib"
        path.write_bytes(archive)
        from rebrew.formats.archives import parse_archive

        members = list(parse_archive(str(path)))
        assert len(members) == 1
        name, body = members[0]
        assert name == "mini.obj"
        assert body == member
        direct = load_coff(member)
        via_archive = load_coff(body)
        assert direct is not None and via_archive is not None
        assert via_archive[2] == direct[2]
