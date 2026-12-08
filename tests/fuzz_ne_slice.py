"""Atheris (libFuzzer) target: NE segment relocation applier.

Same harness body and invariants as tests/test_property_ne_slice.py
(Hypothesis drives it in CI; this file is the coverage-guided
libFuzzer entry point for local/OSSFuzz runs).  ``build_ne_slice``
rewrites segment bytes following fixup chains whose links live in the
image itself, so arbitrary bytes must surface only as ``NeParseError``,
every counted refusal must account for a fixup site, and bytes no fixup
covers must survive byte-identical.

    uv run --frozen --group fuzz --group dev python tests/fuzz_ne_slice.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_ne_slice.py tests/fixtures/mini_ne.exe -runs=1000

Seed corpus: tests/fixtures/mini_ne.exe (real committed shape, never
production traffic).
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import itertools

try:
    import atheris  # type: ignore[import-untyped]
except ImportError:  # Hypothesis twin import in a fuzz-less env (bare pytest)

    class _MissingAtheris:
        @staticmethod
        def Setup(*_args: object) -> None:
            raise ImportError("atheris is required to fuzz; install --group fuzz")

        @staticmethod
        def Fuzz() -> None:
            raise ImportError("atheris is required to fuzz; install --group fuzz")

    atheris = _MissingAtheris()

from rebrew.formats.ne_loader import NeParseError, parse_segments, read_ne_header
from rebrew.formats.ne_relocations import (
    STUB_BODY,
    build_ne_slice,
    read_segment_fixups,
    walk_fixup_chain,
)

_SOURCE_WIDTH = {0: 1, 2: 2, 3: 4, 5: 2}  # mirrors ne_relocations._SOURCE_WIDTH


def run_one_input(data: bytes) -> None:
    """``build_ne_slice`` fails only with ``NeParseError``; an accepted
    slice keeps its geometry, accounts for every fixup site, leaves
    uncovered bytes untouched, and places only named stubs past the
    segment.  Chain walks terminate with distinct in-segment sites."""
    raw = data[:4096]  # bound work per input; the fuzzer keeps what matters

    sites = list(walk_fixup_chain(raw, 0))
    assert len(sites) == len(set(sites))
    for at in sites:
        assert 0 <= at <= len(raw) - 2
    for at, nxt in itertools.pairwise(sites):
        assert struct.unpack_from("<H", raw, at)[0] == nxt

    for segment_index in (1, 2):
        try:
            sl = build_ne_slice(data, segment_index)
        except NeParseError:
            continue
        ne_offset, header = read_ne_header(data)
        segments = parse_segments(data, ne_offset, header)
        assert 1 <= segment_index <= len(segments)
        segment = segments[segment_index - 1]
        segment_raw = data[segment.file_offset : segment.file_offset + segment.length]
        end = segment.file_offset + segment.length
        limit = min(
            (s.file_offset for s in segments if s.on_disk and s.file_offset >= end),
            default=len(data),
        )
        fixups = read_segment_fixups(data[:limit], segment, segment_raw)
        assert sl.segment == segment_index
        assert sl.length == segment.length <= len(data)
        assert sl.applied + sum(sl.unapplied.values()) == len(fixups)
        assert all(count > 0 for count in sl.unapplied.values())
        covered: set[int] = set()
        for site, fixup in fixups.items():
            covered.update(range(site, site + _SOURCE_WIDTH.get(fixup.source, 2)))
        for at in range(sl.length):
            if at not in covered:
                assert sl.image[at] == segment_raw[at]
        stub_base = (sl.length + len(STUB_BODY) - 1) // len(STUB_BODY) * len(STUB_BODY)
        for offset, name in sl.stub_names.items():
            assert offset >= stub_base
            assert offset + len(STUB_BODY) <= len(sl.image)
            assert sl.image[offset : offset + len(STUB_BODY)] == STUB_BODY
            assert isinstance(name, str) and name
            assert name in sl.name_calls(f"sub_{offset:x}();")
        assert len(set(sl.stub_names.values())) == len(sl.stub_names)
        expected_len = (
            stub_base + len(STUB_BODY) * len(sl.stub_names) if sl.stub_names else sl.length
        )
        assert len(sl.image) == expected_len
        # Pair: the same bytes rebuild the identical slice.
        again = build_ne_slice(data, segment_index)
        assert (again.image, again.stub_names, again.applied, again.unapplied) == (
            sl.image,
            sl.stub_names,
            sl.applied,
            sl.unapplied,
        )


def TestOneInput(data: bytes) -> None:
    """Atheris entry point; delegates to ``run_one_input``."""
    run_one_input(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
