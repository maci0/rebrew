"""Property-based fuzzing for the NE analysis surface.

``formats.ne_analysis.NeImage`` parses an untrusted 16-bit NE target and
its relocation blocks; ``WindowIndex`` / ``covered_bytes`` /
``byte_score`` / ``comparison_content`` / ``score_region`` run the numpy
window-hashing comparison over the same bytes, and
``internal_far_calls`` / ``relocation_census`` walk fixup chains inside
segment data.  This sibling drives the same harness body as the Atheris
target in ``tests/fuzz_ne_analysis.py`` (Hypothesis in CI, libFuzzer
locally/OSSFuzz): arbitrary bytes must fail only with ``NeParseError``,
and whatever is accepted must keep its geometry — segments inside the
input, scoring that counts each byte once and never past the image,
and a deterministic re-read.

The generator is structure-aware: linker-shaped images from
``bin_util.make_ne`` with forged fixup blocks (far-call opcodes at fixup
sites, iterated and virtual segments), plus truncations and byte flips,
and fully raw bytes for the ``WindowIndex`` self-match surface.
"""

from __future__ import annotations

import importlib.util
import struct
from pathlib import Path
from typing import TYPE_CHECKING

from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_ne_analysis import run_one_input as _run_one_input
else:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    _spec = importlib.util.spec_from_file_location(
        "fuzz_ne_analysis", Path(__file__).with_name("fuzz_ne_analysis.py")
    )
    assert _spec is not None and _spec.loader is not None
    _fuzz_module = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_fuzz_module)
    _run_one_input = _fuzz_module.run_one_input


def _drive(data: bytes) -> None:
    """Drive the shared harness body (typed for mypy, plain at runtime)."""
    _run_one_input(data)


_RECORD = st.tuples(
    st.integers(0, 0xFF),
    st.integers(0, 0xFF),
    st.integers(0, 64),
    st.integers(0, 0xFFFF),
    st.integers(0, 0xFFFF),
)


@st.composite
def _ne_bytes(draw: st.DrawFn) -> bytes:
    """A linker-shaped NE with a forged fixup block, truncation, or flips."""
    from bin_util import make_ne

    code = bytearray(draw(st.binary(max_size=48)))
    if code and draw(st.booleans()):
        code[draw(st.integers(0, len(code) - 1))] = draw(st.sampled_from((0x9A, 0xEA, 0xFF)))
    flags = draw(st.integers(0, 0xFF)) | (0x0100 if draw(st.booleans()) else 0)
    records = draw(st.lists(_RECORD, max_size=3))
    count = len(records) + (draw(st.integers(0, 3)) if draw(st.booleans()) else 0)
    fixups = struct.pack("<H", count) + b"".join(struct.pack("<BBHHH", *r) for r in records)
    segments: list[tuple[bytes, int] | tuple[bytes, int, bytes]] = [(bytes(code), flags, fixups)]
    if draw(st.booleans()):
        segments.append((draw(st.binary(max_size=32)), draw(st.integers(0, 0xFFFF))))
    blob = bytearray(make_ne(segments=segments))
    style = draw(st.integers(0, 2))
    if style == 1 and blob:
        blob = blob[: draw(st.integers(0, len(blob)))]
    elif style == 2 and blob:
        for _ in range(draw(st.integers(1, 4))):
            blob[draw(st.integers(0, len(blob) - 1))] ^= draw(st.integers(1, 0xFF))
    return bytes(blob)


@settings(max_examples=60, deadline=None)
@given(_ne_bytes())
def test_ne_analysis_linker_shaped(data: bytes) -> None:
    """Linker-shaped NE: either ``NeParseError`` or a well-formed image
    whose self-score, census and far-call walks stay in bounds."""
    _drive(data)


@settings(max_examples=40, deadline=None)
@given(st.binary(max_size=512))
def test_ne_analysis_raw_bytes(data: bytes) -> None:
    """Arbitrary bytes: ``NeImage`` refuses cleanly, and ``WindowIndex``
    self-match still covers every byte exactly once."""
    _drive(data)


@settings(max_examples=15, deadline=None)
@given(_ne_bytes(), st.integers(min_value=1, max_value=9))
def test_window_index_starts_are_substring_truth(data: bytes, window: int) -> None:
    """``WindowIndex.starts`` agrees with the substring definition on
    forged NE bytes at small windows (the differential oracle)."""
    from rebrew.formats.ne_analysis import WindowIndex

    if not data:
        return
    index = WindowIndex(data, window)
    present = {data[j : j + window] for j in range(len(data) - window + 1)}
    expected = bytes(data[i : i + window] in present for i in range(max(0, len(data) - window + 1)))
    assert index.starts(data) == expected


def test_seed_corpus_images_pass() -> None:
    """Every committed seed parses or refuses cleanly through the harness."""
    corpus = Path(__file__).parent / "fixtures" / "ne_analysis"
    seeds = sorted(corpus.glob("*.exe"))
    assert seeds, "ne_analysis seed corpus must not be empty"
    for seed in seeds:
        _drive(seed.read_bytes())
