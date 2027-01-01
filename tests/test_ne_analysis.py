"""NE comparison distinctions and bounded relocation records."""

import json
import struct
lazy from pathlib import Path

import pytest
from bin_util import make_ne
from hypothesis import given
from hypothesis import strategies as st
from typer.testing import CliRunner

from rebrew.binary.ne_compare import compare_images
from rebrew.formats.ne_analysis import NeImage, WindowIndex, covered_bytes
from rebrew.formats.ne_loader import NeParseError


class TestNeComparison:
    @pytest.mark.parametrize("window", [1, 3, 1024])
    def test_combined_content_reuses_windows_and_matches_helpers(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, window: int
    ) -> None:
        from rebrew.formats import ne_analysis

        a, b = tmp_path / "a.exe", tmp_path / "b.exe"
        raw = bytearray(make_ne(segments=[(b"abcabc", 0), (bytes(16), 0)]))
        struct.pack_into("<H", raw, 0x148, 0)  # Virtual second segment.
        a.write_bytes(raw + b"tail")
        b.write_bytes(make_ne(segments=[(b"abcxyz", 0)]))
        left, right = NeImage(a), NeImage(b)
        windows = WindowIndex(right.data, window)
        expected_score = ne_analysis.byte_score(left, right, window)
        expected_budget = [covered_bytes(left.seg_bytes(i), windows) for i in range(left.seg_count)]
        last = max(offset + length for offset, length, _ in left.segments)
        tail = left.data[last:]
        built = []

        class CountedIndex(WindowIndex):
            def __init__(self, image: bytes, size: int) -> None:
                built.append((image, size))
                super().__init__(image, size)

        monkeypatch.setattr(ne_analysis, "WindowIndex", CountedIndex)
        report = compare_images(a, b, window)
        assert (report["content_bytes"], report["original_bytes"]) == expected_score
        assert [row["content_bytes"] for row in report["segments"]] == expected_budget
        assert report["trailing_content"] == {
            "bytes": len(tail),
            "content_bytes": covered_bytes(tail, windows),
        }
        assert built == [(right.data, window)]
        with pytest.raises(ValueError, match="window size must be positive"):
            compare_images(a, b, 0)

    def test_combined_content_counts_gaps_and_clips_windows_at_segment_ends(self) -> None:
        from rebrew.formats.ne_analysis import comparison_content

        raw = make_ne(segments=[(b"ababXYZababXa", 0)])
        left = NeImage.from_bytes(Path("original.exe"), raw.rstrip(b"\x00") + b"ba")
        right = NeImage.from_bytes(Path("rebuilt.exe"), make_ne(segments=[(b"aba", 0)]))
        covered, _, segments = comparison_content(left, right, 3, windows=WindowIndex(b"abab", 3))
        assert covered == 11
        assert segments == [(0, 13, 8), (-1, 2, 0)]

    def test_relocated_content_is_not_file_equality(self, tmp_path: Path) -> None:
        a, b = tmp_path / "a.exe", tmp_path / "b.exe"
        a.write_bytes(make_ne(segments=[(b"ABCDEFGHIJKLMNOP", 0)]))
        data = bytearray(a.read_bytes())
        data[0x10] = 1
        b.write_bytes(data)
        report = compare_images(a, b, 8)
        assert not report["identical"]
        assert report["segments"][0]["exact"]
        assert report["same_offset_bytes"] == len(data) - 1
        from rebrew.app.main import app

        result = CliRunner().invoke(
            app, ["binary", "ne-compare", str(b), "--original", str(a), "--json"]
        )
        assert result.exit_code == 1, result.output

    def test_matching_window_union_and_short_tail(self) -> None:
        assert covered_bytes(b"XabcabcZ", WindowIndex(b"abcabc", 3)) == 6
        assert covered_bytes(b"ab", WindowIndex(b"ab", 3)) == 0
        with pytest.raises(ValueError, match="positive"):
            WindowIndex(b"abc", 0)

    @pytest.mark.parametrize("length", [0, 1, 511, 512, 513, 1024])
    def test_same_byte_count_vector_path_matches_scalar(self, length: int) -> None:
        # NumPy/plain-loop counters agree lane for lane (switch at 512).
        import random

        from rebrew.utils import same_byte_count

        rng = random.Random(11)
        left = rng.randbytes(length)
        right = bytearray(left)
        for i in range(0, length, 3):
            right[i] ^= 0xFF
        want = sum(x == y for x, y in zip(left, right, strict=False))
        assert same_byte_count(left, bytes(right)) == want
        assert same_byte_count(left, bytes(right) + b"extra") == want

    @pytest.mark.parametrize(
        "length",
        [4096 - 1, 4096, 4096 + 1, 2 * 4096 + 7],
    )
    def test_same_byte_count_matches_scalar_across_chunk_seams(
        self, length: int, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Chunked lanes agree with the scalar count at every seam.

        ``same_byte_count`` counts in 16 MiB chunks, 4 KiB here; a seam
        off-by-one (``range(0, n, _SAME_BYTE_CHUNK)`` with a short final
        chunk) would double-count or drop the boundary lane.  Flips
        sit on the seam lanes themselves so either drift changes
        the count.
        """
        import random

        from rebrew.utils import same_byte_count

        monkeypatch.setattr("rebrew.utils._SAME_BYTE_CHUNK", 4096)
        rng = random.Random(1)
        left = rng.randbytes(length)
        right = bytearray(left)
        flipped = {i for i in (0, 4096 - 1, length - 1) if 0 <= i < length}
        for i in flipped:
            right[i] ^= 0xFF
        # ``right`` differs from ``left`` at exactly ``flipped`` (XOR 0xFF
        # always changes every byte), so the exact match count is analytic.
        want = length - len(flipped)
        assert same_byte_count(left, bytes(right)) == want

    def test_same_byte_count_forced_vector_and_fallback_match_scalar(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Forced vector and no-numpy lanes equal the scalar count exactly.

        The existing parametrized cases run whichever lane the probe
        selected (numpy here), so they never prove the fallback agrees,
        and a chunk-seam fault in the vector lane would only surface on
        a machine whose probe cached the other lane.  ``set_numpy_module``
        forces each lane on every run; mismatched lengths exercise
        the ``min`` tail and a seam flip pins the chunk boundary.
        """
        import random

        import rebrew.utils as utils
        from rebrew.utils import same_byte_count

        saved = utils.numpy_module_state()
        monkeypatch.setattr(utils, "_NUMPY_CHECKED", saved[0], raising=False)
        monkeypatch.setattr(utils, "_NUMPY_MOD", saved[1], raising=False)

        rng = random.Random(23)
        left = rng.randbytes(2000)
        right = bytearray(left)
        for i in (0, 511, 512, 1023, 1024, 1999):
            right[i] ^= 0xFF
        right = bytes(right)
        want = sum(x == y for x, y in zip(left, right, strict=False))
        longer = right + b"extra"
        want_longer = sum(x == y for x, y in zip(left, longer, strict=False))

        utils.set_numpy_module(None)
        assert utils.numpy_module_state() == (True, None)
        assert same_byte_count(left, right) == want
        assert same_byte_count(left, longer) == want_longer

        import numpy as np

        utils.set_numpy_module(np)
        assert utils.numpy_module() is np
        assert same_byte_count(left, right) == want
        assert same_byte_count(left, longer) == want_longer
        # ``monkeypatch`` restores the raw pair at teardown; the public
        # setter above already proved the lane switch without touching it.

    def test_empty_image_and_short_batch_never_match(self) -> None:
        """An empty image indexes nothing; a data batch shorter than the
        window has no starts — both lanes stay zero length / all-zero."""
        empty = WindowIndex(b"", 1)
        assert empty.starts(b"aa") == b"\x00\x00"
        assert empty.starts(b"") == b""
        short = WindowIndex(b"abcabc", 3)
        assert short.starts(b"ab") == b""
        assert short.starts(b"abc") == b"\x01"
        assert covered_bytes(b"", empty) == 0

    @given(
        image=st.binary(max_size=96).map(lambda raw: bytes(b % 3 for b in raw)),
        data=st.binary(max_size=96).map(lambda raw: bytes(b % 3 for b in raw)),
        window=st.integers(min_value=1, max_value=9),
    )
    def test_window_starts_equal_the_substring_definition(
        self, image: bytes, data: bytes, window: int
    ) -> None:
        """Keys only nominate: each start is exactly whether its window occurs in the image.

        A three-letter alphabet makes repeated, periodic and one-byte windows common.
        """
        present = {image[j : j + window] for j in range(len(image) - window + 1)}
        expected = bytes(
            data[i : i + window] in present for i in range(max(0, len(data) - window + 1))
        )
        assert WindowIndex(image, window).starts(data) == expected

    @pytest.mark.parametrize(
        ("base", "count", "prime"),
        [(2, 0, 4294967291), (2, 1, 4294967291), (3, 9, 97), (12345, 50, 4294967279)],
    )
    def test_powers_match_scalar_definition(self, base: int, count: int, prime: int) -> None:
        """Vectorised ``_powers`` equals ``base**k % prime`` lane for lane, incl. empty."""
        from rebrew.formats.ne_analysis import _powers

        assert _powers(base, count, prime).tolist() == [pow(base, k, prime) for k in range(count)]

    @pytest.mark.parametrize("window", [1, 3, 5])
    def test_window_keys_match_direct_polynomial_hash(self, window: int) -> None:
        """Every key lane is the direct polynomial hash modulo each prime (high=first)."""
        from rebrew.formats.ne_analysis import _WINDOW_HASH_PRIMES, _window_keys

        image = b"hello world hello"
        bases = (257, 263)
        keys = _window_keys(image, window, bases)
        expected = [
            (parts[0] << 32) | parts[1]
            for parts in zip(
                *(
                    [
                        sum(image[i + m] * pow(base, window - 1 - m, prime) for m in range(window))
                        % prime
                        for i in range(len(image) - window + 1)
                    ]
                    for base, prime in zip(bases, _WINDOW_HASH_PRIMES, strict=True)
                ),
                strict=True,
            )
        ]
        assert keys.tolist() == expected

    @pytest.mark.parametrize(
        ("left_at", "right_at", "agree"),
        [
            (0, 0, 0),
            (5, 7, 63),
            (5, 7, 64),
            (10, 3, 65),
            (10, 3, 191),
            (10, 3, 192),
            (10, 3, 400),
        ],
    )
    def test_agreeing_prefix_matches_scalar_prefix_at_span_seams(
        self, left_at: int, right_at: int, agree: int
    ) -> None:
        """Doubling spans agree with a byte-wise prefix count at every seam.

        The first span is 64 bytes; a differ in the last byte of a span, the
        first byte of the next, and agreement spanning three spans all pin
        the ``done + differ[0]`` arithmetic and the slice offsets.
        """
        import numpy as np

        from rebrew.formats.ne_analysis import _agreeing_prefix

        common = bytes((i * 37 + 11) & 0xFF for i in range(agree))
        left = b"\x01" * left_at + common + b"\xaa" + b"\x02" * 29
        right = b"\x03" * right_at + common + b"\x55" + b"\x04" * 41
        got = _agreeing_prefix(
            np.frombuffer(left, dtype=np.uint8),
            left_at,
            np.frombuffer(right, dtype=np.uint8),
            right_at,
        )
        assert got == agree

    def test_agreeing_prefix_runs_to_the_shorter_side_and_empty_remainder(self) -> None:
        """Full agreement stops at the shorter side; an empty remainder is 0."""
        import numpy as np

        from rebrew.formats.ne_analysis import _agreeing_prefix

        common = bytes((i * 37 + 11) & 0xFF for i in range(300))
        left = b"\x01" * 9 + common + b"\x02" * 13
        right = b"\x03" * 4 + common
        got = _agreeing_prefix(
            np.frombuffer(left, dtype=np.uint8), 9, np.frombuffer(right, dtype=np.uint8), 4
        )
        assert got == len(common)
        assert (
            _agreeing_prefix(
                np.frombuffer(left, dtype=np.uint8),
                len(left),
                np.frombuffer(right, dtype=np.uint8),
                0,
            )
            == 0
        )

    def test_equal_runs_match_scalar_runs_including_leading_zero(self) -> None:
        """Run starts/lengths equal a scalar walk, incl. a leading zero byte."""
        import numpy as np

        from rebrew.formats.ne_analysis import _equal_runs

        def _scalar(data: bytes) -> tuple[list[int], list[int]]:
            starts: list[int] = []
            lengths: list[int] = []
            for i, byte in enumerate(data):
                if i and byte == data[i - 1]:
                    lengths[-1] += 1
                else:
                    starts.append(i)
                    lengths.append(1)
            return starts, lengths

        for data in (
            b"",
            b"\x07",
            b"\x07" * 5,
            b"\x00\x00\x01\x01\x01\x00\xff\xff",
            bytes(range(256)) + b"\x00",
        ):
            starts, lengths = _equal_runs(np.frombuffer(data, dtype=np.uint8))
            assert (starts.tolist(), lengths.tolist()) == _scalar(data), data[:20]

    def test_window_starts_follow_long_diagonal_past_first_agree_span(self) -> None:
        """A >64-byte agreement marks every start on the diagonal exactly once."""
        common = (bytes(range(256)) * 2)[:300]
        image = b"H" + common + b"!"
        data = b"X" + common + b"?"
        window = 8
        present = {image[j : j + window] for j in range(len(image) - window + 1)}
        expected = bytes(data[i : i + window] in present for i in range(len(data) - window + 1))
        # The diagonal run must exceed the first 64-byte span, else this
        # never leaves the single-span lane.
        assert sum(expected) > 64 + window
        assert WindowIndex(image, window).starts(data) == expected

    def test_oversize_ne_image_refused_before_read(self, tmp_path: Path) -> None:
        """A file past the 512 MiB binary cap reads as a parse refusal, not a huge read.

        ``WindowIndex`` position lanes are fixed-width; an unbounded
        ``NeImage`` read let a >4 GiB file wrap them. The cap matches
        ``BinaryInfo.data`` (``MAX_BINARY_SIZE``) and fires on stat size,
        so the test pads past the cap with a sparse truncate instead of
        writing half a gigabyte.
        """
        from rebrew.formats.binary_model import MAX_BINARY_SIZE

        path = tmp_path / "huge.exe"
        with path.open("wb") as stream:
            stream.truncate(MAX_BINARY_SIZE + 1)
        with pytest.raises(NeParseError, match="too large"):
            NeImage(path)

    def test_window_index_order_lane_never_wraps(self) -> None:
        """``_order`` positions stay exact values, not uint32-wrapped residues.

        The lane is uint64 now; a small image still proves the lane type
        and that ``starts`` resolves candidates through it exactly.
        """
        import numpy as np

        index = WindowIndex(b"abcabcabc", 3)
        assert index._order.dtype == np.uint64
        assert index.starts(b"abc") == b"\x01"
        assert index.starts(b"xyz") == b"\x00"

    def test_fixups_and_truncation(self, tmp_path: Path) -> None:
        path = tmp_path / "a.exe"
        data = bytearray(make_ne(segments=[(bytes(16), 0x100)]))
        data += struct.pack("<HBBHHH", 1, 3, 0, 2, 1, 4)
        path.write_bytes(data)
        image = NeImage(path)
        assert image.fixups(0)[0].addend == 4
        path.write_bytes(data[:-1])
        with pytest.raises(NeParseError, match="truncated fixup"):
            NeImage(path).fixups(0)

    def test_virtual_segment_has_no_file_bytes(self, tmp_path: Path) -> None:
        data = bytearray(make_ne(segments=[(bytes(16), 0)]))
        struct.pack_into("<H", data, 0x140, 0)
        path = tmp_path / "a.exe"
        path.write_bytes(data)
        assert NeImage(path).seg_bytes(0) == b""

    def test_truncated_segment_refused_and_iterated_bytes_stay_physical(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "a.exe"
        path.write_bytes(make_ne(segments=[(bytes(16), 0)])[:-1])
        with pytest.raises(NeParseError, match="beyond"):
            NeImage(path)
        path.write_bytes(make_ne(segments=[(bytes(16), 8)]))
        assert NeImage(path).seg_bytes(0) == bytes(16)

    def test_window_defaults_to_target_content_window(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The target's window applies to its own reference; an explicit pair keeps 32."""
        from rebrew.app.main import app

        (tmp_path / "ref.exe").write_bytes(make_ne(segments=[(bytes(range(64)), 0)]))
        rebuilt = tmp_path / "rebuilt.exe"
        rebuilt.write_bytes(make_ne(segments=[(b"\xff" * 16 + bytes(range(64)), 0)]))
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "main"\n[targets.main]\nbinary = "ref.exe"\n'
            'format = "ne"\narch = "x86_16"\n'
            "content_window = 8\n",
            encoding="utf-8",
        )
        monkeypatch.chdir(tmp_path)

        def window(*args: str) -> int:
            result = CliRunner().invoke(app, ["binary", "ne-compare", "rebuilt.exe", *args])
            assert result.exit_code == 1, result.output
            return int(json.loads(result.stdout)["window"])

        assert window("--json") == 8
        assert window("--json", "--window", "16") == 16
        assert window("--json", "--original", "ref.exe") == 32


def test_range_reports_moved_content_and_counts_each_covered_byte_once(tmp_path: Path) -> None:
    original, rebuilt = tmp_path / "original.exe", tmp_path / "rebuilt.exe"
    original.write_bytes(make_ne(segments=[(b"abcdefXYZ", 0)]))
    rebuilt.write_bytes(make_ne(segments=[(b"cdefQabc", 0)]))
    result = compare_images(original, rebuilt, 3, ranges=[(1, 0, 6), (1, 2, 4), (1, 6, 2)])
    first, second, short = result["regions"]
    assert (first["windows"], first["matched"], first["covered"], first["runs"]) == (4, 3, 6, 2)
    assert first["verbatim_at"] is None
    assert second["verbatim_at"] == rebuilt.read_bytes().find(b"cdef")
    assert short["windows"] == 0
    from rebrew.app.main import app

    args = [
        "binary",
        "ne-compare",
        str(rebuilt),
        "--original",
        str(original),
        "--window",
        "3",
        "--json",
    ]
    result = CliRunner().invoke(app, [*args, "--range", "1:0x0:6", "--range", "1:2:4"])
    assert result.exit_code == 1, result.output
    assert json.loads(result.stdout)["regions"] == [first, second]
    result = CliRunner().invoke(app, [*args, "--range", "0:0:6"])
    assert result.exit_code == 2, result.output
    assert "existing one-based segment" in result.stderr
    with pytest.raises(ValueError, match="exceeds plain stored"):
        compare_images(original, rebuilt, 3, ranges=[(1, 7, 3)])


#: tracemalloc peak of one ``rebrew.coverage_report`` call on the projects below. Measured on
#: 2d58991f (every distinct window held as bytes): 1021.3 MiB for the 65,344-byte image at
#: content_window 32768. With windows held as keys and an 8 MiB image budget, the 3 MiB image
#: at the default window traced 159.3 MiB; status now leaves images over 2 MiB unmeasured.
_CONTENT_OVERLAP_PEAK_BYTES = 64 << 20


@pytest.mark.parametrize(("tail", "window"), [(0, 32768), (3 << 20, 32)])
def test_content_overlap_memory_is_bounded_in_the_worker(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, tail: int, window: int
) -> None:
    """Neither a project's content_window nor its image size sets the worker's memory (D-engines8-055)."""
    import hashlib
    import random
    import tracemalloc

    from rebrew.ops import dispatch
    from rebrew.ops.core import WorkerConfig

    project = tmp_path / "workspace" / "p"
    project.mkdir(parents=True)
    (tmp_path / "files").mkdir()
    noise = random.Random(0)
    # NE keeps bytes past its last segment; status scores them as the trailing row.
    data = make_ne(segments=[(noise.randbytes(65_000), 0)]) + noise.randbytes(tail)
    (project / "ref.exe").write_bytes(data)
    (project / "rebrew-project.toml").write_text(
        '[project]\ndefault_target = "main"\n[targets.main]\nbinary = "ref.exe"\n'
        f'format = "ne"\narch = "x86_16"\nraw_link = "ref.exe"\ncontent_window = {window}\n',
        encoding="utf-8",
    )
    body = json.dumps(
        {"project_dir": str(project), "sha256": hashlib.sha256(data).hexdigest()}
    ).encode()
    config = WorkerConfig(tmp_path / "files", tmp_path / "workspace")
    tracemalloc.start()
    try:
        status, reply = dispatch(config, "rebrew.coverage_report", body)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert status == 200, reply
    assert peak < _CONTENT_OVERLAP_PEAK_BYTES, f"{peak / 2**20:.1f} MiB traced"
    assert ("NE content overlap not measured" in caplog.text) == bool(tail), caplog.text
