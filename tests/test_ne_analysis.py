"""NE comparison distinctions and bounded relocation records."""

import json
import struct
lazy from pathlib import Path

import pytest
from bin_util import make_ne
from typer.testing import CliRunner

from rebrew.binary.ne_compare import compare_images
from rebrew.formats.ne_analysis import NeImage, block_set, covered_bytes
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
        windows = block_set(right.data, window)
        expected_score = ne_analysis.byte_score(left, right, window)
        expected_budget = [
            covered_bytes(left.seg_bytes(i), windows, window) for i in range(left.seg_count)
        ]
        last = max(offset + length for offset, length, _ in left.segments)
        tail = left.data[last:]
        original = ne_analysis.block_set
        calls = []

        class CountedWindows(set[bytes]):
            lookups = 0

            def __contains__(self, value: object) -> bool:
                self.lookups += 1
                return super().__contains__(value)

        counted = CountedWindows(windows)

        def count(data: bytes, size: int) -> set[bytes]:
            calls.append((data, size))
            return counted if size == window else original(data, size)

        monkeypatch.setattr(ne_analysis, "block_set", count)
        report = compare_images(a, b, window)
        assert (report["content_bytes"], report["original_bytes"]) == expected_score
        assert [row["content_bytes"] for row in report["segments"]] == expected_budget
        assert report["trailing_content"] == {
            "bytes": len(tail),
            "content_bytes": covered_bytes(tail, windows, window),
        }
        assert calls == [(right.data, window)]
        assert counted.lookups == max(0, len(left.data) - window + 1)
        with pytest.raises(ValueError, match="window size must be positive"):
            compare_images(a, b, 0)

    def test_combined_content_counts_gaps_and_clips_windows_at_segment_ends(self) -> None:
        from rebrew.formats.ne_analysis import comparison_content

        raw = make_ne(segments=[(b"ababXYZababXa", 0)])
        left = NeImage.from_bytes(Path("original.exe"), raw.rstrip(b"\x00") + b"ba")
        right = NeImage.from_bytes(Path("rebuilt.exe"), make_ne(segments=[(b"aba", 0)]))
        covered, _, segments = comparison_content(left, right, 3, windows={b"aba", b"bab"})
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
        assert covered_bytes(b"XabcabcZ", block_set(b"abcabc", 3), 3) == 6
        assert covered_bytes(b"ab", block_set(b"ab", 3), 3) == 0
        with pytest.raises(ValueError, match="positive"):
            block_set(b"abc", 0)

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
