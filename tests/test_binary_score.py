"""Tests for the same-offset binary score command."""

from __future__ import annotations

lazy from pathlib import Path

import pytest
from bin_util import make_pe
from cli_json import cli_payload
from typer.testing import CliRunner


def _project(tmp_path: Path, reference: bytes) -> None:
    (tmp_path / "rebrew-project.toml").write_text(
        '[project]\ndefault_target = "game"\n\n'
        '[targets.game]\nbinary = "original.exe"\nmodule = "GAME"\nreversed_dir = "src"\n'
        '[compiler]\nprofile = "msvc-6.0"\ncommand = "cl"\ncflags = "/O2"\n'
    )
    (tmp_path / "original.exe").write_bytes(reference)


def test_identical_images_score_every_compared_byte(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from rebrew.binary.score import app

    image = make_pe(b"\x90" * 64)
    _project(tmp_path, image)
    built = tmp_path / "built.exe"
    built.write_bytes(image)
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(app, ["--built", str(built), "--json"])
    assert result.exit_code == 0, result.output
    payload = cli_payload(result)
    # make_pe(64 NOPs) maps 512 compared .text bytes and 1024 file bytes;
    # ``same == compared > 0`` also passes a zeroed score that never ran.
    assert payload["same"] == payload["compared"] == 512
    assert payload["ratio"] == 1.0
    assert payload["file"]["same"] == payload["file"]["compared"] == 1024
    assert payload["file"]["ratio"] == 1.0
    assert payload["informative"] == {"same": 64, "compared": 64, "ratio": 1.0}


def test_changed_byte_costs_one_match(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from rebrew.binary.score import app

    reference = make_pe(b"\x90" * 64)
    built_bytes = bytearray(reference)
    built_bytes[0x210] ^= 0xFF
    _project(tmp_path, reference)
    built = tmp_path / "built.exe"
    built.write_bytes(bytes(built_bytes))
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(app, ["--built", str(built), "--json"])
    assert result.exit_code == 0, result.output
    payload = cli_payload(result)
    assert payload["compared"] - payload["same"] == 1
    assert payload["file"]["compared"] - payload["file"]["same"] == 1
    # ``0 < ratio < 1`` also passes a half-broken scorer at 0.5; pin the
    # floored 511/512 and 1023/1024 ratios the PE layout yields.
    assert payload["same"] == 511
    assert payload["compared"] == 512
    assert payload["ratio"] == 0.998046
    assert payload["file"]["same"] == 1023
    assert payload["file"]["compared"] == 1024
    assert payload["file"]["ratio"] == 0.999023
    assert payload["informative"] == {"same": 63, "compared": 64, "ratio": 0.984375}


def test_missing_built_image_fails_loudly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from rebrew.binary.score import app

    _project(tmp_path, make_pe(b"\x90" * 32))
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(app, ["--built", "nope.exe", "--json"])
    # Typer's exists=True validation: exit 2 naming the missing --built path.
    # A bare nonzero check also passed on usage errors from a wrong flag.
    assert result.exit_code == 2, result.output
    assert "nope.exe" in result.output
    assert "does not exist" in result.output


def test_count_window_mixed_bytes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Equal zero pairs count as matches; informative counts track nonzero reference bytes."""
    import rebrew.binary.score as bs

    monkeypatch.setattr(bs, "_VECTOR_COMPARE_MIN_BYTES", 1 << 30)
    reference = b"\x00\x00\x01\x02"
    built = b"\x00\x01\x01\x03"
    assert bs._count_window(reference, built, 0, 4) == (2, 1, 2)
    assert bs._count_window(reference, built, 2, 4) == (1, 1, 2)
    assert bs._count_window(reference, built, 3, 2) == (0, 0, 0)


def test_count_window_vector_path_matches_scalar(monkeypatch: pytest.MonkeyPatch) -> None:
    """The NumPy and word-XOR paths return identical counts on the same bytes."""
    import rebrew.binary.score as bs

    reference = bytes((i * 37 + 11) & 0xFF for i in range(4096))
    built = bytearray(reference)
    for i in range(0, len(built), 3):
        built[i] ^= 0x5A
    scalar = bs._count_window(reference, bytes(built), 0, len(built))
    monkeypatch.setattr(bs, "_VECTOR_COMPARE_MIN_BYTES", 1)
    vector = bs._count_window(reference, bytes(built), 0, len(built))
    assert vector == scalar
    # Planted fault: flipping one more matching byte must fail the compare.
    built[1] ^= 0xFF
    assert bs._count_window(reference, bytes(built), 0, len(built)) != scalar


def test_count_window_vector_path_matches_scalar_across_chunks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Vector and scalar counts agree across chunk and short-tail boundaries.

    The vector path chunks at _COMPARE_CHUNK_BYTES and the window can end
    mid-chunk; both must match a scalar reference computed lane-for-lane
    over random bytes, including an all-zero reference (informative 0).
    """
    import random

    import rebrew.binary.score as bs

    rng = random.Random(11)
    lengths = (
        bs._VECTOR_COMPARE_MIN_BYTES + 3,
        bs._COMPARE_CHUNK_BYTES + 7,
        2 * bs._COMPARE_CHUNK_BYTES + 5,
    )
    for length in lengths:
        reference = rng.randbytes(length)
        mutable = bytearray(reference)
        for i in range(0, length, 7):
            mutable[i] ^= 0xFF
        built = bytes(mutable)
        flipped_count = (length + 6) // 7
        total_nonzero = length - reference.count(0)
        flipped_nonzero = flipped_count - reference[::7].count(0)
        want = (
            length - flipped_count,
            total_nonzero - flipped_nonzero,
            total_nonzero,
        )
        monkeypatch.setattr(bs, "_VECTOR_COMPARE_MIN_BYTES", 1 << 30)
        assert bs._count_window(reference, built, 0, length) == want
        monkeypatch.setattr(bs, "_VECTOR_COMPARE_MIN_BYTES", 1)
        assert bs._count_window(reference, built, 0, length) == want
    zeros = bytes(bs._VECTOR_COMPARE_MIN_BYTES + 1)
    monkeypatch.setattr(bs, "_VECTOR_COMPARE_MIN_BYTES", 1)
    assert bs._count_window(zeros, zeros, 0, len(zeros)) == (len(zeros), 0, 0)


def test_count_window_clips_a_window_past_the_images(monkeypatch: pytest.MonkeyPatch) -> None:
    """A section window reaching past either buffer stops at the common end."""
    import rebrew.binary.score as bs

    monkeypatch.setattr(bs, "_VECTOR_COMPARE_MIN_BYTES", 1 << 30)
    assert bs._count_window(b"\x01\x02", b"\x01\x02", 0, 0x100) == (2, 2, 2)


@pytest.mark.parametrize("vector_threshold", [1 << 30, 1])
def test_count_window_clips_a_negative_start(
    monkeypatch: pytest.MonkeyPatch, vector_threshold: int
) -> None:
    """A window starting before the image counts only bytes both sides hold."""
    import rebrew.binary.score as bs

    monkeypatch.setattr(bs, "_VECTOR_COMPARE_MIN_BYTES", vector_threshold)
    assert bs._count_window(b"abcd", b"abce", -3, 2) == (2, 2, 2)
    assert bs._count_window(b"abcd", b"abce", -10, 2) == (2, 2, 2)


def test_score_compared_excludes_bytes_before_image_start() -> None:
    """score()'s 'compared' denominator must match _count_window's clipped window."""
    from types import SimpleNamespace

    from rebrew.binary.score import score

    result = score(
        b"abcd",
        b"abcd",
        {".text": SimpleNamespace(file_offset=-1, raw_size=3)},
    )
    assert result["sections"][".text"]["compared"] == 2
    assert result["compared"] == 2
    assert result["ratio"] == 1.0

    result = score(
        b"abcd",
        b"abcd",
        {".text": SimpleNamespace(file_offset=-10, raw_size=5)},
    )
    assert result["sections"][".text"]["compared"] == 0
    assert result["compared"] == 0
    assert result["ratio"] == 0.0


def test_a_shorter_build_does_not_score_above_a_complete_one() -> None:
    """Reference bytes the build lacks are unmatched, not dropped from the denominator."""
    from types import SimpleNamespace

    from rebrew.binary.score import score

    reference = bytes(range(1, 9))
    sections = {".text": SimpleNamespace(file_offset=0, raw_size=8)}
    half = score(reference, reference[:4], sections)
    one_off = score(reference, reference[:7] + b"\xff", sections)
    assert (half["compared"], half["same"], half["ratio"]) == (8, 4, 0.5)
    assert half["informative"]["compared"] == 8
    assert half["file"]["compared"] == 8
    # Seven matching bytes beat four; ``> half`` also passes 0.51 from a
    # scorer that dropped the missing trailing byte from the denominator.
    assert (one_off["compared"], one_off["same"], one_off["ratio"]) == (8, 7, 0.875)


def test_ratio_does_not_round_up_to_perfect_on_one_byte() -> None:
    """9999999/10000000 floors below 1.0; round-to-6dp read it as perfect."""
    import rebrew.binary.score as bs

    n = 10_000_000
    result = bs.score(b"\x01" * n, b"\x01" * (n - 1) + b"\x02", {})
    assert result["file"]["same"] == n - 1
    assert result["file"]["ratio"] < 1.0
    assert result["file"]["ratio"] == 0.999999


def test_ratio_edges() -> None:
    """Boundaries of ``_ratio`` reached only via full images elsewhere.

    Empty denominator reads 0.0; exact match 1.0; over-count clamps to 1.0.
    """
    import rebrew.binary.score as bs

    assert bs._ratio(0, 0) == 0.0
    assert bs._ratio(5, 0) == 0.0
    assert bs._ratio(3, 3) == 1.0
    assert bs._ratio(4, 3) == 1.0
    assert bs._ratio(0, 3) == 0.0
    assert bs._ratio(1, 3) == 0.333333
    assert bs._ratio(2, 3) == 0.666666


def test_pct_text_floors_below_perfect() -> None:
    """Display percent floors: ``f"{ratio:.2%}"`` read 999999/1000000 as 100.00%."""
    import rebrew.binary.score as bs

    assert bs._pct_text(999999, 1000000) == "99.99%"
    assert bs._pct_text(99995, 100000) == "99.99%"
    assert bs._pct_text(3, 3) == "100.00%"
    assert bs._pct_text(0, 0) == "0.00%"
