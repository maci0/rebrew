"""Tests for library presence: locate a COFF object's bodies in an image."""

from __future__ import annotations

lazy from pathlib import Path

import pytest
from bin_util import make_coff_obj, make_pe
from cli_json import cli_payload
from typer.testing import CliRunner, Result

_BODY = b"\x55\x8b\xec\x83\xec\x10\x8b\x45\x08\x85\xc0\x74\x0d\x8b\x4d\x0c\x89\x08" + b"\xc3" * 40


def _project(tmp_path: Path, code: bytes) -> Path:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.c").write_text(
        "/* ADDRESS: GAME 0x1000 */\nint alpha(void) { return 1; }\n"
    )
    (tmp_path / "rebrew-project.toml").write_text(
        '[project]\ndefault_target = "game"\n\n'
        '[targets.game]\nbinary = "game.exe"\nmodule = "GAME"\nreversed_dir = "src"\n'
        '[compiler]\nprofile = "msvc-6.0"\ncommand = "cl"\ncflags = "/O2"\n'
    )
    (tmp_path / "game.exe").write_bytes(make_pe(code))
    return tmp_path


def _object(tmp_path: Path, body: bytes) -> Path:
    obj = tmp_path / "member.obj"
    obj.write_bytes(make_coff_obj(body, func_symbol="_alpha"))
    return obj


def _split_body(slots: tuple[int, ...], size: int = 62) -> tuple[bytes, list[tuple[int, int, str]]]:
    """Distinct nonzero bytes with a zeroed DIR32 field at each of *slots*."""
    body = bytearray(range(0x21, 0x21 + size))
    for slot in slots:
        body[slot : slot + 4] = b"\0" * 4
    return bytes(body), [(slot, 6, f"_d{slot}") for slot in slots]


def _run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, object_path: Path, *args: str) -> Result:
    from rebrew.library.presence import app

    monkeypatch.chdir(tmp_path)
    return CliRunner().invoke(app, ["--object", str(object_path), *args])


class TestPresence:
    def test_present_body_reports_its_va(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        project = _project(tmp_path, b"\x90" * 16 + _BODY + b"\x90" * 16)
        obj = _object(project, _BODY)
        result = _run(project, monkeypatch, obj, "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["counts"] == {"present": 1, "absent": 0, "unknown": 0}
        row = payload["symbols"][0]
        assert row["verdict"] == "present"
        assert row["va"] == "0x401010"
        assert row["object_offset"] == 0
        # COFF pads the 58-byte body to 60; the embedded image holds the
        # 58 verbatim bytes, so exactly 58/60 fixed bytes match.
        # ``>= 0.9`` would pass a locate_body that miscounted a few
        # bytes (or dropped the anchor window).
        assert row["object_text_size"] == 60
        assert row["fixed_matched"] == len(_BODY)
        assert row["fixed_total"] == 60
        assert row["ratio"] == 0.9666

    def test_each_symbol_reports_its_own_body_size(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        second = bytes(range(0x20, 0x20 + 54))  # 58 + 54: no section padding
        project = _project(tmp_path, b"\x90" * 16 + _BODY + second + b"\x90" * 16)
        obj = tmp_path / "pair.obj"
        obj.write_bytes(
            make_coff_obj(_BODY + second, func_symbol="_alpha", extra_funcs=[("_beta", len(_BODY))])
        )
        result = _run(project, monkeypatch, obj, "--json")
        assert result.exit_code == 0, result.output
        rows = {row["symbol"]: row for row in cli_payload(result)["symbols"]}
        assert rows["_alpha"]["size"] == len(_BODY)
        assert rows["_beta"]["size"] == len(second)
        assert rows["_beta"]["object_offset"] == len(_BODY)
        assert rows["_beta"]["va"] == f"0x{0x401010 + len(_BODY):x}"

    def test_absent_body_is_reported_absent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        project = _project(tmp_path, b"\xcc" * 128)
        obj = _object(project, _BODY)
        result = _run(project, monkeypatch, obj, "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["counts"]["absent"] == 1
        assert payload["symbols"][0]["va"] is None

    def test_short_body_stays_unknown(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        project = _project(tmp_path, b"\x90" * 16 + b"\xc3" + b"\x90" * 16)
        obj = _object(project, b"\xc3")
        result = _run(project, monkeypatch, obj, "--json")
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["counts"]["unknown"] == 1

    @pytest.mark.parametrize("section", [b".text", b"_TEXT"])
    def test_relocations_without_a_wide_window_still_find_the_body(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, section: bytes
    ) -> None:
        """Issue #145: 62 bytes whose two DIR32 slots leave no 24-byte window."""
        body, relocs = _split_body((19, 38))
        target = bytearray(body)
        target[19:23] = b"\x8e\x0d\x49\x00"
        target[38:42] = b"\x18\xe7\x51\x00"
        project = _project(tmp_path, b"\x90" * 16 + bytes(target) + b"\x00" * 2 + b"\x90" * 16)
        obj = tmp_path / "member.obj"
        blob = make_coff_obj(body, func_symbol="_alpha", relocs=relocs)
        obj.write_bytes(blob.replace(b".text\0\0\0", section.ljust(8, b"\0"), 1))
        payload = cli_payload(_run(project, monkeypatch, obj, "--json"))
        row = payload["symbols"][0]
        assert (row["verdict"], row["va"]) == ("present", "0x401010")
        assert row["object_text_size"] == 64

    def test_body_without_any_anchor_is_unknown(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A body that was never searched for is no evidence of absence."""
        body, relocs = _split_body(tuple(range(6, 100, 10)), size=100)
        project = _project(tmp_path, b"\xcc" * 256)
        obj = tmp_path / "member.obj"
        obj.write_bytes(make_coff_obj(body, func_symbol="_alpha", relocs=relocs))
        payload = cli_payload(_run(project, monkeypatch, obj, "--json"))
        assert payload["counts"] == {"present": 0, "absent": 0, "unknown": 1}


def test_lowered_thresholds_locate_a_short_body() -> None:
    from rebrew.library.presence import classify, locate_body

    body = b"\x55\x8b\xec\x83\xec\x10\x8b\x45\x08\x85\xc0\x74\x05\x8b\x4d\x0c\x89\x08\x5d\xc3"
    text = b"\xcc" * 32 + body + b"\xcc" * 32
    best = locate_body(text, body, set(), min_fixed=16)
    assert best is not None
    assert best["offset"] == 32
    assert classify(best, True, min_ratio=0.9, min_fixed=16) == "present"
    assert classify(best, True) == "unknown"


def test_classify_uses_exact_counts_not_rounded_ratio() -> None:
    from rebrew.library.presence import classify

    # 84996/100000 = 0.84996 rounds to 0.85 at 4dp but is below the
    # 0.85 threshold: must not read "present".
    best = {"ratio": 0.85, "fixed_matched": 84996, "fixed_total": 100000}
    assert classify(best, True) == "unknown"
    exact = {"ratio": 0.85, "fixed_matched": 85000, "fixed_total": 100000}
    assert classify(exact, True) == "present"
    # No exact counts: the rounded ratio alone at the threshold cannot
    # prove present (it may have rounded up from just below).
    assert classify({"ratio": 0.85, "fixed_matched": 84996}, True) == "unknown"
    assert classify({"ratio": 0.86, "fixed_matched": 86000}, True) == "present"


def test_locate_body_ratio_floors_below_threshold() -> None:
    from rebrew.library.presence import locate_body

    # 25499/30000 = 0.849966.. rounds to 0.85 at 4dp but is below the
    # 0.85 threshold: the stored display ratio must floor to 0.8499.
    total = 30000
    body = bytes((i % 251) + 1 for i in range(total))
    text = bytearray(body)
    for i in range(total - (total - 25499), total):
        text[i] = 0xFF if body[i] != 0xFF else 0xFE
    best = locate_body(bytes(text), body, set(), min_fixed=48)
    assert best is not None
    assert best["fixed_total"] == total
    assert best["fixed_matched"] == 25499
    assert best["ratio"] == 0.8499


def test_locate_body_skips_anchor_windows_that_cover_relocs() -> None:
    # Indexed reloc probes must keep the same windows as a linear scan:
    # a reloc in every 4-byte step intersects every 24-byte anchor window
    # and must refuse the body, while relocs confined to the first window
    # must still match through a later reloc-free window.
    from rebrew.library.presence import locate_body

    body = bytes((i % 200) + 1 for i in range(64))
    text = b"\xcc" * 32 + body + b"\xcc" * 32
    assert locate_body(text, body, set(range(0, 64, 4)), min_fixed=16) is None
    best = locate_body(text, body, set(range(24)), min_fixed=16)
    assert best is not None
    assert best["offset"] == 32


def test_locate_body_xor_lanes_match_scalar_across_chunk_seams(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Chunked XOR counts equal the scalar count on every lane, seams included.

    ``locate_body`` replaced the per-byte lane with a chunked big-int XOR
    (``_COMPARE_CHUNK`` bytes per chunk). A seam off-by-one (skipping or
    double-counting the byte at a chunk edge) shifts ``fixed_matched``
    without moving the anchor, so the 30 KiB ratio test alone cannot
    catch it. Shrink the chunk so seams land inside small bodies, put
    diffs exactly on and around each seam plus the short tail, and
    require the exact scalar count; mis-counting a seam byte by one is
    the planted fault the compare must reject.
    """
    import rebrew.library.presence as presence

    chunk = 16
    monkeypatch.setattr(presence, "_COMPARE_CHUNK", chunk)

    def _flip(byte: int) -> int:
        return 0xFF if byte != 0xFF else 0xFE

    cases: list[tuple[bytes, bytes, set[int]]] = []
    for size in (64, 2 * chunk + 1, 3 * chunk, 3 * chunk + 5, 4 * chunk + 1):
        body = bytes((i % 251) + 1 for i in range(size))
        text = bytearray(body)
        for off in {24, chunk - 1, chunk, chunk + 1, 2 * chunk - 1, 2 * chunk, size - 1}:
            if 24 <= off < size:
                text[off] = _flip(body[off])
        cases.append((bytes(text), body, set()))
    body = bytes((i % 251) + 1 for i in range(3 * chunk + 5))
    text = bytearray(body)
    for off in (30, 2 * chunk + 1, len(body) - 1):
        text[off] = _flip(body[off])
    cases.append((bytes(text), body, {30, 2 * chunk + 1, len(body) - 1}))

    for text, body, relocs in cases:
        slots = {i for i in relocs if 0 <= i < len(body)}
        want = sum(1 for i in range(len(body)) if text[i] == body[i] and i not in slots)
        best = presence.locate_body(text, body, relocs, min_fixed=8)
        assert best is not None
        assert best["offset"] == 0
        assert best["fixed_matched"] == want
        assert best["fixed_total"] == len(body) - len(slots)
        assert best["fixed_matched"] != want - 1
