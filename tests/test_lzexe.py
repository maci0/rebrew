"""Tests for the LZEXE 0.90/0.91 unpacker (rebrew.formats.lzexe).

The fixture ``tc16_hello_lzexe.exe`` is the real Turbo C++ 3.1 hello-world
executable (``tc16_hello.exe``) packed with the original LZEXE 0.91 packer
(Fabrice Bellard's distribution) running under DOSBox — so the round-trip
test validates against the packer's own output, not a hand-built sample.
"""

from __future__ import annotations

import struct
from contextlib import suppress
from pathlib import Path
from typing import Any

import pytest
from cli_json import cli_payload
from hypothesis import example, given, settings
from hypothesis import strategies as st

from rebrew.formats.lzexe import (
    LzexeResult,
    NotLzexeError,
    _decompress,
    lzexe_version,
    unpack_lzexe,
)
from rebrew.utils import redact_log_personal_data

FIXTURES = Path(__file__).parent / "fixtures"
PACKED = FIXTURES / "tc16_hello_lzexe.exe"
ORIGINAL = FIXTURES / "tc16_hello.exe"
# Fixture bytes read once per process; mutating callers copy via bytearray(...).
_PACKED_BYTES = PACKED.read_bytes()
_ORIGINAL_BYTES = ORIGINAL.read_bytes()


def _header(source: Path | bytes) -> list[int]:
    data = source if isinstance(source, bytes | bytearray) else source.read_bytes()
    return list(struct.unpack_from("<14H", data, 0))


class TestDetection:
    def test_packed_fixture_detected(self) -> None:
        assert lzexe_version(PACKED) == 91

    def test_unpacked_mz_not_lzexe(self) -> None:
        assert lzexe_version(ORIGINAL) is None

    def test_non_mz_not_lzexe(self, tmp_path: Path) -> None:
        junk = tmp_path / "junk.bin"
        junk.write_bytes(b"\x00" * 512)
        assert lzexe_version(junk) is None

    def test_header_shape_mismatch_not_lzexe(self, tmp_path: Path) -> None:
        # An MZ header with lfarlc != 0x1c must not be detected.
        data = bytearray(_PACKED_BYTES)
        data[0x18:0x1A] = struct.pack("<H", 0x40)  # lfarlc -> 0x40
        f = tmp_path / "bad_lfarlc.exe"
        f.write_bytes(data)
        assert lzexe_version(f) is None

    def test_unpack_raises_for_plain_mz(self) -> None:
        with pytest.raises(NotLzexeError):
            unpack_lzexe(ORIGINAL)


class TestUnpack:
    def test_roundtrip_image_and_relocs(self) -> None:
        """The unpacked image and relocation entries equal the pre-pack original."""
        r = unpack_lzexe(PACKED)
        assert r.version == 91

        orig = _ORIGINAL_BYTES
        ohead = _header(_ORIGINAL_BYTES)
        o_image = orig[ohead[4] * 16 :]
        assert r.image == o_image

        # Relocation entries (content, not placement): the packer's delta
        # table only preserves positions; lfarlc itself is not recoverable.
        o_crlc = ohead[3]
        o_lfarlc = ohead[0x0C]
        o_relocs = [struct.unpack_from("<HH", orig, o_lfarlc + 4 * i) for i in range(o_crlc)]
        assert r.relocs == list(o_relocs)

    def test_entry_and_stack_restored(self) -> None:
        r = unpack_lzexe(PACKED)
        ohead = _header(_ORIGINAL_BYTES)
        assert r.cs == ohead[0x0B]
        assert r.ip == ohead[0x0A]
        assert r.ss == ohead[7]
        assert r.sp == ohead[8]

    def test_to_bytes_is_valid_mz(self) -> None:
        unpacked = unpack_lzexe(PACKED)
        out = unpacked.to_bytes()
        assert out[:2] in (b"MZ", b"ZM")
        words = struct.unpack_from("<14H", out, 0)
        assert words[0x0C] == 0x1C  # lfarlc -> our reloc table position
        assert words[4] * 16 + len(unpacked.image) == len(out)

    def test_alloc_words_wrap_as_u16(self, tmp_path: Path) -> None:
        """minalloc/maxalloc are rebuilt with 16-bit wraparound like unlzexe's
        WORD math; a packed minalloc smaller than the stub's reserve must not
        make ``to_bytes`` fail on a negative header word."""
        data = bytearray(_PACKED_BYTES)
        struct.pack_into("<H", data, 0x0A, 0)  # packed minalloc = 0
        packed = tmp_path / "min0.exe"
        packed.write_bytes(bytes(data))
        ihead = _header(packed)
        inf = struct.unpack_from("<8H", data, (ihead[0x0B] + ihead[4]) * 16)
        reserve = inf[5] + ((inf[6] + 15) >> 4) + 9

        r = unpack_lzexe(packed)
        words = struct.unpack_from("<14H", r.to_bytes(), 0)
        assert words[5] == (-reserve) & 0xFFFF


class TestDecompress:
    def test_decompress_stream_offset(self) -> None:
        """The stream starts at 0x20 for a tiny pack (cparhdr=2, e_cs covers)."""
        data = _PACKED_BYTES
        ihead = _header(data)
        # param block at CS:0000 -> inf[4] = compressed size in paragraphs
        fpos = (ihead[0x0B] + ihead[4]) * 16
        inf = struct.unpack_from("<8H", data, fpos)
        stream_off = (ihead[0x0B] - inf[4] + ihead[4]) * 16
        img = _decompress(data, stream_off)
        orig = _ORIGINAL_BYTES
        ohead = _header(orig)
        assert img == orig[ohead[4] * 16 :]

    def test_literals_then_matches(self) -> None:
        """Sanity: the fixture's first bytes are verbatim literals (control word
        of all-ones), and the stream ends with the 0-byte terminator."""
        data = _PACKED_BYTES
        ihead = _header(data)
        fpos = (ihead[0x0B] + ihead[4]) * 16
        inf = struct.unpack_from("<8H", data, fpos)
        stream_off = (ihead[0x0B] - inf[4] + ihead[4]) * 16
        img = _decompress(data, stream_off)
        # First 16 literals are the original startup code copied verbatim
        # (the packer leaves the first block uncompressed).
        orig = _ORIGINAL_BYTES
        ohead = _header(orig)
        orig_img = orig[ohead[4] * 16 :]
        assert img[:16] == orig_img[:16]
        assert len(img) > 1000


class TestCorruption:
    def test_oversized_file_refused_before_read(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Past the binary cap, unpack refuses by size instead of reading whole."""
        from rebrew.formats import binary_model

        monkeypatch.setattr(binary_model, "MAX_BINARY_SIZE", 4096)
        f = tmp_path / "big.exe"
        with f.open("wb") as fh:
            fh.write(_PACKED_BYTES)
            fh.truncate(8192)
        with pytest.raises(NotLzexeError, match="too large"):
            unpack_lzexe(f)

    def test_truncated_file_raises_cleanly(self, tmp_path: Path) -> None:
        """A truncated LZEXE file must raise NotLzexeError (not struct.error /
        IndexError / silent garbage) so the CLI reports a clean error."""
        packed = _PACKED_BYTES
        data = packed[: len(packed) // 2]
        f = tmp_path / "trunc.exe"
        f.write_bytes(data)
        with pytest.raises(NotLzexeError):
            unpack_lzexe(f)

    def test_midstream_corruption_raises_or_detects(self, tmp_path: Path) -> None:
        """Deleting bytes mid-stream must not produce a silent success —
        either detection rejects the file or the unpack raises cleanly."""
        data = bytearray(_PACKED_BYTES)
        del data[len(data) // 3 : len(data) // 3 + 100]
        f = tmp_path / "corrupt.exe"
        f.write_bytes(bytes(data))
        # The deletion hits the stub signature, so detection (not
        # decompression) rejects the file; pin that branch, since unpack_lzexe
        # could otherwise silently accept a file detection rejected.
        assert lzexe_version(f) is None
        with pytest.raises(NotLzexeError):
            unpack_lzexe(f)

    def test_midstream_stream_corruption_raises_cleanly(self, tmp_path: Path) -> None:
        """Corrupting a byte past the stub keeps detection (91) and must
        make decompression raise NotLzexeError naming the corrupt stream,
        not struct.error/IndexError or a silent wrong image."""
        data = bytearray(_PACKED_BYTES)
        data[1024] = 0xFF
        f = tmp_path / "corrupt-stream.exe"
        f.write_bytes(bytes(data))
        assert lzexe_version(f) == 91
        with pytest.raises(NotLzexeError, match="corrupt LZEXE stream"):
            unpack_lzexe(f)


class TestToBytesOverflow:
    def test_reloc_count_past_word_raises_cleanly(self) -> None:
        """65536 relocations overflow the 16-bit MZ crlc field: a crafted
        table must raise NotLzexeError, not a raw struct.error."""
        result = LzexeResult(
            version=91,
            image=b"\x00" * 8,
            header_words=[0] * 14,
            relocs=[(0, 0)] * 0x10000,
        )
        result.header_words[3] = len(result.relocs)
        result.header_words[4] = ((0x1C + 4 * len(result.relocs) + 0x1FF) & ~0x1FF) >> 4
        with pytest.raises(NotLzexeError):
            result.to_bytes()

    def test_reloc_segment_past_word_raises_cleanly(self) -> None:
        result = LzexeResult(
            version=91, image=b"\x00" * 8, header_words=[0] * 14, relocs=[(0, 0x10000)]
        )
        result.header_words[4] = 2
        with pytest.raises(NotLzexeError):
            result.to_bytes()


class TestReloc90:
    """The v0.90 relocation table decoder (the LZEXE 0.90 path has no real
    fixture — unit-test the table decode + truncation directly)."""

    def test_reloc90_decodes_groups(self) -> None:
        from rebrew.formats.lzexe import _reloc_table90

        # group 0: 2 offsets; groups 1-15: 0; group 16 (seg 0x10000): 0
        data = b"\x02\x00\x10\x00\x20\x00" + b"\x00\x00" * 15
        relocs, end = _reloc_table90(data, 0)
        assert relocs == [(0x10, 0), (0x20, 0)]
        assert end == 6 + 30

    def test_reloc90_truncated_raises(self) -> None:
        from rebrew.formats.lzexe import NotLzexeError, _reloc_table90

        # ends before the 0x10000 terminator group
        data = b"\x01\x00\x10\x00" + b"\x00\x00" * 3
        with pytest.raises(NotLzexeError):
            _reloc_table90(data, 0)

    def test_reloc90_truncated_mid_group_raises(self) -> None:
        from rebrew.formats.lzexe import NotLzexeError, _reloc_table90

        # count promises offsets that run past the buffer
        data = b"\x05\x00\x10\x00"  # 5 offsets but only 1 present
        with pytest.raises(NotLzexeError):
            _reloc_table90(data, 0)


# ---------------------------------------------------------------------------
# Hypothesis fuzz — LZEXE bitstream + packed-file mutation (untrusted input)
# ---------------------------------------------------------------------------


@settings(max_examples=200, deadline=None)
@given(st.binary(min_size=0, max_size=256), st.integers(min_value=0, max_value=200))
def test_decompress_random_stream_no_crash(  # type: ignore[misc]
    stream: bytes, stream_off: int
) -> None:
    """Arbitrary bitstreams into ``_decompress`` must raise ``NotLzexeError``
    or return bytes within the budget — never IndexError/struct.error.

    Random draws essentially never form a valid bitstream, so the
    accepted arm is pinned directly on the fixture stream below,
    unsuppressed — inside ``suppress`` an always-raising ``_decompress``
    would pass vacuously.
    """
    if PACKED.is_file():
        data = _PACKED_BYTES
        ihead = _header(data)
        fpos = (ihead[0x0B] + ihead[4]) * 16
        inf = struct.unpack_from("<8H", data, fpos)
        good_off = (ihead[0x0B] - inf[4] + ihead[4]) * 16
        good = _decompress(data, good_off, max_out=4096)
        assert isinstance(good, (bytes, bytearray))
        assert 0 < len(good) <= 4096
    with suppress(NotLzexeError):
        out = _decompress(stream, stream_off % (len(stream) + 1), max_out=4096)
        assert isinstance(out, (bytes, bytearray))
        assert len(out) <= 4096


@settings(max_examples=150, deadline=None)
@given(st.binary(min_size=1, max_size=64), st.integers(min_value=1, max_value=12))
@example(b"A", 1)
def test_unpack_lzexe_fixture_mutation_no_crash(  # type: ignore[misc]
    noise: bytes, n_flips: int
) -> None:
    """Byte-flip mutations of a real LZEXE pack must unpack cleanly or raise
    ``NotLzexeError`` — never a raw traceback.  Seed corpus = production pack.

    The pinned ``(b"A", 1)`` draw flips a byte past the packed header
    and still unpacks; it runs unsuppressed below so an always-raising
    ``unpack_lzexe`` cannot pass vacuously through ``suppress``.
    """
    import tempfile

    if not PACKED.is_file():
        pytest.skip("tc16_hello_lzexe.exe fixture not present")
    base = bytearray(_PACKED_BYTES)
    # Deterministic-ish flips from the noise bytes so hypothesis can shrink.
    for i, b in enumerate(noise[:n_flips]):
        idx = (b + i * 17) % len(base)
        base[idx] ^= 0xFF if b & 1 else (b or 1)
    # Drop a short interior run when noise asks for truncation-like damage.
    if len(noise) >= 2 and noise[0] & 0x80:
        cut = (noise[1] % max(1, len(base) // 4)) + 1
        mid = len(base) // 3
        del base[mid : mid + cut]

    with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as fh:
        fh.write(bytes(base))
        tmp = Path(fh.name)
    try:
        if noise == b"A" and n_flips == 1:
            result = unpack_lzexe(tmp)
            assert isinstance(result, LzexeResult)
            assert result.version in (90, 91)
            return
        with suppress(NotLzexeError):
            result = unpack_lzexe(tmp)
            assert isinstance(result, LzexeResult)
            assert result.version in (90, 91)
            assert isinstance(result.image, (bytes, bytearray))
            rebuilt = result.to_bytes()
            assert rebuilt[:2] in (b"MZ", b"ZM")
            assert len(rebuilt) == result.cparhdr * 16 + len(result.image)
    finally:
        tmp.unlink(missing_ok=True)


class TestUnpackCli:
    """``rebrew binary unpack-lzexe``'s own contract: where the bytes land, and what
    the two error classes say.  The unpacker itself is covered above."""

    def _run(self, *args: str) -> Any:
        from typer.testing import CliRunner

        from rebrew.binary import lzexe as lzexe_cli

        return CliRunner().invoke(lzexe_cli.app, list(args))

    def test_output_naming_the_packed_input_is_refused(self, tmp_path: Path) -> None:
        """Unpacking over the input would destroy the only packed copy."""
        import shutil

        packed = tmp_path / "packed.exe"
        shutil.copy(PACKED, packed)
        before = packed.read_bytes()

        result = self._run("--json", "--output", str(packed), str(packed))

        # Exact 2 (usage/refusal), not ``!= 0``: exit 1 would also pass with
        # the right substring if the refusal were replaced by a crash that
        # happens to name the path, and the JSON kind would go unchecked.
        assert result.exit_code == 2, result.stdout
        payload = cli_payload(result)
        assert payload["code"] == 2
        assert "must differ" in payload["error"]
        assert packed.read_bytes() == before

    def test_output_naming_a_configured_reference_binary_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Any target's reference binary is refused, not only the default target's."""
        import shutil

        (tmp_path / "rebrew-project.toml").write_text(
            '[targets.game]\nbinary = "original/GAME.EXE"\n'
            '[targets.setup]\nbinary = "original/SETUP.EXE"\n',
            encoding="utf-8",
        )
        reference = tmp_path / "original" / "SETUP.EXE"
        reference.parent.mkdir()
        reference.write_bytes(b"MZ reference")
        packed = tmp_path / "packed.exe"
        shutil.copy(PACKED, packed)
        monkeypatch.chdir(tmp_path)

        result = self._run("--json", "--output", "original/SETUP.EXE", str(packed))

        assert result.exit_code == 2, result.stdout
        assert cli_payload(result)["code"] == 2
        assert "configured reference binary" in cli_payload(result)["error"]
        assert reference.read_bytes() == b"MZ reference"

    def test_default_output_sits_beside_the_packed_file(self, tmp_path: Path) -> None:
        import shutil

        packed = tmp_path / "packed.exe"
        shutil.copy(PACKED, packed)

        result = self._run("--json", str(packed))

        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        default_out = tmp_path / "packed.exe.unpacked.exe"
        assert payload["output"] == str(default_out)
        assert payload["version"] == "0.91"
        assert default_out.read_bytes() == unpack_lzexe(packed).to_bytes()
        assert payload["size"] == default_out.stat().st_size

    def test_output_option_honoured(self, tmp_path: Path) -> None:
        import shutil

        packed = tmp_path / "packed.exe"
        shutil.copy(PACKED, packed)
        out = tmp_path / "restored.exe"

        result = self._run("--output", str(out), str(packed))

        assert result.exit_code == 0, result.output
        assert out.read_bytes() == unpack_lzexe(packed).to_bytes()
        assert not (tmp_path / "packed.exe.unpacked.exe").exists()

    def test_missing_binary_reports_the_path(self, tmp_path: Path) -> None:

        missing = tmp_path / "nope.exe"

        result = self._run("--json", str(missing))

        assert result.exit_code == 2, result.stdout
        assert cli_payload(result)["code"] == 2
        assert cli_payload(result)["error"] == redact_log_personal_data(
            f"binary not found: {missing}"
        )

    def test_unpacked_mz_reports_the_packer_message(self, tmp_path: Path) -> None:
        """A file that exists but is not packed must say so, not fail later."""
        import shutil

        plain = tmp_path / "plain.exe"
        shutil.copy(ORIGINAL, plain)

        result = self._run("--json", str(plain))

        assert result.exit_code == 2, result.stdout
        assert cli_payload(result)["code"] == 2
        error = cli_payload(result)["error"]
        assert "LZEXE" in error
        assert not (tmp_path / "plain.exe.unpacked.exe").exists()
