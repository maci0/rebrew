"""Tests for compression.py: the shared max-effort precompress."""

import gzip
import zlib
from compression.zstd import CompressionParameter
from compression.zstd import compress as zstd_compress
from compression.zstd import decompress as zstd_decompress
from typing import Any
lazy from pathlib import Path

import pytest

from rebrew.compression import (
    BROTLI_PRECOMPRESS_LEVEL,
    DEFLATE_PRECOMPRESS_LEVEL,
    GZIP_PRECOMPRESS_LEVEL,
    ZSTD_PRECOMPRESS_LEVEL,
    WireEncoding,
    precompress,
    sidecar_matches,
)

_COMPRESSIBLE = b"<html><body>" + b"function_table_entry" * 400 + b"</body></html>"


class TestPrecompress:
    @pytest.mark.parametrize("encoding", ["gzip", "br", "zstd", "deflate"])
    def test_round_trips_and_shrinks(self, encoding: WireEncoding) -> None:
        compressed = precompress(_COMPRESSIBLE, encoding)
        assert compressed is not None
        assert len(compressed) < len(_COMPRESSIBLE)
        if encoding == "zstd":
            assert zstd_decompress(compressed) == _COMPRESSIBLE
        elif encoding == "br":
            import brotli

            assert brotli.decompress(compressed) == _COMPRESSIBLE
        elif encoding == "deflate":
            assert zlib.decompress(compressed, wbits=-15) == _COMPRESSIBLE
        else:
            assert gzip.decompress(compressed) == _COMPRESSIBLE

    @pytest.mark.parametrize("encoding", ["gzip", "br", "zstd", "deflate"])
    def test_incompressible_input_yields_none(self, encoding: WireEncoding) -> None:
        # Nothing to gain, so no caller writes or serves a sidecar.
        assert precompress(b"\x00", encoding) is None

    def test_gzip_is_byte_stable_across_calls(self) -> None:
        """mtime=0 keeps the bytes a pure function of the body.

        A dashboard ETag is the uncompressed hash and a report sidecar is
        rebuilt in place, so either would break on a differing timestamp.
        Two calls in the same second compare equal even with ``mtime``
        unset, so equality alone passes on the bug it guards: pin the
        header's mtime field (bytes 4-7, little-endian) to zero instead.
        """
        compressed = precompress(_COMPRESSIBLE, "gzip")
        assert compressed is not None
        assert compressed[4:8] == b"\x00\x00\x00\x00"
        assert compressed == precompress(_COMPRESSIBLE, "gzip")

    def test_threaded_zstd_matches_serial_bytes_under_affinity_cap(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The banded (``nb_workers``) frame equals the one-worker frame.

        Inputs at or past 1 MiB take the multithreaded zstd path, so a
        banding change that alters the frame bytes would silently change
        the served sidecar / ETag-bodied payload.  The worker count must
        also follow the affinity-capped CPU count, not the host's: a
        process pinned to one core must not spawn a band per host core.
        Force four bands so a silent one-worker fallback cannot compare
        the serial path with itself; pin affinity to one core afterwards
        so a host-sized ``nb_workers`` still fails.
        """
        from compression import zstd as zstd_module

        import rebrew.utils as utils_mod

        # Past the 1 MiB threaded threshold; odd size so a short final
        # band cannot hide behind a round length.
        raw = b"function_table_entry" * 60_000 + b"odd-tail"
        assert len(raw) >= 1_048_576

        workers_seen: list[int] = []
        real_compress = zstd_module.compress

        def _spy(data: bytes, **kwargs: Any) -> bytes:
            options = kwargs.get("options") or {}
            if isinstance(options, dict):
                workers_seen.append(int(options.get(CompressionParameter.nb_workers, 0)))
            return real_compress(data, **kwargs)

        monkeypatch.setattr(zstd_module, "compress", _spy)
        monkeypatch.setattr(utils_mod, "available_cpus", lambda: 4)
        compressed = precompress(raw, "zstd")
        assert compressed is not None
        assert workers_seen == [4], "banded path did not request four zstd workers"
        assert zstd_decompress(compressed) == raw
        # Explicit one-worker frame: a banded drift must not pass as equal.
        serial = zstd_compress(
            raw,
            options={
                CompressionParameter.compression_level: ZSTD_PRECOMPRESS_LEVEL,
                CompressionParameter.nb_workers: 1,
            },
        )
        assert compressed == serial
        # Planted fault: a truncated payload must fail the byte compare.
        assert compressed != serial[:-1]

        workers_seen.clear()
        monkeypatch.setattr(utils_mod, "available_cpus", lambda: 1)
        pinned = precompress(raw, "zstd")
        assert pinned is not None
        assert workers_seen == [1], "pinned process must not spawn host-sized zstd bands"
        assert pinned == serial

    def test_unknown_encoding_is_rejected(self) -> None:
        """A typo'd wire encoding must raise, not silently return ``None``.

        ``None`` means "does not shrink" to every caller, so a fall-through
        on an unsupported encoding would be indistinguishable from a
        successful no-op; the ``else`` branch raising ``ValueError`` is
        the only guard.
        """
        with pytest.raises(ValueError, match="unknown wire encoding"):
            precompress(b"hello", "compress")  # ty: ignore[invalid-argument-type]

    def test_max_effort_beats_a_lower_level(self) -> None:
        """The shared level is the maximum both codecs offer.

        The dashboard test asserts max effort beats mid effort; this pins the
        constant itself so a downgrade cannot pass unnoticed.
        """
        assert GZIP_PRECOMPRESS_LEVEL == 9
        assert BROTLI_PRECOMPRESS_LEVEL == 11
        assert ZSTD_PRECOMPRESS_LEVEL == 19
        assert DEFLATE_PRECOMPRESS_LEVEL == 9


class TestSidecarMatches:
    @pytest.mark.parametrize("encoding", ["gzip", "br", "zstd", "deflate"])
    def test_only_a_smaller_intact_sidecar_of_the_same_bytes_matches(
        self, encoding: WireEncoding, tmp_path: Path
    ) -> None:
        path = tmp_path / "page"
        assert not sidecar_matches(path, encoding, _COMPRESSIBLE)
        blob = precompress(_COMPRESSIBLE, encoding)
        assert blob is not None
        path.write_bytes(blob)
        assert sidecar_matches(path, encoding, _COMPRESSIBLE)
        assert not sidecar_matches(path, encoding, _COMPRESSIBLE + b"x")
        path.write_bytes(blob[: len(blob) // 2])
        assert not sidecar_matches(path, encoding, _COMPRESSIBLE)
        path.write_bytes(_COMPRESSIBLE)
        assert not sidecar_matches(path, encoding, _COMPRESSIBLE)
