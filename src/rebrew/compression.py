"""compression.py — the max-effort precompress the build-once output paths share.

``rebrew coverage report`` writes ``.gz`` / ``.br`` / ``.zst`` sidecars next to
its HTML; the dashboard lazily precompresses and caches its shell and
``/app.js`` on first use. Both build once, so both use maximum effort and drop
results that do not shrink the payload.

``compression.zstd`` and ``brotli`` are imported at the call so ``report``
pays nothing for an unused codec.
"""

from __future__ import annotations

from typing import Literal
lazy import gzip
lazy import zlib
lazy from pathlib import Path

#: Max effort for build-once static assets.  The dashboard's per-request
#: bodies are cheaper by design and keep their own levels.
GZIP_PRECOMPRESS_LEVEL = 9
BROTLI_PRECOMPRESS_LEVEL = 11
ZSTD_PRECOMPRESS_LEVEL = 19
DEFLATE_PRECOMPRESS_LEVEL = 9

WireEncoding = Literal["zstd", "br", "gzip", "deflate"]


def precompress(raw: bytes, encoding: WireEncoding) -> bytes | None:
    """Return the max-effort *encoding* of *raw*, or ``None`` if it does not shrink.

    Gzip ``mtime=0`` makes bytes depend only on *raw*: a dashboard ETag is the
    uncompressed hash, so a restart must not serve a different gzip body under
    it, and ``report`` sidecars stay byte-identical across rebuilds.
    """
    if encoding == "zstd":
        from compression import zstd

        if len(raw) >= 1_048_576:
            # A pinned process must not give zstd more workers than usable cores.
            from rebrew.utils import available_cpus

            workers = min(available_cpus(), 8)
            compressed = zstd.compress(
                raw,
                options={
                    zstd.CompressionParameter.compression_level: ZSTD_PRECOMPRESS_LEVEL,
                    zstd.CompressionParameter.nb_workers: workers,
                },
            )
        else:
            compressed = zstd.compress(raw, level=ZSTD_PRECOMPRESS_LEVEL)
    elif encoding == "br":
        import brotli

        compressed = brotli.compress(raw, quality=BROTLI_PRECOMPRESS_LEVEL)
    elif encoding == "gzip":
        compressed = gzip.compress(raw, compresslevel=GZIP_PRECOMPRESS_LEVEL, mtime=0)
    elif encoding == "deflate":
        compressor = zlib.compressobj(level=DEFLATE_PRECOMPRESS_LEVEL, wbits=-15)
        compressed = compressor.compress(raw) + compressor.flush()
    else:
        raise ValueError(
            f"unknown wire encoding {encoding!r}; expected 'zstd', 'br', 'gzip' or 'deflate'"
        )
    return compressed if len(compressed) < len(raw) else None


def sidecar_matches(path: Path, encoding: WireEncoding, raw: bytes) -> bool:
    """Whether *path* already holds a smaller *encoding* of *raw*.

    Decoding costs about a hundredth of the max-effort encode it spares.
    """
    try:
        blob = path.read_bytes()
        if len(blob) >= len(raw):
            return False
        if encoding == "zstd":
            from compression import zstd

            return zstd.decompress(blob) == raw
        if encoding == "br":
            import brotli

            return bool(brotli.decompress(blob) == raw)
        if encoding == "gzip":
            return gzip.decompress(blob) == raw
        return zlib.decompress(blob, wbits=-15) == raw
    except Exception:  # each codec raises its own error type for a damaged sidecar
        return False


__all__ = [
    "BROTLI_PRECOMPRESS_LEVEL",
    "DEFLATE_PRECOMPRESS_LEVEL",
    "GZIP_PRECOMPRESS_LEVEL",
    "ZSTD_PRECOMPRESS_LEVEL",
    "WireEncoding",
    "precompress",
    "sidecar_matches",
]
