"""compression.py — the max-effort precompress the build-once output paths share.

Three commands emit static assets that are compressed once and then served or
shipped as-is: ``rebrew coverage report`` writes ``.gz`` / ``.br`` / ``.zst``
sidecars next to its HTML, and the dashboard lazily precompresses and caches
its shell and ``/app.js`` on first use.  All want maximum effort (the body is
built once, so the CPU is spent once) and all drop the result when it does not
shrink the payload, so one function serves both instead of each keeping its
own levels and its own size check.

The stdlib ``compression.zstd`` and the ``brotli`` codec are imported at the
call, not at module scope: ``report`` is a CLI component and pays nothing for
a codec the caller may never reach.
"""

from __future__ import annotations

from typing import Literal
lazy import gzip

#: Max effort for build-once static assets.  The dashboard's per-request
#: bodies are cheaper by design and keep their own levels.
GZIP_PRECOMPRESS_LEVEL = 9
BROTLI_PRECOMPRESS_LEVEL = 11
ZSTD_PRECOMPRESS_LEVEL = 19

WireEncoding = Literal["zstd", "br", "gzip"]


def precompress(raw: bytes, encoding: WireEncoding) -> bytes | None:
    """Return the max-effort *encoding* of *raw*, or ``None`` if it does not shrink.

    Gzip ``mtime=0`` so the bytes depend only on *raw*.  A dashboard ETag is
    the uncompressed hash, so a restarted process must not serve a different
    gzip body under that same tag; the same reasoning keeps a ``report``
    sidecar byte-identical across rebuilds.
    """
    if encoding == "zstd":
        from compression import zstd

        if len(raw) >= 1_048_576:
            # Affinity-aware sizing (``utils.available_cpus``): a pinned
            # process must not feed zstd more workers than cores it may use.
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
    else:
        raise ValueError(f"unknown wire encoding {encoding!r}; expected 'zstd', 'br' or 'gzip'")
    return compressed if len(compressed) < len(raw) else None


__all__ = [
    "BROTLI_PRECOMPRESS_LEVEL",
    "GZIP_PRECOMPRESS_LEVEL",
    "ZSTD_PRECOMPRESS_LEVEL",
    "WireEncoding",
    "precompress",
]
