"""Asset pipeline gate for the repo's own shipped images and promo video.

Rebrew ships no game assets, but it does ship authored images (``assets/``,
``brand/``) and a Blender-rendered promo (``promo/``) that external pages
load. Until now nothing checked them: a truncated PNG, a favicon whose
embedded size lied, or a webmanifest entry naming the wrong dimensions would
ship silently, and ``promo/encode.sh`` overwrote ``rebrew.mp4`` in place with
whatever a partial frame sequence produced.

This module is the one validator for that tree. It decodes every shipped
image structurally (signature, chunk CRCs, full IDAT inflate at the exact
length the IHDR geometry requires), checks each file against the dimensions
its consumers declare (manifest ``sizes``, ICO directory entries, the README
placement table, favicon and icon file names, SVG siblings, HTML ``width`` /
``height`` attributes and the embedded images in ``brand/index.html``), and
pins the promo encode contract. Hand-written fixtures prove each refusal
trips.
"""

from __future__ import annotations

import base64
import json
import re
import shutil
import struct
import subprocess
import wave
import zlib
from compression import zstd
from pathlib import Path
from xml.parsers.expat import ParserCreate

import pytest

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "assets"
BRAND = ROOT / "brand"
PROMO = ROOT / "promo"

#: Absolute author-machine path prefixes no shipped byte may carry:
#: Linux home, macOS home, root home, both Windows spellings, temp dirs.
_AUTHOR_PATH_PREFIXES = (
    b"/home/",
    b"/Users/",
    b"/root/",
    b"\\Users\\",
    b"C:\\",
    b"c:\\",
    b"C:/",
    b"/tmp/",
)


def _has_author_path(blob: bytes) -> bool:
    """True when ``blob`` carries an absolute author-machine path."""
    return any(prefix in blob for prefix in _AUTHOR_PATH_PREFIXES)


_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_PNG_CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
_PNG_BIT_DEPTHS = {0: {1, 2, 4, 8, 16}, 2: {8, 16}, 3: {1, 2, 4, 8}, 4: {8, 16}, 6: {8, 16}}


def _png_info(data: bytes) -> tuple[tuple[int, int], int, int]:
    """Decode one PNG: signature, chunk CRCs, dimensions, full inflate.

    Returns ``(width, height), bit_depth, color_type``. Raises ``ValueError``
    naming the defect; a header-only check would pass a file whose image data
    no longer inflates, a second ``IHDR``, bytes trailing ``IEND``, or pixel
    data whose inflated length disagrees with the ``IHDR`` geometry.
    """
    if data[:8] != _PNG_SIGNATURE:
        raise ValueError("bad PNG signature")
    # Chunk-type letters are ASCII A-Z/a-z; the reserved bit (third
    # letter uppercase) must be set 0 for PNG itself. A type outside
    # that alphabet is a chunk no decoder names the same way twice.
    width = height = bit_depth = color_type = interlace = 0
    ihdr_count = 0
    idat = bytearray()
    offset = 8
    saw_iend = False
    while offset < len(data):
        if offset + 12 > len(data):
            raise ValueError(f"truncated chunk at offset {offset}")
        (length,) = struct.unpack(">I", data[offset : offset + 4])
        ctype = data[offset + 4 : offset + 8]
        if offset + 12 + length > len(data):
            raise ValueError(f"truncated {ctype!r} chunk at offset {offset}")
        chunk = data[offset + 8 : offset + 8 + length]
        (crc,) = struct.unpack(">I", data[offset + 8 + length : offset + 12 + length])
        if zlib.crc32(ctype + chunk) & 0xFFFFFFFF != crc:
            raise ValueError(f"CRC mismatch in {ctype!r} chunk")
        if ihdr_count == 0 and ctype != b"IHDR":
            raise ValueError(f"first chunk is {ctype!r}, not IHDR")
        if ctype == b"IHDR":
            ihdr_count += 1
            if ihdr_count > 1:
                raise ValueError("duplicate IHDR chunk")
            if length != 13:
                raise ValueError(f"IHDR length {length} != 13")
            width, height = struct.unpack(">II", chunk[:8])
            bit_depth, color_type = chunk[8], chunk[9]
            compression, filter_method, interlace = chunk[10], chunk[11], chunk[12]
            if width == 0 or height == 0:
                raise ValueError("zero-size IHDR")
            if color_type not in _PNG_CHANNELS or bit_depth not in _PNG_BIT_DEPTHS[color_type]:
                raise ValueError(f"invalid bit depth {bit_depth} for color type {color_type}")
            if compression != 0 or filter_method != 0 or interlace not in (0, 1):
                raise ValueError(
                    f"invalid IHDR methods compression={compression} "
                    f"filter={filter_method} interlace={interlace}"
                )
        elif ctype == b"IDAT":
            idat.extend(chunk)
        elif ctype == b"IEND":
            saw_iend = True
            if offset + 12 + length != len(data):
                raise ValueError(f"{len(data) - offset - 12 - length} trailing bytes after IEND")
            break
        offset += 12 + length
    if not saw_iend:
        raise ValueError("missing IEND")
    expected = _png_raw_length(width, height, bit_depth, color_type, interlace)
    # Inflate bounded by the IHDR geometry: an unbounded decompress of a
    # crafted sparse IDAT (a 1x1 header over gigabytes of zeros) OOMs the
    # gate before the exact-length check below can refuse it. One byte of
    # headroom lets the exact-length check name a merely-wrong length;
    # anything beyond that (unconsumed input / no stream end within the
    # cap) is the bomb or trailing garbage, refused here.
    inflater = zlib.decompressobj()
    try:
        raw = inflater.decompress(bytes(idat), expected + 1)
    except zlib.error as exc:
        raise ValueError(f"IDAT does not inflate: {exc}") from exc
    if not inflater.eof or inflater.unconsumed_tail:
        raise ValueError(
            f"inflated IDAT exceeds IHDR geometry {width}x{height} "
            f"bit_depth={bit_depth} color_type={color_type} interlace={interlace} "
            f"requires {expected}"
        )
    if len(raw) != expected:
        raise ValueError(
            f"inflated IDAT is {len(raw)} bytes, IHDR geometry {width}x{height} "
            f"bit_depth={bit_depth} color_type={color_type} interlace={interlace} "
            f"requires {expected}"
        )
    # Each scanline opens with a filter byte 0..4; PNG defines no other
    # value, so a 5 here is a file every decoder refuses that a
    # length-only check passed. Walk the (pass) rows the geometry names.
    passes = (
        [(width, height)]
        if interlace == 0
        else [
            (
                (width - x0 + xs - 1) // xs if width > x0 else 0,
                (height - y0 + ys - 1) // ys if height > y0 else 0,
            )
            for x0, y0, xs, ys in (
                (0, 0, 8, 8),
                (4, 0, 8, 8),
                (0, 4, 4, 8),
                (2, 0, 4, 4),
                (0, 2, 2, 4),
                (1, 0, 2, 2),
                (0, 1, 1, 2),
            )
        ]
    )
    bits_per_pixel = _PNG_CHANNELS[color_type] * bit_depth
    pos = 0
    for pass_wide, pass_high in passes:
        if not pass_high:
            continue
        stride = (pass_wide * bits_per_pixel + 7) // 8
        for _ in range(pass_high):
            if raw[pos] > 4:
                raise ValueError(f"invalid PNG filter byte {raw[pos]} at row offset {pos}")
            pos += 1 + stride
    return (width, height), bit_depth, color_type


def _png_raw_length(
    width: int, height: int, bit_depth: int, color_type: int, interlace: int
) -> int:
    """Bytes per PNG spec: one filter byte per scanline, packed samples."""

    def rows(pixels_wide: int, pixels_high: int) -> int:
        bits_per_pixel = _PNG_CHANNELS[color_type] * bit_depth
        return pixels_high * (1 + (pixels_wide * bits_per_pixel + 7) // 8)

    if interlace == 0:
        return rows(width, height)
    total = 0
    for x_start, y_start, x_step, y_step in (
        (0, 0, 8, 8),
        (4, 0, 8, 8),
        (0, 4, 4, 8),
        (2, 0, 4, 4),
        (0, 2, 2, 4),
        (1, 0, 2, 2),
        (0, 1, 1, 2),
    ):
        pass_wide = (width - x_start + x_step - 1) // x_step if width > x_start else 0
        pass_high = (height - y_start + y_step - 1) // y_step if height > y_start else 0
        if pass_wide and pass_high:
            total += rows(pass_wide, pass_high)
    return total


def _png_chunk(tag: bytes, payload: bytes) -> bytes:
    return (
        struct.pack(">I", len(payload))
        + tag
        + payload
        + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)
    )


def _hand_png(width: int, height: int) -> bytes:
    """One hand-written 8-bit RGBA PNG fixture (independent of any encoder)."""
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    raw = b"".join(b"\x00" + b"\x00\x00\x00\xff" * width for _ in range(height))
    return (
        _PNG_SIGNATURE
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", zlib.compress(raw))
        + _png_chunk(b"IEND", b"")
    )


#: sRGB XYZ primaries as s15Fixed16 in an ICC profile (``rXYZ``/``gXYZ``/``bXYZ``).
_SRGB_XYZ = {
    b"rXYZ": bytes.fromhex("00006fa0000038f20000038f"),
    b"gXYZ": bytes.fromhex("000062960000b789000018da"),
    b"bXYZ": bytes.fromhex("000024a000000f850000b6c4"),
}


def _iccp_is_srgb(payload: bytes) -> bool:
    """True when an ``iCCP`` chunk decompresses to an sRGB ICC profile.

    The chunk is ``name NUL compression(0) profile``; the profile's tag
    table at offset 128 names each tag's offset/size, and the three
    primary tags must carry the sRGB XYZ values byte for byte.
    """
    _name, separator, rest = payload.partition(b"\x00")
    if not separator or not rest or rest[0] != 0:
        return False
    try:
        # Bounded like IDAT: a small iCCP chunk must not inflate without
        # limit before the sRGB compare can refuse it (zip bomb).
        inflater = zlib.decompressobj()
        profile = inflater.decompress(rest[1:], _ICC_PROFILE_MAX + 1)
    except zlib.error:
        return False
    if inflater.unconsumed_tail or not inflater.eof:
        return False
    if len(profile) < 132 or profile[16:20] != b"RGB ":
        return False
    (count,) = struct.unpack(">I", profile[128:132])
    # A tag count past the profile (or a tag span past its end) is a
    # malformed profile, not an sRGB one: slicing would silently yield a
    # short tag and the XYZ compare below would still refuse, but only
    # after walking a bogus count. Refuse it where it is named.
    if 132 + count * 12 > len(profile):
        return False
    tags: dict[bytes, bytes] = {}
    for index in range(count):
        entry = profile[132 + index * 12 : 144 + index * 12]
        if len(entry) != 12:
            return False
        signature = entry[:4]
        offset, size = struct.unpack(">II", entry[4:12])
        if offset + size > len(profile):
            return False
        tags[signature] = profile[offset : offset + size]
    for signature, expected_tail in _SRGB_XYZ.items():
        value = tags.get(signature, b"")
        # XYZType: signature + reserved + three s15Fixed16 values.
        if len(value) != 20 or value[8:20] != expected_tail:
            return False
    return True


_DOCS_PNG = ROOT / "docs" / "mascot.png"

#: Largest ICC profile an ``iCCP`` may carry here (shipped profiles are
#: 480 bytes); the bound stops a crafted chunk inflating without limit.
_ICC_PROFILE_MAX = 1_048_576
#: Largest decompressed text chunk the author-path scan reads. Shipped
#: text is tens of bytes; anything larger refuses by name instead of
#: inflating unbounded (the IDAT bound's text twin).
_TEXT_CHUNK_MAX = 1_048_576

#: sRGB primaries + white point as 100000x uint32 (PNG cHRM), gamma 45455.
_SRGB_CHRM = bytes.fromhex("00007a26000080840000fa00000080e8000075300000ea6000003a9800001770")
_SRGB_GAMA = 45455


def _png_chunks(data: bytes) -> list[tuple[bytes, bytes]]:
    """(type, payload) per chunk of a PNG already CRC-checked by ``_png_info``."""
    chunks: list[tuple[bytes, bytes]] = []
    offset = 8
    while offset + 8 <= len(data):
        (length,) = struct.unpack(">I", data[offset : offset + 4])
        ctype = data[offset + 4 : offset + 8]
        chunks.append((ctype, data[offset + 8 : offset + 8 + length]))
        if ctype == b"IEND":
            break
        offset += 12 + length
    return chunks


def _assert_png_conventions(data: bytes, where: str) -> None:
    """Colour declared, no author path or timestamp rides along.

    Every shipped image is a colour (sRGB) image for a browser or a
    player, so the transfer/primaries are declared in the file --
    ``sRGB`` + ``gAMA`` 45455 + the sRGB ``cHRM``, or a ``cICP`` naming
    BT.709/sRGB -- never left for a decoder to guess (guesses differ:
    an untagged PNG decodes linear in some pipelines, sRGB in others).
    The Blender/ImageMagick ``File``/``Date``/``date:*`` text chunks and
    ``tIME`` embed the author's absolute path and the export instant in
    shipped bytes, and make a re-export differ run to run for no image
    reason, so they are refused. Render-provenance text (``Scene``,
    render times) is kept: it names the source, not the author.
    """
    chunk_list = _png_chunks(data)
    tags = [ctype for ctype, _ in chunk_list]
    # Chunk hygiene the colour checks below relied on implicitly: a
    # decoder refuses an unknown critical chunk but skips an unknown
    # ancillary one, so an unknown critical chunk (uppercase first
    # letter outside IHDR/PLTE/IDAT/IEND) must refuse here by name
    # instead of riding past every check. Singleton chunks (PLTE, tRNS,
    # bKGD, hIST, sBIT, pHYs, oFFs, the colour kinds) may appear once;
    # a second one is order-dependent (decoders take the first or last).
    # Governing chunks must precede IDAT: a decoder ignores a PLTE/tRNS/
    # bKGD/colour chunk after the pixels, so the pixels it governs are
    # not the pixels this gate checked. IDATs must be consecutive for
    # the same reason. Unknown ancillary chunks are skipped, as a
    # decoder skips them (caBX C2PA provenance rides in shipped files).
    _CRITICAL = {b"IHDR", b"PLTE", b"IDAT", b"IEND"}
    _SINGLETONS = {
        b"PLTE",
        b"tRNS",
        b"bKGD",
        b"hIST",
        b"sBIT",
        b"pHYs",
        b"oFFs",
        b"gAMA",
        b"cHRM",
        b"sRGB",
        b"iCCP",
        b"cICP",
        b"eXIf",
        b"caBX",
    }
    _GOVERNING = _SINGLETONS | {b"tEXt", b"zTXt", b"iTXt"}
    for ctype in tags:
        if not all(65 <= byte <= 90 or 97 <= byte <= 122 for byte in ctype):
            raise AssertionError(f"{where}: PNG chunk type {ctype!r} is not ASCII letters")
        if ctype not in _CRITICAL and ctype[:1].isupper():
            raise AssertionError(f"{where}: unknown critical PNG chunk {ctype!r}")
    _seen_singletons: set[bytes] = set()
    for ctype in tags:
        if ctype in _SINGLETONS:
            assert ctype not in _seen_singletons, f"{where}: duplicate {ctype!r} chunk"
            _seen_singletons.add(ctype)
    if b"IDAT" in tags:
        _idat_positions = [i for i, t in enumerate(tags) if t == b"IDAT"]
        assert _idat_positions == list(range(_idat_positions[0], _idat_positions[-1] + 1)), (
            f"{where}: IDAT chunks are not consecutive"
        )
        for position, ctype in enumerate(tags):
            if position > _idat_positions[-1] and ctype in _GOVERNING:
                raise AssertionError(f"{where}: {ctype!r} chunk follows IDAT and cannot govern it")
    for forbidden in (b"tIME",):
        assert forbidden not in tags, f"{where}: ships a {forbidden!r} timestamp chunk"
    # Colour chunks must not arrive twice or contradict each other: the PNG
    # spec allows only one of each, and decoders disagree on which they
    # honour (a wrong ``iCCP`` beside a correct ``sRGB`` picks the profile
    # in some pipelines and the rendering intent in others). Blender ships
    # several declaration kinds side by side (``cICP``/``iCCP``/``sRGB`` on
    # the rendered stills), so coexistence is allowed exactly when every
    # declaration present is verified below to name sRGB -- then whichever
    # a decoder honours, it gets the same transfer. The shipped ``sRGB``
    # intent byte is 3 (perceptual), the intent the sRGB specification and
    # the ``gAMA``/``cHRM`` companions name.
    first_seen: dict[bytes, int] = {}
    for position, ctype in enumerate(tags):
        if ctype in {b"sRGB", b"gAMA", b"cHRM", b"cICP", b"iCCP"}:
            assert ctype not in first_seen, f"{where}: duplicate {ctype!r} colour chunk"
            first_seen[ctype] = position
    if b"IDAT" in tags:
        first_idat = tags.index(b"IDAT")
        for ctype, position in first_seen.items():
            assert position < first_idat, (
                f"{where}: {ctype!r} colour chunk follows IDAT and cannot govern it"
            )
    # PLTE shape: whole RGB entries, 1..256 of them, present exactly on
    # palette images (required there, optional suggested palette on true
    # colour). An odd/empty length or a missing palette is a file
    # decoders refuse or render with no colours; on colour types 2/6 a
    # suggested palette past 256 entries names no byte either.
    (_pw, _ph), _pbd, _pct = _png_info(data)
    _pltes = [payload for ctype, payload in chunk_list if ctype == b"PLTE"]
    if _pct == 3:
        assert _pltes, f"{where}: palette PNG without PLTE chunk"
    for _plte in _pltes:
        assert len(_plte) % 3 == 0 and _plte, (
            f"{where}: PLTE length {len(_plte)} is not whole RGB entries"
        )
        assert len(_plte) // 3 <= 256, (
            f"{where}: PLTE has {len(_plte) // 3} entries, past the 256 a byte index names"
        )
    if _pct == 3 and _pltes:
        # A palette index past PLTE has no colour: undefined rendering.
        # Refuse it here so the fringe helper is not the only reader
        # that can see it (rendered exports decode through PIL instead).
        _assert_palette_indices_in_range(data, where)
    declared = False
    for ctype, payload in chunk_list:
        if ctype == b"PLTE":
            continue
        if ctype in (b"tEXt", b"zTXt", b"iTXt"):
            # Compressed (zTXt) and UTF-8/translated (iTXt) text carry the
            # same keys a tEXt does; checking tEXt alone let a zTXt ``File``
            # chunk smuggle the author's absolute path past the gate.
            key, _sep, text = _text_chunk_key_value(ctype, payload)
            # PNG text keyword: 1-79 Latin-1 printable chars, no leading/
            # trailing/consecutive space, and the separator NUL present.
            # An empty or oversized keyword is a chunk decoders refuse.
            assert _sep and 1 <= len(key) <= 79, (
                f"{where}: {ctype!r} keyword {key[:40]!r} is missing or not 1-79 bytes"
            )
            assert key == key.strip(b" ") and b"  " not in key, (
                f"{where}: {ctype!r} keyword {key!r} has leading/trailing/double space"
            )
            assert all(32 <= byte <= 126 or byte >= 161 for byte in key), (
                f"{where}: {ctype!r} keyword {key!r} is not Latin-1 printable"
            )
            assert key not in {
                b"File",
                b"Date",
                b"Time",
                b"date:create",
                b"date:modify",
                b"date:timestamp",
            }, f"{where}: ships author-path/timestamp {ctype!r} {key!r}"
            assert not _has_author_path(text), f"{where}: {ctype!r} {key!r} embeds an author path"
        elif ctype == b"eXIf":
            # EXIF rides beside the pixels (Blender ships a resolution-only
            # block): no shipped file needs camera/body/software history, and
            # a string field there can embed the same author path unchecked.
            assert not _has_author_path(payload), f"{where}: eXIf embeds an author path"
        elif ctype == b"caBX":
            # C2PA provenance boxes (the ChatGPT-image manifests in
            # mascot/espresso renders): the same author-path refusal as
            # text/EXIF, applied to the raw box bytes. The manifests'
            # timestamps are provenance, not export instants to strip.
            assert not _has_author_path(payload), f"{where}: caBX embeds an author path"
        elif ctype == b"bKGD":
            # Length is fixed by the colour type (one palette index, one
            # grey sample, or an RGB triple; sample fields are 16-bit in
            # the chunk at any depth except the palette index). A wrong
            # length is a chunk a decoder refuses or misreads.
            (_bw, _bh), _bbd, _bct = _png_info(data)
            _expected_bkgd = {0: 2, 2: 6, 3: 1, 4: 2, 6: 6}[_bct]
            assert len(payload) == _expected_bkgd, (
                f"{where}: bKGD length {len(payload)} != {_expected_bkgd} for colour type {_bct}"
            )
        elif ctype == b"pHYs":
            assert len(payload) == 9, f"{where}: pHYs length {len(payload)} != 9"
            _ppux, _ppuy, _punit = struct.unpack(">IIB", payload)
            assert _punit in (0, 1), f"{where}: pHYs unit {_punit} is not 0 or 1"
            if _punit == 1:
                assert _ppux and _ppuy, (
                    f"{where}: pHYs metre unit with zero pixels-per-{_ppux}x{_ppuy}"
                )
        elif ctype == b"oFFs":
            assert len(payload) == 9, f"{where}: oFFs length {len(payload)} != 9"
            assert payload[8] in (0, 1), f"{where}: oFFs unit {payload[8]} is not 0 or 1"
        elif ctype == b"sRGB":
            assert payload == b"\x03", (
                f"{where}: sRGB rendering intent {payload.hex()} is not 3 (perceptual)"
            )
            declared = True
        elif ctype == b"iCCP":
            # An iCCP passes only when its embedded profile names sRGB
            # primaries (the Blender ``Embedded Profile`` export ships sRGB
            # XYZ tags): an unexamined profile is a second, unverified
            # colour declaration that another decoder may honour instead.
            assert _iccp_is_srgb(payload), f"{where}: iCCP profile does not name sRGB primaries"
        elif ctype == b"gAMA":
            assert len(payload) == 4, f"{where}: gAMA length {len(payload)} != 4"
            (gamma,) = struct.unpack(">I", payload)
            assert gamma == _SRGB_GAMA, f"{where}: gAMA {gamma} is not the sRGB 45455"
        elif ctype == b"cHRM":
            assert payload == _SRGB_CHRM, f"{where}: cHRM is not the sRGB primaries"
        elif ctype == b"cICP":
            # colour_primaries=BT709(1), transfer=sRGB(13), matrix=RGB(0),
            # range flag 0 (tv) or 1 (full): the shipped renders carry tv.
            # Any other range byte is a different declared convention.
            assert len(payload) == 4 and payload[:3] == b"\x01\x0d\x00" and payload[3] in (0, 1), (
                f"{where}: cICP {payload.hex()} does not name BT.709/sRGB"
            )
            declared = True
        elif ctype == b"sBIT":
            # Significant bits: one byte per channel, each 1..sample depth.
            (_sw, _sh), _sbd, _sct = _png_info(data)
            assert len(payload) == _PNG_CHANNELS[_sct], (
                f"{where}: sBIT length {len(payload)} != {_PNG_CHANNELS[_sct]} channels"
            )
            assert all(1 <= b <= _sbd for b in payload), (
                f"{where}: sBIT {payload.hex()} exceeds bit depth {_sbd}"
            )
        elif ctype == b"tRNS":
            # Placement/length is type-specific (palette alphas bounded in
            # _palette_fringed; RGB/grey one transparent colour here).
            (_tw, _th), _tbd, _tct = _png_info(data)
            if _tct == 2:
                assert len(payload) == 6, f"{where}: RGB tRNS length {len(payload)} != 6"
            elif _tct == 0:
                assert len(payload) == 2, f"{where}: grey tRNS length {len(payload)} != 2"
            elif _tct == 3:
                pass  # bounded against PLTE in the palette helper
            else:
                raise AssertionError(f"{where}: tRNS on colour type {_tct} which has alpha already")
        elif ctype == b"hIST":
            (_hw, _hh), _hbd, _hct = _png_info(data)
            assert _hct == 3, f"{where}: hIST on non-palette colour type {_hct}"
            _plte = next((p for t, p in chunk_list if t == b"PLTE"), b"")
            assert len(payload) == 2 * (len(_plte) // 3), (
                f"{where}: hIST length {len(payload)} != palette entries {len(_plte) // 3}"
            )
    assert declared, f"{where}: no sRGB/cICP colour declaration; decoders guess the transfer"


def _text_chunk_key_value(ctype: bytes, payload: bytes) -> tuple[bytes, bytes, bytes]:
    """(key, separator, text) for a tEXt/zTXt/iTXt payload, decompressed.

    zTXt is ``keyword NUL compression(0) compressed-text``; iTXt is
    ``keyword NUL compression-flag compression-method language-tag NUL
    translated-keyword NUL text`` (UTF-8). A malformed compressed chunk
    refuses rather than passing unchecked.
    """
    key, separator, rest = payload.partition(b"\x00")
    # Bound every inflate like IDAT: a tiny zTXt/iTXt carrying megabytes
    # of comment must refuse by name, not expand without limit while the
    # author-path scan runs. Uncompressed tEXt is stored, not inflated,
    # so its payload length is its own bound.
    if ctype == b"zTXt":
        if not separator or not rest or rest[0] != 0:
            raise AssertionError(f"malformed zTXt chunk for key {key!r}")
        inflater = zlib.decompressobj()
        try:
            text = inflater.decompress(rest[1:], _TEXT_CHUNK_MAX + 1)
        except zlib.error as exc:
            raise AssertionError(f"zTXt {key!r} does not inflate: {exc}") from exc
        if inflater.unconsumed_tail or not inflater.eof or len(text) > _TEXT_CHUNK_MAX:
            raise AssertionError(f"zTXt {key!r} inflates past {_TEXT_CHUNK_MAX} bytes")
        return key, separator, text
    if ctype == b"iTXt":
        # Skip flags/method, language and translated keyword; what remains
        # is the (possibly compressed) text, as UTF-8 bytes.
        if not separator or len(rest) < 2:
            raise AssertionError(f"malformed iTXt chunk for key {key!r}")
        if rest[0] not in (0, 1) or rest[1] != 0:
            raise AssertionError(
                f"iTXt {key!r} compression flag/method {rest[0]}/{rest[1]} is not 0/0 or 1/0"
            )
        compressed, remainder = rest[0] == 1, rest[2:]
        _language, sep2, remainder = remainder.partition(b"\x00")
        _translated, sep3, text = remainder.partition(b"\x00")
        if not sep2 or not sep3:
            raise AssertionError(f"malformed iTXt chunk for key {key!r}")
        if compressed:
            inflater = zlib.decompressobj()
            try:
                text = inflater.decompress(text, _TEXT_CHUNK_MAX + 1)
            except zlib.error as exc:
                raise AssertionError(f"iTXt {key!r} does not inflate: {exc}") from exc
            if inflater.unconsumed_tail or not inflater.eof or len(text) > _TEXT_CHUNK_MAX:
                raise AssertionError(f"iTXt {key!r} inflates past {_TEXT_CHUNK_MAX} bytes")
        return key, separator, text
    return key, separator, rest


def _all_pngs() -> list[Path]:
    found: list[Path] = []
    for root in (ASSETS, BRAND, PROMO):
        found.extend(sorted(root.rglob("*.png")))
    # docs/mascot.png ships on the docs site the README links to; it rode
    # outside the three asset roots and escaped every check above.
    found.append(_DOCS_PNG)
    return found


def _svg_root_size(data: bytes) -> tuple[int, int]:
    """Root ``<svg>`` width/height as integers; anything else is a refusal.

    A ``viewBox`` whose aspect disagrees with ``width``/``height`` also
    refuses: the default ``preserveAspectRatio`` letterboxes the drawing
    into the viewport, so the SVG an author sees is not the rectangle its
    consumers reserve (and its PNG sibling, rasterised full-bleed, is a
    different crop). ``-assets/mark.svg`` pairs a 16x16 viewBox with a
    512x512 viewport at equal aspect.
    """
    parser = ParserCreate()
    size: list[tuple[int, int]] = []

    def start(name: str, attrs: dict[str, str]) -> None:
        if name == "svg" and not size:
            width, height = attrs.get("width", ""), attrs.get("height", "")
            if not (width.isdigit() and height.isdigit()):
                raise ValueError(f"svg width/height {width!r}x{height!r} are not integer pixels")
            viewbox = attrs.get("viewBox", "")
            # SVG allows comma/space separators; splitting on whitespace
            # alone read "0,0,10,10" as one part and skipped the aspect
            # check on a letterboxing root.
            parts = [part for part in re.split(r"[\s,]+", viewbox.strip()) if part]
            if viewbox.strip():
                if len(parts) != 4:
                    raise ValueError(f"svg viewBox {viewbox!r} is not four numbers")
                try:
                    vb_min_x, vb_min_y, vb_width, vb_height = (float(part) for part in parts)
                except ValueError:
                    raise ValueError(f"svg viewBox {viewbox!r} is not four numbers") from None
                if vb_width <= 0 or vb_height <= 0:
                    raise ValueError(
                        f"svg viewBox {viewbox!r} has non-positive size; the drawing never renders"
                    )
                _ = (vb_min_x, vb_min_y)
                if int(width) * vb_height != int(height) * vb_width:
                    raise ValueError(
                        f"svg viewBox {viewbox!r} aspect disagrees with "
                        f"{width}x{height}; the drawing letterboxes on load"
                    )
            size.append((int(width), int(height)))

    parser.StartElementHandler = start
    parser.Parse(data, True)
    if not size:
        raise ValueError("no root <svg> element")
    return size[0]


def _image_size(path: Path) -> tuple[int, int]:
    """Declared pixel size of a shipped PNG or SVG by its own header."""
    data = path.read_bytes()
    if path.suffix == ".svg":
        return _svg_root_size(data)
    (width, height), _, _ = _png_info(data)
    return width, height


def _assert_case_exact(path: Path) -> None:
    """Refuse a reference differing from its file only in case.

    ``is_file()`` passes a wrong-case name on case-insensitive filesystems
    (default macOS, Windows) while Linux and most archives refuse it, so
    the shipped preview would load for the author and 404 for everyone
    else. Walk the resolved path component by component against the
    on-disk names.
    """
    resolved = path.resolve()
    current = Path(resolved.anchor)
    for part in resolved.parts[1:]:
        names = {entry.name for entry in current.iterdir()} if current.is_dir() else set()
        assert part in names, f"{path}: component {part!r} matches no on-disk name exactly"
        current /= part


class TestPngStructure:
    """Every shipped PNG decodes; the tree ships at least one per role."""

    def test_shipped_pngs_decode(self) -> None:
        pngs = _all_pngs()
        assert len(pngs) >= 20, "asset tree shrank unexpectedly; update this floor"
        # Each tree must contribute: a broken ``_all_pngs`` root (e.g. BRAND
        # renamed) would otherwise pass on the remaining trees' files while
        # a whole role's PNGs silently stop being decoded-checked.
        for root in (ASSETS, BRAND, PROMO):
            assert list(root.rglob("*.png")), f"no PNGs under {root}"
        assert _DOCS_PNG.is_file(), "docs/mascot.png missing; the docs tree moved"
        for path in pngs:
            _png_info(path.read_bytes())

    def test_shipped_pngs_declare_srgb_without_author_paths(self) -> None:
        # Same non-vacuity guard as ``test_shipped_pngs_decode``: an empty
        # ``_all_pngs()`` (a renamed asset root) would pass the loop below
        # having checked nothing.
        pngs = _all_pngs()
        assert len(pngs) >= 20, "asset tree shrank unexpectedly; update this floor"
        for path in pngs:
            _assert_png_conventions(path.read_bytes(), str(path.relative_to(ROOT)))

    def test_undeclared_colour_fixture_is_refused(self) -> None:
        with pytest.raises(AssertionError, match="no sRGB/cICP"):
            _assert_png_conventions(_hand_png(3, 2), "fixture.png")

    def test_author_path_fixture_is_refused(self) -> None:
        ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
        raw = b"\x00\x00\x00\x00\xff"
        data = (
            _PNG_SIGNATURE
            + _png_chunk(b"IHDR", ihdr)
            + _png_chunk(b"sRGB", b"\x03")
            + _png_chunk(b"gAMA", struct.pack(">I", _SRGB_GAMA))
            + _png_chunk(b"tEXt", b"File\x00/home/someone/project/scene.blend")
            + _png_chunk(b"IDAT", zlib.compress(raw))
            + _png_chunk(b"IEND", b"")
        )
        with pytest.raises(AssertionError, match="author-path"):
            _assert_png_conventions(data, "fixture.png")

    def test_wrong_srgb_intent_fixture_is_refused(self) -> None:
        ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
        data = (
            _PNG_SIGNATURE
            + _png_chunk(b"IHDR", ihdr)
            + _png_chunk(b"sRGB", b"\x00")
            + _png_chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00\xff"))
            + _png_chunk(b"IEND", b"")
        )
        with pytest.raises(AssertionError, match="rendering intent"):
            _assert_png_conventions(data, "fixture.png")

    def test_non_srgb_iccp_profile_fixture_is_refused(self) -> None:
        ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
        bogus_profile = b"bogus-not-an-icc-profile"
        iccp = b"Embedded Profile\x00\x00" + zlib.compress(bogus_profile)
        data = (
            _PNG_SIGNATURE
            + _png_chunk(b"IHDR", ihdr)
            + _png_chunk(b"sRGB", b"\x03")
            + _png_chunk(b"iCCP", iccp)
            + _png_chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00\xff"))
            + _png_chunk(b"IEND", b"")
        )
        with pytest.raises(AssertionError, match="iCCP profile"):
            _assert_png_conventions(data, "fixture.png")

    def test_late_colour_chunk_fixture_is_refused(self) -> None:
        ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
        data = (
            _PNG_SIGNATURE
            + _png_chunk(b"IHDR", ihdr)
            + _png_chunk(b"sRGB", b"\x03")
            + _png_chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00\xff"))
            + _png_chunk(b"gAMA", struct.pack(">I", _SRGB_GAMA))
            + _png_chunk(b"IEND", b"")
        )
        with pytest.raises(AssertionError, match="follows IDAT"):
            _assert_png_conventions(data, "fixture.png")

    def test_compressed_text_hand_fixtures_trip_the_path_refusal(self) -> None:
        # zTXt/iTXt carry the same author-path keys as tEXt, compressed or
        # UTF-8: a zTXt ``File`` naming /home/... must refuse like the tEXt
        # control, and a benign zTXt Comment must pass.
        def text_png(extra: bytes) -> bytes:
            ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
            return (
                _PNG_SIGNATURE
                + _png_chunk(b"IHDR", ihdr)
                + _png_chunk(b"sRGB", b"\x03")
                + extra
                + _png_chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00\xff"))
                + _png_chunk(b"IEND", b"")
            )

        ztxt_file = _png_chunk(
            b"zTXt", b"File\x00\x00" + zlib.compress(b"/home/someone/scene.blend")
        )
        with pytest.raises(AssertionError, match="author-path"):
            _assert_png_conventions(text_png(ztxt_file), "fixture.png")
        itxt_file = _png_chunk(b"iTXt", b"File\x00\x00\x00\x00\x00/home/someone/scene.blend")
        with pytest.raises(AssertionError, match="author-path"):
            _assert_png_conventions(text_png(itxt_file), "fixture.png")
        ztxt_ok = _png_chunk(b"zTXt", b"Comment\x00\x00" + zlib.compress(b"rendered in Blender"))
        _assert_png_conventions(text_png(ztxt_ok), "fixture.png")

    def test_zip_bomb_hand_fixture_refuses_without_unbounded_inflate(self) -> None:
        # A 1x1 IHDR over an IDAT inflating to far more than its geometry:
        # the bounded inflate refuses by exact length instead of allocating
        # the whole bomb first.
        ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
        bomb = (
            _PNG_SIGNATURE
            + _png_chunk(b"IHDR", ihdr)
            + _png_chunk(b"IDAT", zlib.compress(b"\x00" * 1_000_000))
            + _png_chunk(b"IEND", b"")
        )
        with pytest.raises(ValueError, match="IDAT does not inflate|inflated IDAT|exceeds IHDR"):
            _png_info(bomb)

    def test_palette_hand_fixtures_trip_the_fringe_refusal(self) -> None:
        # Hand-written 2x1 palette PNGs: index 0 is white under alpha 0 (the
        # docs/mascot.png shape the RGBA-only check used to skip), index 1 is
        # opaque red. The fringed fixture must count 1; making index 0 opaque
        # must count 0 (same colour, visible, no halo to refuse).
        def palette_png(transparency: bytes) -> bytes:
            ihdr = struct.pack(">IIBBBBB", 2, 1, 8, 3, 0, 0, 0)
            return (
                _PNG_SIGNATURE
                + _png_chunk(b"IHDR", ihdr)
                + _png_chunk(b"PLTE", bytes([255, 255, 255, 255, 0, 0]))
                + _png_chunk(b"tRNS", transparency)
                + _png_chunk(b"IDAT", zlib.compress(b"\x00\x00\x01"))
                + _png_chunk(b"IEND", b"")
            )

        assert _palette_fringed(palette_png(bytes([0, 255]))) == 1
        assert _palette_fringed(palette_png(bytes([255, 255]))) == 0

    def test_trns_and_grey_alpha_hand_fixtures_trip_the_fringe_refusal(self) -> None:
        # RGB/grey have no alpha channel, so the RGBA branch skipped them:
        # a bright tRNS colour (the texel a decoder makes transparent)
        # and a bright grey under alpha 0 in grey+alpha both fringed
        # unchecked. Hand-written 2x1 fixtures for each shape.
        def typed_png(color_type: int, raw: bytes, trns: bytes | None = None) -> bytes:
            ihdr = struct.pack(">IIBBBBB", 2, 1, 8, color_type, 0, 0, 0)
            parts = [_PNG_SIGNATURE, _png_chunk(b"IHDR", ihdr), _png_chunk(b"sRGB", b"\x03")]
            if trns is not None:
                parts.append(_png_chunk(b"tRNS", trns))
            parts.append(_png_chunk(b"IDAT", zlib.compress(raw)))
            parts.append(_png_chunk(b"IEND", b""))
            return b"".join(parts)

        # RGB: red is the transparent colour, second texel is green.
        rgb_trns = typed_png(2, b"\x00\xff\x00\x00\x00\xff\x00", struct.pack(">HHH", 255, 0, 0))
        assert _trns_fringed(rgb_trns) == 1
        rgb_ok = typed_png(2, b"\x00\x01\x00\x00\x00\xff\x00", struct.pack(">HHH", 255, 0, 0))
        assert _trns_fringed(rgb_ok) == 0
        # Grey: 255 is the transparent sample.
        grey_trns = typed_png(0, b"\x00\xff\x00", struct.pack(">H", 255))
        assert _trns_fringed(grey_trns) == 1
        # Grey+alpha: bright grey (255) under alpha 0 fringes like RGBA.
        grey_alpha = typed_png(4, b"\x00\xff\x00\x00\xff")
        width, height, pixels, channels = _png_pixels(grey_alpha)
        fringed = sum(
            1
            for y in range(height)
            for x in range(width)
            if _pixel(pixels, width, channels, x, y)[-1] == 0
            and max(_pixel(pixels, width, channels, x, y)[:-1]) > 1
        )
        assert fringed == 1
        # No tRNS on an RGB raster counts zero, never a skip.
        assert _trns_fringed(typed_png(2, b"\x00\xff\x00\x00\x00\xff\x00")) == 0

    def test_chunk_hygiene_hand_fixtures_are_refused(self) -> None:
        # One hand PNG per refusal: unknown critical chunk, duplicate
        # singleton, governing chunk after IDAT, a tRNS after IDAT on a
        # palette raster (the fringe helper alone would have read it),
        # a PLTE past 256 entries, and a short gAMA (a bare struct error
        # before, a named refusal now). A benign ancillary chunk passes.
        def base(extra_before: bytes = b"", extra_after: bytes = b"") -> bytes:
            ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
            return (
                _PNG_SIGNATURE
                + _png_chunk(b"IHDR", ihdr)
                + _png_chunk(b"sRGB", b"\x03")
                + extra_before
                + _png_chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00\xff"))
                + extra_after
                + _png_chunk(b"IEND", b"")
            )

        with pytest.raises(AssertionError, match="unknown critical"):
            _assert_png_conventions(base(_png_chunk(b"ABCD", b"\x00")), "fixture.png")
        with pytest.raises(AssertionError, match=r"duplicate b'PLTE'"):
            # Second PLTE before IDAT on an RGBA raster (suggested palette).
            _assert_png_conventions(
                base(_png_chunk(b"PLTE", b"\xff\x00\x00") + _png_chunk(b"PLTE", b"\x00\xff\x00")),
                "fixture.png",
            )
        with pytest.raises(AssertionError, match="follows IDAT"):
            _assert_png_conventions(
                base(extra_after=_png_chunk(b"tEXt", b"Comment\x00hi")), "fixture.png"
            )
        # Palette tRNS after IDAT: decoders ignore it, so the helper must
        # not be the only reader -- the conventions gate refuses it.
        ihdr3 = struct.pack(">IIBBBBB", 1, 1, 8, 3, 0, 0, 0)
        late_trns = (
            _PNG_SIGNATURE
            + _png_chunk(b"IHDR", ihdr3)
            + _png_chunk(b"sRGB", b"\x03")
            + _png_chunk(b"PLTE", bytes([255, 255, 255]))
            + _png_chunk(b"IDAT", zlib.compress(b"\x00\x00"))
            + _png_chunk(b"tRNS", b"\x00")
            + _png_chunk(b"IEND", b"")
        )
        with pytest.raises(AssertionError, match="follows IDAT"):
            _assert_png_conventions(late_trns, "fixture.png")
        # Short gAMA beside the shipped sRGB declaration.
        short_gama = (
            _PNG_SIGNATURE
            + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0))
            + _png_chunk(b"sRGB", b"\x03")
            + _png_chunk(b"gAMA", b"\x00\x01")
            + _png_chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00\xff"))
            + _png_chunk(b"IEND", b"")
        )
        with pytest.raises(AssertionError, match="gAMA length"):
            _assert_png_conventions(short_gama, "fixture.png")
        # A PLTE of 257 entries names an index no byte can hold.
        big_palette = (
            _PNG_SIGNATURE
            + _png_chunk(b"IHDR", ihdr3)
            + _png_chunk(b"sRGB", b"\x03")
            + _png_chunk(b"PLTE", bytes([255, 255, 255]) * 257)
            + _png_chunk(b"IDAT", zlib.compress(b"\x00\x00"))
            + _png_chunk(b"IEND", b"")
        )
        with pytest.raises(ValueError, match="past the 256"):
            _palette_fringed(big_palette)
        # Unknown ancillary chunks are skipped by decoders and pass.
        _assert_png_conventions(base(_png_chunk(b"abCD", b"\x00\x01")), "fixture.png")

    def test_png_shape_hand_fixtures_are_refused(self) -> None:
        # Hand PNGs a decoder refuses but the length/CRC walk passed: a
        # filter byte past 4, a non-letter chunk type, an odd/empty or
        # missing PLTE, and a palette index past PLTE (conventions, not
        # only the fringe helper, must name it).
        def rgba_filter(filer: int) -> bytes:
            ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
            return (
                _PNG_SIGNATURE
                + _png_chunk(b"IHDR", ihdr)
                + _png_chunk(b"sRGB", b"\x03")
                + _png_chunk(b"IDAT", zlib.compress(bytes([filer, 0, 0, 0, 255])))
                + _png_chunk(b"IEND", b"")
            )

        with pytest.raises(ValueError, match="filter byte"):
            _png_info(rgba_filter(5))
        assert _png_info(rgba_filter(4)) == ((1, 1), 8, 6)
        ihdr6 = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
        bad_type = (
            _PNG_SIGNATURE
            + _png_chunk(b"IHDR", ihdr6)
            + _png_chunk(b"sRGB", b"\x03")
            + _png_chunk(b"\x00BCD", b"\x00")
            + _png_chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00\xff"))
            + _png_chunk(b"IEND", b"")
        )
        with pytest.raises(AssertionError, match="not ASCII letters"):
            _assert_png_conventions(bad_type, "fixture.png")

        def palette_png(plte: bytes | None, index: int = 0) -> bytes:
            ihdr3 = struct.pack(">IIBBBBB", 1, 1, 8, 3, 0, 0, 0)
            chunks = _png_chunk(b"IHDR", ihdr3) + _png_chunk(b"sRGB", b"\x03")
            if plte is not None:
                chunks += _png_chunk(b"PLTE", plte)
            return (
                _PNG_SIGNATURE
                + chunks
                + _png_chunk(b"IDAT", zlib.compress(bytes([0, index])))
                + _png_chunk(b"IEND", b"")
            )

        with pytest.raises(AssertionError, match="whole RGB entries"):
            _assert_png_conventions(palette_png(b"\xff\x00\x00\xff"), "fixture.png")
        with pytest.raises(AssertionError, match="whole RGB entries"):
            _assert_png_conventions(palette_png(b""), "fixture.png")
        with pytest.raises(AssertionError, match="without PLTE"):
            _assert_png_conventions(palette_png(None), "fixture.png")
        with pytest.raises(AssertionError, match="past PLTE"):
            _assert_png_conventions(palette_png(b"\xff\x00\x00", index=5), "fixture.png")
        # Odd PLTE on a true-colour raster (suggested palette) refuses too.
        odd_suggested = (
            _PNG_SIGNATURE
            + _png_chunk(b"IHDR", ihdr6)
            + _png_chunk(b"sRGB", b"\x03")
            + _png_chunk(b"PLTE", b"\xff\x00")
            + _png_chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00\xff"))
            + _png_chunk(b"IEND", b"")
        )
        with pytest.raises(AssertionError, match="whole RGB entries"):
            _assert_png_conventions(odd_suggested, "fixture.png")

        # Text keyword and author-path shapes: empty keyword, macOS and
        # Windows drive paths in text/EXIF payloads.
        def text_png(extra: bytes) -> bytes:
            return (
                _PNG_SIGNATURE
                + _png_chunk(b"IHDR", ihdr6)
                + _png_chunk(b"sRGB", b"\x03")
                + extra
                + _png_chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00\xff"))
                + _png_chunk(b"IEND", b"")
            )

        with pytest.raises(AssertionError, match="keyword"):
            _assert_png_conventions(text_png(_png_chunk(b"tEXt", b"\x00hi")), "fixture.png")
        with pytest.raises(AssertionError, match="author path"):
            _assert_png_conventions(
                text_png(_png_chunk(b"tEXt", b"Comment\x00/Users/alice/pic.png")), "fixture.png"
            )
        with pytest.raises(AssertionError, match="author path"):
            _assert_png_conventions(
                text_png(_png_chunk(b"eXIf", b"C:\\Users\\alice\\pic.png")), "fixture.png"
            )

    def test_text_and_iccp_inflate_bounds_refuse_by_name(self) -> None:
        # A small zTXt inflating past the text cap and an iCCP inflating
        # past the profile cap refuse by name instead of expanding to
        # megabytes while the scan runs (the IDAT zip-bomb twin).
        def with_extra(extra: bytes) -> bytes:
            ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
            return (
                _PNG_SIGNATURE
                + _png_chunk(b"IHDR", ihdr)
                + _png_chunk(b"sRGB", b"\x03")
                + extra
                + _png_chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00\xff"))
                + _png_chunk(b"IEND", b"")
            )

        bulky = _png_chunk(
            b"zTXt", b"Comment\x00\x00" + zlib.compress(b"A" * (_TEXT_CHUNK_MAX + 1))
        )
        with pytest.raises(AssertionError, match="inflates past"):
            _assert_png_conventions(with_extra(bulky), "fixture.png")
        bulky_iccp = _png_chunk(
            b"iCCP", b"p\x00\x00" + zlib.compress(b"\x00" * (_ICC_PROFILE_MAX + 1))
        )
        with pytest.raises(AssertionError, match="iCCP profile"):
            _assert_png_conventions(with_extra(bulky_iccp), "fixture.png")
        # An iTXt compression method other than 0 is a malformed chunk.
        bad_method = _png_chunk(b"iTXt", b"K\x00\x01\x02\x00\x00hi")
        with pytest.raises(AssertionError, match="compression flag/method"):
            _assert_png_conventions(with_extra(bad_method), "fixture.png")

    def test_hand_written_fixture_decodes(self) -> None:
        assert _png_info(_hand_png(3, 2)) == ((3, 2), 8, 6)

    def test_truncated_fixture_is_refused(self) -> None:
        with pytest.raises(ValueError, match="inflate|truncated|IEND|CRC"):
            _png_info(_hand_png(3, 2)[:40])

    def test_bad_crc_fixture_is_refused(self) -> None:
        data = bytearray(_hand_png(3, 2))
        data[29] ^= 0xFF  # inside the IHDR CRC
        with pytest.raises(ValueError, match="CRC"):
            _png_info(bytes(data))

    def test_short_pixel_data_is_refused(self) -> None:
        # IHDR promises 3x2 but the IDAT inflates to a single scanline: the
        # old inflate-only check passed this file a decoder cannot rasterize.
        ihdr = struct.pack(">IIBBBBB", 3, 2, 8, 6, 0, 0, 0)
        short = b"\x00" + b"\x00\x00\x00\xff" * 3
        data = (
            _PNG_SIGNATURE
            + _png_chunk(b"IHDR", ihdr)
            + _png_chunk(b"IDAT", zlib.compress(short))
            + _png_chunk(b"IEND", b"")
        )
        with pytest.raises(ValueError, match="inflated IDAT"):
            _png_info(data)

    def test_trailing_bytes_after_iend_are_refused(self) -> None:
        with pytest.raises(ValueError, match="trailing"):
            _png_info(_hand_png(3, 2) + b"junk")

    def test_zero_width_ihdr_is_refused(self) -> None:
        ihdr = struct.pack(">IIBBBBB", 0, 2, 8, 6, 0, 0, 0)
        data = (
            _PNG_SIGNATURE
            + _png_chunk(b"IHDR", ihdr)
            + _png_chunk(b"IDAT", zlib.compress(b""))
            + _png_chunk(b"IEND", b"")
        )
        with pytest.raises(ValueError, match="zero-size"):
            _png_info(data)


class TestDeclaredSizes:
    """Dimensions named by consumers must equal the real IHDR dimensions."""

    def test_webmanifest_sizes_match_files(self) -> None:
        manifest = _strict_webmanifest(
            (ASSETS / "web" / "site.webmanifest").read_text(encoding="utf-8")
        )
        icons = manifest["icons"]
        assert isinstance(icons, list) and icons, "webmanifest declares no icons"
        for icon in icons:
            src = icon["src"]
            assert isinstance(src, str) and src and "/" not in src and "\\" not in src, (
                f"manifest icon src {src!r} must name a file beside the manifest"
            )
            path = ASSETS / "web" / src
            assert path.is_file(), f"manifest icon {src!r} missing"
            _assert_case_exact(path)
            (width, height), _, _ = _png_info(path.read_bytes())
            assert icon["sizes"] == f"{width}x{height}", (
                f"{src}: manifest says {icon['sizes']}, file is {width}x{height}"
            )
            assert icon["type"] == "image/png"

    def test_webmanifest_rejects_unknown_and_duplicate_keys(self) -> None:
        # A typo'd key (``"size"``) used to fall back to no check at all.
        bad_unknown = '{"icons": [{"src": "icon-512.png", "size": "512x512", "type": "image/png"}]}'
        with pytest.raises(ValueError, match="unknown"):
            _strict_webmanifest(bad_unknown)
        bad_duplicate = (
            '{"icons": [{"src": "icon-512.png", "src": "icon-192.png",'
            ' "sizes": "512x512", "type": "image/png"}]}'
        )
        with pytest.raises(ValueError, match="duplicate"):
            _strict_webmanifest(bad_duplicate)
        # Wrong types and a non-hex colour used to pass the key checks:
        # the browser drops the manifest on an int theme_color.
        with pytest.raises(ValueError, match="not a string"):
            _strict_webmanifest(
                '{"theme_color": 123,'
                ' "icons": [{"src": "a.png", "sizes": "1x1", "type": "image/png"}]}'
            )
        with pytest.raises(ValueError, match="hex colour"):
            _strict_webmanifest(
                '{"theme_color": "espresso",'
                ' "icons": [{"src": "a.png", "sizes": "1x1", "type": "image/png"}]}'
            )
        with pytest.raises(ValueError, match="not image/png"):
            _strict_webmanifest(
                '{"icons": [{"src": "a.png", "sizes": "1x1", "type": "image/jpeg"}]}'
            )
        with pytest.raises(ValueError, match="package-relative"):
            _strict_webmanifest(
                '{"icons": [{"src": "..\\\\evil.png", "sizes": "1x1", "type": "image/png"}]}'
            )

    def test_favicon_file_names_match_dimensions(self) -> None:
        favicons = sorted((ASSETS / "web").glob("favicon-*.png"))
        # Seven sizes ship (16..256); an empty glob would pass the loop
        # below vacuously if the directory were renamed or emptied.
        assert len(favicons) == 7, f"expected 7 favicon PNGs, found {len(favicons)}"
        for path in favicons:
            (width, height), _, _ = _png_info(path.read_bytes())
            named = int(path.stem.rsplit("-", 1)[1])
            assert (width, height) == (named, named), f"{path.name}: name says {named}"

    def test_named_icon_sizes_match_file_names(self) -> None:
        # brand/ ships icon-<variant>-<n>.png and unnumbered icon-<variant>.png
        # (the 512 master the numbered sizes derive from); assets/web ships
        # icon-<n>.png. A wrong-size render under a right-looking name loads
        # at the wrong size on every surface that trusts the name.
        named: list[Path] = []
        for root in (ASSETS, BRAND):
            for path in sorted(root.rglob("icon-*.png")):
                match = re.search(r"-(\d+)\.png$", path.name)
                (width, height), _, _ = _png_info(path.read_bytes())
                if match:
                    size = int(match.group(1))
                    assert (width, height) == (size, size), f"{path}: name says {size}"
                else:
                    assert (width, height) == (512, 512), f"{path}: unnumbered icon is not 512x512"
                named.append(path)
        assert named, "no named icon PNGs found; the tree moved"

    def test_every_banner_is_1500x500(self) -> None:
        # assets/README.md promises 1500x500 banners; the brand/ editions
        # ship under the same *banner* names and the same promise.
        banners: list[Path] = []
        for root in (ASSETS, BRAND):
            banners.extend(sorted(root.rglob("*banner*.png")))
        assert banners, "no banner PNGs found; the tree moved"
        for path in banners:
            (width, height), _, _ = _png_info(path.read_bytes())
            assert (width, height) == (1500, 500), (
                f"{path}: banner is {width}x{height}, not 1500x500"
            )

    def test_readme_banner_and_social_sizes(self) -> None:
        # assets/README.md promises 1500x500 banners and 1200x630 link cards.
        for name, size in (
            ("banner-dark.png", (1500, 500)),
            ("banner-light.png", (1500, 500)),
            ("social-dark.png", (1200, 630)),
            ("social-light.png", (1200, 630)),
        ):
            (width, height), _, _ = _png_info((ASSETS / name).read_bytes())
            assert (width, height) == size, f"{name}: README promises {size[0]}x{size[1]}"

    def test_apple_touch_icon_is_180(self) -> None:
        (width, height), _, _ = _png_info((ASSETS / "web" / "apple-touch-icon.png").read_bytes())
        assert (width, height) == (180, 180)

    def test_maskable_icon_keeps_artwork_in_the_safe_zone(self) -> None:
        # A maskable icon is cropped by the platform to the central circle
        # (80% of the side); artwork past that circle is clipped on the
        # home screen while the plain icon looks fine. Every pixel that
        # differs from the corner background must sit inside the circle.
        manifest = _strict_webmanifest(
            (ASSETS / "web" / "site.webmanifest").read_text(encoding="utf-8")
        )
        icons = manifest["icons"]
        assert isinstance(icons, list)
        maskable = [
            icon
            for icon in icons
            if isinstance(icon, dict) and "maskable" in str(icon.get("purpose", "")).split()
        ]
        assert maskable, "webmanifest declares no maskable icon; the safe zone went unchecked"
        for icon in maskable:
            path = ASSETS / "web" / str(icon["src"])
            width, height, pixels, channels = _png_pixels(path.read_bytes())
            background = _pixel(pixels, width, channels, 0, 0)
            centre_x, centre_y = (width - 1) / 2, (height - 1) / 2
            radius = 0.4 * width
            outside = 0
            for y in range(height):
                for x in range(width):
                    if _pixel(pixels, width, channels, x, y) == background:
                        continue
                    if (x - centre_x) ** 2 + (y - centre_y) ** 2 > radius**2:
                        outside += 1
            assert outside == 0, f"{path.name}: {outside} pixels outside the maskable safe zone"

    def test_transparent_texels_carry_no_visible_colour(self) -> None:
        # Fully transparent pixels must not carry a colour a filtering
        # decoder can bleed into the visible halo. Two shipped families
        # carry hidden colour by design and stay out of the count: the
        # rendered stills keep their render-backdrop RGB under alpha 0
        # (the still composites over that backdrop colour, so the hidden
        # RGB is the edge colour, not a fringe source), and near-black
        # residue (every channel <= 1, an exporter rounding artefact)
        # cannot tint a halo. What refuses is a bright hidden colour
        # under alpha 0 in a logo/icon raster, where the halo would show
        # against the page. The rendered family is named by root-relative
        # path so a same-named logo cannot ride the exemption.
        rendered = {
            "assets/mascot.png",
            "assets/illustrated-logo-dark.png",
            "assets/illustrated-logo-light.png",
            "brand/machine/brass.png",
            "brand/machine/espresso.png",
        } | {
            f"brand/{tree}/{stem}{variant}.png"
            for tree in ("machine", "studio")
            for stem in ("espresso-logo", "brass-logo", "brass", "espresso")
            for variant in ("-dark", "-light", "")
        }
        checked = 0
        for path in _all_pngs():
            if str(path.relative_to(ROOT)) in rendered:
                continue
            _dims, bit_depth, color_type = _png_info(path.read_bytes())
            if color_type == 3:
                # Palette rasters carry alpha in tRNS, not a 4th channel, so
                # the RGBA branch below skipped them entirely and a palette
                # logo's transparent texels could carry any PLTE colour
                # (docs/mascot.png does: white). Resolve each index through
                # PLTE/tRNS and refuse bright colour under alpha 0 the same
                # way; an index past PLTE or a tRNS longer than PLTE also
                # refuses (a decoder invents those colours).
                fringed = _palette_fringed(path.read_bytes())
                assert fringed == 0, f"{path}: {fringed} transparent texels carry hidden colour"
                checked += 1
                continue
            if color_type in (0, 2):
                # No alpha channel: a tRNS colour makes matching texels
                # transparent, and filtering bleeds that colour. The
                # RGBA branch skipped these types, so a bright tRNS
                # colour rode the gate unchecked. No tRNS counts zero.
                fringed = _trns_fringed(path.read_bytes())
                assert fringed == 0, f"{path}: {fringed} transparent texels carry hidden colour"
                checked += 1
                continue
            if color_type not in (4, 6) or bit_depth not in (8, 16):
                continue
            width, height, pixels, channels = _png_pixels(path.read_bytes())
            fringed = 0
            for y in range(height):
                for x in range(width):
                    pixel = _pixel(pixels, width, channels, x, y)
                    # Grey+alpha carries (grey, alpha); RGBA (r,g,b,a).
                    # Either way alpha is last and colour channels are
                    # everything before it: a bright grey under alpha 0
                    # fringes exactly like a bright RGB triple does.
                    if pixel[-1] == 0 and max(pixel[:-1]) > 1:
                        fringed += 1
            assert fringed == 0, f"{path}: {fringed} transparent texels carry hidden colour"
            checked += 1
        assert checked >= 10, f"only {checked} RGBA PNGs; transparent-fringe check went vacuous"

    def test_promo_still_sizes(self) -> None:
        # encode.sh xfades the scene into end-card.png and README/assets
        # present espresso-poster.png as the 1280x720 still; sizes are
        # substituted silently by ffmpeg scalers if they drift.
        for name in ("end-card.png", "espresso-poster.png"):
            (width, height), _, _ = _png_info((PROMO / name).read_bytes())
            assert (width, height) == (1280, 720), f"{name}: is {width}x{height}, not 1280x720"

    def test_svg_siblings_match_png_dimensions(self) -> None:
        # Where an SVG and a PNG ship side by side under one stem, consumers
        # pick either; the SVG root size must name the PNG's pixels.
        checked = 0
        for root in (ASSETS, BRAND, PROMO):
            for svg in sorted(root.rglob("*.svg")):
                png = svg.with_suffix(".png")
                if not png.is_file():
                    continue
                assert _svg_root_size(svg.read_bytes()) == _image_size(png), (
                    f"{svg}: root size disagrees with {png.name}"
                )
                checked += 1
        assert checked >= 10, f"only {checked} svg/png siblings; the tree moved"


def _strict_webmanifest(text: str) -> dict[str, object]:
    """Parse the webmanifest refusing duplicate and unknown keys throughout.

    ``json.loads`` silently keeps the last duplicate and drops unknown keys
    into a dict nobody reads, so a typo'd ``sizes`` key passed unchecked.
    """

    def no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        seen: dict[str, object] = {}
        for key, value in pairs:
            if key in seen:
                raise ValueError(f"duplicate key {key!r} in webmanifest")
            seen[key] = value
        return seen

    manifest = json.loads(text, object_pairs_hook=no_duplicates)
    if not isinstance(manifest, dict):
        raise ValueError("webmanifest is not a JSON object")
    unknown = set(manifest) - {"name", "short_name", "theme_color", "background_color", "icons"}
    if unknown:
        raise ValueError(f"unknown webmanifest keys {sorted(unknown)}")
    # Every present field must carry its declared type: an int
    # theme_color or a list name otherwise passes the key checks and
    # the browser silently drops the whole manifest.
    for field in ("name", "short_name", "theme_color", "background_color"):
        if field in manifest and not isinstance(manifest[field], str):
            raise ValueError(f"webmanifest {field!r} is not a string")
    for field in ("theme_color", "background_color"):
        value = manifest.get(field)
        if isinstance(value, str) and not re.fullmatch(
            r"#[0-9a-fA-F]{3}(?:[0-9a-fA-F]{3})?", value
        ):
            raise ValueError(f"webmanifest {field!r} {value!r} is not a hex colour")
    icons = manifest.get("icons")
    if not isinstance(icons, list) or not icons:
        raise ValueError("webmanifest declares no icons")
    for index, icon in enumerate(icons):
        if not isinstance(icon, dict):
            raise ValueError(f"webmanifest icon {index} is not an object")
        unknown_icon = set(icon) - {"src", "sizes", "type", "purpose"}
        if unknown_icon:
            raise ValueError(f"unknown keys {sorted(unknown_icon)} in webmanifest icon {index}")
        for required in ("src", "sizes", "type"):
            if required not in icon:
                raise ValueError(f"webmanifest icon {index} lacks {required!r}")
        if icon["type"] != "image/png":
            raise ValueError(
                f"webmanifest icon {index} type {icon['type']!r} is not image/png; "
                "the shipped icon is a PNG payload"
            )
        sizes = icon["sizes"]
        if not isinstance(sizes, str) or not re.fullmatch(r"[1-9]\d*x[1-9]\d*", sizes):
            raise ValueError(f"webmanifest icon {index} sizes {sizes!r} is not WxH")
        purpose = icon.get("purpose", "any")
        if (
            not isinstance(purpose, str)
            or not purpose.split()
            or any(token not in {"any", "maskable", "monochrome"} for token in purpose.split())
            or len(set(purpose.split())) != len(purpose.split())
        ):
            raise ValueError(f"webmanifest icon {index} purpose {purpose!r} is not recognized")
        src = icon["src"]
        # A manifest icon must name a file beside the manifest: an
        # absolute/data/parent-relative src resolves outside the package
        # (or nowhere), and a second row naming one src is the silent
        # last-wins duplicate the sizes checks below cannot see.
        if (
            not isinstance(src, str)
            or not src
            or src != src.strip()
            or "\\" in src
            or src.startswith(("/", "#", "data:", "http://", "https://"))
            or "://" in src
            or ".." in src.split("/")
            or "//" in src
        ):
            raise ValueError(f"webmanifest icon {index} src {src!r} is not a package-relative path")
    seen_srcs: set[str] = set()
    for icon in icons:
        src_value = str(icon["src"])
        if src_value in seen_srcs:
            raise ValueError(f"webmanifest declares icon src {src_value!r} twice")
        seen_srcs.add(src_value)
    return manifest


class TestContainers:
    """ICO/ICNS directory entries must describe their embedded payloads."""

    def _ico_entries(self, path: Path) -> list[tuple[int, int, bytes]]:
        data = path.read_bytes()
        if len(data) < 6:
            raise ValueError(f"{path.name}: truncated ICO header")
        reserved, kind, count = struct.unpack("<HHH", data[:6])
        assert (reserved, kind) == (0, 1), f"{path.name}: reserved/kind {(reserved, kind)}"
        assert len(data) >= 6 + count * 16, f"{path.name}: directory overruns file"
        entries: list[tuple[int, int, bytes]] = []
        for index in range(count):
            entry = data[6 + index * 16 : 22 + index * 16]
            width_b, height_b, _colors, _res, _planes, _bpp, size, offset = struct.unpack(
                "<BBBBHHII", entry
            )
            assert offset + size <= len(data) and size > 0, f"{path.name} entry {index} overruns"
            entries.append((width_b or 256, height_b or 256, data[offset : offset + size]))
        return entries

    def test_ico_entries_match_embedded_pngs(self) -> None:
        entries = self._ico_entries(ASSETS / "web" / "favicon.ico")
        assert (
            len(entries) == 7
        )  # 16, 24, 32, 48, 64, 128, 256 — see test_favicon_file_names_match_dimensions
        seen: set[tuple[int, int]] = set()
        for index, (dir_width, dir_height, payload) in enumerate(entries):
            (width, height), _, _ = _png_info(payload)
            assert (dir_width, dir_height) == (width, height), (
                f"ICO entry {index}: directory says {dir_width}x{dir_height}, payload is {width}x{height}"
            )
            # The standalone favicon-<n>.png must be the same image the ICO embeds.
            # Unconditional: a missing standalone must fail here, not skip the check.
            standalone = ASSETS / "web" / f"favicon-{width}.png"
            assert standalone.is_file(), f"ICO entry {index} has no standalone {standalone.name}"
            assert standalone.read_bytes() == payload, (
                f"favicon-{width}.png differs from the ICO payload at {width}px"
            )
            seen.add((width, height))
        assert (16, 16) in seen and (32, 32) in seen

    def test_desktop_ico_dib_entries_match_directory(self) -> None:
        # assets/icon.ico embeds BMP/DIB payloads, not PNGs, so the PNG branch
        # above never checked the Windows desktop icon at all. A DIB entry
        # declares width and twice the height (XOR + AND masks); its pixel
        # bytes must fill exactly that geometry at 32 bpp.
        entries = self._ico_entries(ASSETS / "icon.ico")
        assert len(entries) == 7  # 16..256, same ladder as the web favicon
        seen: set[tuple[int, int]] = set()
        for index, (width, height, payload) in enumerate(entries):
            assert payload[:8] != _PNG_SIGNATURE, f"icon.ico entry {index}: expected DIB, got PNG"
            assert len(payload) >= 40, f"icon.ico entry {index}: truncated DIB header"
            header_size, dib_width, dib_height, planes, bpp, _comp, image_size = struct.unpack(
                "<IiiHHII", payload[:24]
            )
            assert header_size == 40, f"icon.ico entry {index}: DIB header {header_size} != 40"
            assert (dib_width, dib_height) == (width, 2 * height), (
                f"icon.ico entry {index}: DIB is {dib_width}x{dib_height}, "
                f"directory says {width}x{height}"
            )
            assert (planes, bpp) == (1, 32), f"icon.ico entry {index}: planes/bpp {(planes, bpp)}"
            xor_bytes = width * height * 4
            and_bytes = ((width + 31) // 32) * 4 * height
            # biSizeImage counts the XOR mask; the 1-bpp AND mask follows it
            # in the ICO payload but outside that field.
            assert image_size == xor_bytes, (
                f"icon.ico entry {index}: image size {image_size} != XOR mask {xor_bytes}"
            )
            assert len(payload) == 40 + xor_bytes + and_bytes, (
                f"icon.ico entry {index}: payload {len(payload)} bytes for "
                f"{xor_bytes + and_bytes} image bytes"
            )
            # Transparent DIB texels must not carry a bright colour: the
            # centre/artwork checks read only the visible patch, while a
            # filtering Windows render bleeds a hidden border colour.
            fringed = _dib_fringed(payload, width, height)
            assert fringed == 0, (
                f"icon.ico entry {index}: {fringed} transparent texels carry hidden colour"
            )
            seen.add((width, height))
        assert (16, 16) in seen and (256, 256) in seen

    def test_icns_chunks_tile_the_file(self) -> None:
        data = (ASSETS / "icon.icns").read_bytes()
        assert data[:4] == b"icns"
        (declared,) = struct.unpack(">I", data[4:8])
        assert declared == len(data)
        offset = 8
        chunks: set[bytes] = set()
        while offset < len(data):
            (length,) = struct.unpack(">I", data[offset + 4 : offset + 8])
            assert length >= 8 and offset + length <= len(data), f"ICNS chunk at {offset} overruns"
            chunks.add(data[offset : offset + 4])
            offset += length
        assert {b"icp4", b"ic10"} <= chunks  # 16px and 1024px members present

    def test_icns_payloads_match_their_types(self) -> None:
        # Each ICNS chunk type names one pixel size; a 512 payload filed under
        # the 128 type ships the wrong icon to macOS at that size.
        expected = {
            b"icp4": (16, 16),
            b"icp5": (32, 32),
            b"icp6": (64, 64),
            b"ic07": (128, 128),
            b"ic08": (256, 256),
            b"ic09": (512, 512),
            b"ic10": (1024, 1024),
        }
        data = (ASSETS / "icon.icns").read_bytes()
        # .icns appears once in this tree; discover it rather than hardcode
        # the path so a rename cannot vacuate the check.
        icns_files = sorted(ASSETS.rglob("*.icns"))
        assert icns_files == [ASSETS / "icon.icns"]
        seen: dict[bytes, bytes] = {}
        offset = 8
        while offset < len(data):
            chunk_type = data[offset : offset + 4]
            (length,) = struct.unpack(">I", data[offset + 4 : offset + 8])
            payload = data[offset + 8 : offset + length]
            assert chunk_type not in seen, f"duplicate ICNS chunk {chunk_type!r}"
            seen[chunk_type] = payload
            assert (
                struct.unpack(">II", payload[16:24]) if payload[:8] == _PNG_SIGNATURE else None
            ) == expected[chunk_type], f"ICNS {chunk_type!r}: payload is not {expected[chunk_type]}"
            _png_info(payload)
            # Payloads are shipped PNGs in their own right: the colour
            # declaration and transparent-fringe rules apply to them as
            # embedded, not only to the standalone file (only ic09 has a
            # standalone twin; the other sizes rode unchecked).
            _assert_png_conventions(payload, f"icon.icns {chunk_type!r}")
            _pdims, _pbd, _pct = _png_info(payload)
            if _pct == 6:
                _pw, _ph, _ppx, _pch = _png_pixels(payload)
                _pfringed = sum(
                    1
                    for _py in range(_ph)
                    for _pxx in range(_pw)
                    if _pixel(_ppx, _pw, _pch, _pxx, _py)[-1] == 0
                    and max(_pixel(_ppx, _pw, _pch, _pxx, _py)[:-1]) > 1
                )
                assert _pfringed == 0, (
                    f"icon.icns {chunk_type!r}: {_pfringed} transparent texels carry hidden colour"
                )
            offset += length
        assert set(seen) == set(expected), f"ICNS chunk types {sorted(seen)} != shipped ladder"
        # The 512@1x member is the standalone icon.png the README ships.
        assert seen[b"ic09"] == (ASSETS / "icon.png").read_bytes(), (
            "icon.icns 512px payload differs from icon.png"
        )

    def test_desktop_ico_dib_artwork_matches_the_favicon_raster(self) -> None:
        # The desktop icon's DIB entries are the same artwork as the web
        # favicon PNG payloads at each size (both derive from the mark);
        # geometry checks alone pass a stale or wrong image filed under
        # the right sizes. Centre colours must agree entry by entry, and
        # the DIB alpha corner must never be opaque where the PNG corner
        # is transparent.
        favicon_entries = {
            (width, height): payload
            for width, height, payload in self._ico_entries(ASSETS / "web" / "favicon.ico")
        }
        # The loop below asserts per entry; without a cardinality pin an
        # empty/truncated icon.ico (or a favicon ladder missing a size the
        # desktop icon ships) passes vacuously or KeyErrors opaquely. Pin
        # both ladders to the sizes the shipped files actually carry.
        desktop_entries = self._ico_entries(ASSETS / "icon.ico")
        assert len(desktop_entries) == 7, (
            f"icon.ico entries {len(desktop_entries)} != shipped ladder"
        )
        assert len(favicon_entries) == 7, (
            f"favicon entries {len(favicon_entries)} != shipped ladder"
        )
        assert {(w, h) for w, h, _ in desktop_entries} == set(favicon_entries), (
            "icon.ico sizes do not match the favicon ladder"
        )
        for width, height, payload in desktop_entries:
            png_payload = favicon_entries[(width, height)]
            dib_centre = _dib_centre_mean(payload, width, height)
            png_centre = _centre_of_png(png_payload)
            for channel, (dib_value, png_value) in enumerate(
                zip(dib_centre, png_centre, strict=True)
            ):
                assert abs(dib_value - png_value) <= 2, (
                    f"icon.ico {width}px channel {channel}: DIB centre {dib_value} != "
                    f"favicon PNG centre {png_value}"
                )
            xor = payload[40 : 40 + width * height * 4]
            # Bottom-left texel is the first BGRA quad; its alpha must be 0
            # because the favicon PNG corner (top-left, transparent) and the
            # DIB corner agree on a transparent corner under vertical flip.
            assert xor[3] == 0, f"icon.ico {width}px: corner texel is opaque in the DIB"

    def test_icns_artwork_centres_match_the_favicon_raster(self) -> None:
        # Each ICNS payload must be the same artwork as the favicon raster
        # at that size, not merely a PNG of the right dimensions.
        favicon_entries = {
            (width, height): payload
            for width, height, payload in self._ico_entries(ASSETS / "web" / "favicon.ico")
        }
        expected = {
            b"icp4": (16, 16),
            b"icp5": (32, 32),
            b"icp6": (64, 64),
            b"ic07": (128, 128),
            b"ic08": (256, 256),
        }
        data = (ASSETS / "icon.icns").read_bytes()
        offset = 8
        # Every expected chunk must actually be compared below: guarding
        # the comparison on ``chunk_type in expected`` meant a renamed or
        # dropped 16/32/64/128/256 member (or an empty file tiling to
        # nothing) passed without ever comparing a centre. Collect what
        # was checked and pin it to the full expected ladder.
        checked: set[bytes] = set()
        while offset < len(data):
            chunk_type = data[offset : offset + 4]
            (length,) = struct.unpack(">I", data[offset + 4 : offset + 8])
            payload = data[offset + 8 : offset + length]
            if chunk_type in expected:
                checked.add(chunk_type)
                size = expected[chunk_type]
                icns_centre = _centre_of_png(payload)
                png_centre = _centre_of_png(favicon_entries[size])
                for channel, (icns_value, png_value) in enumerate(
                    zip(icns_centre, png_centre, strict=True)
                ):
                    assert abs(icns_value - png_value) <= 2, (
                        f"icon.icns {chunk_type!r} channel {channel}: centre {icns_value} != "
                        f"favicon {size} centre {png_value}"
                    )
            offset += length
        assert checked == set(expected), (
            f"ICNS centre checks compared {sorted(checked)} != "
            f"{sorted(expected)}; a member is missing or renamed"
        )


def _png_pixels(data: bytes) -> tuple[int, int, bytes, int]:
    """Unfiltered samples of a PNG, for pixel-level refusals.

    Shipped rasters are 8- or 16-bit RGB/RGBA; 16-bit sources (the web
    icon ladder) decode by keeping the high byte of each sample. Any
    other bit depth, or a palette layout, refuses here, so a new sample
    format must extend the helper rather than ride past the pixel checks.
    """
    (width, height), bit_depth, color_type = _png_info(data)
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color_type]
    assert bit_depth in (8, 16), f"bit depth {bit_depth} not decoded by the pixel helper"
    assert color_type != 3, "palette PNG not decoded by the pixel helper"
    ihdr = next(payload for ctype, payload in _png_chunks(data) if ctype == b"IHDR")
    assert ihdr[12] == 0, "interlaced PNG not decoded by the pixel helper"
    bytes_per_sample = bit_depth // 8
    stride = width * channels * bytes_per_sample
    filter_bytes = channels * bytes_per_sample
    raw = zlib.decompress(
        b"".join(payload for ctype, payload in _png_chunks(data) if ctype == b"IDAT")
    )
    out = bytearray()
    previous = bytearray(stride)
    position = 0

    def paeth(left: int, up: int, up_left: int) -> int:
        estimate = left + up - up_left
        pa, pb, pc = abs(estimate - left), abs(estimate - up), abs(estimate - up_left)
        if pa <= pb and pa <= pc:
            return left
        return up if pb <= pc else up_left

    for _row in range(height):
        filter_type = raw[position]
        position += 1
        line = bytearray(raw[position : position + stride])
        position += stride
        for index in range(stride):
            left = line[index - filter_bytes] if index >= filter_bytes else 0
            up = previous[index]
            up_left = previous[index - filter_bytes] if index >= filter_bytes else 0
            if filter_type == 1:
                line[index] = (line[index] + left) & 0xFF
            elif filter_type == 2:
                line[index] = (line[index] + up) & 0xFF
            elif filter_type == 3:
                line[index] = (line[index] + (left + up) // 2) & 0xFF
            elif filter_type == 4:
                line[index] = (line[index] + paeth(left, up, up_left)) & 0xFF
            elif filter_type != 0:
                raise ValueError(f"unknown PNG filter {filter_type}")
        out += line
        previous = line
    if bytes_per_sample == 2:
        out = out[0::2]
    return width, height, bytes(out), channels


def _palette_fringed(data: bytes) -> int:
    """Count palette texels with alpha 0 carrying a bright PLTE colour.

    Decodes the (non-interlaced, 8-bit) palette raster the way a browser
    does: each sample is a PLTE index, tRNS gives per-index alpha (missing
    entries are opaque). Raises ``ValueError`` for an index past PLTE, a
    tRNS longer than PLTE, or a layout this decoder is not written for, so
    a new palette shape refuses instead of riding past the fringe check.
    """
    (width, height), bit_depth, color_type = _png_info(data)
    assert color_type == 3, "palette helper called on a non-palette PNG"
    assert bit_depth == 8, f"palette bit depth {bit_depth} not decoded by the palette helper"
    ihdr = next(payload for ctype, payload in _png_chunks(data) if ctype == b"IHDR")
    assert ihdr[12] == 0, "interlaced palette PNG not decoded by the palette helper"
    palette: bytes = b""
    transparency: bytes = b""
    for ctype, payload in _png_chunks(data):
        if ctype == b"PLTE":
            palette = payload
        elif ctype == b"tRNS":
            transparency = payload
    if not palette or len(palette) % 3:
        raise ValueError("palette PNG without a PLTE of whole RGB entries")
    entries = len(palette) // 3
    if entries > 256:
        raise ValueError(f"PLTE has {entries} entries, past the 256 a byte index names")
    if len(transparency) > entries:
        raise ValueError(f"tRNS has {len(transparency)} alphas for {entries} palette entries")
    raw = zlib.decompress(b"".join(p for t, p in _png_chunks(data) if t == b"IDAT"))
    fringed = 0
    previous = bytearray(width)
    position = 0
    for _row in range(height):
        filter_type = raw[position]
        position += 1
        line = bytearray(raw[position : position + width])
        position += width
        for index in range(width):
            left = line[index - 1] if index else 0
            up = previous[index]
            up_left = previous[index - 1] if index else 0
            if filter_type == 1:
                line[index] = (line[index] + left) & 0xFF
            elif filter_type == 2:
                line[index] = (line[index] + up) & 0xFF
            elif filter_type == 3:
                line[index] = (line[index] + (left + up) // 2) & 0xFF
            elif filter_type == 4:
                estimate = left + up - up_left
                pa, pb, pc = abs(estimate - left), abs(estimate - up), abs(estimate - up_left)
                predictor = left if pa <= pb and pa <= pc else up if pb <= pc else up_left
                line[index] = (line[index] + predictor) & 0xFF
            elif filter_type != 0:
                raise ValueError(f"unknown PNG filter {filter_type}")
        for palette_index in line:
            if palette_index >= entries:
                raise ValueError(f"palette index {palette_index} past PLTE ({entries} entries)")
            alpha = transparency[palette_index] if palette_index < len(transparency) else 255
            red, green, blue = palette[palette_index * 3 : palette_index * 3 + 3]
            if alpha == 0 and max(red, green, blue) > 1:
                fringed += 1
        previous = line
    return fringed


def _assert_palette_indices_in_range(data: bytes, where: str) -> None:
    """Every decoded palette index names a PLTE entry.

    Non-interlaced 8-bit only (the shipped palette shape): an index past
    PLTE has no colour in any decoder, so it refuses by name here
    instead of only inside the fringe counter.
    """
    (width, height), bit_depth, color_type = _png_info(data)
    assert color_type == 3 and bit_depth == 8, f"{where}: palette index check needs 8-bit palette"
    ihdr = next(payload for ctype, payload in _png_chunks(data) if ctype == b"IHDR")
    assert ihdr[12] == 0, f"{where}: interlaced palette index check not written"
    palette = next(payload for ctype, payload in _png_chunks(data) if ctype == b"PLTE")
    entries = len(palette) // 3
    raw = zlib.decompress(b"".join(p for t, p in _png_chunks(data) if t == b"IDAT"))
    previous = bytearray(width)
    position = 0
    for _row in range(height):
        filter_type = raw[position]
        position += 1
        line = bytearray(raw[position : position + width])
        position += width
        for index in range(width):
            left = line[index - 1] if index else 0
            up = previous[index]
            up_left = previous[index - 1] if index else 0
            if filter_type == 1:
                line[index] = (line[index] + left) & 0xFF
            elif filter_type == 2:
                line[index] = (line[index] + up) & 0xFF
            elif filter_type == 3:
                line[index] = (line[index] + (left + up) // 2) & 0xFF
            elif filter_type == 4:
                estimate = left + up - up_left
                pa, pb, pc = abs(estimate - left), abs(estimate - up), abs(estimate - up_left)
                predictor = left if pa <= pb and pa <= pc else up if pb <= pc else up_left
                line[index] = (line[index] + predictor) & 0xFF
            elif filter_type != 0:
                raise ValueError(f"unknown PNG filter {filter_type}")
        for palette_index in line:
            assert palette_index < entries, (
                f"{where}: palette index {palette_index} past PLTE ({entries} entries)"
            )


def _pixel(data: bytes, width: int, channels: int, x: int, y: int) -> tuple[int, ...]:
    start = (y * width + x) * channels
    return tuple(data[start : start + channels])


def _trns_fringed(data: bytes) -> int:
    """Count texels a ``tRNS`` colour makes transparent carrying that colour.

    RGB (colour type 2) and grey (0) PNGs have no alpha channel: the
    single ``tRNS`` sample is the transparent colour, and filtering
    bleeds exactly that colour when a neighbouring texel matches it.
    Grey+alpha (4) needs no helper (grey under alpha 0 is read from the
    raster by the RGBA branch). Raises ``ValueError`` for a layout this
    decoder is not written for, so a new shape refuses, not skips. The
    comparison is at sample depth: 16-bit samples compare as 16-bit
    fields, 8-bit in the file's stored (zero-extended) field.
    """
    (width, height), bit_depth, color_type = _png_info(data)
    assert color_type in (0, 2), "tRNS helper called on a non-tRNS PNG"
    ihdr = next(payload for ctype, payload in _png_chunks(data) if ctype == b"IHDR")
    assert ihdr[12] == 0, "interlaced tRNS PNG not decoded by the tRNS helper"
    transparency = next((p for t, p in _png_chunks(data) if t == b"tRNS"), None)
    if transparency is None:
        return 0
    if color_type == 2:
        assert len(transparency) == 6, f"RGB tRNS length {len(transparency)} != 6"
        transparent = struct.unpack(">HHH", transparency)
    else:
        assert len(transparency) == 2, f"grey tRNS length {len(transparency)} != 2"
        transparent = struct.unpack(">H", transparency)
    raw = zlib.decompress(b"".join(p for t, p in _png_chunks(data) if t == b"IDAT"))
    channels = _PNG_CHANNELS[color_type]
    # _png_pixels keeps the high byte of 16-bit samples; compare here on
    # the stored fields so an 8-bit tRNS colour (zero-extended to 16 bits
    # in the chunk) matches an 8-bit texel exactly, never its neighbour.
    bytes_per_sample = 2 if bit_depth == 16 else 1
    stride = width * channels * bytes_per_sample
    if bit_depth == 8:
        # Stored fields are the 8-bit samples; the chunk zero-extends them.
        transparent = tuple(v & 0xFF for v in transparent)
    fringed = 0
    previous = bytearray(stride)
    position = 0
    filter_bytes = channels * bytes_per_sample
    for _row in range(height):
        filter_type = raw[position]
        position += 1
        line = bytearray(raw[position : position + stride])
        position += stride
        for index in range(stride):
            left = line[index - filter_bytes] if index >= filter_bytes else 0
            up = previous[index]
            up_left = previous[index - filter_bytes] if index >= filter_bytes else 0
            if filter_type == 1:
                line[index] = (line[index] + left) & 0xFF
            elif filter_type == 2:
                line[index] = (line[index] + up) & 0xFF
            elif filter_type == 3:
                line[index] = (line[index] + (left + up) // 2) & 0xFF
            elif filter_type == 4:
                estimate = left + up - up_left
                pa, pb, pc = abs(estimate - left), abs(estimate - up), abs(estimate - up_left)
                predictor = left if pa <= pb and pa <= pc else up if pb <= pc else up_left
                line[index] = (line[index] + predictor) & 0xFF
            elif filter_type != 0:
                raise ValueError(f"unknown PNG filter {filter_type}")
        for x in range(width):
            samples: list[int] = []
            for c in range(channels):
                start = (x * channels + c) * bytes_per_sample
                if bytes_per_sample == 2:
                    samples.append(struct.unpack(">H", bytes(line[start : start + 2]))[0])
                else:
                    samples.append(line[start])
            if tuple(samples) == transparent and max(transparent) > (1 if bit_depth == 8 else 257):
                fringed += 1
        previous = line
    return fringed


def _dib_fringed(payload: bytes, width: int, height: int) -> int:
    """Count DIB texels with alpha 0 carrying a bright BGRA colour.

    The ICO directory/centre checks read only the centre patch; a
    transparent border carrying the mark's colour fringes on every
    Windows taskbar render while its centre still matches. Same
    near-black residue allowance (every channel <= 1) as the PNG gate.
    """
    xor = payload[40 : 40 + width * height * 4]
    assert len(xor) == width * height * 4
    fringed = 0
    for index in range(width * height):
        blue, green, red, alpha = xor[index * 4 : index * 4 + 4]
        if alpha == 0 and max(red, green, blue) > 1:
            fringed += 1
    return fringed


def _centre_mean(data: bytes, width: int, height: int, channels: int) -> tuple[float, ...]:
    """Mean RGBA in an 8x8 patch at the exact centre, alpha defaulting opaque."""
    samples = [
        _pixel(data, width, channels, x, y)
        for y in range(height // 2 - 4, height // 2 + 4)
        for x in range(width // 2 - 4, width // 2 + 4)
    ]
    means = [sum(sample[k] for sample in samples) / len(samples) for k in range(channels)]
    while len(means) < 4:
        means.append(255.0)
    return tuple(means)


def _dib_centre_mean(payload: bytes, width: int, height: int) -> tuple[float, ...]:
    """Mean RGBA of a 32-bpp ICO DIB's centre patch (BGRA, bottom-up rows)."""
    xor = payload[40 : 40 + width * height * 4]
    assert len(xor) == width * height * 4

    def dib_pixel(x: int, y: int) -> tuple[int, ...]:
        bottom_row = height - 1 - y
        start = (bottom_row * width + x) * 4
        blue, green, red, alpha = xor[start : start + 4]
        return (red, green, blue, alpha)

    samples = [
        dib_pixel(x, y)
        for y in range(height // 2 - 4, height // 2 + 4)
        for x in range(width // 2 - 4, width // 2 + 4)
    ]
    return tuple(sum(sample[k] for sample in samples) / len(samples) for k in range(4))


def _centre_of_png(data: bytes) -> tuple[float, ...]:
    width, height, pixels, channels = _png_pixels(data)
    return _centre_mean(pixels, width, height, channels)


#: ``name="value"`` / ``name='value'`` attribute spellings in SVG text.
_SVG_ATTR_RE = re.compile(r"""([A-Za-z_][\w:.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')""")


def _svg_references(text: str) -> tuple[set[str], set[str], list[str]]:
    """(ids, internal refs, external refs) for one SVG text, quote-agnostic.

    Attribute values in single quotes are as legal XML as double ones,
    so the scans name both (and ``url( '...' )`` with spaces): a
    single-quoted ``href`` or ``id`` must not hide a reference the
    double-quote scan alone would miss. ``@import`` in a style block
    fetches outside the file without any ``url()``/``href`` at all, so
    it is an external reference by construction.
    """
    ids: set[str] = set()
    refs: set[str] = set()
    external: list[str] = []
    # Active/external headers no href scan names: a DOCTYPE can define an
    # external entity a renderer fetches, foreignObject embeds HTML
    # (<img src> inside it is outside this scan), event-handler attributes
    # run script, and a bare src names an <image> payload href-less
    # renderers honour. The one shipped <script> (promo reduced-motion
    # pause) is carved out by its caller, not here.
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        external.append("DOCTYPE/ENTITY")
    if "<foreignObject" in text:
        external.append("foreignObject")
    for match in _SVG_ATTR_RE.finditer(text):
        name = match.group(1)
        value = match.group(2) if match.group(2) is not None else match.group(3)
        if name == "id":
            ids.add(value)
        elif name.lower().startswith("on"):
            external.append(f"event-handler {name}")
        elif name.lower() in ("href", "xlink:href"):
            target = value.strip()
            if target.startswith("#"):
                refs.add(target[1:])
            elif not target.lower().startswith("data:"):
                external.append(target)
        elif name.lower() == "src":
            # A src attribute is never a paint server; on image/script it
            # names a payload outside the file exactly like an href.
            if value.strip():
                external.append(value.strip())
        elif name == "aria-labelledby":
            refs |= set(value.split())
    for url in re.findall(r"url\(\s*['\"]?([^'\")]+)['\"]?\s*\)", text):
        target = url.strip()
        if target.startswith("#"):
            refs.add(target[1:])
        elif not target.lower().startswith("data:"):
            external.append(target)
    if r"@import" in text:
        external.append("@import")
    return ids, refs, external


class TestSvg:
    """Shipped SVGs parse as XML (a truncated or mismatched tag refuses)."""

    def test_shipped_svgs_parse(self) -> None:
        svgs: list[Path] = []
        for root in (ASSETS, BRAND, PROMO):
            root_svgs = sorted(root.rglob("*.svg"))
            assert root_svgs, f"no SVGs under {root}"
            svgs.extend(root_svgs)
        assert len(svgs) >= 10
        for path in svgs:
            parser = ParserCreate()
            parser.Parse(path.read_bytes(), True)

    def test_svg_internal_references_resolve(self) -> None:
        # Shipped SVGs are self-contained: a dangling ``url(#x)``/``href="#x"``
        # renders that shape invisible and an external href fetches (or
        # fails) outside the package, silently on both counts. The animated
        # cartoon also names its title/desc via aria-labelledby.
        checked = 0
        for root in (ASSETS, BRAND, PROMO):
            for path in sorted(root.rglob("*.svg")):
                text = path.read_text(encoding="utf-8")
                ids, refs, external = _svg_references(text)
                assert refs <= ids, f"{path}: dangling internal references {sorted(refs - ids)}"
                # promo/espresso.svg ships one inline <script> that only
                # pauses animation for reduced-motion (inert as <img>,
                # live as <object>, which assets/index.html uses for it).
                # It is the sole scripted SVG allowed, and only in that
                # exact harmless form; any other <script> refuses.
                if path == PROMO / "espresso.svg":
                    assert text.count("<script") == 1 and "pauseAnimations" in text, (
                        f"{path}: espresso.svg script is not the reduced-motion pause"
                    )
                    # The script element itself is the carve-out: strip
                    # it, then every other reference check runs unchanged.
                    text = re.sub(r"<script>.*?</script>", "", text, flags=re.DOTALL)
                    ids, refs, external = _svg_references(text)
                    assert refs <= ids, f"{path}: dangling internal references {sorted(refs - ids)}"
                else:
                    assert "<script" not in text, f"{path}: ships an inline <script>"
                assert not external, f"{path}: external references {external}"
                # A CSS ``url(...)`` paint server names no href; an external
                # one (a webfont, a pattern image) fetches outside the
                # package exactly like an external href does. Quoted and
                # bare forms both count; only ``#fragment`` paints and
                # ``data:`` payloads stay inside the file.
                # (external CSS url()/@import forms are in `external` above,
                # via _svg_references.)
                # Duplicate ids make every url(#x)/href=#x paint resolution
                # order-dependent (browsers take the first), so a second
                # definition silently wins over the first.
                id_list = [
                    m.group(2) if m.group(2) is not None else m.group(3)
                    for m in _SVG_ATTR_RE.finditer(text)
                    if m.group(1) == "id"
                ]
                assert len(id_list) == len(set(id_list)), f"{path}: duplicate id attributes"
                checked += 1
        assert checked >= 10, f"only {checked} SVGs checked; the tree moved"

    def test_svg_reference_hand_fixtures_trip_the_refusals(self) -> None:
        # Single-quoted attributes, spaced url(), and @import are legal
        # spellings the double-quote-only scan missed: each must name
        # the external/dangling reference, and the internal control
        # (single-quoted id + href) must resolve.
        _ids, refs, external = _svg_references(
            "<svg width='10' height='10'><image href='evil.png'/></svg>"
        )
        assert external == ["evil.png"] and not refs
        _ids, refs, external = _svg_references(
            '<svg width="10" height="10"><rect fill="url( \'https://evil/x.svg#p\' )"/></svg>'
        )
        assert external == ["https://evil/x.svg#p"]
        _ids, refs, external = _svg_references(
            '<svg width="10" height="10"><style>@import "https://evil/x.css";</style></svg>'
        )
        assert external == ["@import"]
        ids, refs, external = _svg_references(
            "<svg width='10' height='10'><defs><g id='a'/></defs><use href='#a'/></svg>"
        )
        assert ids == {"a"} and refs == {"a"} and not external
        _ids, refs, _external = _svg_references(
            '<svg width="10" height="10"><use xlink:href="#missing"/></svg>'
        )
        assert refs == {"missing"}
        # Header/active forms the href scan alone missed: an event
        # handler runs script, a DOCTYPE entity fetches, foreignObject
        # embeds HTML, and a bare src names an outside payload.
        _ids, _refs, external = _svg_references('<svg width="10" height="10" onload="alert(1)"/>')
        assert external == ["event-handler onload"], external
        _ids, _refs, external = _svg_references(
            '<!DOCTYPE svg [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
            '<svg width="10" height="10"><text>&x;</text></svg>'
        )
        assert external == ["DOCTYPE/ENTITY"], external
        _ids, _refs, external = _svg_references(
            '<svg width="10" height="10"><foreignObject><img src="evil.png"/></foreignObject></svg>'
        )
        assert "foreignObject" in external and "evil.png" in external, external
        _ids, _refs, external = _svg_references(
            '<svg width="10" height="10"><image src="evil.png"/></svg>'
        )
        assert external == ["evil.png"], external
        _ids, _refs, external = _svg_references(
            '<svg width="10" height="10"><a href="javascript:alert(1)"><rect width="1" height="1"/></a></svg>'
        )
        assert external == ["javascript:alert(1)"], external

    def test_every_shipped_svg_has_an_accessible_name(self) -> None:
        # Every shipped SVG is an image (WCAG 1.1.1): an inline <img> or
        # <object> wrapper can name it, but a standalone SVG opened or
        # embedded directly must name itself, like its siblings do. It is
        # also a standalone document (WCAG 3.1.1), so its root names the
        # language xml:lang="en", the only conforming form on <svg> (the
        # theme/progress exports already ship it).
        checked = 0
        for root in (ASSETS, BRAND, PROMO):
            for path in sorted(root.rglob("*.svg")):
                text = path.read_text(encoding="utf-8")
                assert 'role="img"' in text, f"{path}: svg has no role=img"
                assert 'aria-label="' in text or 'aria-labelledby="' in text, (
                    f"{path}: svg has no accessible name"
                )
                root_tag = re.search(r"<svg[^>]*>", text)
                assert root_tag and 'xml:lang="en"' in root_tag.group(0), (
                    f"{path}: svg root has no xml:lang=en"
                )
                checked += 1
        # Non-vacuity, as in the sibling XML test: a renamed asset root
        # would otherwise pass this loop having checked nothing.
        assert checked >= 10, f"only {checked} SVGs checked; the tree moved"


class TestHtmlReferences:
    """Local references and declared sizes in the shipped preview pages."""

    def test_assets_index_references_resolve_and_match(self) -> None:
        html = (ASSETS / "index.html").read_text(encoding="utf-8")
        checked = 0
        for tag in re.findall(r"<img[^>]*>", html):
            src = re.search(r'src="([^"]+)"', tag)
            assert src, f"img without src: {tag[:80]}"
            target = src.group(1)
            if target.startswith(("http://", "https://", "data:", "#")):
                continue
            path = ASSETS / target
            assert path.is_file(), f"assets/index.html references missing {target!r}"
            _assert_case_exact(path)
            width = re.search(r'\bwidth="(\d+)"', tag)
            height = re.search(r'\bheight="(\d+)"', tag)
            assert width and height, f"img {target!r} declares no width/height"
            assert _image_size(path) == (int(width.group(1)), int(height.group(1))), (
                f"img {target!r}: attributes say {width.group(1)}x{height.group(1)}, "
                f"file is {_image_size(path)}"
            )
            checked += 1
        for srcset in re.findall(r'srcset="([^"]+)"', html):
            for candidate in srcset.split(","):
                target = candidate.strip().split()[0] if candidate.strip() else ""
                if not target or target.startswith(("http://", "https://", "data:", "#")):
                    continue
                assert (ASSETS / target).is_file(), f"srcset references missing {target!r}"
                _assert_case_exact(ASSETS / target)
                checked += 1
        # Non-img local references carry the hero animation and its still:
        # a missing or wrong-case target there is a broken hero, not a
        # missing thumbnail, so they get the same resolve check plus the
        # size the page declares for the object.
        for tag in re.findall(r"<object[^>]*>", html):
            data = re.search(r'data="([^"]+)"', tag)
            assert data, f"object without data: {tag[:80]}"
            target = data.group(1)
            if target.startswith(("http://", "https://", "data:", "#")):
                continue
            path = ASSETS / target
            assert path.is_file(), f"assets/index.html object references missing {target!r}"
            _assert_case_exact(path)
            width = re.search(r'\bwidth="(\d+)"', tag)
            height = re.search(r'\bheight="(\d+)"', tag)
            assert width and height, f"object {target!r} declares no width/height"
            assert _image_size(path) == (int(width.group(1)), int(height.group(1))), (
                f"object {target!r}: attributes say {width.group(1)}x{height.group(1)}"
            )
            checked += 1
        for href in re.findall(r'<a[^>]*href="([^"]+)"', html):
            if href.startswith(("http://", "https://", "data:", "#", "mailto:")):
                continue
            path = ASSETS / href
            assert path.is_file(), f"assets/index.html link references missing {href!r}"
            _assert_case_exact(path)
            checked += 1
        assert checked >= 10, f"only {checked} local references checked; the page moved"

    def test_preview_pages_local_references_resolve(self) -> None:
        # Every local reference form a preview page can carry (link href,
        # script src, object data, media src/poster, CSS url()) must
        # resolve case-exactly: a renamed file in any one of them is a
        # broken favicon/hero/font, and the img/object/a loops above
        # never saw link/script/CSS references at all.
        checked = 0
        for page, base in ((ASSETS / "index.html", ASSETS), (BRAND / "index.html", BRAND)):
            html = page.read_text(encoding="utf-8")
            targets = (
                re.findall(r'<link[^>]*href="([^"]+)"', html)
                + re.findall(r'<script[^>]*src="([^"]+)"', html)
                + re.findall(r'<(?:source|video|audio|embed|iframe)[^>]*src="([^"]+)"', html)
                + re.findall(r'<video[^>]*poster="([^"]+)"', html)
                + re.findall(r"url\(\s*['\"]?([^'\")]+)['\"]?\s*\)", html)
            )
            for srcset in re.findall(r'srcset="([^"]+)"', html):
                targets.extend(
                    candidate.strip().split()[0]
                    for candidate in srcset.split(",")
                    if candidate.strip()
                )
            for target in targets:
                if target.startswith(
                    ("http://", "https://", "//", "data:", "#", "mailto:", "javascript:")
                ):
                    continue
                ref = target.split("#")[0].split("?")[0]
                if not ref:
                    continue
                path = base / ref
                assert path.is_file(), f"{page} references missing {target!r}"
                _assert_case_exact(path)
                checked += 1
        assert checked >= 1, "no preview-page local references checked; the pages moved"

    def test_preview_pages_carry_the_brand_head(self) -> None:
        """Both preview pages name the espresso band, not the browser default.

        ``assets/index.html`` and the self-contained ``brand/index.html``
        previously shipped no favicon, no theme colour and no description,
        and sized headings off-scale (h2 at 1.125rem / 20px) with a 4px
        button radius against the shared 2px token. The head now paints
        from the documented brand tokens (``assets/README.md``: espresso
        #251814) and the type scale in ``rebrew.theme`` (title 1.5625rem,
        heading 1.171875rem), so the previews read as Rebrew with the
        logo removed from the tab.
        """
        assets_html = (ASSETS / "index.html").read_text(encoding="utf-8")
        brand_html = (BRAND / "index.html").read_text(encoding="utf-8")
        for name, html in (("assets/index.html", assets_html), ("brand/index.html", brand_html)):
            head = html[: html.find("</head>")]
            assert '<meta name="theme-color" content="#251814">' in head, name
            assert 'name="description"' in head, name
            assert 'rel="icon"' in head, name
            assert "h1{font-size:1.5625rem}" in head, name
            assert "h2{font-size:1.171875rem}" in head, name
        assert "border-radius:2px" in assets_html
        assert "border-radius:4px" not in assets_html
        assert "font-size:20px" not in brand_html[: brand_html.find("</head>")]
        assert 'property="og:image" content="social-light.png"' in assets_html
        assert 'name="twitter:card" content="summary_large_image"' in assets_html
        assert 'name="twitter:image" content="social-light.png"' in assets_html
        # The brand preview names its shipped preview.png the same way, so a
        # shared link carries the identity card instead of a crawler fallback.
        brand_head = brand_html[: brand_html.find("</head>")]
        assert 'property="og:image" content="preview.png"' in brand_head
        assert 'name="twitter:card" content="summary_large_image"' in brand_head
        assert 'name="twitter:image" content="preview.png"' in brand_head
        assert (BRAND / "preview.png").is_file()
        # The assets favicon resolves beside the page; the brand preview
        # stays self-contained, so its mark rides as a data URI.
        assert (ASSETS / "web/favicon.svg").is_file()
        assert 'href="web/favicon.svg"' in assets_html
        assert 'href="data:image/svg+xml;base64,' in brand_html[: brand_html.find("</head>")]
        # Landmarks (WCAG 1.3.1): the banner sits in <header>, the editions
        # in <main>, and every <section> is labelled by its heading so
        # screen-reader users can navigate by region. The assets preview
        # keeps its <main> grid; its one text link meets the 24px minimum
        # target (WCAG 2.5.8) with a visible focus ring (WCAG 2.4.7).
        assert "<header><h1>Rebrew editions</h1>" in brand_html
        assert "</header><main>" in brand_html
        assert brand_html.count("<section ") == 4
        assert 'aria-labelledby="brand-de"' in brand_html
        assert 'id="brand-de"' in brand_html
        assert "a{display:inline-flex;align-items:center;min-height:24px" in assets_html
        # Forced-colors (WCAG 1.4.11/2.4.7): the brand blue focus ring is
        # remapped away under WHCM, so both previews repaint it Highlight;
        # the assets page also keeps its one button and its light/dark
        # sections legible on the system Canvas.
        for name, html in (("assets/index.html", assets_html), ("brand/index.html", brand_html)):
            head = html[: html.find("</head>")]
            assert "@media (forced-colors: active)" in head, name
            assert "outline-color:Highlight" in head, name
        assert "button{background:ButtonFace;color:ButtonText" in assets_html
        assert "border-color:ButtonText" in assets_html
        assert "section{background:Canvas!important;color:CanvasText!important}" in assets_html

    def test_promo_readme_references_resolve(self) -> None:
        # promo/README.md is the page players land on from the root README:
        # its <picture>/<source srcset>, <img> fallback and markdown links
        # must resolve case-exactly beside it. The picture must offer the
        # still poster to reduced-motion users (WCAG 2.3.3) and name the
        # image for screen readers (WCAG 1.1.1): a <picture> whose chosen
        # source is the animated SVG cannot be paused, so the animated
        # cartoon is linked, not embedded (assets/index.html shows the
        # pausable <object> pattern).
        text = (PROMO / "README.md").read_text(encoding="utf-8")
        assert "<object " not in text, "promo README must not embed the unpausable animation"
        assert 'media="(prefers-reduced-motion: reduce)"' in text
        for img_tag in re.findall(r"<img[^>]*>", text):
            alt = re.search(r'\balt="([^"]+)"', img_tag)
            assert alt and alt.group(1).strip(), f"promo img without alt text: {img_tag[:80]}"
            # The poster is the page's first (largest) image: its declared
            # box must reserve the 1280x720 aspect before the PNG arrives,
            # or GitHub shifts the text below it when the image loads.
            width = re.search(r'\bwidth="(\d+)"', img_tag)
            height = re.search(r'\bheight="(\d+)"', img_tag)
            assert width and height, f"promo img declares no width/height: {img_tag[:80]}"
            assert (int(width.group(1)), int(height.group(1))) == (1280, 720), (
                f"promo img reserves {width.group(1)}x{height.group(1)}, not 1280x720"
            )
            # Same async decode the shipped preview pages declare: the
            # 283 KB poster must not block the main thread decoding on
            # the way to first paint.
            assert 'decoding="async"' in img_tag, f"promo img decodes synchronously: {img_tag[:80]}"
        checked = 0
        for tag in re.findall(r'<object[^>]*data="[^"]*"[^>]*>', text):
            data = re.search(r'data="([^"]+)"', tag)
            assert data, f"object without data: {tag[:80]}"
            path = PROMO / data.group(1)
            assert path.is_file(), f"promo/README.md object missing {data.group(1)!r}"
            _assert_case_exact(path)
            width = re.search(r'\bwidth="(\d+)"', tag)
            height = re.search(r'\bheight="(\d+)"', tag)
            assert width and height, "promo object declares no width/height"
            svg_w, svg_h = _image_size(path)
            assert int(width.group(1)) * svg_h == int(height.group(1)) * svg_w, (
                f"promo object {width.group(1)}x{height.group(1)} distorts {svg_w}x{svg_h}"
            )
            checked += 1
        for attr in ("srcset", "href"):
            for target_group in re.findall(attr + r'="([^"]+)"', text):
                for candidate in target_group.split(","):
                    target = candidate.strip().split()[0] if candidate.strip() else ""
                    if not target or target.startswith(("http://", "https://", "data:", "#")):
                        continue
                    path = PROMO / target
                    assert path.is_file(), f"promo/README.md {attr} missing {target!r}"
                    _assert_case_exact(path)
                    checked += 1
        for target in re.findall(r"\]\(([^)]+)\)", text):
            if target.startswith(("http://", "https://", "#")):
                continue
            path = PROMO / target
            assert path.is_file(), f"promo/README.md link missing {target!r}"
            _assert_case_exact(path)
            checked += 1
        assert checked >= 4, f"only {checked} promo references checked; the page moved"

    def test_readme_hero_references_match_shipped_files(self) -> None:
        # The root README hero is served from raw.githubusercontent URLs
        # naming these exact files; the <img> width reserves the layout
        # box. The URL file, the reserved width and the shipped pixels
        # must agree, or the hero distorts (or 404s) while every local
        # check passes. Height follows the same aspect as the file.
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        picture = re.search(r"<picture>(.*?)</picture>", text, re.DOTALL)
        assert picture, "README hero <picture> not found"
        block = picture.group(1)
        hero_urls = re.findall(r"https://raw\.githubusercontent\.com/[^\s\"']+", block)
        # Non-vacuity: an empty findall (renamed host, quoting change)
        # passed checking no URL at all.
        assert hero_urls, "README hero <picture> names no raw.githubusercontent URL"
        for url in hero_urls:
            rel = url.split("/main/", 1)[1]
            path = ROOT / rel
            assert path.is_file(), f"README hero URL names missing {rel!r}"
            _assert_case_exact(path)
        img = re.search(r"<img[^>]*>", block)
        assert img, "README hero has no <img> fallback"
        tag = img.group(0)
        src = re.search(r'src="([^"]+)"', tag)
        assert src, "README hero img has no src"
        rel = src.group(1).split("/main/", 1)[1]
        width_attr = re.search(r'\bwidth="(\d+)"', tag)
        height_attr = re.search(r'\bheight="(\d+)"', tag)
        assert width_attr and height_attr, "README hero img reserves no width/height"
        (file_w, file_h), _, _ = _png_info((ROOT / rel).read_bytes())
        # The declared box is the displayed size of the 1390x320 hero
        # (695x160, the file at half scale): pinning both dimensions
        # reserves the aspect before the PNG arrives instead of shifting
        # the first heading down when it loads.
        assert int(width_attr.group(1)) * file_h == int(height_attr.group(1)) * file_w, (
            f"README hero reserves {width_attr.group(1)}x{height_attr.group(1)} "
            f"for a {file_w}x{file_h} file"
        )
        assert int(width_attr.group(1)) <= file_w, (
            f"README hero reserves {width_attr.group(1)}px for a {file_w}px file"
        )
        assert file_w == 1390 and file_h == 320, f"{rel}: hero is {file_w}x{file_h}, not 1390x320"
        # The hero is the page's largest content image: high priority so
        # it is not queued behind below-fold art, async decode so its
        # 670 KB PNG does not block the main thread before first paint.
        # Same hints the preview pages declare on their hero images.
        assert 'fetchpriority="high"' in tag, "README hero is not prioritized for first paint"
        assert 'decoding="async"' in tag, "README hero decodes synchronously"

    def test_brand_index_embeds_match_their_attributes(self) -> None:
        # brand/index.html is a self-contained preview: every image is a data
        # URI, so nothing on disk backs it. The embedded PNG/SVG must still
        # decode and name the size its <img> attributes declare.
        html = (BRAND / "index.html").read_text(encoding="utf-8")
        tags = re.findall(r"<img[^>]*>", html)
        assert len(tags) >= 30, f"only {len(tags)} embedded imgs; the page shrank"
        for tag in tags:
            width = re.search(r'\bwidth="(\d+)"', tag)
            height = re.search(r'\bheight="(\d+)"', tag)
            assert width and height, f"img declares no width/height: {tag[:80]}"
            declared = (int(width.group(1)), int(height.group(1)))
            png = re.search(r'src="data:image/png;base64,([^"]+)"', tag)
            svg = re.search(r'src="data:image/svg\+xml;base64,([^"]+)"', tag)
            if png:
                raw_png = base64.b64decode(png.group(1))
                size, _, _ = _png_info(raw_png)
                assert size == declared, f"embedded PNG {size} != declared {declared}"
                _assert_png_conventions(raw_png, "brand/index.html embedded PNG")
            elif svg:
                raw = base64.b64decode(svg.group(1))
                ParserCreate().Parse(raw, True)
                svg_width, svg_height = _svg_root_size(raw)
                # Display sizes may downscale an SVG, but never distort it.
                assert declared[0] * svg_height == declared[1] * svg_width, (
                    f"embedded SVG {svg_width}x{svg_height} distorted by {declared}"
                )
            else:
                raise AssertionError(f"img is neither an embedded PNG nor SVG: {tag[:120]}")
        # Each embedded PNG is the shipped file's artwork: byte-equal for
        # the editions rendered beside the page, except the one preview
        # banner re-encoded at 1208x408, which must still be the banner
        # master's pixels (same aspect family, same centre colour). The
        # embedded SVGs are generator output (``translate(0 0) scale(...)``
        # wrappers) rather than copies of the Inkscape files beside them,
        # so size/colour checks above are their contract; byte identity
        # would refuse every shipped embed.
        on_disk_pngs = [path for root in (ASSETS, BRAND) for path in sorted(root.rglob("*.png"))]
        on_disk_bytes = {path.read_bytes() for path in on_disk_pngs}
        embedded_pngs = 0
        for tag in tags:
            match = re.search(r'src="data:image/png;base64,([^"]+)"', tag)
            if not match:
                continue
            payload = base64.b64decode(match.group(1))
            embedded_pngs += 1
            if payload in on_disk_bytes:
                continue
            width, height, pixels, channels = _png_pixels(payload)
            centre = _centre_mean(pixels, width, height, channels)
            matched = False
            for path in on_disk_pngs:
                candidate = path.read_bytes()
                (cand_w, cand_h), _, _ = _png_info(candidate)
                if width * cand_h != height * cand_w:
                    continue
                cand_centre = _centre_of_png(candidate)
                if all(abs(a - b) <= 2 for a, b in zip(centre, cand_centre, strict=True)):
                    matched = True
                    break
            assert matched, f"brand/index.html PNG embed ({width}x{height}) matches no shipped PNG"
        assert embedded_pngs >= 2, (
            f"only {embedded_pngs} embedded PNGs; identity check went vacuous"
        )


class TestPromoVideo:
    """The shipped promo matches the contract promo/README.md promises."""

    def _probe(self, name: str) -> dict[str, str]:
        # One probe per stream kind: fields merged across streams with
        # setdefault took codec_name/width from whichever stream ffprobe
        # printed first, so a file leading with audio would read its
        # video fields from nowhere (a KeyError, not a named refusal).
        if shutil.which("ffprobe") is None:
            pytest.skip(
                "SKIPPED-ffmpeg: ffprobe not on PATH "
                "(promo mp4 contract test skips; tests/test_asset_pipeline.py)"
            )

        def probe(selector: str, entries: str) -> dict[str, str]:
            raw = subprocess.run(
                [
                    "ffprobe",
                    "-v",
                    "error",
                    "-select_streams",
                    selector,
                    "-show_entries",
                    entries,
                    "-of",
                    "default=nw=1:nk=0",
                    str(PROMO / name),
                ],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            out: dict[str, str] = {}
            for line in raw.splitlines():
                if "=" in line:
                    key, value = line.split("=", 1)
                    out[key] = value
            return out

        video = probe(
            "v:0",
            "stream=codec_name,width,height,avg_frame_rate,nb_frames,"
            "color_primaries,color_transfer,color_space,color_range",
        )
        audio = probe("a:0", "stream=codec_name,sample_rate,channels")
        fields = {**video, "audio_codec": audio.get("codec_name", "")}
        fields["sample_rate"] = audio.get("sample_rate", "")
        fields["channels"] = audio.get("channels", "")
        duration_raw = subprocess.run(
            [
                "ffprobe",
                "-v",
                "error",
                "-show_entries",
                "format=duration",
                "-of",
                "default=nw=1:nk=0",
                str(PROMO / name),
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        for line in duration_raw.splitlines():
            if line.startswith("duration="):
                fields["duration"] = line.split("=", 1)[1]
        return fields

    def _assert_fully_decodable(self, name: str) -> None:
        # Header probes read the moov table, not the pictures: a truncated
        # or corrupt shipped mp4 still reports 240 frames and bt709 while
        # no player can decode the back half. Decode every frame and count
        # them (``nb_read_frames``, not ``nb_frames``) so a file that stops
        # at frame 83 refuses here, naming the file.
        if shutil.which("ffmpeg") is None or shutil.which("ffprobe") is None:
            pytest.skip(
                "SKIPPED-ffmpeg: ffmpeg/ffprobe not on PATH "
                "(promo mp4 decode test skips; tests/test_asset_pipeline.py)"
            )
        decode = subprocess.run(
            ["ffmpeg", "-v", "error", "-i", str(PROMO / name), "-f", "null", "-"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert decode.returncode == 0 and not decode.stderr.strip(), (
            f"{name}: does not decode cleanly: {decode.stderr.strip()[:300]}"
        )
        counted = subprocess.run(
            [
                "ffprobe",
                "-v",
                "error",
                "-select_streams",
                "v:0",
                "-count_frames",
                "-show_entries",
                "stream=nb_read_frames",
                "-of",
                "default=nw=1:nk=0",
                str(PROMO / name),
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        read_frames = {
            line.split("=", 1)[1]
            for line in counted.splitlines()
            if line.startswith("nb_read_frames=")
        }
        assert read_frames == {"240"}, (
            f"{name}: decoded {sorted(read_frames)} video frames, not 240"
        )

    def _assert_mp4_contract(self, name: str) -> None:
        self._assert_fully_decodable(name)
        fields = self._probe(name)
        assert fields["codec_name"] == "h264"
        assert (fields["width"], fields["height"]) == ("1280", "720")
        assert fields["avg_frame_rate"] == "24/1"
        assert fields["nb_frames"] == "240"
        assert fields["color_primaries"] == "bt709"
        assert fields["color_range"] == "tv"
        # The VUI fields must read back bt709: rebrew.mp4 shipped with
        # transfer=iec61966-2-1/matrix=unknown behind bt709 primaries, and
        # the old probe asked ffprobe for color_trc/colorspace, names it
        # silently omits, so the .get(..., "bt709") defaults always passed.
        assert fields["color_transfer"] == "bt709", fields
        assert fields["color_space"] == "bt709", fields
        assert fields["sample_rate"] == "48000"
        assert abs(float(fields["duration"]) - 10.0) <= 0.01

    def test_rebrew_mp4_contract(self) -> None:
        self._assert_mp4_contract("rebrew.mp4")

    def test_espresso_cartoon_mp4_contract(self) -> None:
        # Root README links this file as "Video with sound"; it shipped
        # with untagged colour (primaries/range unknown) while rebrew.mp4
        # is pinned bt709/tv, so players guessed its colour conversion.
        self._assert_mp4_contract("espresso-cartoon.mp4")

    def test_promo_mp4s_are_faststart(self) -> None:
        # Both shipped videos are linked for direct playback (README links
        # espresso-cartoon.mp4; promo/README.md plays rebrew.mp4), so the
        # moov atom must precede mdat or a player cannot start until the
        # whole file downloads. encode.sh pins +faststart for rebrew.mp4;
        # the cartoon, retagged in place after the fact, shipped its moov
        # at the end.
        for name in ("rebrew.mp4", "espresso-cartoon.mp4"):
            data = (PROMO / name).read_bytes()
            moov = data.find(b"moov")
            mdat = data.find(b"mdat")
            assert moov != -1 and mdat != -1, f"{name}: missing moov/mdat atom"
            assert moov < mdat, f"{name}: moov follows mdat; the file cannot stream"

    def test_blend_sources_decompress_to_the_pinned_blender_version(self) -> None:
        # The .blend files are the native sources every rendered promo PNG
        # and mp4 derives from, but nothing opened them: a truncated or
        # foreign file at a .blend path shipped undetected. Each shipped
        # source is a zstd frame whose payload is a Blender file of the
        # version promo/README.md pins (5.3.1).
        blends = sorted(PROMO.glob("*.blend")) + sorted(BRAND.rglob("*.blend"))
        assert blends, "no .blend sources found; the tree moved"
        for path in blends:
            raw = zstd.decompress(path.read_bytes())
            assert raw.startswith(b"BLENDER"), f"{path}: decompresses to non-Blender bytes"
            assert b"v0503" in raw[:20], f"{path}: not a Blender 5.3 file: {raw[:20]!r}"

    def test_espresso_wav_source_contract(self) -> None:
        # encode.sh mixes this file; a wrong-rate or stereo replacement would
        # only surface as a wrong pitch/channel count in the shipped mp4.
        with wave.open(str(PROMO / "espresso.wav")) as wav:
            assert wav.getnchannels() == 1
            assert wav.getframerate() == 48000
            assert wav.getcomptype() == "NONE"
            assert wav.getnframes() == 480000  # exactly 10 s at 48 kHz
            # Header params alone pass a wav whose data chunk was truncated
            # after the header was written: every declared frame must read.
            frames = wav.readframes(wav.getnframes())
            assert len(frames) == 480000 * wav.getsampwidth() * wav.getnchannels(), (
                "espresso.wav data chunk is shorter than its header declares"
            )

    def test_encode_script_stages_validates_and_publishes_atomically(self) -> None:
        script = (PROMO / "encode.sh").read_text(encoding="utf-8")
        assert "mktemp" in script, "encode must stage to a temp file first"
        assert 'mv "${staged}" "${dest}"' in script, "publish must be one rename"
        assert "ffprobe" in script, "staged output must be probed before publish"
        assert "color_transfer,color_space" in script, (
            "probe must ask for the ffprobe field names it reads back"
        )
        assert "h264_metadata=colour_primaries=1" in script, (
            "encode must pin the H.264 VUI; setparams/container tags alone do not"
        )
        assert '"${_size}" = "1280x720"' in script and "probe_w_h" in script, (
            "encode must refuse wrong-size frames by name before staging, "
            "not let the scaler/xfade generic-fail or substitute silently"
        )
        assert 'die "espresso.wav is' in script, (
            "encode must refuse an off-contract soundtrack before mixing, "
            "not silently resample it to 48 kHz mono"
        )
        assert "pcm_s16le" in script, (
            "encode must pin the WAV codec, not only its rate/channels: a "
            "float or compressed mix at 48 kHz mono is a different source"
        )
        assert "-count_frames" in script and "nb_read_frames" in script, (
            "staged validation must count read frames, not the header "
            "nb_frames a truncated encode still claims"
        )
        assert "exit 130" in script and "exit 143" in script, (
            "INT/TERM traps must exit after removing the staged file, "
            "not resume a half-finished encode"
        )
        # The old in-place form encoded straight onto rebrew.mp4; the staged
        # form must name only the temp file as an output.
        for line in script.splitlines():
            if "ffmpeg" in line and "rebrew.mp4" in line and '"${staged}"' not in line:
                raise AssertionError(f"ffmpeg writes the destination directly: {line}")

    def test_encode_pins_reproducible_clock_locale_and_toolchain(self) -> None:
        # mtime-derived SOURCE_DATE_EPOCH recorded checkout time (git sets
        # mtimes to checkout time), so two clean encodes differed; the
        # shipped encode must default to 0, honour an explicit epoch, and
        # pin TZ/LC_ALL like Makefile build / ci_uv_sync.sh do.
        script = (PROMO / "encode.sh").read_text(encoding="utf-8")
        assert "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0}" in script
        assert "stat -c %Y" not in script and "stat -f %m" not in script, (
            "encode epoch must not derive from file mtimes (checkout time)"
        )
        assert "TZ=UTC" in script and "LC_ALL=C" in script
        # Floating encoder warning: the shipped Lavf60.16.100 (ffmpeg 6.1)
        # toolchain must be named so a distro bump is visible, not silent.
        assert "Lavf60.16.100" in script and "ffmpeg version 6.1" in script

    def test_encode_refuses_partial_frame_sequence(self, tmp_path: Path) -> None:
        if shutil.which("ffmpeg") is None or shutil.which("ffprobe") is None:
            pytest.skip(
                "SKIPPED-ffmpeg: ffmpeg/ffprobe not on PATH "
                "(promo encode refusal test skips; tests/test_asset_pipeline.py)"
            )
        shutil.copy(PROMO / "encode.sh", tmp_path / "encode.sh")
        shutil.copy(PROMO / "end-card.png", tmp_path / "end-card.png")
        shutil.copy(PROMO / "espresso.wav", tmp_path / "espresso.wav")
        last_good = tmp_path / "rebrew.mp4"
        last_good.write_bytes(b"LASTGOOD")
        frames = tmp_path / "frames"
        frames.mkdir()
        for index in (1, 2, 3):
            subprocess.run(
                [
                    "ffmpeg",
                    "-v",
                    "error",
                    "-y",
                    "-f",
                    "lavfi",
                    "-i",
                    "color=c=red:s=1280x720:d=1",
                    "-frames:v",
                    "1",
                    str(frames / f"frame-{index:06d}.png"),
                ],
                check=True,
            )
        result = subprocess.run(
            ["/bin/sh", "./encode.sh"],
            check=False,
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode != 0
        assert "missing frames/frame-000004.png" in result.stderr
        assert last_good.read_bytes() == b"LASTGOOD", "a refused encode replaced the shipped video"
