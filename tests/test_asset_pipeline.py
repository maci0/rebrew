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


def _hand_png(width: int, height: int) -> bytes:
    """One hand-written 8-bit RGBA PNG fixture (independent of any encoder)."""

    def chunk(tag: bytes, payload: bytes) -> bytes:
        return (
            struct.pack(">I", len(payload))
            + tag
            + payload
            + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)
        )

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    raw = b"".join(b"\x00" + b"\x00\x00\x00\xff" * width for _ in range(height))
    return (
        _PNG_SIGNATURE
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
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
        profile = zlib.decompress(rest[1:])
    except zlib.error:
        return False
    if len(profile) < 132 or profile[16:20] != b"RGB ":
        return False
    (count,) = struct.unpack(">I", profile[128:132])
    tags: dict[bytes, bytes] = {}
    for index in range(count):
        entry = profile[132 + index * 12 : 144 + index * 12]
        if len(entry) != 12:
            return False
        signature = entry[:4]
        offset, size = struct.unpack(">II", entry[4:12])
        tags[signature] = profile[offset : offset + size]
    for signature, expected_tail in _SRGB_XYZ.items():
        value = tags.get(signature, b"")
        # XYZType: signature + reserved + three s15Fixed16 values.
        if len(value) != 20 or value[8:20] != expected_tail:
            return False
    return True


_DOCS_PNG = ROOT / "docs" / "mascot.png"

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
    declared = False
    for ctype, payload in chunk_list:
        if ctype in (b"tEXt", b"zTXt", b"iTXt"):
            # Compressed (zTXt) and UTF-8/translated (iTXt) text carry the
            # same keys a tEXt does; checking tEXt alone let a zTXt ``File``
            # chunk smuggle the author's absolute path past the gate.
            key, _sep, text = _text_chunk_key_value(ctype, payload)
            assert key not in {
                b"File",
                b"Date",
                b"Time",
                b"date:create",
                b"date:modify",
                b"date:timestamp",
            }, f"{where}: ships author-path/timestamp {ctype!r} {key!r}"
            assert b"/home/" not in text and b"\\Users\\" not in text, (
                f"{where}: {ctype!r} {key!r} embeds an author path"
            )
        elif ctype == b"eXIf":
            # EXIF rides beside the pixels (Blender ships a resolution-only
            # block): no shipped file needs camera/body/software history, and
            # a string field there can embed the same author path unchecked.
            assert b"/home/" not in payload and b"\\Users\\" not in payload, (
                f"{where}: eXIf embeds an author path"
            )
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
            (gamma,) = struct.unpack(">I", payload)
            assert gamma == _SRGB_GAMA, f"{where}: gAMA {gamma} is not the sRGB 45455"
        elif ctype == b"cHRM":
            assert payload == _SRGB_CHRM, f"{where}: cHRM is not the sRGB primaries"
        elif ctype == b"cICP":
            # colour_primaries=BT709(1), transfer=sRGB(13), matrix=RGB(0), full/tv range
            assert len(payload) == 4 and payload[:3] == b"\x01\x0d\x00", (
                f"{where}: cICP {payload.hex()} does not name BT.709/sRGB"
            )
            declared = True
    assert declared, f"{where}: no sRGB/cICP colour declaration; decoders guess the transfer"


def _text_chunk_key_value(ctype: bytes, payload: bytes) -> tuple[bytes, bytes, bytes]:
    """(key, separator, text) for a tEXt/zTXt/iTXt payload, decompressed.

    zTXt is ``keyword NUL compression(0) compressed-text``; iTXt is
    ``keyword NUL compression-flag compression-method language-tag NUL
    translated-keyword NUL text`` (UTF-8). A malformed compressed chunk
    refuses rather than passing unchecked.
    """
    key, separator, rest = payload.partition(b"\x00")
    if ctype == b"zTXt":
        if not separator or not rest or rest[0] != 0:
            raise AssertionError(f"malformed zTXt chunk for key {key!r}")
        try:
            text = zlib.decompress(rest[1:])
        except zlib.error as exc:
            raise AssertionError(f"zTXt {key!r} does not inflate: {exc}") from exc
        return key, separator, text
    if ctype == b"iTXt":
        # Skip flags/method, language and translated keyword; what remains
        # is the (possibly compressed) text, as UTF-8 bytes.
        if not separator or len(rest) < 2:
            raise AssertionError(f"malformed iTXt chunk for key {key!r}")
        compressed, remainder = rest[0] == 1, rest[2:]
        _language, sep2, remainder = remainder.partition(b"\x00")
        _translated, sep3, text = remainder.partition(b"\x00")
        if not sep2 or not sep3:
            raise AssertionError(f"malformed iTXt chunk for key {key!r}")
        if compressed:
            try:
                text = zlib.decompress(text)
            except zlib.error as exc:
                raise AssertionError(f"iTXt {key!r} does not inflate: {exc}") from exc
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
            parts = viewbox.split()
            if len(parts) == 4:
                try:
                    vb_width, vb_height = float(parts[2]), float(parts[3])
                except ValueError:
                    vb_width = vb_height = 0.0
                if (
                    vb_width > 0
                    and vb_height > 0
                    and int(width) * vb_height != int(height) * vb_width
                ):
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
        def chunk(tag: bytes, payload: bytes) -> bytes:
            return (
                struct.pack(">I", len(payload))
                + tag
                + payload
                + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)
            )

        ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
        raw = b"\x00\x00\x00\x00\xff"
        data = (
            _PNG_SIGNATURE
            + chunk(b"IHDR", ihdr)
            + chunk(b"sRGB", b"\x03")
            + chunk(b"gAMA", struct.pack(">I", _SRGB_GAMA))
            + chunk(b"tEXt", b"File\x00/home/someone/project/scene.blend")
            + chunk(b"IDAT", zlib.compress(raw))
            + chunk(b"IEND", b"")
        )
        with pytest.raises(AssertionError, match="author-path"):
            _assert_png_conventions(data, "fixture.png")

    def test_wrong_srgb_intent_fixture_is_refused(self) -> None:
        def chunk(tag: bytes, payload: bytes) -> bytes:
            return (
                struct.pack(">I", len(payload))
                + tag
                + payload
                + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)
            )

        ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
        data = (
            _PNG_SIGNATURE
            + chunk(b"IHDR", ihdr)
            + chunk(b"sRGB", b"\x00")
            + chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00\xff"))
            + chunk(b"IEND", b"")
        )
        with pytest.raises(AssertionError, match="rendering intent"):
            _assert_png_conventions(data, "fixture.png")

    def test_non_srgb_iccp_profile_fixture_is_refused(self) -> None:
        def chunk(tag: bytes, payload: bytes) -> bytes:
            return (
                struct.pack(">I", len(payload))
                + tag
                + payload
                + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)
            )

        ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
        bogus_profile = b"bogus-not-an-icc-profile"
        iccp = b"Embedded Profile\x00\x00" + zlib.compress(bogus_profile)
        data = (
            _PNG_SIGNATURE
            + chunk(b"IHDR", ihdr)
            + chunk(b"sRGB", b"\x03")
            + chunk(b"iCCP", iccp)
            + chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00\xff"))
            + chunk(b"IEND", b"")
        )
        with pytest.raises(AssertionError, match="iCCP profile"):
            _assert_png_conventions(data, "fixture.png")

    def test_late_colour_chunk_fixture_is_refused(self) -> None:
        def chunk(tag: bytes, payload: bytes) -> bytes:
            return (
                struct.pack(">I", len(payload))
                + tag
                + payload
                + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)
            )

        ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
        data = (
            _PNG_SIGNATURE
            + chunk(b"IHDR", ihdr)
            + chunk(b"sRGB", b"\x03")
            + chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00\xff"))
            + chunk(b"gAMA", struct.pack(">I", _SRGB_GAMA))
            + chunk(b"IEND", b"")
        )
        with pytest.raises(AssertionError, match="follows IDAT"):
            _assert_png_conventions(data, "fixture.png")

    def test_compressed_text_hand_fixtures_trip_the_path_refusal(self) -> None:
        # zTXt/iTXt carry the same author-path keys as tEXt, compressed or
        # UTF-8: a zTXt ``File`` naming /home/... must refuse like the tEXt
        # control, and a benign zTXt Comment must pass.
        def chunk(tag: bytes, payload: bytes) -> bytes:
            return (
                struct.pack(">I", len(payload))
                + tag
                + payload
                + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)
            )

        def text_png(extra: bytes) -> bytes:
            ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
            return (
                _PNG_SIGNATURE
                + chunk(b"IHDR", ihdr)
                + chunk(b"sRGB", b"\x03")
                + extra
                + chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00\xff"))
                + chunk(b"IEND", b"")
            )

        ztxt_file = chunk(b"zTXt", b"File\x00\x00" + zlib.compress(b"/home/someone/scene.blend"))
        with pytest.raises(AssertionError, match="author-path"):
            _assert_png_conventions(text_png(ztxt_file), "fixture.png")
        itxt_file = chunk(b"iTXt", b"File\x00\x00\x00\x00\x00/home/someone/scene.blend")
        with pytest.raises(AssertionError, match="author-path"):
            _assert_png_conventions(text_png(itxt_file), "fixture.png")
        ztxt_ok = chunk(b"zTXt", b"Comment\x00\x00" + zlib.compress(b"rendered in Blender"))
        _assert_png_conventions(text_png(ztxt_ok), "fixture.png")

    def test_zip_bomb_hand_fixture_refuses_without_unbounded_inflate(self) -> None:
        # A 1x1 IHDR over an IDAT inflating to far more than its geometry:
        # the bounded inflate refuses by exact length instead of allocating
        # the whole bomb first.
        def chunk(tag: bytes, payload: bytes) -> bytes:
            return (
                struct.pack(">I", len(payload))
                + tag
                + payload
                + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)
            )

        ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
        bomb = (
            _PNG_SIGNATURE
            + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(b"\x00" * 1_000_000))
            + chunk(b"IEND", b"")
        )
        with pytest.raises(ValueError, match="IDAT does not inflate|inflated IDAT|exceeds IHDR"):
            _png_info(bomb)

    def test_palette_hand_fixtures_trip_the_fringe_refusal(self) -> None:
        # Hand-written 2x1 palette PNGs: index 0 is white under alpha 0 (the
        # docs/mascot.png shape the RGBA-only check used to skip), index 1 is
        # opaque red. The fringed fixture must count 1; making index 0 opaque
        # must count 0 (same colour, visible, no halo to refuse).
        def chunk(tag: bytes, payload: bytes) -> bytes:
            return (
                struct.pack(">I", len(payload))
                + tag
                + payload
                + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)
            )

        def palette_png(transparency: bytes) -> bytes:
            ihdr = struct.pack(">IIBBBBB", 2, 1, 8, 3, 0, 0, 0)
            return (
                _PNG_SIGNATURE
                + chunk(b"IHDR", ihdr)
                + chunk(b"PLTE", bytes([255, 255, 255, 255, 0, 0]))
                + chunk(b"tRNS", transparency)
                + chunk(b"IDAT", zlib.compress(b"\x00\x00\x01"))
                + chunk(b"IEND", b"")
            )

        assert _palette_fringed(palette_png(bytes([0, 255]))) == 1
        assert _palette_fringed(palette_png(bytes([255, 255]))) == 0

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
        def chunk(tag: bytes, payload: bytes) -> bytes:
            return (
                struct.pack(">I", len(payload))
                + tag
                + payload
                + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)
            )

        ihdr = struct.pack(">IIBBBBB", 3, 2, 8, 6, 0, 0, 0)
        short = b"\x00" + b"\x00\x00\x00\xff" * 3
        data = (
            _PNG_SIGNATURE
            + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(short))
            + chunk(b"IEND", b"")
        )
        with pytest.raises(ValueError, match="inflated IDAT"):
            _png_info(data)

    def test_trailing_bytes_after_iend_are_refused(self) -> None:
        with pytest.raises(ValueError, match="trailing"):
            _png_info(_hand_png(3, 2) + b"junk")

    def test_zero_width_ihdr_is_refused(self) -> None:
        def chunk(tag: bytes, payload: bytes) -> bytes:
            return (
                struct.pack(">I", len(payload))
                + tag
                + payload
                + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)
            )

        ihdr = struct.pack(">IIBBBBB", 0, 2, 8, 6, 0, 0, 0)
        data = (
            _PNG_SIGNATURE
            + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(b""))
            + chunk(b"IEND", b"")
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
            if color_type != 6 or bit_depth not in (8, 16):
                continue
            width, height, pixels, channels = _png_pixels(path.read_bytes())
            fringed = 0
            for y in range(height):
                for x in range(width):
                    red, green, blue, alpha = _pixel(pixels, width, channels, x, y)
                    if alpha == 0 and max(red, green, blue) > 1:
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
        sizes = icon["sizes"]
        if not isinstance(sizes, str) or not re.fullmatch(r"[1-9]\d*x[1-9]\d*", sizes):
            raise ValueError(f"webmanifest icon {index} sizes {sizes!r} is not WxH")
        purpose = icon.get("purpose", "any")
        if (
            not isinstance(purpose, str)
            or not purpose.split()
            or any(token not in {"any", "maskable", "monochrome"} for token in purpose.split())
        ):
            raise ValueError(f"webmanifest icon {index} purpose {purpose!r} is not recognized")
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
        for width, height, payload in self._ico_entries(ASSETS / "icon.ico"):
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
        while offset < len(data):
            chunk_type = data[offset : offset + 4]
            (length,) = struct.unpack(">I", data[offset + 4 : offset + 8])
            payload = data[offset + 8 : offset + length]
            if chunk_type in expected:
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


def _pixel(data: bytes, width: int, channels: int, x: int, y: int) -> tuple[int, ...]:
    start = (y * width + x) * channels
    return tuple(data[start : start + channels])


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
                ids = set(re.findall(r'id="([^"]+)"', text))
                refs = set(re.findall(r'href="#([^"]+)"', text))
                refs |= set(re.findall(r"url\(#([^)]+)\)", text))
                for labelledby in re.findall(r'aria-labelledby="([^"]+)"', text):
                    refs |= set(labelledby.split())
                assert refs <= ids, f"{path}: dangling internal references {sorted(refs - ids)}"
                external = [
                    target
                    for target in re.findall(r'(?:href|xlink:href)="([^"]+)"', text)
                    if not target.startswith(("#", "data:"))
                ]
                assert not external, f"{path}: external references {external}"
                # A CSS ``url(...)`` paint server names no href; an external
                # one (a webfont, a pattern image) fetches outside the
                # package exactly like an external href does. Quoted and
                # bare forms both count; only ``#fragment`` paints and
                # ``data:`` payloads stay inside the file.
                for target in re.findall(r"url\(\s*['\"]?([^)'\"]+)", text):
                    assert target.startswith(("#", "data:")), (
                        f"{path}: external CSS url() reference {target!r}"
                    )
                # Duplicate ids make every url(#x)/href=#x paint resolution
                # order-dependent (browsers take the first), so a second
                # definition silently wins over the first.
                id_list = re.findall(r'id="([^"]+)"', text)
                assert len(id_list) == len(set(id_list)), f"{path}: duplicate id attributes"
                checked += 1
        assert checked >= 10, f"only {checked} SVGs checked; the tree moved"

    def test_every_shipped_svg_has_an_accessible_name(self) -> None:
        # Every shipped SVG is an image (WCAG 1.1.1): an inline <img> or
        # <object> wrapper can name it, but a standalone SVG opened or
        # embedded directly must name itself, like its siblings do.
        checked = 0
        for root in (ASSETS, BRAND, PROMO):
            for path in sorted(root.rglob("*.svg")):
                text = path.read_text(encoding="utf-8")
                assert 'role="img"' in text, f"{path}: svg has no role=img"
                assert 'aria-label="' in text or 'aria-labelledby="' in text, (
                    f"{path}: svg has no accessible name"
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
        for url in re.findall(r"https://raw\.githubusercontent\.com/[^\s\"']+", block):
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
        if shutil.which("ffprobe") is None:
            pytest.skip(
                "SKIPPED-ffmpeg: ffprobe not on PATH "
                "(promo mp4 contract test skips; tests/test_asset_pipeline.py)"
            )
        raw = subprocess.run(
            [
                "ffprobe",
                "-v",
                "error",
                "-show_entries",
                "stream=codec_name,width,height,avg_frame_rate,nb_frames,"
                "color_primaries,color_transfer,color_space,color_range,sample_rate,channels",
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
        fields: dict[str, str] = {}
        for line in raw.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                fields.setdefault(key, value)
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
