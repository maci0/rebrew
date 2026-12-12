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
    try:
        raw = zlib.decompress(bytes(idat))
    except zlib.error as exc:
        raise ValueError(f"IDAT does not inflate: {exc}") from exc
    expected = _png_raw_length(width, height, bit_depth, color_type, interlace)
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
    tags = [ctype for ctype, _ in _png_chunks(data)]
    for forbidden in (b"tIME",):
        assert forbidden not in tags, f"{where}: ships a {forbidden!r} timestamp chunk"
    declared = False
    for ctype, payload in _png_chunks(data):
        if ctype == b"tEXt":
            key = payload.split(b"\x00", 1)[0]
            assert key not in {
                b"File",
                b"Date",
                b"Time",
                b"date:create",
                b"date:modify",
                b"date:timestamp",
            }, f"{where}: ships author-path/timestamp tEXt {key!r}"
            assert b"/home/" not in payload and b"\\Users\\" not in payload, (
                f"{where}: tEXt {key!r} embeds an author path"
            )
        elif ctype == b"sRGB":
            declared = True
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


def _all_pngs() -> list[Path]:
    found: list[Path] = []
    for root in (ASSETS, BRAND, PROMO):
        found.extend(sorted(root.rglob("*.png")))
    # docs/mascot.png ships on the docs site the README links to; it rode
    # outside the three asset roots and escaped every check above.
    found.append(_DOCS_PNG)
    return found


def _svg_root_size(data: bytes) -> tuple[int, int]:
    """Root ``<svg>`` width/height as integers; anything else is a refusal."""
    parser = ParserCreate()
    size: list[tuple[int, int]] = []

    def start(name: str, attrs: dict[str, str]) -> None:
        if name == "svg" and not size:
            width, height = attrs.get("width", ""), attrs.get("height", "")
            if not (width.isdigit() and height.isdigit()):
                raise ValueError(f"svg width/height {width!r}x{height!r} are not integer pixels")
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
            + chunk(b"sRGB", b"\x00")
            + chunk(b"gAMA", struct.pack(">I", _SRGB_GAMA))
            + chunk(b"tEXt", b"File\x00/home/someone/project/scene.blend")
            + chunk(b"IDAT", zlib.compress(raw))
            + chunk(b"IEND", b"")
        )
        with pytest.raises(AssertionError, match="author-path"):
            _assert_png_conventions(data, "fixture.png")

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
                checked += 1
        assert checked >= 10, f"only {checked} SVGs checked; the tree moved"

    def test_every_shipped_svg_has_an_accessible_name(self) -> None:
        # Every shipped SVG is an image (WCAG 1.1.1): an inline <img> or
        # <object> wrapper can name it, but a standalone SVG opened or
        # embedded directly must name itself, like its siblings do.
        for root in (ASSETS, BRAND, PROMO):
            for path in sorted(root.rglob("*.svg")):
                text = path.read_text(encoding="utf-8")
                assert 'role="img"' in text, f"{path}: svg has no role=img"
                assert 'aria-label="' in text or 'aria-labelledby="' in text, (
                    f"{path}: svg has no accessible name"
                )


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

    def _assert_mp4_contract(self, name: str) -> None:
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

    def test_espresso_wav_source_contract(self) -> None:
        # encode.sh mixes this file; a wrong-rate or stereo replacement would
        # only surface as a wrong pitch/channel count in the shipped mp4.
        with wave.open(str(PROMO / "espresso.wav")) as wav:
            assert wav.getnchannels() == 1
            assert wav.getframerate() == 48000
            assert wav.getcomptype() == "NONE"
            assert wav.getnframes() == 480000  # exactly 10 s at 48 kHz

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
