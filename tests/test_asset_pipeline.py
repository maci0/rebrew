"""Asset pipeline gate for the repo's own shipped images and promo video.

Rebrew ships no game assets, but it does ship authored images (``assets/``,
``brand/``) and a Blender-rendered promo (``promo/``) that external pages
load. Until now nothing checked them: a truncated PNG, a favicon whose
embedded size lied, or a webmanifest entry naming the wrong dimensions would
ship silently, and ``promo/encode.sh`` overwrote ``rebrew.mp4`` in place with
whatever a partial frame sequence produced.

This module is the one validator for that tree. It decodes every shipped
image structurally (signature, chunk CRCs, full IDAT inflate), checks each
file against the dimensions its consumers declare (manifest ``sizes``, ICO
directory entries, the README placement table, favicon file names), and pins
the promo encode contract. Hand-written fixtures prove each refusal trips.
"""

from __future__ import annotations

import json
import shutil
import struct
import subprocess
import zlib
from pathlib import Path
from xml.parsers.expat import ParserCreate

import pytest

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "assets"
BRAND = ROOT / "brand"
PROMO = ROOT / "promo"

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def _png_info(data: bytes) -> tuple[tuple[int, int], int, int]:
    """Decode one PNG: signature, chunk CRCs, dimensions, full inflate.

    Returns ``(width, height), bit_depth, color_type``. Raises ``ValueError``
    naming the defect; a header-only check would pass a file whose image data
    no longer inflates.
    """
    if data[:8] != _PNG_SIGNATURE:
        raise ValueError("bad PNG signature")
    width = height = bit_depth = color_type = 0
    idat = bytearray()
    offset = 8
    saw_iend = False
    while offset < len(data):
        if offset + 12 > len(data):
            raise ValueError(f"truncated chunk at offset {offset}")
        (length,) = struct.unpack(">I", data[offset : offset + 4])
        ctype = data[offset + 4 : offset + 8]
        chunk = data[offset + 8 : offset + 8 + length]
        (crc,) = struct.unpack(">I", data[offset + 8 + length : offset + 12 + length])
        if zlib.crc32(ctype + chunk) & 0xFFFFFFFF != crc:
            raise ValueError(f"CRC mismatch in {ctype!r} chunk")
        if ctype == b"IHDR":
            width, height = struct.unpack(">II", chunk[:8])
            bit_depth, color_type = chunk[8], chunk[9]
            if (width, height) == (0, 0):
                raise ValueError("zero-size IHDR")
        elif ctype == b"IDAT":
            idat.extend(chunk)
        elif ctype == b"IEND":
            saw_iend = True
            break
        offset += 12 + length
    if not saw_iend:
        raise ValueError("missing IEND")
    try:
        zlib.decompress(bytes(idat))
    except zlib.error as exc:
        raise ValueError(f"IDAT does not inflate: {exc}") from exc
    return (width, height), bit_depth, color_type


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


def _all_pngs() -> list[Path]:
    found: list[Path] = []
    for root in (ASSETS, BRAND, PROMO):
        found.extend(sorted(root.rglob("*.png")))
    return found


class TestPngStructure:
    """Every shipped PNG decodes; the tree ships at least one per role."""

    def test_shipped_pngs_decode(self) -> None:
        pngs = _all_pngs()
        assert len(pngs) >= 20, "asset tree shrank unexpectedly; update this floor"
        for path in pngs:
            _png_info(path.read_bytes())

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


class TestDeclaredSizes:
    """Dimensions named by consumers must equal the real IHDR dimensions."""

    def test_webmanifest_sizes_match_files(self) -> None:
        manifest = json.loads((ASSETS / "web" / "site.webmanifest").read_text(encoding="utf-8"))
        icons = manifest["icons"]
        assert icons, "webmanifest declares no icons"
        for icon in icons:
            path = ASSETS / "web" / icon["src"]
            assert path.is_file(), f"manifest icon {icon['src']!r} missing"
            (width, height), _, _ = _png_info(path.read_bytes())
            assert icon["sizes"] == f"{width}x{height}", (
                f"{icon['src']}: manifest says {icon['sizes']}, file is {width}x{height}"
            )
            assert icon["type"] == "image/png"

    def test_favicon_file_names_match_dimensions(self) -> None:
        favicons = sorted((ASSETS / "web").glob("favicon-*.png"))
        # Seven sizes ship (16..256); an empty glob would pass the loop
        # below vacuously if the directory were renamed or emptied.
        assert len(favicons) == 7, f"expected 7 favicon PNGs, found {len(favicons)}"
        for path in favicons:
            (width, height), _, _ = _png_info(path.read_bytes())
            named = int(path.stem.rsplit("-", 1)[1])
            assert (width, height) == (named, named), f"{path.name}: name says {named}"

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


class TestContainers:
    """ICO/ICNS directory entries must describe their embedded payloads."""

    def test_ico_entries_match_embedded_pngs(self) -> None:
        data = (ASSETS / "web" / "favicon.ico").read_bytes()
        reserved, kind, count = struct.unpack("<HHH", data[:6])
        assert (reserved, kind) == (0, 1)
        assert count == 7  # 16, 24, 32, 48, 64, 128, 256 — see test_favicon_file_names_match_dimensions
        seen: set[tuple[int, int]] = set()
        for index in range(count):
            entry = data[6 + index * 16 : 22 + index * 16]
            width_b, height_b, _colors, _res, _planes, _bpp, size, offset = struct.unpack(
                "<BBBBHHII", entry
            )
            payload = data[offset : offset + size]
            (width, height), _, _ = _png_info(payload)
            assert (width_b or 256, height_b or 256) == (width, height), (
                f"ICO entry {index}: directory says {width_b}x{height_b}, payload is {width}x{height}"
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


class TestSvg:
    """Shipped SVGs parse as XML (a truncated or mismatched tag refuses)."""

    def test_shipped_svgs_parse(self) -> None:
        svgs: list[Path] = []
        for root in (ASSETS, BRAND, PROMO):
            svgs.extend(sorted(root.rglob("*.svg")))
        assert len(svgs) >= 10
        for path in svgs:
            parser = ParserCreate()
            parser.Parse(path.read_bytes(), True)


class TestPromoVideo:
    """The shipped promo matches the contract promo/README.md promises."""

    def _probe(self) -> dict[str, str]:
        if shutil.which("ffprobe") is None:
            pytest.skip("ffprobe not on PATH")
        raw = subprocess.run(
            [
                "ffprobe",
                "-v",
                "error",
                "-show_entries",
                "stream=codec_name,width,height,avg_frame_rate,nb_frames,"
                "color_primaries,color_trc,colorspace,color_range,sample_rate,channels",
                "-show_entries",
                "format=duration",
                "-of",
                "default=nw=1:nk=0",
                str(PROMO / "rebrew.mp4"),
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

    def test_rebrew_mp4_contract(self) -> None:
        fields = self._probe()
        assert fields["codec_name"] == "h264"
        assert (fields["width"], fields["height"]) == ("1280", "720")
        assert fields["avg_frame_rate"] == "24/1"
        assert fields["nb_frames"] == "240"
        assert fields["color_primaries"] == "bt709"
        assert fields["color_range"] == "tv"
        # Transfer/matrix default to the primaries in H.264 VUI when unset.
        assert fields.get("color_trc", "bt709") == "bt709"
        assert fields.get("colorspace", "bt709") == "bt709"
        assert fields["sample_rate"] == "48000"
        assert abs(float(fields["duration"]) - 10.0) <= 0.01

    def test_encode_script_stages_validates_and_publishes_atomically(self) -> None:
        script = (PROMO / "encode.sh").read_text(encoding="utf-8")
        assert "mktemp" in script, "encode must stage to a temp file first"
        assert 'mv "${staged}" "${dest}"' in script, "publish must be one rename"
        assert "ffprobe" in script, "staged output must be probed before publish"
        # The old in-place form encoded straight onto rebrew.mp4; the staged
        # form must name only the temp file as an output.
        for line in script.splitlines():
            if "ffmpeg" in line and "rebrew.mp4" in line and '"${staged}"' not in line:
                raise AssertionError(f"ffmpeg writes the destination directly: {line}")

    def test_encode_refuses_partial_frame_sequence(self, tmp_path: Path) -> None:
        if shutil.which("ffmpeg") is None or shutil.which("ffprobe") is None:
            pytest.skip("ffmpeg/ffprobe not on PATH")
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
