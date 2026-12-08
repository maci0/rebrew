"""Layout-package header facts (layout_meta.read_layout_header) — LIEF-free.

The committed ``layout/<target>/rebrew-layout.toml`` provides the image base
and text range to status, lint, and config without importing LIEF. A binary
newer than the layout is parsed directly.
"""

lazy from pathlib import Path

import pytest

from rebrew.buildsys.layout_meta import read_layout_header


def _write_layout(root: Path, target: str = "main") -> Path:
    pkg = root / "layout" / target
    pkg.mkdir(parents=True, exist_ok=True)
    toml = pkg / "rebrew-layout.toml"
    toml.write_text(
        "[layout]\n"
        "image_base = 4194304\n"  # 0x400000
        "\n"
        "[[layout.sections]]\n"
        'name = ".text"\n'
        "va = 4096\n"  # 0x1000 RVA
        "vs = 113\n"
        "raw = 512\n"
        "ptr = 512\n"
        "chars = 0\n",
        encoding="utf-8",
    )
    return toml


class TestReadLayoutHeader:
    def test_fresh_layout_returns_absolute_section_vas(self, tmp_path: Path) -> None:
        binp = tmp_path / "program.exe"
        binp.write_bytes(b"MZ")
        _write_layout(tmp_path)
        hdr = read_layout_header(tmp_path, "main", binp)
        assert hdr is not None
        assert hdr["image_base"] == 0x400000
        assert hdr["text_va"] == 0x401000
        assert hdr["text_size"] == 113
        assert hdr["text_raw_offset"] == 512
        assert hdr["sections"][0][0] == ".text"
        assert hdr["sections"][0][1] == 0x401000

    def test_stale_layout_falls_back(self, tmp_path: Path) -> None:
        toml = _write_layout(tmp_path)
        binp = tmp_path / "program.exe"
        binp.write_bytes(b"MZ")
        # binary newer than the layout → stale, must not be trusted
        import os

        os.utime(toml, (1, 1))
        assert read_layout_header(tmp_path, "main", binp) is None

    def test_binary_rewrite_with_restored_mtime_falls_back(self, tmp_path: Path) -> None:
        """A binary rewritten after rebrew build layout is stale even with its old mtime."""
        import os

        toml = _write_layout(tmp_path)
        binp = tmp_path / "program.exe"
        binp.write_bytes(b"MZ")
        old_mtime = 1_000_000_000
        # The layout's mtime is still newer than the binary's, so only the
        # binary's change time shows the rewrite that happened after it.
        os.utime(toml, ns=(old_mtime + 1, old_mtime + 1))
        os.utime(binp, ns=(old_mtime, old_mtime))
        binp.write_bytes(b"MZ")
        os.utime(binp, ns=(old_mtime, old_mtime))
        assert binp.stat().st_mtime_ns == old_mtime
        assert read_layout_header(tmp_path, "main", binp) is None

    def test_missing_layout_returns_none(self, tmp_path: Path) -> None:
        binp = tmp_path / "program.exe"
        binp.write_bytes(b"MZ")
        assert read_layout_header(tmp_path, "main", binp) is None

    def test_malformed_layout_returns_none(self, tmp_path: Path) -> None:
        binp = tmp_path / "program.exe"
        binp.write_bytes(b"MZ")
        pkg = tmp_path / "layout" / "main"
        pkg.mkdir(parents=True)
        (pkg / "rebrew-layout.toml").write_text("not [ valid toml", encoding="utf-8")
        assert read_layout_header(tmp_path, "main", binp) is None

    @pytest.mark.parametrize(
        "text",
        [
            pytest.param("layout = 5\n", id="layout-not-a-table"),
            pytest.param("[layout]\nsections = [5]\n", id="section-not-a-table"),
            pytest.param("[layout]\nsections = 5\n", id="sections-not-an-array"),
            pytest.param("[layout]\nimage_base = [1]\n", id="image-base-array"),
            pytest.param(
                '[[layout.sections]]\nname = ".text"\nva = "0x1000"\n', id="section-va-string"
            ),
        ],
    )
    def test_wrongly_typed_layout_returns_none(self, tmp_path: Path, text: str) -> None:
        """Every command reads the header at config load, so a hand-edited
        package of the wrong shape falls back to the binary instead of raising."""
        binp = tmp_path / "program.exe"
        binp.write_bytes(b"MZ")
        toml = _write_layout(tmp_path)
        toml.write_text(text, encoding="utf-8")
        assert read_layout_header(tmp_path, "main", binp) is None


class TestLayoutFirstCallers:
    def test_config_detect_uses_layout_without_lief(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """detect_binary_layout answers from the package; LIEF never loads."""
        import sys

        from rebrew.config import detect_binary_layout
        from rebrew.formats import binary_loader

        binp = tmp_path / "program.exe"
        binp.write_bytes(b"MZ")
        _write_layout(tmp_path)

        def _boom(*a: object, **k: object) -> object:
            raise AssertionError("load_binary must not run when the layout is fresh")

        monkeypatch.setattr(binary_loader, "load_binary", _boom)
        # Membership must be unchanged: this call alone never imports lief.
        # (Never pop sys.modules here — a mid-suite pop desyncs
        # binary_loader.lief's cached attr from sys.modules and poisons
        # later tests that patch one against the other.)
        before = "lief" in sys.modules
        facts = detect_binary_layout(binp, root=tmp_path, target="main")
        assert facts == {"image_base": 0x400000, "text_va": 0x401000, "text_raw_offset": 512}
        assert ("lief" in sys.modules) == before

    def test_text_size_uses_layout_without_lief(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import sys

        from rebrew.binary.sections import get_text_section_size
        from rebrew.formats import binary_loader

        binp = tmp_path / "program.exe"
        binp.write_bytes(b"MZ")
        _write_layout(tmp_path)
        monkeypatch.setattr(
            binary_loader, "load_binary", lambda *a, **k: (_ for _ in ()).throw(AssertionError())
        )
        before = "lief" in sys.modules
        assert get_text_section_size(binp, root=tmp_path, target="main") == 113
        assert ("lief" in sys.modules) == before

    def test_missing_layout_falls_back_to_lief_path(self, tmp_path: Path) -> None:
        """No package → the old behaviour: zeros + a warning, no crash."""
        from rebrew.config import detect_binary_layout

        binp = tmp_path / "program.exe"  # not a PE → detect fails soft
        binp.write_bytes(b"\x00" * 8)
        facts = detect_binary_layout(binp, root=tmp_path, target="main")
        assert facts == {"image_base": 0, "text_va": 0, "text_raw_offset": 0}
