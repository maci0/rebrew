"""Cross-process tests for persisted LIEF section and directory facts."""

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from bin_util import make_pe


def _load(tmp_path: Path, binary: Path) -> tuple[bool, dict[str, object]]:
    script = Path(__file__).with_name("pe_layout_worker.py")
    proc = subprocess.run(
        [sys.executable, str(script), str(binary)],
        env={**os.environ, "XDG_CACHE_HOME": str(tmp_path / "cache")},
        check=True,
        capture_output=True,
        text=True,
    )
    imported, info = json.loads(proc.stdout)
    assert isinstance(imported, bool) and isinstance(info, dict)
    return imported, info


def _write_binary(path: Path, *, text_va: int = 0x1000) -> Path:
    path.write_bytes(
        make_pe(
            b"\xc3",
            text_va=text_va,
            imports=[("USER32.dll", ["MessageBoxA"])],
            section_name="CODE",
            pe32_plus=True,
        )
    )
    return path


@pytest.fixture
def primed_pe(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, dict[str, object]]:
    from pe_layout_worker import read_layout

    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    binary = _write_binary(tmp_path / "fixture.exe")
    before = json.loads(json.dumps(read_layout(binary), default=str))
    assert len(list((tmp_path / "cache" / "rebrew" / "pe-layout").iterdir())) == 1
    return binary, before


def _load_in_process(
    monkeypatch: pytest.MonkeyPatch, binary: Path, override: str = ""
) -> tuple[bool, dict[str, object]]:
    from pe_layout_worker import read_layout

    import rebrew
    from rebrew.formats import binary_loader

    binary_loader.clear_binary_cache()
    parsed = False
    real_parse = binary_loader._parse_regular

    def spy_parse(*args: Any, **kwargs: Any) -> Any:
        nonlocal parsed
        parsed = True
        return real_parse(*args, **kwargs)

    fmt = "auto"
    with monkeypatch.context() as mp:
        mp.setattr(binary_loader, "_parse_regular", spy_parse)
        if override == "lief":
            mp.setattr(binary_loader, "_lief_distribution_identity", lambda: "lief-999.0.dist-info")
        elif override == "rebrew":
            mp.setattr(rebrew, "__version__", "999.0")
        elif override == "format":
            fmt = "pe"
        elif override == "extractor":
            edited = binary.with_name("binary_loader.py")
            edited.write_bytes(Path(binary_loader.__file__).read_bytes() + b"\n# edited\n")
            mp.setattr(binary_loader, "__file__", str(edited))
            mp.setattr(binary_loader, "_extractor_digest", None)
        facts: dict[str, object] = json.loads(json.dumps(read_layout(binary, fmt), default=str))
    return parsed, facts


class TestLiefDistributionIdentity:
    def test_names_the_installed_distribution(self) -> None:
        import importlib.metadata

        from rebrew.formats import binary_loader

        identity = binary_loader._lief_distribution_identity()
        assert identity == f"lief-{importlib.metadata.version('lief')}.dist-info"


class TestPeLayoutCache:
    def test_cross_process_hit_preserves_pe_facts_without_importing_lief(
        self, tmp_path: Path, primed_pe: tuple[Path, dict[str, object]]
    ) -> None:
        binary, before = primed_pe
        assert before["pointer_size"] == 8
        assert before["data_directories"]
        sections = before["sections"]
        assert isinstance(sections, dict) and sections.keys() == {"CODE", ".text"}
        assert _load(tmp_path, binary) == (False, before)

    @pytest.mark.parametrize("change", ["edit", "preserve-mtime", "replace"])
    def test_changed_content_reparses(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        change: str,
        primed_pe: tuple[Path, dict[str, object]],
    ) -> None:
        binary, _ = primed_pe
        before = binary.stat()

        if change == "replace":
            _write_binary(tmp_path / "replacement.exe", text_va=0x3000).replace(binary)
        else:
            _write_binary(binary, text_va=0x3000)
        if change != "edit":
            os.utime(binary, ns=(before.st_atime_ns, before.st_mtime_ns))
            assert binary.stat().st_mtime_ns == before.st_mtime_ns
        assert binary.stat().st_size == before.st_size
        if change == "preserve-mtime":
            assert binary.stat().st_ino == before.st_ino

        reparsed, info = _load_in_process(monkeypatch, binary)
        assert reparsed
        assert info["text_va"] == 0x403000

    @pytest.mark.parametrize("override", ["lief", "rebrew", "extractor", "format"])
    def test_changed_parser_identity_reparses(
        self,
        monkeypatch: pytest.MonkeyPatch,
        override: str,
        primed_pe: tuple[Path, dict[str, object]],
    ) -> None:
        binary, before = primed_pe
        assert _load_in_process(monkeypatch, binary, override) == (True, before)

    def test_each_format_hint_keeps_its_own_layout(
        self, monkeypatch: pytest.MonkeyPatch, primed_pe: tuple[Path, dict[str, object]]
    ) -> None:
        """One entry for both hints made a command that loads the image under each parse twice, every run."""
        binary, before = primed_pe
        assert _load_in_process(monkeypatch, binary, "format") == (True, before)
        assert _load_in_process(monkeypatch, binary) == (False, before)
        assert _load_in_process(monkeypatch, binary, "format") == (False, before)

    @pytest.mark.parametrize("damage", ["truncate", "valid-json-change"])
    def test_damaged_entry_reparses(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        damage: str,
        primed_pe: tuple[Path, dict[str, object]],
    ) -> None:
        binary, before = primed_pe
        (entry,) = (tmp_path / "cache" / "rebrew" / "pe-layout").iterdir()
        data = entry.read_bytes()
        if damage == "truncate":
            entry.write_bytes(data[:-1])
        else:
            assert b"4198400" in data
            entry.write_bytes(data.replace(b"4198400", b"4198401"))
        assert _load_in_process(monkeypatch, binary) == (True, before)
        assert _load_in_process(monkeypatch, binary) == (False, before)


class TestPersistedIatSlots:
    def test_a_later_process_reads_slots_without_lief(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.formats import binary_loader

        monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
        binary = _write_binary(tmp_path / "game.exe")
        binary_loader.clear_binary_cache()
        with binary_loader.cache_pe_layouts():
            scanned = binary_loader.iat_slot_vas(binary)
        assert scanned
        binary_loader.clear_binary_cache()

        def _refuse() -> None:
            raise AssertionError("LIEF imported for a persisted IAT")

        monkeypatch.setattr(binary_loader, "_quiet_lief", _refuse)
        with binary_loader.cache_pe_layouts():
            assert binary_loader.iat_slot_vas(binary) == scanned

    def test_changed_bytes_rescan(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.formats import binary_loader

        monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
        binary = _write_binary(tmp_path / "game.exe")
        binary_loader.clear_binary_cache()
        with binary_loader.cache_pe_layouts():
            binary_loader.iat_slot_vas(binary)
        _write_binary(binary, text_va=0x2000)
        binary_loader.clear_binary_cache()
        with binary_loader.cache_pe_layouts():
            second = binary_loader.iat_slot_vas(binary)
        binary_loader.clear_binary_cache()
        assert second == binary_loader.iat_slot_vas(binary)
