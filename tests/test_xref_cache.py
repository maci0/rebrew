"""Persisted whole-image reference scans answer exactly as a fresh scan."""

import sys
lazy from collections.abc import Iterator
lazy from pathlib import Path

import pytest
from bin_util import make_pe

from rebrew.binary import analysis
from rebrew.binary.analysis import Xref, references_to, scan_references
from rebrew.cache_scope import PERSISTENT_CACHES
from rebrew.formats.binary_loader import load_binary

# call +0; push 0x401000; mov eax, [0x401000]; ret
_CODE = b"\xe8\x00\x00\x00\x00\x68\x00\x10\x40\x00\xa1\x00\x10\x40\x00\xc3"


@pytest.fixture
def entries(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
    token = PERSISTENT_CACHES.set(True)
    yield tmp_path / "xdg" / "rebrew" / "pe-xrefs"
    PERSISTENT_CACHES.reset(token)


def _scan(path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[list[Xref], bool]:
    """References of *path*, and whether the scan disassembled it."""
    decoders: list[object] = []
    capstone_for = analysis.capstone_for

    def _counted(*args: object, **options: object) -> object:
        decoders.append(args)
        return capstone_for(*args, **options)  # type: ignore[arg-type]

    with monkeypatch.context() as patch:
        patch.setattr(sys.modules[scan_references.__module__], "capstone_for", _counted)
        return scan_references(load_binary(path)), bool(decoders)


class TestXrefCache:
    def test_a_warm_scan_returns_the_same_references(
        self, tmp_path: Path, entries: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        binary = tmp_path / "a.exe"
        binary.write_bytes(make_pe(_CODE))
        cold, scanned = _scan(binary, monkeypatch)
        assert scanned and cold
        assert _scan(binary, monkeypatch) == (cold, False)

    def test_a_changed_binary_is_scanned_again(
        self, tmp_path: Path, entries: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        binary = tmp_path / "a.exe"
        binary.write_bytes(make_pe(_CODE))
        cold, _ = _scan(binary, monkeypatch)
        binary.write_bytes(make_pe(b"\xc3" + b"\x90" * 15))
        changed, scanned = _scan(binary, monkeypatch)
        assert scanned and changed != cold

    def test_a_damaged_entry_is_scanned_again(
        self, tmp_path: Path, entries: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        binary = tmp_path / "a.exe"
        binary.write_bytes(make_pe(_CODE))
        cold, _ = _scan(binary, monkeypatch)
        [entry] = entries.iterdir()
        blob = bytearray(entry.read_bytes())
        blob[-1] ^= 1
        entry.write_bytes(blob)
        assert _scan(binary, monkeypatch) == (cold, True)

    def test_a_filtered_scan_and_a_library_caller_store_nothing(
        self, tmp_path: Path, entries: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        binary = tmp_path / "a.exe"
        binary.write_bytes(make_pe(_CODE))
        info = load_binary(binary)
        scan_references(info, 0x401000)
        PERSISTENT_CACHES.set(False)
        scan_references(info)
        assert not entries.exists()

    def test_a_target_query_selects_from_the_kept_scan(
        self, tmp_path: Path, entries: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        binary = tmp_path / "a.exe"
        binary.write_bytes(make_pe(_CODE))
        info = load_binary(binary)
        targets = {xref.to_va for xref in scan_references(info, include_indexed=True)}
        assert targets
        for target in (*targets, 0x401001):
            assert references_to(info, target) == scan_references(
                info, target, include_indexed=True
            )
        monkeypatch.setattr(sys.modules[scan_references.__module__], "capstone_for", None)
        assert references_to(info, min(targets))

    def test_the_indexed_scan_does_not_answer_the_plain_one(
        self, tmp_path: Path, entries: Path
    ) -> None:
        binary = tmp_path / "a.exe"
        # inc dword ptr [eax*4 + 0x401000]; ret
        binary.write_bytes(make_pe(b"\xff\x04\x85\x00\x10\x40\x00\xc3" + b"\x90" * 8))
        info = load_binary(binary)
        indexed = scan_references(info, include_indexed=True)
        assert [xref.kind for xref in indexed] == ["indexed_mem"]
        assert scan_references(info) == []
        assert scan_references(info, include_indexed=True) == indexed
