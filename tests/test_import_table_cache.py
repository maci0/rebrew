"""Tests for persisted PE import tables."""

import json
import subprocess
import sys
from unittest.mock import patch
lazy from collections.abc import Callable
lazy from pathlib import Path

import pytest
from bin_util import make_pe

from rebrew.formats import import_table
from rebrew.formats.binary_loader import cache_pe_layouts

_WORKER = """
import json, sys
from pathlib import Path
from rebrew.formats.binary_loader import cache_pe_layouts
from rebrew.formats.import_table import read_imports
cache_pe_layouts()
records = read_imports(Path(sys.argv[1]))
print(json.dumps(["lief" in sys.modules, records]))
"""


@pytest.fixture(autouse=True)
def _own_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))


def _read(binary: Path, scope: str = "scoped") -> tuple[bool, list[dict[str, object]] | None]:
    """Whether a process without an in-memory table parsed the image, and its records."""
    with (
        patch.object(import_table, "_imports_cache", {}),
        patch.object(import_table, "_parse_imports", wraps=import_table._parse_imports) as parse,
    ):
        if scope == "scoped":
            with cache_pe_layouts():
                records = import_table.read_imports(binary)
        else:
            records = import_table.read_imports(binary)
    return parse.called, json.loads(json.dumps(records))


def _entries(tmp_path: Path) -> list[Path]:
    store = tmp_path / "cache" / "rebrew" / "pe-imports"
    return sorted(store.iterdir()) if store.is_dir() else []


def _names(records: list[dict[str, object]] | None) -> list[object]:
    assert records is not None
    return [record["name"] for record in records]


def _write(path: Path, names: list[str]) -> Path:
    path.write_bytes(make_pe(b"\xc3", imports=[("KERNEL32.dll", names)]))
    return path


class TestStoredImports:
    def test_a_warm_read_skips_lief(self, tmp_path: Path) -> None:
        binary = _write(tmp_path / "game.exe", ["GetVersion", "HeapCreate"])
        parsed, cold = _read(binary)
        assert parsed
        assert _names(cold) == ["GetVersion", "HeapCreate"]
        assert len(_entries(tmp_path)) == 1
        proc = subprocess.run(
            [sys.executable, "-c", _WORKER, str(binary)],
            check=True,
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert json.loads(proc.stdout) == [False, cold]

    def test_a_changed_image_reparses(self, tmp_path: Path) -> None:
        binary = _write(tmp_path / "game.exe", ["GetVersion"])
        _read(binary)
        _write(binary, ["HeapCreate"])
        parsed, records = _read(binary)
        assert parsed
        assert _names(records) == ["HeapCreate"]

    @pytest.mark.parametrize(
        "damage",
        [
            lambda blob: blob[:-1],
            lambda blob: blob[:40] + bytes([blob[40] ^ 1]) + blob[41:],
            lambda blob: b"",
        ],
        ids=["truncated", "flipped", "empty"],
    )
    def test_a_damaged_entry_reparses(
        self, tmp_path: Path, damage: Callable[[bytes], bytes]
    ) -> None:
        binary = _write(tmp_path / "game.exe", ["GetVersion"])
        _parsed, cold = _read(binary)
        (entry,) = _entries(tmp_path)
        entry.chmod(0o600)
        entry.write_bytes(damage(entry.read_bytes()))
        parsed, records = _read(binary)
        assert parsed
        assert records == cold

    def test_a_foreign_key_reparses(self, tmp_path: Path) -> None:
        import hashlib

        binary = _write(tmp_path / "game.exe", ["GetVersion"])
        _read(binary)
        (entry,) = _entries(tmp_path)
        key, records = json.loads(entry.read_bytes()[32:])
        records[0]["name"] = "Forged"
        payload = json.dumps([[*key[:-1], "other-source"], records]).encode()
        entry.chmod(0o600)
        entry.write_bytes(hashlib.sha256(payload).digest() + payload)
        parsed, fresh = _read(binary)
        assert parsed
        assert _names(fresh) == ["GetVersion"]

    def test_unscoped_reads_store_nothing(self, tmp_path: Path) -> None:
        binary = _write(tmp_path / "game.exe", ["GetVersion"])
        parsed, records = _read(binary, scope="unscoped")
        assert parsed and records
        assert _entries(tmp_path) == []

    def test_a_non_pe_file_is_not_stored(self, tmp_path: Path) -> None:
        binary = tmp_path / "notes.txt"
        binary.write_bytes(b"plain text")
        _parsed, records = _read(binary)
        assert records is None
        assert _entries(tmp_path) == []


class TestStoredImportsInProcess:
    def test_a_rewrite_during_the_parse_stores_the_hashed_image(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The table stored under image A's digest comes from A's bytes."""
        binary = _write(tmp_path / "game.exe", ["GetVersion"])
        parse = import_table._parse_imports

        def rewrite_then_parse(path: Path, **kwargs: object) -> object:
            _write(path, ["HeapCreate"])
            return parse(path, **kwargs)

        monkeypatch.setattr(import_table, "_parse_imports", rewrite_then_parse)
        with cache_pe_layouts():
            assert _names(import_table.read_imports(binary)) == ["GetVersion"]
        (entry,) = _entries(tmp_path)
        _key, records = json.loads(entry.read_bytes()[32:])
        assert _names(records) == ["GetVersion"]

    def test_an_unusable_cache_home_still_reads_the_table(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def no_home() -> Path:
            raise OSError("no cache home")

        monkeypatch.setattr(import_table, "xdg_cache_home", no_home)
        binary = _write(tmp_path / "game.exe", ["GetVersion"])
        with cache_pe_layouts():
            assert _names(import_table.read_imports(binary)) == ["GetVersion"]


class TestCommandScope:
    def test_data_commands_reset_the_persistent_cache_flag(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.data.cli as data_cli
        from rebrew.formats.binary_loader import persistent_pe_caches

        seen: list[bool] = []
        monkeypatch.setattr(
            data_cli, "_execute_data", lambda **_: seen.append(persistent_pe_caches())
        )
        data_cli.execute_data(summary=True)
        assert seen == [True]
        assert not persistent_pe_caches()
