"""Tests for nested directory support across rebrew tools.

Validates that all tools correctly discover, display, and deduplicate
source files in nested subdirectory layouts (e.g. src/server.dll/game/init.c
vs src/server.dll/network/init.c).
"""

import os
from pathlib import Path

import pytest
from source_util import SourceFixture, write_source

from rebrew.config import ProjectConfig
from rebrew.data.scan import scan_data_annotations, scan_globals
from rebrew.lint import lint_file
from rebrew.matching.batch import find_all_stubs, find_near_miss
from rebrew.naming import load_existing_vas
from rebrew.source.discovery import iter_sources
from rebrew.utils import posix_dir_prefix, posix_rel_nfc, rel_display_path

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

STUB_TEMPLATE = SourceFixture(
    " /* ADDRESS: SERVER 0x{va:08X} */\n\n\nvoid __cdecl {symbol_bare}(void)\n{{\n    return;\n}}\n",
    {"SERVER.0x{va:08X}": {"kind": "FUNCTION", "cflags": "/O2 /Gd"}},
)

DATA_TEMPLATE = SourceFixture(
    "/* ADDRESS: SERVER 0x{va:08X} */\n\n\n\nextern int {name};\n",
    {"SERVER.0x{va:08X}": {"kind": "DATA"}},
)

GLOBAL_TEMPLATE = SourceFixture(
    "\n\n\n\n\n/* ADDRESS: SERVER 0x{global_va:08X} */\nextern int {name};\n\n/* ADDRESS: SERVER 0x{va:08X} */\nint __cdecl {func}(void) {{ return 0; }}\n",
    {
        "SERVER.0x{va:08X}": {"kind": "FUNCTION", "size": 64, "cflags": "/O2 /Gd"},
        "SERVER.0x{global_va:08X}": {"kind": "GLOBAL"},
    },
)


def _make_c(
    directory: Path,
    filename: str,
    va: int,
    *,
    status: str = "STUB",
    origin: str = "GAME",
    size: int = 64,
    symbol: str | None = None,
    blocker: str = "",
) -> Path:
    """Create a .c file with annotations in a (possibly nested) directory."""
    filepath = directory / filename
    filepath.parent.mkdir(parents=True, exist_ok=True)
    sym = symbol or f"_func_{va:08x}"
    from rebrew.source.rename_ops import c_name_from_symbol

    fields = {"status": status, "size": size, "cflags": "/O2 /Gd", "symbol": sym}
    if blocker:
        fields["blocker"] = blocker
    write_source(
        filepath,
        f"/* ADDRESS: SERVER 0x{va:08x} */\nvoid __cdecl {c_name_from_symbol(sym)}(void) {{ return; }}\n",
        metadata_dir=filepath.parent,
        metadata_fields={f"SERVER.0x{va:08x}": fields},
    )
    return filepath


# ---------------------------------------------------------------------------
# 1. rel_display_path
# ---------------------------------------------------------------------------


class TestRelDisplayPath:
    """Unit tests for the rel_display_path helper."""

    def test_flat_layout(self, tmp_path: Path) -> None:
        f = tmp_path / "my_func.c"
        f.touch()
        assert rel_display_path(f, tmp_path) == "my_func.c"

    def test_nested_layout(self, tmp_path: Path) -> None:
        f = tmp_path / "game" / "pool_free.c"
        f.parent.mkdir()
        f.touch()
        assert rel_display_path(f, tmp_path) == "game/pool_free.c"

    def test_deeply_nested(self, tmp_path: Path) -> None:
        f = tmp_path / "a" / "b" / "c" / "deep.c"
        f.parent.mkdir(parents=True)
        f.touch()
        assert rel_display_path(f, tmp_path) == "a/b/c/deep.c"

    def test_no_base_dir(self, tmp_path: Path) -> None:
        f = tmp_path / "game" / "init.c"
        f.parent.mkdir()
        f.touch()
        assert rel_display_path(f) == "init.c"

    def test_file_not_under_base(self, tmp_path: Path) -> None:
        """A file outside base_dir keeps its location via a ..-relative path."""
        f = tmp_path / "other" / "file.c"
        f.parent.mkdir()
        f.touch()
        base = tmp_path / "unrelated"
        base.mkdir()
        assert rel_display_path(f, base) == "../other/file.c"

    def test_windows_drive_slice(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A drive path slices on Windows the way a leading ``/`` does on POSIX.

        ``os.path.join`` drops its base when the next part starts with a
        separator, so the same spelling has to keep the base too.
        """
        import rebrew.utils as utils

        def drive_absolute(text: str) -> bool:
            return text.startswith("\\\\") or (
                len(text) >= 3 and text[1] == ":" and text[2] in "/\\"
            )

        monkeypatch.setattr(utils, "_host_absolute", drive_absolute)
        assert utils.posix_child(r"C:\proj\src\game\pool.c", r"C:\proj\src") == "game/pool.c"
        assert utils.posix_child(r"C:\proj\src", r"C:\proj\src") == ""
        assert utils.posix_child(r"C:\other\pool.c", r"C:\proj\src") is None
        assert utils.posix_child("src/game/pool.c", r"C:\proj\src") is None

        # A bare leading separator must not discard the project root (Windows
        # os.path.join did); the host separator still replaces it, being a
        # real absolute path there.
        monkeypatch.setattr(os, "sep", "\\")
        joined = utils.join_under(r"C:\proj", "/src/game/pool.c")
        assert joined.replace("\\", "/").startswith("C:/proj/") and joined.endswith("pool.c")
        assert utils.join_under(r"C:\proj", r"D:\elsewhere\pool.c") == r"D:\elsewhere\pool.c"


class TestPosixRelNfc:
    """posix_rel_nfc / posix_dir_prefix: shared NFC-relative path helpers."""

    def test_child_under_base(self, tmp_path: Path) -> None:
        (tmp_path / "game").mkdir()
        (tmp_path / "game" / "pool.c").touch()
        base = os.fspath(tmp_path.resolve())
        child = os.fspath((tmp_path / "game" / "pool.c").resolve())
        assert posix_rel_nfc(child, base) == "game/pool.c"

    def test_same_path_is_dot(self, tmp_path: Path) -> None:
        base = os.fspath(tmp_path.resolve())
        assert posix_rel_nfc(base, base) == "."

    def test_dir_prefix_caches(self, tmp_path: Path) -> None:
        base = os.fspath(tmp_path.resolve())
        parent = os.fspath((tmp_path / "game").resolve())
        (tmp_path / "game").mkdir()
        cache: dict[str, str] = {}
        assert posix_dir_prefix(parent, base, cache) == "game/"
        assert cache[parent] == "game/"
        assert posix_dir_prefix(parent, base, cache) == "game/"
        assert posix_dir_prefix(base, base, cache) == ""


# ---------------------------------------------------------------------------
# 2. iter_sources
# ---------------------------------------------------------------------------


class TestIterSources:
    """iter_sources must find files in nested subdirectories."""

    def test_flat_files(self, tmp_path: Path) -> None:
        (tmp_path / "a.c").touch()
        (tmp_path / "b.c").touch()
        result = iter_sources(tmp_path)
        assert [p.name for p in result] == ["a.c", "b.c"]

    def test_nested_files(self, tmp_path: Path) -> None:
        (tmp_path / "game").mkdir()
        (tmp_path / "network").mkdir()
        (tmp_path / "game" / "init.c").touch()
        (tmp_path / "network" / "init.c").touch()
        (tmp_path / "top.c").touch()
        result = iter_sources(tmp_path)
        assert [p.relative_to(tmp_path).as_posix() for p in result] == [
            "game/init.c",
            "network/init.c",
            "top.c",
        ]

    def test_deeply_nested(self, tmp_path: Path) -> None:
        nested = tmp_path / "a" / "b" / "c"
        nested.mkdir(parents=True)
        (nested / "deep.c").touch()
        result = iter_sources(tmp_path)
        assert len(result) == 1
        assert result[0].name == "deep.c"

    def test_sorted_by_path(self, tmp_path: Path) -> None:
        (tmp_path / "z").mkdir()
        (tmp_path / "a").mkdir()
        (tmp_path / "z" / "file.c").touch()
        (tmp_path / "a" / "file.c").touch()
        result = iter_sources(tmp_path)
        assert str(result[0]) < str(result[1])

    def test_respects_source_ext(self, tmp_path: Path) -> None:
        (tmp_path / "sub").mkdir()
        (tmp_path / "sub" / "file.cpp").touch()
        (tmp_path / "sub" / "file.c").touch()
        cfg = ProjectConfig(root=Path("/tmp"), source_ext=".cpp")
        result = iter_sources(tmp_path, cfg)
        assert len(result) == 1
        assert result[0].suffix == ".cpp"

    def test_empty_dir(self, tmp_path: Path) -> None:
        assert iter_sources(tmp_path) == []


# ---------------------------------------------------------------------------
# 3. rebrew.naming.load_existing_vas stores relative paths
# ---------------------------------------------------------------------------


class TestLoadExistingVasNested:
    """load_existing_vas must store relative paths for nested files."""

    def test_flat_returns_filename(self, tmp_path: Path) -> None:
        _make_c(tmp_path, "func_a.c", 0x10001000)
        result = load_existing_vas(tmp_path)
        assert result[0x10001000] == "func_a.c"

    def test_nested_returns_relative_path(self, tmp_path: Path) -> None:
        _make_c(tmp_path, "game/pool_free.c", 0x10001000)
        result = load_existing_vas(tmp_path)
        assert result[0x10001000] == "game/pool_free.c"

    def test_multiple_nested_dirs(self, tmp_path: Path) -> None:
        _make_c(tmp_path, "game/init.c", 0x10001000)
        _make_c(tmp_path, "network/init.c", 0x10002000)
        result = load_existing_vas(tmp_path)
        assert result[0x10001000] == "game/init.c"
        assert result[0x10002000] == "network/init.c"

    def test_mixed_flat_and_nested(self, tmp_path: Path) -> None:
        _make_c(tmp_path, "top_func.c", 0x10001000)
        _make_c(tmp_path, "sub/nested_func.c", 0x10002000)
        result = load_existing_vas(tmp_path)
        assert result[0x10001000] == "top_func.c"
        assert result[0x10002000] == "sub/nested_func.c"


# ---------------------------------------------------------------------------
# 4. rebrew.matching.batch.find_all_stubs discovers nested stubs
# ---------------------------------------------------------------------------


class TestFindAllStubsNested:
    """find_all_stubs must discover STUB files in nested directories."""

    def test_finds_nested_stubs(self, tmp_path: Path) -> None:
        _make_c(tmp_path, "game/func_a.c", 0x10001000, size=64)
        _make_c(tmp_path, "network/func_b.c", 0x10002000, size=128)
        stubs = find_all_stubs(tmp_path)
        assert {(s.va, s.size) for s in stubs} == {("0x10001000", 64), ("0x10002000", 128)}
        assert {s.filepath.relative_to(tmp_path).as_posix() for s in stubs} == {
            "game/func_a.c",
            "network/func_b.c",
        }

    def test_duplicate_va_across_nested_dirs(self, tmp_path: Path) -> None:
        """Duplicate VA across nested dirs — only the first (sorted) is kept."""
        _make_c(tmp_path, "aaa/func.c", 0x10001000, symbol="_dup_a")
        _make_c(tmp_path, "zzz/func.c", 0x10001000, symbol="_dup_b")
        stubs = find_all_stubs(tmp_path)
        assert len(stubs) == 1
        assert stubs[0].filepath.relative_to(tmp_path).as_posix() == "aaa/func.c"

    def test_nested_sorted_by_size(self, tmp_path: Path) -> None:
        _make_c(tmp_path, "big/func.c", 0x10002000, size=200)
        _make_c(tmp_path, "small/func.c", 0x10001000, size=32)
        stubs = find_all_stubs(tmp_path)
        assert [s.size for s in stubs] == [32, 200]


# ---------------------------------------------------------------------------
# 5. rebrew.matching.batch.find_near_miss discovers nested NEAR_MATCHING files
# ---------------------------------------------------------------------------


class TestFindNearMissNested:
    """find_near_miss must discover NEAR_MATCHING files in nested directories."""

    def test_finds_nested_matching(self, tmp_path: Path) -> None:
        _make_c(
            tmp_path,
            "game/near.c",
            0x10001000,
            status="NEAR_MATCHING",
            blocker="5B diff: off at offsets 0, 1, 2, 3, 4",
        )
        # Merge blocker_delta via the metadata writer (file write-locked
        # after _make_c's save).
        from rebrew.metadata.functions import load_metadata, save_metadata

        meta_dir = tmp_path / "game"
        data = dict(load_metadata(meta_dir))
        entry = dict(data.get(("SERVER", 0x10001000), {}))
        entry["blocker_delta"] = 5
        data[("SERVER", 0x10001000)] = entry
        save_metadata(meta_dir, data)
        results = find_near_miss(tmp_path, max_delta=10)
        assert [(r.va, r.symbol, r.status, r.delta) for r in results] == [
            ("0x10001000", "_func_10001000", "NEAR_MATCHING", 5)
        ]


# ---------------------------------------------------------------------------
# 6. lint — duplicate VA tracking with nested paths
# ---------------------------------------------------------------------------


class TestLintNestedDuplicateVA:
    """Lint E013 duplicate VA should use relative paths in messages."""

    def test_duplicate_va_shows_relative_path(self, tmp_path: Path) -> None:
        f1 = _make_c(tmp_path, "game/func_10001000.c", 0x10001000, status="EXACT")
        f2 = _make_c(tmp_path, "network/func_10001000.c", 0x10001000, status="EXACT")

        seen_vas: dict[int, str] = {}
        r1 = lint_file(f1, seen_vas=seen_vas)
        assert r1.passed  # first file should pass

        r2 = lint_file(f2, seen_vas=seen_vas)
        # second file gets E013
        e013_errors = [msg for _, code, msg in r2.errors if code == "E013"]
        assert len(e013_errors) == 1
        # The message names the first file
        assert "func_10001000.c" in e013_errors[0]


# ---------------------------------------------------------------------------
# 7. rebrew.data.scan.scan_globals and nested directories
# ---------------------------------------------------------------------------


class TestScanGlobalsNested:
    """scan_globals must discover globals in nested directories."""

    def test_finds_nested_globals(self, tmp_path: Path) -> None:
        (tmp_path / "game").mkdir()
        f = tmp_path / "game" / "func.c"
        f.write_text(
            GLOBAL_TEMPLATE.format(
                va=0x10001000,
                global_va=0x100A0000,
                name="g_counter",
                func="my_func",
            ),
            encoding="utf-8",
        )
        result = scan_globals(tmp_path)
        assert "g_counter" in result.globals
        assert result.globals["g_counter"].va == 0x100A0000


# ---------------------------------------------------------------------------
# 8. rebrew.data.scan.scan_data_annotations and nested directories
# ---------------------------------------------------------------------------


class TestScanDataAnnotationsNested:
    """scan_data_annotations must discover DATA annotations in nested dirs."""

    def test_finds_nested_data(self, tmp_path: Path) -> None:
        (tmp_path / "sub").mkdir()
        f = tmp_path / "sub" / "data.c"
        f.write_text(
            DATA_TEMPLATE.format(va=0x10050000, size=4, name="g_value"),
            encoding="utf-8",
        )
        entries = scan_data_annotations(tmp_path)
        assert len(entries) == 1
        # filepath is relative, not just the filename
        assert "data.c" in str(entries[0]["filepath"])

    def test_mixed_flat_and_nested(self, tmp_path: Path) -> None:
        f1 = tmp_path / "top.c"
        f1.write_text(
            DATA_TEMPLATE.format(va=0x10050000, size=4, name="g_top"),
            encoding="utf-8",
        )
        (tmp_path / "sub").mkdir()
        f2 = tmp_path / "sub" / "nested.c"
        f2.write_text(
            DATA_TEMPLATE.format(va=0x10060000, size=8, name="g_nested"),
            encoding="utf-8",
        )
        entries = scan_data_annotations(tmp_path)
        assert len(entries) == 2
        assert {(e["va"], e["name"]) for e in entries} == {
            ("0x10050000", "g_top"),
            ("0x10060000", "g_nested"),
        }


# ---------------------------------------------------------------------------
# 9. Integration: same-named files in different subdirs don't collide
# ---------------------------------------------------------------------------


class TestNestedPathUniqueness:
    """Files with the same name in different subdirs must remain distinct."""

    def test_load_existing_vas_distinguishes_same_name(self, tmp_path: Path) -> None:
        """game/init.c and network/init.c should map to different VAs."""
        _make_c(tmp_path, "game/init.c", 0x10001000)
        _make_c(tmp_path, "network/init.c", 0x10002000)
        result = load_existing_vas(tmp_path)
        assert len(result) == 2
        assert result[0x10001000] != result[0x10002000]
        assert "game/init.c" in result.values()
        assert "network/init.c" in result.values()

    def test_find_all_stubs_distinguishes_same_name(self, tmp_path: Path) -> None:
        """game/init.c and network/init.c with different VAs both found."""
        _make_c(tmp_path, "game/init.c", 0x10001000, size=32)
        _make_c(tmp_path, "network/init.c", 0x10002000, size=64)
        stubs = find_all_stubs(tmp_path)
        assert len(stubs) == 2
        paths = {str(s.filepath) for s in stubs}
        assert any("game" in p for p in paths)
        assert any("network" in p for p in paths)

    def test_iter_sources_returns_all_same_named(self, tmp_path: Path) -> None:
        (tmp_path / "a").mkdir()
        (tmp_path / "b").mkdir()
        (tmp_path / "a" / "init.c").touch()
        (tmp_path / "b" / "init.c").touch()
        result = iter_sources(tmp_path)
        assert [p.relative_to(tmp_path).as_posix() for p in result] == ["a/init.c", "b/init.c"]
