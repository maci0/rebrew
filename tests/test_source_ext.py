"""Tests for source language detection and configurable source_ext."""

from __future__ import annotations

import struct
import unicodedata
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest
from source_util import write_source

from rebrew.config import ProjectConfig
from rebrew.formats.binary_loader import detect_source_language
from rebrew.source.discovery import (
    files_with_ext,
    fold_suffix,
    is_folded_suffix,
    iter_headers,
    iter_library_headers,
    iter_sources,
    iter_sources_and_headers,
    scan_files,
    source_glob,
)


class TestScanFiles:
    """``scan_files`` is the one traversal behind every source enumerator."""

    def _tree(self, root: Path) -> Path:
        src = root / "src"
        (src / "sub" / "deep").mkdir(parents=True)
        (src / "build").mkdir()
        (src / "a.c").write_text("x", encoding="utf-8")
        (src / "B.CPP").write_text("x", encoding="utf-8")
        (src / "sub" / "b.c").write_text("x", encoding="utf-8")
        (src / "sub" / "deep" / "c.cpp").write_text("x", encoding="utf-8")
        (src / "sub" / "library_zlib.h").write_text("x", encoding="utf-8")
        (src / "build" / "skip.c").write_text("x", encoding="utf-8")
        (src / "linkdir").symlink_to(src / "sub", target_is_directory=True)
        (src / "linkfile.c").symlink_to(src / "a.c")
        (src / "broken.c").symlink_to(src / "nowhere")
        return src

    def test_scan_matches_a_plain_walk(self, tmp_path: Path) -> None:
        """Sorted, symlink-free, exclusions applied, nested and case-insensitive."""
        src = self._tree(tmp_path)
        assert [p.name for p in scan_files(src)] == [
            "B.CPP",
            "a.c",
            "b.c",
            "c.cpp",
            "library_zlib.h",
        ]

    def test_scan_excludes_casefolded_dir_names(self, tmp_path: Path) -> None:
        """``BUILD`` is ``build`` on a case-insensitive filesystem (Windows, default macOS).

        Exclusion folds case, so a tree spelled ``Build``/``.VENV`` by another
        tool is still skipped rather than inventoried as project sources.
        """
        src = tmp_path / "src"
        (src / "BUILD").mkdir(parents=True)
        (src / ".VENV").mkdir()
        (src / "keep").mkdir()
        (src / "a.c").write_text("x", encoding="utf-8")
        (src / "BUILD" / "skip.c").write_text("x", encoding="utf-8")
        (src / ".VENV" / "skip.c").write_text("x", encoding="utf-8")
        (src / "keep" / "b.c").write_text("x", encoding="utf-8")
        assert [p.name for p in scan_files(src)] == ["a.c", "b.c"]

    def test_filtered_views_agree_with_scanned_passthrough(self, tmp_path: Path) -> None:
        """Passing ``scanned=`` filters the same traversal instead of redoing it.

        This is what lets one command (``rebrew status``) walk the reversed
        tree once for its source pass, its library-header pass, and its file
        count; the results must not depend on whether the tree was walked
        once or three times.
        """
        src = self._tree(tmp_path)
        cfg = ProjectConfig(root=tmp_path, reversed_dir=src, target_name="t", module="T")
        tree = scan_files(src)
        assert iter_sources(src, cfg, scanned=tree) == iter_sources(src, cfg)
        assert iter_library_headers(src, cfg, scanned=tree) == iter_library_headers(src, cfg)
        assert iter_headers(src, cfg) == files_with_ext(src, {".h"})

    def test_sources_and_headers_share_one_walk(self, tmp_path: Path) -> None:
        """Sources stay ahead of headers, and a header extension is not listed twice."""
        src = self._tree(tmp_path)
        cfg = ProjectConfig(root=tmp_path, reversed_dir=src, target_name="t", module="T")
        sources = iter_sources(src, cfg)
        headers = [path for path in iter_headers(src, cfg) if path not in set(sources)]
        assert iter_sources_and_headers(src, cfg) == sources + headers
        cfg.source_ext = ".c,.cpp,.h"
        combined = iter_sources_and_headers(src, cfg)
        assert len(combined) == len(set(combined))
        assert any(path.name == "library_zlib.h" for path in combined)

    def test_sources_and_headers_reuse_a_shared_scan(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A caller that already walked the tree hands the result over, not a second walk."""
        import rebrew.source.discovery as sources

        src = self._tree(tmp_path)
        scanned = scan_files(src)
        expected = [path.name for path in iter_sources_and_headers(src)]

        def no_walk(*_args: Any, **_kwargs: Any) -> list[Path]:
            raise AssertionError("iter_sources_and_headers walked the tree again")

        monkeypatch.setattr(sources, "scan_files", no_walk)
        assert [path.name for path in iter_sources_and_headers(src, scanned=scanned)] == expected

    def test_sources_and_headers_classify_each_suffix_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        src = tmp_path / "src"
        src.mkdir()
        for name in ("a.c", "b.h"):
            (src / name).touch()
        suffix: Any = Path.suffix
        calls: list[Path] = []

        def count(path: Path) -> str:
            calls.append(path)
            return str(suffix.fget(path))

        monkeypatch.setattr(Path, "suffix", property(count))
        assert [path.name for path in iter_sources_and_headers(src)] == ["a.c", "b.h"]
        assert len(calls) == 2  # One suffix parse classifies and partitions.

    def test_nfd_suffix_matches_nfc_configured_ext(self, tmp_path: Path) -> None:
        src = tmp_path / "src"
        src.mkdir()
        nfd_name = unicodedata.normalize("NFD", "x.café")
        (src / nfd_name).write_text("x", encoding="utf-8")
        (src / "plain.c").write_text("x", encoding="utf-8")
        cfg = ProjectConfig(root=tmp_path, reversed_dir=src, source_ext=".café")
        assert [p.name for p in files_with_ext(src, {".café"})] == [nfd_name]
        assert [p.name for p in iter_sources(src, cfg)] == [nfd_name]
        assert [p.name for p in iter_sources_and_headers(src, cfg)] == [nfd_name]

    def test_casefold_suffix_unifies_sharp_s_ext(self) -> None:
        # fold_suffix casefolds (not lower): a ".STRASSE" file matches a
        # ".straße" configured ext the way fold_ident unifies the names.
        assert fold_suffix(".STRASSE") == fold_suffix(".straße") == ".strasse"
        assert fold_suffix(".CAFÉ") == fold_suffix(".café")

    def test_is_folded_suffix_unifies_nfd_and_casefold_spellings(self) -> None:
        # The check downstream classifiers use instead of suffix.lower():
        # NFD suffix matches NFC want, long-s sig matches sig, ASCII case folds.
        nfd = Path(unicodedata.normalize("NFD", "x.café.h"))
        assert is_folded_suffix(Path("x.ſig"), ".sig")
        assert is_folded_suffix(Path("x.SIG"), ".sig")
        assert is_folded_suffix(Path("X.H"), ".h")
        assert is_folded_suffix(nfd, ".h")
        assert is_folded_suffix(Path(unicodedata.normalize("NFD", "x.café")), ".café")
        assert not is_folded_suffix(Path("x.c"), ".h")
        assert not is_folded_suffix(Path("x.h"), ".c", ".cc")


# ---------------------------------------------------------------------------
# detect_source_language() tests
# ---------------------------------------------------------------------------


def _make_pe_binary(tmp_path: Path, symbols: list[str] | None = None) -> Path:
    """Create a minimal PE binary with optional export names."""
    pe_path = tmp_path / "SERVER"
    # Minimal MZ + PE stub — enough for LIEF to parse
    # We rely on LIEF being forgiving about incomplete PE files
    pe_path.write_bytes(
        b"MZ" + b"\x00" * 58 + struct.pack("<I", 64) + b"PE\x00\x00" + b"\x00" * 200
    )
    return pe_path


def test_detect_c_default(tmp_path: Path) -> None:
    """No C++ symbols → returns C."""
    pe_path = _make_pe_binary(tmp_path)
    lang, ext = detect_source_language(pe_path)
    assert ext == ".c"
    assert lang == "C"


def test_detect_nonexistent_file() -> None:
    """Non-existent file → default C."""
    lang, ext = detect_source_language(Path("/nonexistent/binary.dll"))
    assert ext == ".c"
    assert lang == "C"


def _detect_with_mock(mock_binary: SimpleNamespace) -> tuple[str, str]:
    """Helper: run detect_source_language with a mocked binary and file existence."""
    with (
        patch("rebrew.formats.binary_loader.lief.parse", return_value=mock_binary),
        patch.object(Path, "exists", return_value=True),
    ):
        return detect_source_language(Path("/fake/test.bin"))


@pytest.mark.parametrize(
    ("symbols", "expected"),
    [
        pytest.param([f"?func{i}@@YAXXZ" for i in range(5)], ("C++", ".cpp"), id="cpp_msvc"),
        pytest.param([f"_Z{i}funcv" for i in range(5)], ("C++", ".cpp"), id="cpp_itanium"),
        pytest.param([f"_RNvC{i}_4core" for i in range(5)], ("Rust", ".rs"), id="rust"),
        pytest.param([f"_D3std{i}" for i in range(5)], ("D", ".d"), id="d"),
    ],
)
def test_detect_by_symbol_prefix(symbols: list[str], expected: tuple[str, str]) -> None:
    mock = SimpleNamespace(sections=[], symbols=[SimpleNamespace(name=n) for n in symbols])
    lang, ext = _detect_with_mock(mock)
    assert (lang, ext) == expected


@pytest.mark.parametrize(
    ("section", "expected"),
    [
        pytest.param(".gopclntab", ("Go", ".go"), id="go_section"),
        pytest.param("__objc_methnames", ("Objective-C", ".m"), id="objc_section"),
    ],
)
def test_detect_by_section(section: str, expected: tuple[str, str]) -> None:
    mock = SimpleNamespace(sections=[SimpleNamespace(name=section)], symbols=[])
    lang, ext = _detect_with_mock(mock)
    assert (lang, ext) == expected


def test_detect_threshold_not_met() -> None:
    """Below threshold (< 3 symbols) → default C."""
    mock = SimpleNamespace(
        sections=[],
        symbols=[SimpleNamespace(name="?func1@@YAXXZ"), SimpleNamespace(name="?func2@@YAXXZ")],
    )
    lang, ext = _detect_with_mock(mock)
    assert ext == ".c"
    assert lang == "C"


def test_detect_threshold_exactly_met() -> None:
    """Exactly 3 mangled symbols meet the threshold → C++.

    Paired with test_detect_threshold_not_met (2 symbols → C), this pins the
    boundary: lowering the threshold to 2 or raising it to 4 flips one side.
    """
    mock = SimpleNamespace(
        sections=[],
        symbols=[SimpleNamespace(name=f"?func{i}@@YAXXZ") for i in range(3)],
    )
    lang, ext = _detect_with_mock(mock)
    assert (lang, ext) == ("C++", ".cpp")


# ---------------------------------------------------------------------------
# source_glob() tests
# ---------------------------------------------------------------------------


def test_source_glob_default() -> None:
    """No cfg → default *.c."""
    assert source_glob(None) == "*.c"


def test_source_glob_c() -> None:
    """source_ext=.c → *.c."""
    cfg = ProjectConfig(root=Path("/tmp"), source_ext=".c")
    assert source_glob(cfg) == "*.c"


def test_source_glob_cpp() -> None:
    """source_ext=.cpp → *.cpp."""
    cfg = ProjectConfig(root=Path("/tmp"), source_ext=".cpp")
    assert source_glob(cfg) == "*.cpp"


def test_source_glob_rs() -> None:
    """source_ext=.rs → *.rs."""
    cfg = ProjectConfig(root=Path("/tmp"), source_ext=".rs")
    assert source_glob(cfg) == "*.rs"


def test_source_glob_no_attr() -> None:
    """cfg without source_ext attribute → *.c."""
    cfg = ProjectConfig(
        root=Path("/tmp"),
    )
    assert source_glob(cfg) == "*.c"


# ---------------------------------------------------------------------------
# skeleton make_filename() tests
# ---------------------------------------------------------------------------


def test_make_filename_c() -> None:
    """Default cfg → .c extension, base from the custom name."""
    from rebrew.naming import make_filename

    cfg = ProjectConfig(root=Path("/tmp"), source_ext=".c")
    result = make_filename("my_func", "GAME", cfg=cfg)
    # Exact base, not just suffix: endswith(".c") also passes if the base
    # silently becomes the ghidra name, "unnamed", or a mangled string.
    assert result == "GAME.c"


def test_make_filename_cpp() -> None:
    """source_ext=.cpp → .cpp extension, base from the custom name."""
    from rebrew.naming import make_filename

    cfg = ProjectConfig(root=Path("/tmp"), source_ext=".cpp")
    result = make_filename("my_func", "GAME", cfg=cfg)
    assert result == "GAME.cpp"


def test_make_filename_no_cfg() -> None:
    """No cfg → .c extension (backward compat)."""
    from rebrew.naming import make_filename

    result = make_filename("my_func", "GAME")
    assert result == "GAME.c"


def test_make_filename_derives_base_from_ghidra_name_without_custom() -> None:
    """No custom name → base comes from sanitize_name(ghidra_name)."""
    from rebrew.naming import make_filename

    assert make_filename("FUN_00401000") == "func_00401000.c"
    assert make_filename("my_func") == "my_func.c"


def test_make_filename_sanitizes_custom_name() -> None:
    """A custom name cannot carry path separators or dots into the file."""
    from rebrew.naming import make_filename

    assert make_filename("f", "../evil.name") == "evil_name.c"
    assert make_filename("f", "///") == "unnamed.c"


def test_make_filename_avoids_windows_reserved_base() -> None:
    """Reserved device basenames get a trailing underscore (see make_filename)."""
    from rebrew.naming import make_filename

    assert make_filename("f", "aux") == "aux_.c"
    assert make_filename("aux") == "aux_.c"


# ---------------------------------------------------------------------------
# load_existing_vas() tests
# ---------------------------------------------------------------------------


def test_load_existing_vas_with_cfg(tmp_path: Path) -> None:
    """load_existing_vas uses source_glob(cfg) pattern."""
    from rebrew.naming import load_existing_vas

    cpp_file = tmp_path / "my_func.cpp"
    write_source(
        cpp_file,
        "/* ADDRESS: SERVER 0x10001000 */\n\n\n\n\n\nint my_func(void) { return 0; }\n",
        encoding="utf-8",
        metadata_fields={
            "SERVER.0x10001000": {
                "kind": "FUNCTION",
                "size": 100,
                "cflags": "/O2",
                "symbol": "_my_func",
            }
        },
    )
    # Also create a .c file that should NOT be found with .cpp config
    c_file = tmp_path / "other.c"
    write_source(
        c_file,
        "/* ADDRESS: SERVER 0x10002000 */\n\n\n\n\n\nint other(void) { return 0; }\n",
        encoding="utf-8",
        metadata_fields={
            "SERVER.0x10002000": {
                "kind": "FUNCTION",
                "size": 50,
                "cflags": "/O2",
                "symbol": "_other",
            }
        },
    )

    cfg_cpp = ProjectConfig(root=Path("/tmp"), source_ext=".cpp")
    result_cpp = load_existing_vas(tmp_path, cfg=cfg_cpp)
    assert 0x10001000 in result_cpp
    assert 0x10002000 not in result_cpp

    cfg_c = ProjectConfig(root=Path("/tmp"), source_ext=".c")
    result_c = load_existing_vas(tmp_path, cfg=cfg_c)
    assert 0x10002000 in result_c
    assert 0x10001000 not in result_c


class TestContainedPath:
    """``file`` is a path, not a label: it must not reach outside the trees."""

    def test_relative_inside_root_resolves(self, tmp_path: Path) -> None:
        from rebrew.source.discovery import contained_path

        rev = tmp_path / "src_SERVER"
        rev.mkdir()
        assert contained_path(rev, "pool/f.c") == (rev / "pool/f.c").resolve()

    def test_join_does_not_walk_path_parents(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Containment is a parts compare. The parents walk is not the check."""
        from rebrew.source.discovery import contained_path

        rev = tmp_path / "src_SERVER"
        rev.mkdir()
        (rev / "f.c").write_text("int f(void) { return 1; }\n", encoding="utf-8")

        def refuse(self: Path, other: object, /, *args: object, **kwargs: object) -> bool:
            raise AssertionError("parents walk")

        monkeypatch.setattr(Path, "is_relative_to", refuse)
        assert contained_path(rev, "f.c") == (rev / "f.c").resolve()
        assert contained_path(rev, "../outside.c") is None

    def test_first_root_resolves_once(self, tmp_path: Path) -> None:
        """The join base doubles as the first containment root."""
        import rebrew.source.discovery as discovery

        rev = tmp_path / "src_SERVER"
        rev.mkdir()
        seen: list[Path] = []
        real = discovery.resolved_path

        def counting(path: Path) -> Path:
            seen.append(path)
            return real(path)

        with patch.object(discovery, "resolved_path", counting):
            assert discovery.contained_path(rev, "f.c") == (rev / "f.c").resolve()
        assert seen.count(rev) == 1

    def test_parent_escape_refused(self, tmp_path: Path) -> None:
        from rebrew.source.discovery import contained_path

        rev = tmp_path / "src_SERVER"
        rev.mkdir()
        assert contained_path(rev, "../../.bashrc") is None

    def test_absolute_refused(self, tmp_path: Path) -> None:
        from rebrew.source.discovery import contained_path

        rev = tmp_path / "src_SERVER"
        rev.mkdir()
        assert contained_path(rev, tmp_path / "other.c") is None

    def test_absolute_inside_root_refused(self, tmp_path: Path) -> None:
        """Host code must not splice an absolute path into a project join."""
        from rebrew.source.discovery import contained_path

        rev = tmp_path / "src_SERVER"
        rev.mkdir()
        # A candidate inside the root is still refused: an absolute input is
        # not a project-relative path.
        assert contained_path(rev, (rev / "f.c").as_posix()) is None

    def test_empty_refused(self, tmp_path: Path) -> None:
        from rebrew.source.discovery import contained_path

        assert contained_path(tmp_path, "") is None

    def test_no_roots_refused(self, tmp_path: Path) -> None:
        """A config with no reversed_dir, shared_dir, or root names no root at all."""
        from rebrew.source.discovery import contained_path

        assert contained_path((), "pool/f.c") is None

    def test_symlink_out_of_root_refused(self, tmp_path: Path) -> None:
        from rebrew.source.discovery import contained_path

        rev = tmp_path / "src_SERVER"
        rev.mkdir()
        outside = tmp_path / "secret.c"
        outside.write_text("int x;\n", encoding="utf-8")
        (rev / "f.c").symlink_to(outside)
        assert contained_path(rev, "f.c") is None

    def test_shared_relative_path_accepted(self, tmp_path: Path) -> None:
        """A shared source is recorded with ``..`` from reversed_dir; that is not an escape."""
        from rebrew.source.discovery import contained_path, source_roots

        rev = tmp_path / "src_SERVER"
        shared = tmp_path / "src" / "shared"
        rev.mkdir()
        shared.mkdir(parents=True)
        cfg = ProjectConfig(root=tmp_path, reversed_dir=rev, shared_dir=shared)
        resolved = contained_path(source_roots(cfg), "../src/shared/f.c")
        assert resolved == (shared / "f.c").resolve()

    def test_source_roots_order(self, tmp_path: Path) -> None:
        from rebrew.source.discovery import source_roots

        cfg = ProjectConfig(
            root=tmp_path,
            reversed_dir=tmp_path / "src_SERVER",
            shared_dir=tmp_path / "src" / "shared",
        )
        assert source_roots(cfg) == (
            tmp_path / "src_SERVER",
            tmp_path / "src" / "shared",
            tmp_path,
        )

    def test_source_roots_without_shared(self, tmp_path: Path) -> None:
        from rebrew.source.discovery import source_roots

        cfg = ProjectConfig(root=tmp_path, reversed_dir=tmp_path / "src_SERVER")
        assert source_roots(cfg) == (tmp_path / "src_SERVER", tmp_path)


class TestIterSourcesReusesScanned:
    def test_scanned_paths_are_returned_unparsed(self, tmp_path: Path) -> None:
        from rebrew.source.discovery import iter_sources, scan_files

        (tmp_path / "a.c").write_text("int a;\n", encoding="utf-8")
        (tmp_path / "b.h").write_text("int b;\n", encoding="utf-8")
        scanned = scan_files(tmp_path)
        result = iter_sources(tmp_path, scanned=scanned)
        assert result == [tmp_path / "a.c"]
        assert any(result[0] is p for p in scanned)
