"""Tests for rebrew build link-order: enforce VA order into CMakeLists.txt SOURCES."""

from __future__ import annotations

import json
import shutil
import warnings
from pathlib import Path
from typing import Any

import pytest
from cli_json import cli_payload
from source_util import SourceFixture, write_source
from typer.testing import CliRunner

from rebrew.buildsys.link_order import find_sources_block, normalize_listed, render_block
from rebrew.metadata.functions import record_function_identity

_TOML_CFG = """
[project]
default_target = "server"

[targets.server]
module = "server.dll"
binary = "server.dll"
reversed_dir = "src"
"""

_CMAKE_SET = """cmake_minimum_required(VERSION 3.20)
project(server C)

set(SOURCES
  src/b.c
  src/a.c
)

add_library(server STATIC ${SOURCES})
"""

_CMAKE_INLINE = """cmake_minimum_required(VERSION 3.20)
project(server C)

add_library(server STATIC
  src/b.c
  src/a.c
)
"""

_FIXTURE = Path(__file__).parent / "fixtures" / "mini_pe.exe"


def _make_project(tmp_path: Path, files: dict[str, int | None], cmake: str = _CMAKE_SET) -> None:
    write_source(tmp_path / "rebrew-project.toml", _TOML_CFG, encoding="utf-8")
    shutil.copy(_FIXTURE, tmp_path / "server.dll")
    src = tmp_path / "src"
    src.mkdir(exist_ok=True)
    for name, va in files.items():
        content = "int x;\n"
        if va is not None:
            content += SourceFixture(
                f"/* ADDRESS: server.dll 0x{va:x} */\nvoid f(void) {{}}\n",
                {f"server.dll.0x{va:x}": {"kind": "FUNCTION"}},
            )
        write_source(src / name, content, encoding="utf-8")
    write_source(tmp_path / "CMakeLists.txt", cmake, encoding="utf-8")


def _invoke(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *args: str) -> Any:
    from rebrew.buildsys.link_order import app

    monkeypatch.chdir(tmp_path)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return CliRunner().invoke(app, list(args))


def _stdout(result: Any) -> str:
    """Stdout only; the human summary goes to stderr.

    Callers pin the exact exit code before reading stdout (0 for a preview,
    1 for ``--check`` drift), so this helper must not re-accept either.
    """
    out = result.stdout
    return out if isinstance(out, str) else result.output


def _stderr(result: Any) -> str:
    """Stderr only; the status line and the drift report live here."""
    out = result.stderr
    return out if isinstance(out, str) else ""


class TestFindSourcesBlock:
    def test_set_sources_wins(self) -> None:
        text = _CMAKE_SET + "\nadd_executable(other src/c.c)\n"
        block = find_sources_block(text, {".c"})
        assert block is not None
        assert block.label == "set(SOURCES ...)"
        assert block.managed == ["src/b.c", "src/a.c"]

    def test_add_library_fallback_leaves_keywords_unmanaged(self) -> None:
        block = find_sources_block(_CMAKE_INLINE, {".c"})
        assert block is not None
        assert block.managed == ["src/b.c", "src/a.c"]

    def test_find_sources_block_folds_nfd_custom_extension(self) -> None:
        # A macOS (NFD) listed filename must match an NFC configured
        # extension; plain ``.lower()`` keeps the two spellings distinct.
        text = "set(SOURCES\n  src/unit.cafe\u0301\n)\nadd_library(t STATIC ${SOURCES})\n"
        block = find_sources_block(text, {".caf\u00e9"})
        assert block is not None
        assert block.managed
        assert block.managed == ["src/unit.cafe\u0301"]

    def test_empty_add_library_not_a_list(self) -> None:
        block = find_sources_block("add_library(server STATIC)\n", {".c"})
        assert block is None

    def test_no_list_returns_none(self) -> None:
        block = find_sources_block("project(x C)\n", {".c"})
        assert block is None


class TestLinkOrderCli:
    def test_migrated_sources_order_by_store(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _make_project(tmp_path, {"a.c": None, "b.c": None})
        for name, va in (("a.c", 0x10003000), ("b.c", 0x10001000)):
            record_function_identity(
                tmp_path / "src",
                module="server.dll",
                va=va,
                file=name,
                kind="FUNCTION",
            )
        result = _invoke(tmp_path, monkeypatch)
        assert result.exit_code == 0
        assert _stdout(result).splitlines()[:2] == ["src/b.c", "src/a.c"]

        from rebrew.source.order import app

        result = CliRunner().invoke(app, ["--json", "src/a.c", "src/b.c"])
        assert result.exit_code == 0
        assert cli_payload(result)["ordered"] == ["src/b.c", "src/a.c"]

    def test_preview_lists_va_order(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _make_project(tmp_path, {"a.c": 0x10001000, "b.c": 0x10003000})
        result = _invoke(tmp_path, monkeypatch)
        assert result.exit_code == 0
        assert _stdout(result).splitlines()[:2] == ["src/a.c", "src/b.c"]

    def test_apply_rewrites_in_place(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _make_project(tmp_path, {"a.c": 0x10001000, "b.c": 0x10003000})
        result = _invoke(tmp_path, monkeypatch, "--apply")
        assert result.exit_code == 0
        text = (tmp_path / "CMakeLists.txt").read_text(encoding="utf-8")
        assert text.index("src/a.c") < text.index("src/b.c")
        assert "set(SOURCES" in text
        assert "add_library(server STATIC ${SOURCES})" in text

    @pytest.mark.parametrize("name", ["x.c", "long_name.c"])
    def test_apply_replaces_and_drops_sources(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
    ) -> None:
        _make_project(
            tmp_path,
            {name: 0x10001000},
            "set(SOURCES src/old.c src/gone.c)\n",
        )
        result = _invoke(tmp_path, monkeypatch, "--apply")
        assert result.exit_code == 0
        text = (tmp_path / "CMakeLists.txt").read_text(encoding="utf-8")
        assert text == f"set(SOURCES src/{name})\n"
        assert _invoke(tmp_path, monkeypatch, "--check").exit_code == 0

    def test_apply_is_idempotent(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _make_project(tmp_path, {"a.c": 0x10001000, "b.c": 0x10003000})
        assert _invoke(tmp_path, monkeypatch, "--apply").exit_code == 0
        before = (tmp_path / "CMakeLists.txt").read_text(encoding="utf-8")
        result = _invoke(tmp_path, monkeypatch, "--apply")
        assert result.exit_code == 0
        assert (tmp_path / "CMakeLists.txt").read_text(encoding="utf-8") == before

    def test_dry_run_does_not_write(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _make_project(tmp_path, {"a.c": 0x10001000, "b.c": 0x10003000})
        before = (tmp_path / "CMakeLists.txt").read_text(encoding="utf-8")
        result = _invoke(tmp_path, monkeypatch, "--apply", "--dry-run")
        assert result.exit_code == 0
        assert (tmp_path / "CMakeLists.txt").read_text(encoding="utf-8") == before
        assert "src/a.c" in _stdout(result)

    def test_check_exits_mismatch_on_drift(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _make_project(tmp_path, {"a.c": 0x10001000, "b.c": 0x10003000})
        result = _invoke(tmp_path, monkeypatch, "--check")
        assert result.exit_code == 1
        # The drift report is the human explanation and belongs beside the
        # status line on stderr; stdout carries only piped data.
        assert "src/a.c" in _stderr(result)
        assert "src/b.c" in _stderr(result)
        assert _stdout(result) == ""

    def test_check_passes_when_in_sync(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _make_project(tmp_path, {"a.c": 0x10001000, "b.c": 0x10003000})
        assert _invoke(tmp_path, monkeypatch, "--apply").exit_code == 0
        result = _invoke(tmp_path, monkeypatch, "--check")
        assert result.exit_code == 0, result.output
        assert "CMakeLists.txt SOURCES match VA order (2 files)" in result.output
        assert _stdout(result) == ""

    def test_check_and_apply_conflict(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _make_project(tmp_path, {"a.c": 0x10001000})
        before = (tmp_path / "CMakeLists.txt").read_text(encoding="utf-8")
        result = _invoke(tmp_path, monkeypatch, "--check", "--apply")
        assert result.exit_code == 2
        assert "--check cannot be combined with --apply" in result.output
        assert (tmp_path / "CMakeLists.txt").read_text(encoding="utf-8") == before

    def test_json_payload(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _make_project(tmp_path, {"a.c": 0x10001000, "b.c": 0x10003000})
        result = _invoke(tmp_path, monkeypatch, "--check", "--json")
        assert result.exit_code == 1
        payload = json.loads(_stdout(result))
        assert payload["ordered"] == ["src/a.c", "src/b.c"]
        assert payload["current"] == ["src/b.c", "src/a.c"]
        assert payload["in_sync"] is False
        assert "src/a.c" in payload["diff"]

    def test_missing_cmakelists_errors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _make_project(tmp_path, {"a.c": 0x10001000})
        (tmp_path / "CMakeLists.txt").unlink()
        result = _invoke(tmp_path, monkeypatch)
        assert result.exit_code == 2
        assert "CMakeLists.txt not found" in result.output

    def test_keywords_preserved_on_apply(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _make_project(
            tmp_path,
            {"a.c": 0x10001000, "b.c": 0x10003000},
            _CMAKE_INLINE.replace("STATIC", "STATIC WIN32"),
        )
        assert _invoke(tmp_path, monkeypatch, "--apply").exit_code == 0
        text = (tmp_path / "CMakeLists.txt").read_text(encoding="utf-8")
        assert "STATIC WIN32" in " ".join(text.split())
        assert text.index("src/a.c") < text.index("src/b.c")

    def test_apply_keeps_a_listed_source_outside_the_scanned_tree(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A vendored library the build compiles stays listed, after the ordered sources."""
        _make_project(
            tmp_path,
            {"a.c": 0x10001000, "b.c": 0x10003000},
            "set(SOURCES src/b.c vendor/zlib.c src/a.c)\n",
        )
        result = _invoke(tmp_path, monkeypatch, "--apply")
        assert result.exit_code == 0, result.output
        text = (tmp_path / "CMakeLists.txt").read_text(encoding="utf-8")
        assert text == "set(SOURCES src/a.c src/b.c vendor/zlib.c)\n"
        assert _invoke(tmp_path, monkeypatch, "--check").exit_code == 0

    def test_apply_does_not_add_another_targets_source(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A file bound only to another target is not part of this target's build."""
        _make_project(tmp_path, {"a.c": 0x10001000}, "set(SOURCES src/a.c)\n")
        write_source(
            tmp_path / "rebrew-project.toml",
            _TOML_CFG + '\n[targets.client]\nmodule = "client.dll"\nbinary = "server.dll"\n'
            'reversed_dir = "src"\n',
            encoding="utf-8",
        )
        write_source(
            tmp_path / "src" / "other.c",
            SourceFixture(
                "/* ADDRESS: client.dll 0x10002000 */\nvoid g(void) {}\n",
                {"client.dll.0x10002000": {"kind": "FUNCTION"}},
            ),
            encoding="utf-8",
        )
        result = _invoke(tmp_path, monkeypatch, "--check")
        assert result.exit_code == 0, result.output
        assert "src/other.c" not in result.output
        # --check is read-only: the other target's file must not leak into
        # this target's SOURCES on disk either.
        assert (tmp_path / "CMakeLists.txt").read_text(encoding="utf-8") == "set(SOURCES src/a.c)\n"
        applied = _invoke(tmp_path, monkeypatch, "--apply")
        assert applied.exit_code == 0, applied.output
        text = (tmp_path / "CMakeLists.txt").read_text(encoding="utf-8")
        assert "other.c" not in text
        assert text == "set(SOURCES src/a.c)\n"

    def test_extra_source_appended_on_apply(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _make_project(tmp_path, {"a.c": 0x10001000, "b.c": 0x10003000, "c.c": 0x10002000})
        assert _invoke(tmp_path, monkeypatch, "--apply").exit_code == 0
        text = (tmp_path / "CMakeLists.txt").read_text(encoding="utf-8")
        assert text.index("src/a.c") < text.index("src/c.c") < text.index("src/b.c")


class TestRenderHelpers:
    def test_render_preserves_outside_text(self) -> None:
        text = "header\nset(SOURCES\n  b.c\n  a.c\n)\nfooter\n"
        block = find_sources_block(text, {".c"})
        assert block is not None
        rendered = render_block(text, block, ["a.c", "b.c"])
        assert rendered.startswith("header\n")
        assert rendered.endswith("footer\n")
        assert rendered.index("a.c") < rendered.index("b.c")

    def test_render_drops_surplus_entry(self) -> None:
        text = "set(SOURCES\n  a.c\n  gone.c\n)\n"
        block = find_sources_block(text, {".c"})
        assert block is not None
        rendered = render_block(text, block, ["a.c"])
        assert "gone.c" not in rendered
        assert "a.c" in rendered

    def test_appended_entry_joins_on_own_line(self) -> None:
        """Appended entries join with the block's own separator: in a
        newline-separated block the new entry lands on its own line, not
        glued to the last entry (the probe used to slice end-before-start,
        yielding a separator with no newline)."""
        text = "set(SOURCES\n  b.c\n  a.c\n)\n"
        block = find_sources_block(text, {".c"})
        assert block is not None
        rendered = render_block(text, block, ["b.c", "a.c", "c.c"])
        assert "\n  c.c\n" in rendered
        assert "a.cc.c" not in rendered

    def test_normalize_listed_maps_absolute(self, tmp_path: Path) -> None:
        listed = normalize_listed(
            tmp_path, [str(tmp_path / "src" / "a.c")], {str(tmp_path / "src" / "a.c"): "src/a.c"}
        )
        assert listed == ["src/a.c"]
