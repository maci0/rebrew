"""Tests for rebrew.skeleton, utility functions for skeleton generation."""

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from source_util import SourceFixture, write_source

from rebrew.catalog import FunctionEntry
from rebrew.config import ProjectConfig
from rebrew.naming import (
    find_neighbor_file,
    load_existing_vas,
)
from rebrew.skeleton import (
    _ret_arg_count,
    generate_diff_command,
    generate_skeleton,
    generate_test_command,
    list_uncovered,
)

_WRITER_MARKERS = ("// FUNCTION:", "// LIBRARY:", "// SIZE:", "/* FUNCTION:")


def _assert_pure_c(text: str) -> None:
    """Generated C carries no inline marker line."""
    for token in _WRITER_MARKERS:
        assert token not in text


def _cfg_with_function_list(tmp_path: Path) -> SimpleNamespace:
    import json as _json

    src_dir = tmp_path / "src"
    src_dir.mkdir(exist_ok=True)
    (src_dir / "function_structure.json").write_text(
        _json.dumps([{"va": 0x10001000, "size": 42, "name": "fcn.10001000"}]),
        encoding="utf-8",
    )
    (tmp_path / "game.dll").write_bytes(b"\x00" * 256)
    return SimpleNamespace(
        root=tmp_path,
        reversed_dir=src_dir,
        metadata_dir=tmp_path,
        module="GAME",
        source_ext=".c",
        target_binary=tmp_path / "game.dll",
        iat_thunks=set(),
        dll_exports={},
        library_modules=set(),
    )


# -------------------------------------------------------------------------
# generate_test_command
# -------------------------------------------------------------------------


class TestGenerateTestCommand:
    def test_names_file_without_cflags(self) -> None:
        cmd = generate_test_command("src/game_func.c", "_my_func", 0x10001000, 64)
        assert "rebrew test" in cmd
        assert "src/game_func.c" in cmd
        assert "--cflags" not in cmd


# -------------------------------------------------------------------------
# _stale_size_note
# -------------------------------------------------------------------------


class TestStaleSizeNote:
    """skeleton warns when the resolved size is stale (disassembly extent
    runs past it) so the first `rebrew test --size N` does not fail with
    SIZE_MISMATCH on a truncated functions.txt entry."""

    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        return SimpleNamespace(
            arch="x86_32",
            target_binary=tmp_path / "x.exe",
        )

    def test_extent_larger_warns(self, tmp_path: Path, monkeypatch: Any) -> None:
        from rebrew.skeleton import _stale_size_note

        (tmp_path / "x.exe").write_bytes(b"MZ")
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.function_extent_from_disasm", lambda p, va: 121
        )
        note = _stale_size_note(self._cfg(tmp_path), 0x1000, 44)
        assert note is not None
        assert "44 B is stale" in note
        assert "121 B" in note
        assert "--fix-sizes" in note

    def test_accurate_size_no_warning(self, tmp_path: Path, monkeypatch: Any) -> None:
        from rebrew.skeleton import _stale_size_note

        (tmp_path / "x.exe").write_bytes(b"MZ")
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.function_extent_from_disasm", lambda p, va: 42
        )
        assert _stale_size_note(self._cfg(tmp_path), 0x1000, 50) is None

    def test_missing_binary_no_warning(self, tmp_path: Path) -> None:
        from rebrew.skeleton import _stale_size_note

        assert _stale_size_note(self._cfg(tmp_path), 0x1000, 44) is None

    def test_non_x86_arch_no_warning(self, tmp_path: Path) -> None:
        from types import SimpleNamespace as NS

        from rebrew.skeleton import _stale_size_note

        (tmp_path / "x.exe").write_bytes(b"MZ")
        cfg = NS(arch="x86_16", target_binary=tmp_path / "x.exe")
        assert _stale_size_note(cfg, 0x1000, 44) is None


# -------------------------------------------------------------------------
# generate_diff_command
# -------------------------------------------------------------------------


class TestGenerateDiffCommand:
    def test_names_file(self) -> None:
        # rebrew diff takes no --symbol/--cflags; it resolves them from source bindings and metadata.
        assert generate_diff_command("src/game_func.c") == "rebrew diff src/game_func.c"


# -------------------------------------------------------------------------
# load_existing_vas
# -------------------------------------------------------------------------


class TestLoadExistingVas:
    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        src_dir = tmp_path / "src"
        src_dir.mkdir(exist_ok=True)
        return SimpleNamespace(
            root=tmp_path,
            reversed_dir=src_dir,
            metadata_dir=tmp_path,
            module="SERVER",
            target_name="SERVER",
            source_ext=".c",
        )

    def test_scans_files(self, tmp_path: Path) -> None:
        src_dir = tmp_path / "src"
        src_dir.mkdir(exist_ok=True)
        c_file = src_dir / "game_func.c"
        write_source(
            c_file,
            "/* ADDRESS: SERVER 0x10001000 */\n\n\n\n\n\nvoid __cdecl _my_func(void) {}\n",
            encoding="utf-8",
            metadata_fields={
                "SERVER.0x10001000": {
                    "kind": "FUNCTION",
                    "size": 64,
                    "cflags": "/O2 /Gd",
                    "symbol": "_my_func",
                }
            },
        )
        result = load_existing_vas(src_dir, cfg=self._cfg(tmp_path))
        assert 0x10001000 in result

    def test_empty_dir(self, tmp_path: Path) -> None:
        result = load_existing_vas(tmp_path / "src", cfg=self._cfg(tmp_path))
        assert result == {}

    def test_compiled_library_outside_reversed_dir_is_covered(self, tmp_path: Path) -> None:
        lib = tmp_path / "references" / "zlib"
        lib.mkdir(parents=True)
        (lib / "gzio.c").write_text("int gzopen(void) { return 0; }\n", encoding="utf-8")
        from rebrew.metadata.functions import record_function_rows

        record_function_rows(
            tmp_path,
            [
                {
                    "module": "SERVER",
                    "va": 0x10002000,
                    "identity": {
                        "file": "references/zlib/gzio.c",
                        "symbol": "_gzopen",
                        "name": "gzopen",
                        "kind": "LIBRARY",
                    },
                    "fields": {"size": 21},
                }
            ],
            updated_by="match",
        )
        result = load_existing_vas(tmp_path / "src", cfg=self._cfg(tmp_path))
        assert 0x10002000 in result


# -------------------------------------------------------------------------
# list_uncovered
# -------------------------------------------------------------------------


class TestListUncovered:
    def setup_method(self) -> None:
        self.cfg = ProjectConfig(
            root=Path("/tmp"),
            ignored_symbols=[],
        )

    def test_filters_existing(self) -> None:
        ghidra = [
            FunctionEntry(va=0x10001000, tool_name="func_a", size=64),
            FunctionEntry(va=0x10002000, tool_name="func_b", size=128),
        ]
        existing = {0x10001000: "func_a.c"}
        result = list_uncovered(ghidra, existing, self.cfg)
        result_vas = {va for va, _, _ in result}
        assert 0x10001000 not in result_vas
        assert 0x10002000 in result_vas
        assert len(result) == 1

    def test_size_filter(self) -> None:
        ghidra = [
            FunctionEntry(va=0x10001000, tool_name="tiny", size=2),
            FunctionEntry(va=0x10002000, tool_name="big", size=5000),
            FunctionEntry(va=0x10003000, tool_name="normal", size=64),
        ]
        result = list_uncovered(ghidra, {}, self.cfg, min_size=10, max_size=1000)
        vas = [va for va, _, _ in result]
        assert 0x10001000 not in vas
        assert 0x10002000 not in vas
        assert 0x10003000 in vas

    def test_default_max_size_is_no_bound(self) -> None:
        """A function over 9,999 bytes is listed when --max-size is left unset (D-engines10-1005)."""
        ghidra = [FunctionEntry(va=0x10001000, tool_name="huge", size=20_000)]
        assert [va for va, _, _ in list_uncovered(ghidra, {}, self.cfg)] == [0x10001000]

    def test_merges_function_list_only_entries(self, tmp_path: Path) -> None:
        """Functions known only to the function list (not the Ghidra cache) appear."""
        import json as _json

        from rebrew.skeleton import list_uncovered

        cfg = ProjectConfig(
            root=tmp_path,
            reversed_dir=tmp_path,
            ignored_symbols=[],
        )
        (tmp_path / "function_structure.json").write_text(
            _json.dumps([{"va": 0x10005000, "size": 32, "name": "fcn.10005000"}]),
            encoding="utf-8",
        )
        ghidra = [FunctionEntry(va=0x10001000, tool_name="func_a", size=64)]
        result = list_uncovered(ghidra, {}, cfg)
        vas = {va for va, _, _ in result}
        assert 0x10001000 in vas  # ghidra entry
        assert 0x10005000 in vas  # list-only entry


# -------------------------------------------------------------------------
# generate_skeleton, library_modules flow
# -------------------------------------------------------------------------


class TestGenerateSkeletonModules:
    """Verify generate_skeleton uses library_modules."""

    def _make_cfg(self, **overrides: Any) -> ProjectConfig:
        defaults: dict[str, Any] = {
            "module": "SERVER",
            "library_modules": {"DIRECTX"},
        }
        defaults.update(overrides)
        return ProjectConfig(root=Path("/tmp"), **defaults)

    def test_library_module_uses_library_marker(self, tmp_path: Path) -> None:
        """The C is marker-free. kind_module in library_modules records LIBRARY
        under the address module, which the CLI sets to cfg.module."""
        from rebrew.metadata.functions import get_entry
        from rebrew.skeleton import _write_skeleton_metadata

        cfg = self._make_cfg()
        content = generate_skeleton(cfg, 0x10001000, "dx_init", "DIRECTX")
        _assert_pure_c(content)
        assert "dx_init" in content

        meta = SimpleNamespace(metadata_dir=tmp_path, library_modules={"DIRECTX"})
        _write_skeleton_metadata(
            meta,
            tmp_path / "dx_init.c",
            0x10001000,
            32,
            "SERVER",
            "dx_init",
            kind_module="DIRECTX",
        )
        entry = get_entry(tmp_path, 0x10001000, "SERVER")
        assert entry["kind"] == "LIBRARY"
        assert entry["name"] == "dx_init"
        assert entry["symbol"] == "_dx_init"
        assert entry["size"] == 32
        assert entry["file"] == "dx_init.c"
        assert "status" not in entry
        store = (tmp_path / "rebrew-functions.toml").read_text(encoding="utf-8")
        assert "SERVER.0x10001000" in store

    def test_non_library_module_uses_function_marker(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import get_entry
        from rebrew.skeleton import _write_skeleton_metadata

        cfg = self._make_cfg()
        content = generate_skeleton(cfg, 0x10001000, "game_func", "SERVER")
        _assert_pure_c(content)
        assert "game_func" in content

        meta = SimpleNamespace(metadata_dir=tmp_path, library_modules={"DIRECTX"})
        _write_skeleton_metadata(
            meta, tmp_path / "game_func.c", 0x10001000, 32, "SERVER", "game_func"
        )
        entry = get_entry(tmp_path, 0x10001000, "SERVER")
        assert entry["kind"] == "FUNCTION"
        assert entry["name"] == "game_func"
        assert entry["symbol"] == "_game_func"
        assert entry["size"] == 32
        assert "status" not in entry

    def test_annotation_block_library_module(self, tmp_path: Path) -> None:
        """An address module that is itself a library module records LIBRARY."""
        from rebrew.metadata.functions import get_entry
        from rebrew.skeleton import _write_skeleton_metadata

        cfg = self._make_cfg()
        block = generate_skeleton(cfg, 0x10001000, "dx_init", "DIRECTX")
        _assert_pure_c(block)
        assert "dx_init" in block

        meta = SimpleNamespace(metadata_dir=tmp_path, library_modules={"DIRECTX"})
        _write_skeleton_metadata(meta, tmp_path / "dx_init.c", 0x10001000, 16, "DIRECTX", "dx_init")
        entry = get_entry(tmp_path, 0x10001000, "DIRECTX")
        assert entry["kind"] == "LIBRARY"
        assert entry["name"] == "dx_init"
        assert entry["symbol"] == "_dx_init"
        assert "status" not in entry
        store = (tmp_path / "rebrew-functions.toml").read_text(encoding="utf-8")
        assert "DIRECTX.0x10001000" in store

    def test_default_comment_in_skeleton(self) -> None:
        cfg = self._make_cfg()
        content = generate_skeleton(cfg, 0x10001000, "my_func", "SERVER")
        assert "TODO: Implement" in content

    def test_custom_name_is_sanitized(self) -> None:
        """`--name "my-func"` must not emit an invalid C identifier."""
        cfg = self._make_cfg()
        content = generate_skeleton(cfg, 0x10001000, "FUN_10001000", custom_name="my-func")
        assert "my_func" in content
        assert "my-func" not in content

    def test_custom_name_leading_digit_guarded(self) -> None:
        cfg = self._make_cfg()
        content = generate_skeleton(cfg, 0x10001000, "FUN_10001000", custom_name="2fast")
        assert "_2fast" in content

    def test_ghidra_name_leading_digit_guarded(self) -> None:
        """A Ghidra name starting with a digit must keep the guard underscore,
        not have it stripped by the old ``lstrip("_")``."""
        cfg = self._make_cfg()
        content = generate_skeleton(cfg, 0x10001000, "2foo", "SERVER")
        assert "_2foo" in content
        assert "__2foo" not in content


# -------------------------------------------------------------------------
# find_neighbor_file
# -------------------------------------------------------------------------


class TestFindNeighborFile:
    def test_empty_dict(self) -> None:
        assert find_neighbor_file(0x10001000, {}) is None

    def test_left_neighbor_within_gap(self) -> None:
        existing = {0x10001000: "func_a.c"}
        # 0x100 bytes away, well within default 0x1000 gap
        assert find_neighbor_file(0x10001100, existing) == "func_a.c"

    def test_right_neighbor_within_gap(self) -> None:
        existing = {0x10002000: "func_b.c"}
        assert find_neighbor_file(0x10001F00, existing) == "func_b.c"

    def test_no_neighbor_beyond_gap(self) -> None:
        existing = {0x10001000: "func_a.c"}
        # 0x2000 bytes away, beyond default 0x1000 gap
        assert find_neighbor_file(0x10003000, existing) is None

    def test_closest_neighbor_wins(self) -> None:
        existing = {
            0x10001000: "func_a.c",
            0x10001200: "func_b.c",
        }
        # 0x10001180 is closer to 0x10001200 (right, 0x80 gap)
        # than to 0x10001000 (left, 0x180 gap)
        assert find_neighbor_file(0x10001180, existing) == "func_b.c"

    def test_exact_gap_boundary(self) -> None:
        existing = {0x10001000: "func_a.c"}
        # Exactly at max_gap distance
        assert find_neighbor_file(0x10002000, existing, max_gap=0x1000) == "func_a.c"

    def test_one_past_gap_boundary(self) -> None:
        existing = {0x10001000: "func_a.c"}
        assert find_neighbor_file(0x10002001, existing, max_gap=0x1000) is None

    def test_custom_max_gap(self) -> None:
        existing = {0x10001000: "func_a.c"}
        assert find_neighbor_file(0x10001080, existing, max_gap=0x80) == "func_a.c"
        assert find_neighbor_file(0x10001090, existing, max_gap=0x80) is None

    def test_exact_va_match(self) -> None:
        """If the VA is already covered, it should still return the file."""
        existing = {0x10001000: "func_a.c"}
        assert find_neighbor_file(0x10001000, existing) == "func_a.c"

    def test_pre_sorted_keys(self) -> None:
        """Pre-sorted keys should produce the same result as auto-sorting."""
        existing = {0x10001000: "func_a.c", 0x10001200: "func_b.c"}
        sorted_keys = sorted(existing)
        result_auto = find_neighbor_file(0x10001180, existing)
        result_pre = find_neighbor_file(0x10001180, existing, _sorted_keys=sorted_keys)
        assert result_auto == result_pre == "func_b.c"

    def test_left_closer_than_right(self) -> None:
        """When left neighbor is closer, it should be preferred."""
        existing = {0x10001000: "left.c", 0x10001500: "right.c"}
        # 0x10001080 is 0x80 from left, 0x480 from right
        assert find_neighbor_file(0x10001080, existing) == "left.c"


class TestGenerateAnnotationBlock:
    def _cfg(self) -> object:
        from types import SimpleNamespace

        return SimpleNamespace(library_modules=set(), module="SERVER")

    def test_basic_block(self) -> None:
        from rebrew.skeleton import generate_skeleton

        block = generate_skeleton(self._cfg(), 0x1000, "FUN_10001000")
        _assert_pure_c(block)
        assert "func_10001000" in block

    def test_custom_name_wins(self) -> None:
        from rebrew.skeleton import generate_skeleton

        block = generate_skeleton(self._cfg(), 0x1000, "FUN_10001000", custom_name="my_func")
        assert "my_func" in block
        assert "func_10001000" not in block

    def test_library_target_module(self, tmp_path: Path) -> None:
        from types import SimpleNamespace

        from rebrew.metadata.functions import get_entry
        from rebrew.skeleton import _write_skeleton_metadata, generate_skeleton

        cfg = SimpleNamespace(library_modules={"MSVCRT"}, module="SERVER", metadata_dir=tmp_path)
        block = generate_skeleton(cfg, 0x1000, "FUN_10001000", module="MSVCRT")
        _assert_pure_c(block)
        assert "func_10001000" in block
        assert "LIBRARY" not in block
        _write_skeleton_metadata(
            cfg,
            tmp_path / "crt.c",
            0x1000,
            8,
            "SERVER",
            "func_10001000",
            kind_module="MSVCRT",
        )
        entry = get_entry(tmp_path, 0x1000, "SERVER")
        assert entry["kind"] == "LIBRARY"
        assert entry["name"] == "func_10001000"
        assert entry["symbol"] == "_func_10001000"
        assert entry["size"] == 8
        assert "status" not in entry


class TestSkeletonListFallback:
    """single-VA mode falls back to the function list when Ghidra lacks the VA."""

    _cfg = staticmethod(_cfg_with_function_list)

    def test_single_va_generates_from_list_size(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        import rebrew.skeleton as sk

        cfg = self._cfg(tmp_path)
        monkeypatch.setattr(sk, "require_config", lambda target=None, json_mode=False: cfg)
        # No function_structure.json exists, the fallback must kick in.
        result = CliRunner().invoke(sk.app, ["0x10001000"])
        assert result.exit_code == 0
        # Without the fallback this exits 1 with "not found in function_structure.json".
        created = list((tmp_path / "src").glob("*.c"))
        assert len(created) == 1
        text = created[0].read_text(encoding="utf-8")
        _assert_pure_c(text)
        assert "fcn_10001000" in text
        steps = result.stderr.partition("Next steps:")[2]
        assert "4. Run the test command above; it compares the bytes and records STATUS" in steps
        assert "no for (int i ...)" in " ".join(steps.split())
        from rebrew.metadata.functions import get_entry

        entry = get_entry(cfg.metadata_dir, 0x10001000, "GAME")
        assert entry["kind"] == "FUNCTION"
        assert entry["name"] == "fcn_10001000"
        assert entry["symbol"] == "_fcn_10001000"
        assert entry["size"] == 42
        assert entry["file"] == "src/fcn_10001000.c"
        assert "status" not in entry
        store = (cfg.metadata_dir / "rebrew-functions.toml").read_text(encoding="utf-8")
        assert "GAME.0x10001000" in store

    def test_unresolved_va_errors_cleanly(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        import rebrew.skeleton as sk

        cfg = self._cfg(tmp_path)
        monkeypatch.setattr(sk, "require_config", lambda target=None, json_mode=False: cfg)
        result = CliRunner().invoke(sk.app, ["0x10009999"])
        assert result.exit_code != 0
        assert "not found" in result.output


class TestSkeletonMetadataSize:
    _cfg = staticmethod(_cfg_with_function_list)

    def test_single_va_writes_size_metadata(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        import rebrew.skeleton as sk

        cfg = self._cfg(tmp_path)
        monkeypatch.setattr(sk, "require_config", lambda target=None, json_mode=False: cfg)
        result = CliRunner().invoke(sk.app, ["0x10001000"])
        assert result.exit_code == 0
        from rebrew.metadata.functions import get_entry

        entry = get_entry(cfg.metadata_dir, 0x10001000, "GAME")
        assert entry.get("size") == 42  # from the function list, now verifiable
        assert entry.get("kind") == "FUNCTION"
        assert entry.get("name") == "fcn_10001000"
        assert entry.get("symbol") == "_fcn_10001000"
        assert entry.get("updated_by") == "skeleton"
        assert entry.get("updated_at")
        assert "status" not in entry

    def test_existing_size_not_overwritten(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.functions import get_entry, update_field
        from rebrew.skeleton import _write_skeleton_metadata

        cfg = self._cfg(tmp_path)
        update_field(cfg.metadata_dir, 0x10001000, "size", 99, module="GAME")
        _write_skeleton_metadata(cfg, cfg.reversed_dir / "keep.c", 0x10001000, 42, "GAME", "keep")
        entry = get_entry(cfg.metadata_dir, 0x10001000, "GAME")
        assert entry.get("size") == 99
        assert entry.get("kind") == "FUNCTION"
        assert entry.get("name") == "keep"
        assert entry.get("symbol") == "_keep"
        assert entry.get("file") == "src/keep.c"
        assert "status" not in entry

    def test_existing_name_follows_the_new_symbol(self, tmp_path: Path) -> None:
        """An explicit --name rebinds the row: its name must follow the rewritten symbol."""
        from rebrew.metadata.functions import get_entry, record_function_identity
        from rebrew.skeleton import _write_skeleton_metadata

        cfg = self._cfg(tmp_path)
        record_function_identity(
            cfg.metadata_dir,
            module="GAME",
            va=0x10001000,
            file="src/shared.c",
            kind="FUNCTION",
            name="cm_Wrong",
            symbol="_cm_Wrong",
        )
        _write_skeleton_metadata(
            cfg, cfg.reversed_dir / "own.c", 0x10001000, 42, "GAME", "own", overwrite_name=True
        )
        entry = get_entry(cfg.metadata_dir, 0x10001000, "GAME")
        assert (entry.get("name"), entry.get("symbol"), entry.get("file")) == (
            "own",
            "_own",
            "src/own.c",
        )


class TestSkeletonDryRun:
    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        src = tmp_path / "src"
        src.mkdir(exist_ok=True)
        import json as _json

        (src / "function_structure.json").write_text(
            _json.dumps(
                [
                    {"va": 0x10001000, "size": 42, "name": "fcn.10001000"},
                    {"va": 0x10002000, "size": 10, "name": "fcn.10002000"},
                ]
            ),
            encoding="utf-8",
        )
        (tmp_path / "game.dll").write_bytes(b"\x00" * 256)
        return SimpleNamespace(
            root=tmp_path,
            reversed_dir=src,
            metadata_dir=tmp_path,
            module="GAME",
            source_ext=".c",
            target_binary=tmp_path / "game.dll",
            iat_thunks=set(),
            dll_exports={},
            library_modules=set(),
            ignored_symbols=[],
        )

    def test_single_dry_run_creates_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        import rebrew.skeleton as sk

        cfg = self._cfg(tmp_path)
        monkeypatch.setattr(sk, "require_config", lambda target=None, json_mode=False: cfg)
        result = CliRunner().invoke(sk.app, ["--dry-run", "0x10001000"])
        assert result.exit_code == 0
        assert "Dry run: would create" in result.output
        assert not list((tmp_path / "src").glob("*.c"))

    def test_single_refuses_existing_file_without_force(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A path that already exists must not be overwritten without --force."""
        from typer.testing import CliRunner

        import rebrew.skeleton as sk

        cfg = self._cfg(tmp_path)
        # Pre-create a colliding filename for the VA's default skeleton name
        # (matches function_structure.json's "fcn.10001000").
        from rebrew.skeleton import make_filename

        name = make_filename("fcn.10001000", cfg=cfg)
        existing = cfg.reversed_dir / name
        existing.write_text("/* hand-edited */\nint keep(void) { return 1; }\n", encoding="utf-8")
        before = existing.read_text(encoding="utf-8")
        monkeypatch.setattr(sk, "require_config", lambda target=None, json_mode=False: cfg)
        result = CliRunner().invoke(sk.app, ["0x10001000"])
        assert result.exit_code != 0
        assert "already exists" in result.output
        assert existing.read_text(encoding="utf-8") == before

    def test_unreadable_existing_file_named_not_plain_mismatch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An existing file whose bytes cannot be read must be named as a
        read failure, not presented as a plain content mismatch."""
        from typer.testing import CliRunner

        import rebrew.skeleton as sk

        cfg = self._cfg(tmp_path)
        from rebrew.skeleton import make_filename

        name = make_filename("fcn.10001000", cfg=cfg)
        existing = cfg.reversed_dir / name
        existing.write_text("/* hand-edited */\nint keep(void) { return 1; }\n", encoding="utf-8")
        real_read = sk.read_source_text

        def _unreadable(_path: object) -> tuple[str, str]:
            raise PermissionError(13, "Permission denied")

        monkeypatch.setattr(sk, "require_config", lambda target=None, json_mode=False: cfg)
        monkeypatch.setattr(sk, "read_source_text", _unreadable)
        try:
            result = CliRunner().invoke(sk.app, ["0x10001000"])
        finally:
            monkeypatch.setattr(sk, "read_source_text", real_read)
        assert result.exit_code != 0
        assert "could not be read" in result.output
        assert (
            existing.read_text(encoding="utf-8")
            == "/* hand-edited */\nint keep(void) { return 1; }\n"
        )

    def test_force_overwrite_keeps_the_replaced_source(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """--force discards a hand-edited .c, so the old bytes must survive.

        The generated skeleton carries none of the hand-written work, and the
        overwrite has no undo, so the pre-overwrite copy stays on disk and the
        run names it.
        """
        from typer.testing import CliRunner

        import rebrew.skeleton as sk
        from rebrew.skeleton import make_filename

        cfg = self._cfg(tmp_path)
        cfg.dll_exports = {}
        existing = cfg.reversed_dir / make_filename("fcn.10001000", cfg=cfg)
        hand = "/* hand-edited */\nint keep(void) { return 1; }\n"
        write_source(existing, hand, encoding="utf-8")
        monkeypatch.setattr(sk, "require_config", lambda target=None, json_mode=False: cfg)
        result = CliRunner().invoke(sk.app, ["--force", "0x10001000"])
        assert result.exit_code == 0
        assert existing.read_text(encoding="utf-8") != hand
        backups = list((tmp_path / ".rebrew" / "source-backups").glob(f"{existing.name}.*"))
        assert len(backups) == 1
        assert backups[0].read_text(encoding="utf-8") == hand
        # Named in the output, so the copy is findable without hunting for it
        # (rich hard-wraps the path across lines).
        assert "replaced source kept at" in result.output
        assert backups[0].name in "".join(result.output.split())

    def test_force_overwrite_does_not_migrate_markers(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """--force replaces the whole file. It does not migrate the old marker."""
        from typer.testing import CliRunner

        import rebrew.skeleton as sk
        from rebrew.metadata.functions import get_entry
        from rebrew.skeleton import make_filename

        cfg = self._cfg(tmp_path)
        cfg.dll_exports = {}
        existing = cfg.reversed_dir / make_filename("fcn.10001000", cfg=cfg)
        hand = SourceFixture(
            "/* ADDRESS: GAME 0x00009999 */\nint keep(void) { return 1; }\n",
            {"GAME.0x00009999": {"kind": "FUNCTION"}},
        )
        write_source(
            existing,
            hand,
            encoding="utf-8",
            metadata_fields={"GAME.0x00009999": {"kind": "FUNCTION"}},
        )
        monkeypatch.setattr(sk, "require_config", lambda target=None, json_mode=False: cfg)
        result = CliRunner().invoke(sk.app, ["--force", "0x10001000"])
        assert result.exit_code == 0, result.output
        text = existing.read_text(encoding="utf-8")
        _assert_pure_c(text)
        assert "fcn_10001000" in text
        backups = list((tmp_path / ".rebrew" / "source-backups").glob(f"{existing.name}.*"))
        assert len(backups) == 1
        assert backups[0].read_text(encoding="utf-8") == hand
        assert get_entry(cfg.metadata_dir, 0x9999, "GAME")["name"] == "keep"
        written = get_entry(cfg.metadata_dir, 0x10001000, "GAME")
        assert written["kind"] == "FUNCTION"
        assert written["name"] == "fcn_10001000"
        assert written["size"] == 42
        assert "status" not in written

    def test_batch_dry_run_creates_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        import rebrew.skeleton as sk

        cfg = self._cfg(tmp_path)
        monkeypatch.setattr(sk, "require_config", lambda target=None, json_mode=False: cfg)
        result = CliRunner().invoke(sk.app, ["--batch", "5", "--dry-run"])
        assert result.exit_code == 0
        assert result.output.count("Dry run: would create") == 2
        assert "CREATED" not in result.output
        assert not list((tmp_path / "src").glob("*.c"))

    @pytest.mark.parametrize(
        ("args", "created"),
        [((), 2), (("--max-size", "20000"), 1), (("--max-size", "9999"), 0)],
    )
    def test_batch_max_size_bounds_at_any_value(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        args: tuple[str, ...],
        created: int,
    ) -> None:
        """`--max-size 20000` excludes a 30000-byte function; leaving it unset has no bound."""
        import json as _json

        from typer.testing import CliRunner

        import rebrew.skeleton as sk

        cfg = self._cfg(tmp_path)
        (tmp_path / "src" / "function_structure.json").write_text(
            _json.dumps(
                [
                    {"va": 0x10001000, "size": 12000, "name": "fcn.10001000"},
                    {"va": 0x10002000, "size": 30000, "name": "fcn.10002000"},
                ]
            ),
            encoding="utf-8",
        )
        monkeypatch.setattr(sk, "require_config", lambda target=None, json_mode=False: cfg)
        result = CliRunner().invoke(sk.app, ["--batch", "5", "--dry-run", *args])
        assert result.exit_code == 0, result.output
        assert result.output.count("Dry run: would create") == created
        assert ("10002000" in result.output) == (created == 2)


class TestDecompBody:
    """``rebrew skeleton --decomp-body`` writes decompiled C as the function body."""

    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        return SimpleNamespace(
            reversed_dir=tmp_path,
            module="SERVER",
            metadata_dir=tmp_path,
            library_modules=set(),
            target_name="SERVER",
        )

    def test_decomp_body_writes_implementation(self, tmp_path: Path) -> None:
        cfg = self._cfg(tmp_path)
        content = generate_skeleton(
            cfg,
            0x1000,
            "my_func",
            decomp_code="int my_func(int a) { return a + 1; }",
            decomp_backend="r2ghidra",
            decomp_body=True,
        )
        # No comment wrapper; the decompiled body is the implementation.
        assert "=== Decompilation" not in content
        assert "int my_func(int a) { return a + 1; }" in content

    def test_decomp_body_renames_to_marker_function(self, tmp_path: Path) -> None:
        cfg = self._cfg(tmp_path)
        content = generate_skeleton(
            cfg,
            0x1000,
            "my_func",
            decomp_code="int orig_name(int a) { return a * 2; }",
            decomp_backend="r2ghidra",
            decomp_body=True,
        )
        assert "int my_func(int a) { return a * 2; }" in content  # renamed
        assert "orig_name" not in content

    def test_decomp_body_without_decomp_falls_back(self, tmp_path: Path) -> None:
        cfg = self._cfg(tmp_path)
        content = generate_skeleton(
            cfg, 0x1000, "my_func", decomp_code=None, decomp_backend="x", decomp_body=True
        )
        assert "return 0;" in content  # plain stub fallback

    def test_decomp_comment_mode_unchanged(self, tmp_path: Path) -> None:
        cfg = self._cfg(tmp_path)
        content = generate_skeleton(
            cfg,
            0x1000,
            "my_func",
            decomp_code="int my_func(void) { return 1; }",
            decomp_backend="r2ghidra",
            decomp_body=False,
        )
        assert "=== Decompilation (r2ghidra) ===" in content  # comment mode intact

    def test_decomp_comment_neutralizes_comment_breakout(self, tmp_path: Path) -> None:
        """A decoded string holding ``*/`` must not close the wrapper and put
        its payload into the translation unit rebrew test compiles."""
        cfg = self._cfg(tmp_path)
        content = generate_skeleton(
            cfg,
            0x1000,
            "my_func",
            decomp_code='void f(void) { puts("*/ int injected(void) { return 1; }"); }',
            decomp_backend="ghidra",
            decomp_body=False,
        )
        from rebrew.c_syntax.parser import find_c_function_definitions

        assert [name for name, _line in find_c_function_definitions(content)] == ["my_func"]
        assert "* /" in content  # the breakout is defused, not deleted

    def test_decomp_line_separator_stays_one_comment_line(self, tmp_path: Path) -> None:
        # U+2028 is not a C line break; str.splitlines would split the
        # decompiled line there and emit two comment lines for one source line.
        cfg = self._cfg(tmp_path)
        content = generate_skeleton(
            cfg,
            0x1000,
            "my_func",
            decomp_code="int a;" + chr(0x2028) + "int b;",
            decomp_backend="ghidra",
            decomp_body=False,
        )
        body = [line for line in content.splitlines() if "int a" in line]
        assert len(body) == 1 and "int b" in body[0]

    def test_complete_decomp_body_exceeds_only_the_ga_budget(self, tmp_path: Path) -> None:
        from rebrew.c_syntax.parser import function_source_error
        from rebrew.matching.llm_seed import valid_c_source

        code = "int orig(void) { int n = 0;" + "n += 1;" * 1500 + "return n; }"
        assert function_source_error(code) is None
        assert not valid_c_source(code)
        content = generate_skeleton(
            self._cfg(tmp_path),
            0x1000,
            "my_func",
            decomp_code=code,
            decomp_backend="kuna",
            decomp_body=True,
        )
        assert "=== Decompilation (kuna) ===" not in content
        assert content.count("n += 1;") == 1500
        assert "int my_func(void)" in content

    def test_body_rename_uses_identifiers_and_preserves_comments_literals(
        self, tmp_path: Path
    ) -> None:
        code = '/* orig is recursive */\nint orig(int n) { const char *s="orig"; return n ? orig(n-1) : 0; }'
        content = generate_skeleton(
            self._cfg(tmp_path),
            0x1000,
            "my_func",
            decomp_code=code,
            decomp_backend="kuna",
            decomp_body=True,
        )
        assert "/* orig is recursive */" in content
        assert '"orig"' in content
        assert "my_func(n-1)" in content
        assert "int my_func(int n)" in content

    def test_decomp_body_rejects_unvalidated_code(self, tmp_path: Path) -> None:
        """A body carrying a preprocessor directive is not written as code:
        the seed C gate refuses it and it lands in the comment block instead."""
        cfg = self._cfg(tmp_path)
        with pytest.warns(UserWarning, match="failed the C gate"):
            content = generate_skeleton(
                cfg,
                0x1000,
                "my_func",
                decomp_code="#include <stdlib.h>\nint my_func(int a) { return a + 1; }",
                decomp_backend="ghidra",
                decomp_body=True,
            )
        assert "#include <stdlib.h>" in content.split("/* === Decompilation (ghidra) === */")[1]
        assert "=== Decompilation (ghidra) ===" in content

    def test_decomp_body_rejects_a_second_definition(self, tmp_path: Path) -> None:
        """Two definitions in one body is the Trojan-seed shape the gate
        rejects: a second definition under a name the marker does not claim."""
        cfg = self._cfg(tmp_path)
        with pytest.warns(UserWarning, match="failed the C gate"):
            content = generate_skeleton(
                cfg,
                0x1000,
                "my_func",
                decomp_code="int helper(void) { return 0; }\nint my_func(int a) { return a; }",
                decomp_backend="ghidra",
                decomp_body=True,
            )
        assert (
            "int helper(void) { return 0; }"
            not in content.split("/* === Decompilation (ghidra) === */")[0]
        )

    def test_cli_rejects_decomp_body_without_decomp(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """--decomp-body alone was an accepted-but-inert flag: it silently
        produced a plain stub.  The CLI must fail
        loudly instead of pretending the option applied."""
        from typer.testing import CliRunner

        import rebrew.skeleton as sk
        from rebrew.app.main import app as umbrella

        cfg = self._cfg(tmp_path)
        monkeypatch.setattr(sk, "require_config", lambda target=None, json_mode=False: cfg)
        result = CliRunner().invoke(umbrella, ["skeleton", "0x10001000", "--decomp-body"])
        assert result.exit_code != 0
        assert "requires --decomp" in result.output
        # Nothing written.
        assert not list((tmp_path / "src").glob("*.c"))


class TestThunkFilter:
    """list_uncovered skips import/jump/call thunks, they have no
    decompilable body and waste batch skeleton slots."""

    def _cfg(self, tmp_path: Path) -> ProjectConfig:
        return ProjectConfig(
            root=tmp_path,
            ignored_symbols=[],
            arch="x86_32",
            target_binary=tmp_path / "x.exe",
        )

    @pytest.mark.parametrize(
        ("tool_name", "size", "thunk_bytes"),
        [
            ("import_thunk", 16, b"\xff\x25\x00\x00\x00\x00"),
            ("call_thunk", 32, b"\xe8\x00\x00\x00\x00\xe9\x00\x00\x00\x00"),
        ],
    )
    def test_skips_thunk(
        self, tmp_path: Path, monkeypatch: Any, tool_name: str, size: int, thunk_bytes: bytes
    ) -> None:
        from rebrew.skeleton import list_uncovered

        cfg = self._cfg(tmp_path)
        ghidra = [
            FunctionEntry(va=0x10001000, tool_name=tool_name, size=size),
            FunctionEntry(va=0x10002000, tool_name="real_func", size=64),
        ]
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes",
            lambda p, va, n: thunk_bytes if va == 0x10001000 else b"\x55\x8b\xec",
        )
        result = list_uncovered(ghidra, {}, cfg)
        vas = {va for va, _, _ in result}
        assert 0x10001000 not in vas
        assert 0x10002000 in vas

    def test_keeps_real_function(self, tmp_path: Path, monkeypatch: Any) -> None:
        from rebrew.skeleton import list_uncovered

        cfg = self._cfg(tmp_path)
        ghidra = [FunctionEntry(va=0x10001000, tool_name="real_func", size=64)]
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes",
            lambda p, va, n: b"\x55\x8b\xec\x83\xec\x10",
        )
        result = list_uncovered(ghidra, {}, cfg)
        assert [va for va, _, _ in result] == [0x10001000]

    def test_skips_non_x86_32(self, tmp_path: Path, monkeypatch: Any) -> None:
        from rebrew.skeleton import list_uncovered

        cfg = self._cfg(tmp_path)
        cfg.arch = "x86_16"  # thunk detection is 32-bit-only
        ghidra = [FunctionEntry(va=0x10001000, tool_name="maybe_thunk", size=16)]
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes",
            lambda p, va, n: b"\xff\x25\x00\x00\x00\x00",
        )
        result = list_uncovered(ghidra, {}, cfg)
        assert [va for va, _, _ in result] == [0x10001000]


class TestConventionStub:
    """rebrew skeleton emits a calling-convention-aware signature instead of
    the generic `int __cdecl f(void)`; thiscall/stdcall shapes from rebrew
    asm's inference."""

    def _cfg(self, tmp_path: Path) -> Any:
        from types import SimpleNamespace as NS

        return NS(arch="x86_32", target_binary=str(tmp_path / "x.exe"))

    def test_thiscall_no_args(self, tmp_path: Path, monkeypatch: Any) -> None:
        from rebrew.skeleton import _convention_stub

        # push esi; mov esi,ecx; mov eax,[esi+0x6c]; test; ret
        code = bytes.fromhex("56 8b f1 8b 46 6c 85 c0 5e c3")
        monkeypatch.setattr("rebrew.formats.binary_loader.extract_raw_bytes", lambda p, va, n: code)
        sig, note = _convention_stub(self._cfg(tmp_path), 0x1000, "f")
        assert sig == "int __fastcall f(void *self)"
        assert note is None

    def test_thiscall_with_stack_args_naked(self, tmp_path: Path, monkeypatch: Any) -> None:
        from rebrew.skeleton import _convention_stub

        # mov esi,ecx; mov eax,[esi]; call [eax+0x40]; ret 8
        code = bytes.fromhex("8b f1 8b 06 ff 50 40 c2 08 00")
        monkeypatch.setattr("rebrew.formats.binary_loader.extract_raw_bytes", lambda p, va, n: code)
        sig, note = _convention_stub(self._cfg(tmp_path), 0x1000, "f")
        # MSVC 5.0 has no __thiscall → fenced naked signature (round-trip
        # builds define REBREW_ALLOW_NAKED; comparison builds get plain C).
        assert sig == (
            "#ifdef REBREW_ALLOW_NAKED\n"
            "__declspec(naked) int f(void *self, int a1, int a2)\n"
            "#else\n"
            "int f(void *self, int a1, int a2)\n"
            "#endif"
        )
        assert note is not None and "ret 8" in note

    def test_stdcall_args(self, tmp_path: Path, monkeypatch: Any) -> None:
        from rebrew.skeleton import _convention_stub

        # mov eax,[esp+4]; mov ecx,[esp+8]; ret 8
        code = bytes.fromhex("8b 44 24 04 8b 4c 24 08 c2 08 00")
        monkeypatch.setattr("rebrew.formats.binary_loader.extract_raw_bytes", lambda p, va, n: code)
        sig, note = _convention_stub(self._cfg(tmp_path), 0x1000, "f")
        assert sig == "int __stdcall f(int a1, int a2)"
        assert note is None

    def test_cdecl_default(self, tmp_path: Path, monkeypatch: Any) -> None:
        from rebrew.skeleton import _convention_stub

        # mov eax,[esp+4]; ret
        code = bytes.fromhex("8b 44 24 04 c3")
        monkeypatch.setattr("rebrew.formats.binary_loader.extract_raw_bytes", lambda p, va, n: code)
        sig, note = _convention_stub(self._cfg(tmp_path), 0x1000, "f")
        assert sig is None
        assert note is None

    def test_local_ecx_pool_pointer_keeps_cdecl_default(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """m_pool_free's local ECX must not become a fabricated self argument."""
        from rebrew.skeleton import _convention_stub

        # mov edx,[esp+8]; push esi; lea ecx,[edx-4]; test ecx,ecx;
        # je return; mov eax,[ecx]; pop esi; ret
        code = bytes.fromhex("8b 54 24 08 56 8d 4a fc 85 c9 74 02 8b 01 5e c3")
        monkeypatch.setattr("rebrew.formats.binary_loader.extract_raw_bytes", lambda p, va, n: code)
        sig, note = _convention_stub(self._cfg(tmp_path), 0x1000, "m_pool_free")
        assert sig is None
        assert note is None

    def test_neighbour_ret_does_not_leak_into_convention(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """The padded window can bleed into the next function; when its start
        VA is known, the neighbour's ``ret 8`` must not be read as this
        function's epilogue."""
        from rebrew.skeleton import _convention_stub

        # this function: mov eax,[esp+4]; ret (cdecl); then 11 NOPs; the next
        # function starts at 0x1010 with a stdcall `ret 8`.
        code = bytes.fromhex("8b 44 24 04 c3") + b"\x90" * 11 + bytes.fromhex("c2 08 00")
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.function_extent_from_disasm",
            lambda p, va, with_kind=True: (20, "jmp"),  # padded window bleeds on
        )
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes", lambda p, va, n: code[:n]
        )
        monkeypatch.setattr("rebrew.binary.asm.next_function_va", lambda cfg, va: 0x1010)
        sig, note = _convention_stub(self._cfg(tmp_path), 0x1000, "f")
        assert sig is None  # cdecl, not the neighbour's __stdcall
        assert note is None

    def test_non_x86_arch_default(self, tmp_path: Path) -> None:
        from types import SimpleNamespace as NS

        from rebrew.skeleton import _convention_stub

        cfg = NS(arch="x86_16", target_binary=str(tmp_path / "x.exe"))
        sig, note = _convention_stub(cfg, 0x1000, "f")
        assert sig is None and note is None

    def test_long_function_with_branch_merge_jmp(self, tmp_path: Path, monkeypatch: Any) -> None:
        """A function whose real body extends past the old 48-byte flat window
        (extent walk terminated on a mid-function branch-merge jmp) must still
        get the correct thiscall stub: the window is padded past the jmp."""
        from rebrew.skeleton import _convention_stub

        # mov esi,ecx; (NOPs); ...; ret 0x10 , 60 bytes total, real thiscall
        code = bytes.fromhex("8b f1") + b"\x90" * 56 + bytes.fromhex("c2 10 00")
        assert len(code) > 48  # the old window would have truncated before ret
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.function_extent_from_disasm",
            lambda p, va, with_kind=True: (20, "jmp"),  # branch-merge jmp, not a thunk
        )
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes", lambda p, va, n: code[:n]
        )
        sig, note = _convention_stub(self._cfg(tmp_path), 0x1000, "f")
        assert sig == (
            "#ifdef REBREW_ALLOW_NAKED\n"
            "__declspec(naked) int f(void *self, int a1, int a2, int a3, int a4)\n"
            "#else\n"
            "int f(void *self, int a1, int a2, int a3, int a4)\n"
            "#endif"
        )
        assert note is not None and "ret 16" in note

    def test_tail_call_arg_count_resolves_decorated_callee(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """A forwarding tail call resolves the callee's @N decoration to the
        caller's stack-arg count (stdcall forwarding pattern)."""
        from types import SimpleNamespace as NS

        from rebrew.skeleton import _tail_call_arg_count

        cfg = NS(arch="x86_32", target_binary=str(tmp_path / "x.exe"))
        monkeypatch.setattr(
            "rebrew.binary.asm.build_function_lookup",
            lambda c: {0x1009C76: ("@fcn_01009c76@8", "RELOC")},
        )
        insns = [
            type("I", (), {"mnemonic": "call", "op_str": "dword ptr [0x1001d0c]"})(),
            type("I", (), {"mnemonic": "jmp", "op_str": "0x1009c76"})(),
        ]
        n, callee = _tail_call_arg_count(insns, cfg)  # type: ignore[arg-type]
        assert n == 2
        assert "fcn_01009c76@8" in callee

        # A Unicode-digit tail is not an MSVC decoration: unresolved.
        monkeypatch.setattr(
            "rebrew.binary.asm.build_function_lookup",
            lambda c: {0x1009C76: ("_foo@\u0661\u0662", "RELOC")},
        )
        assert _tail_call_arg_count(insns, cfg) == (0, "")  # type: ignore[arg-type]

    def test_tail_call_with_unresolved_callee_generic_note(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """No decorated name for the target → plain signature + note."""
        from rebrew.skeleton import _convention_stub

        monkeypatch.setattr("rebrew.binary.asm.build_function_lookup", lambda c: {})
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.function_extent_from_disasm",
            lambda p, va, with_kind=True: (42, "jmp"),
        )
        # mov esi,ecx; ...; jmp 0x1009c76  (real body, tail call)
        code = bytes.fromhex("8b f1 8b 01 ff 50 04 e9 00 00 00 00")
        monkeypatch.setattr("rebrew.formats.binary_loader.extract_raw_bytes", lambda p, va, n: code)
        sig, note = _convention_stub(self._cfg(tmp_path), 0x1000, "f")
        assert sig is None
        assert note is not None and "tail call" in note

    def test_tail_call_zero_arg_callee_is_resolved(self, tmp_path: Path, monkeypatch: Any) -> None:
        """A decorated ``name@0`` is a legitimate zero-arg __stdcall callee, not
        the unresolved sentinel: the forwarding thunk gets ``int __stdcall
        f(void)`` instead of the generic note."""
        from rebrew.skeleton import _convention_stub

        # The disassembled `jmp` target (`e9 00 00 00 00` at 0x1007) is 0x100c.
        monkeypatch.setattr(
            "rebrew.binary.asm.build_function_lookup", lambda c: {0x100C: ("_fcn@0", "RELOC")}
        )
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.function_extent_from_disasm",
            lambda p, va, with_kind=True: (42, "jmp"),
        )
        code = bytes.fromhex("8b f1 8b 01 ff 50 04 e9 00 00 00 00")
        monkeypatch.setattr("rebrew.formats.binary_loader.extract_raw_bytes", lambda p, va, n: code)
        sig, note = _convention_stub(self._cfg(tmp_path), 0x1000, "f")
        assert sig == "int __stdcall f(void)"
        assert note is not None and "_fcn@0" in note and "0 stack args" in note

    def test_tail_call_thunk_stays_exact(self, tmp_path: Path, monkeypatch: Any) -> None:
        """A small jmp-terminated region (≤16 B) is a real tail-call thunk:
        the window must NOT be padded past it (would misread the next
        function's epilogue as ours)."""
        from rebrew.skeleton import _convention_stub

        # jmp [0x4130c8]  → 6-byte import thunk
        code = bytes.fromhex("ff 25 c8 30 41 00")
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.function_extent_from_disasm",
            lambda p, va, with_kind=True: (6, "jmp"),
        )
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes", lambda p, va, n: code[:n]
        )
        sig, note = _convention_stub(self._cfg(tmp_path), 0x1000, "f")
        assert sig is None
        assert note is not None and "tail-call thunk" in note


class TestSkipFragments:
    """``list_uncovered(skip_fragments=True)`` drops entries whose first
    byte cannot start a function; without the flag they are kept."""

    def _cfg(self, tmp_path: Path) -> ProjectConfig:
        return ProjectConfig(
            root=tmp_path,
            ignored_symbols=[],
            arch="x86_32",
            target_binary=tmp_path / "x.exe",
        )

    def _vas(self, tmp_path: Path, monkeypatch: Any, raw: bytes, **kw: Any) -> set[int]:
        cfg = self._cfg(tmp_path)
        (tmp_path / "x.exe").write_bytes(b"MZ")
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes",
            lambda p, va, n: raw,
        )
        ghidra = [FunctionEntry(va=0x1000, tool_name="f", size=64)]
        return {va for va, _, _ in list_uncovered(ghidra, {}, cfg, **kw)}

    def test_data_start_skipped(self, tmp_path: Path, monkeypatch: Any) -> None:
        assert (
            self._vas(tmp_path, monkeypatch, bytes.fromhex("13 24 90 90"), skip_fragments=True)
            == set()
        )

    def test_prologue_start_kept(self, tmp_path: Path, monkeypatch: Any) -> None:
        assert self._vas(tmp_path, monkeypatch, bytes.fromhex("55 8b ec"), skip_fragments=True) == {
            0x1000
        }

    def test_data_start_kept_without_flag(self, tmp_path: Path, monkeypatch: Any) -> None:
        assert self._vas(tmp_path, monkeypatch, bytes.fromhex("13 24 90 90")) == {0x1000}

    def test_non_x86_not_filtered(self, tmp_path: Path, monkeypatch: Any) -> None:
        cfg = self._cfg(tmp_path)
        cfg.arch = "x86_16"
        (tmp_path / "x.exe").write_bytes(b"MZ")
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes",
            lambda p, va, n: bytes.fromhex("13 24 90 90"),
        )
        ghidra = [FunctionEntry(va=0x1000, tool_name="f", size=64)]
        assert {va for va, _, _ in list_uncovered(ghidra, {}, cfg, skip_fragments=True)} == {0x1000}


class TestMergedRegionNote:
    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        return SimpleNamespace(arch="x86_32", target_binary=tmp_path / "x.exe")

    def test_multiple_epilogues_warns(self, tmp_path: Path, monkeypatch: Any) -> None:
        from rebrew.skeleton import _stale_size_note

        (tmp_path / "x.exe").write_bytes(b"MZ")
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes",
            lambda p, va, n: bytes.fromhex("b8 01 00 00 00 c3 b8 02 00 00 00 c3"),
        )
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.function_extent_from_disasm", lambda p, va: None
        )
        note = _stale_size_note(self._cfg(tmp_path), 0x1000, 12)
        assert note is not None
        assert "multiple functions" in note
        assert "3" not in note  # 2 epilogues
        assert "2 ret-terminated" in note

    def test_single_epilogue_no_merged_warning(self, tmp_path: Path, monkeypatch: Any) -> None:
        from rebrew.skeleton import _stale_size_note

        (tmp_path / "x.exe").write_bytes(b"MZ")
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes",
            lambda p, va, n: bytes.fromhex("55 8b ec 83 ec 08 b8 01 00 00 00 c9 c3"),
        )
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.function_extent_from_disasm", lambda p, va: 12
        )
        assert _stale_size_note(self._cfg(tmp_path), 0x1000, 12) is None


class TestProfileAwareSignature:
    """The skeleton default signature is profile-aware: MSVC profiles get
    `__cdecl`; TCC/bcc32/wcc/gcc get plain `int f(void)` (cdecl is their
    default convention, and `__cdecl` is a syntax error in TCC 3.1)."""

    def _cfg(self, tmp_path: Path, profile: str) -> SimpleNamespace:
        return SimpleNamespace(
            root=tmp_path,
            compiler_profile=profile,
            module="MAIN",
            target_binary=tmp_path / "x.exe",
            reversed_dir=tmp_path / "src",
            library_modules=set(),
        )

    def test_borland_3_1_signature_omits_cdecl(self, tmp_path: Path) -> None:
        from rebrew.skeleton import _render_skeleton

        out = _render_skeleton(
            xref_context=None,
            decomp_code=None,
            decomp_backend="",
            func_name="main",
            ghidra_name="fcn.1000",
            todo_text="stub",
            profile="borland-3.1",
        )
        assert "int main(void)" in out
        assert "__cdecl" not in out

    def test_msvc_6_0_signature_keeps_cdecl(self, tmp_path: Path) -> None:
        from rebrew.skeleton import _render_skeleton

        out = _render_skeleton(
            xref_context=None,
            decomp_code=None,
            decomp_backend="",
            func_name="main",
            ghidra_name="fcn.1000",
            todo_text="stub",
            profile="msvc-6.0",
        )
        assert "int __cdecl main(void)" in out


def test_convention_stub_16bit_pascal(tmp_path: Path) -> None:
    """16-bit DOS functions with a `ret N` epilogue get a convention-aware
    skeleton stub (`int pascal f(a1, ...)` for Borland profiles) instead of
    the generic `int f(void)`."""
    import struct
    from types import SimpleNamespace

    from rebrew.skeleton import _convention_stub

    # Synthetic minimal MZ: header + one stdcall function at VA 0x28d
    # (`push bp; mov bp,sp; mov ax,[bp+4]; ret 4`).  The MZ loader maps
    # VA(F) = F - code_offset (32), so VA 0x28d = file offset 32 + 0x28d.
    code = bytes.fromhex("55 8b ec 8b 46 04 c2 04 00")
    func_va = 0x28D
    header = bytearray(32)
    header[0:2] = b"MZ"
    struct.pack_into("<H", header, 2, (len(header) + func_va + len(code)) & 0x1FF)  # cblp
    struct.pack_into("<H", header, 4, (len(header) + func_va + len(code) + 511) // 512)  # cp
    struct.pack_into("<H", header, 8, 2)  # cparhdr (32-byte header)
    exe = tmp_path / "stdcall16.exe"
    exe.write_bytes(bytes(header) + b"\x00" * func_va + code)

    cfg = SimpleNamespace(arch="x86_16", target_binary=exe, compiler_profile="borland-3.1")
    stub, note = _convention_stub(cfg, func_va, "add")
    assert stub == "int pascal add(int a1, int a2)"
    assert note is None
    # non-Borland 16-bit profiles keep __stdcall
    cfg2 = SimpleNamespace(arch="x86_16", target_binary=exe, compiler_profile="msvc-1.52")
    stub2, _ = _convention_stub(cfg2, func_va, "add")
    assert stub2 == "int __stdcall add(int a1, int a2)"


# -------------------------------------------------------------------------
# comment-injection safety (binary-derived names in generated comments)
# -------------------------------------------------------------------------


class TestCCommentSafe:
    def test_neutralizes_comment_close(self) -> None:
        from rebrew.utils import c_comment_safe

        assert c_comment_safe("evil*/ system(); /*") == "evil* / system(); /*"

    def test_plain_name_untouched(self) -> None:
        from rebrew.utils import c_comment_safe

        assert c_comment_safe("FUN_10001000") == "FUN_10001000"

    def test_control_chars_become_spaces(self) -> None:
        from rebrew.utils import c_comment_safe

        assert c_comment_safe("a\r\nb\x00c") == "a  b c"

    def test_convention_note_cannot_break_out_of_its_comment(self) -> None:
        """A tail-call callee name is binary-derived and reaches a C comment.

        ``_tail_call_arg_count`` only suffix-matches ``@N``, so the rest of the
        name is unconstrained.  Without ``c_comment_safe`` a symbol named
        ``x*/system("calc");/*@16`` put ``system("calc");`` in the body of a
        generated ``.c`` that ``rebrew test`` compiles and runs.
        """
        from rebrew.utils import c_comment_safe

        callee = 'x*/system("calc");/*@16'
        note = f"ends in a tail call to {c_comment_safe(callee)} (4 stack arg(s) forwarded)"
        assert "*/system" not in note
        assert 'system("calc")' in note  # still readable, just inert


class TestSkeletonNameInjection:
    """A hostile symbol name must not be able to close the generated comment
    and inject C into the skeleton (which `rebrew test` compiles)."""

    def _make_cfg(self) -> ProjectConfig:
        return ProjectConfig(root=Path("/tmp"), module="SERVER")

    def test_ghidra_name_cannot_break_comment(self) -> None:
        hostile = 'x */ #include "/etc/passwd" /*'
        content = generate_skeleton(self._make_cfg(), 0x10001000, hostile, "SERVER")
        assert "*/ #include" not in content
        assert "* / #include" in content

    def test_annotation_block_keeps_single_comment(self) -> None:
        hostile = "name*/ int injected; /*"
        block = generate_skeleton(self._make_cfg(), 0x10001000, hostile, "SERVER")
        # The only comment closers are the ones the generator itself wrote.
        assert block.count("*/") <= 3
        assert "name* / int injected" in block

    def test_todo_text_cannot_break_comment(self) -> None:
        from rebrew.skeleton import _render_skeleton

        hostile = "x*/ int pwned(void){return 42;} /*"
        content = _render_skeleton(None, None, "", "f", "g", todo_text=hostile)
        assert "*/ int pwned" not in content
        assert "* / int pwned" in content


class TestSkeletonCliEndpointValidation:
    """The --endpoint CLI argument must be validated as an HTTP/HTTPS URL."""

    def test_invalid_endpoint_rejected(self) -> None:
        from typer.testing import CliRunner

        import rebrew.skeleton as sk

        result = CliRunner().invoke(sk.app, ["--endpoint", "not-a-url", "0x10001000"])
        assert result.exit_code != 0
        assert "--endpoint must be an http or https URL" in result.output


class TestRetArgCount:
    def test_zero_or_negative_word_size(self) -> None:
        insn = SimpleNamespace(mnemonic="ret", op_str="8")
        assert _ret_arg_count([insn], word_size=0) == 0
        assert _ret_arg_count([insn], word_size=-4) == 0
        assert _ret_arg_count([insn], word_size=4) == 2


class TestAppendCrlfSource:
    """--append splices the block in the target file's own line ending."""

    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        src = tmp_path / "src"
        src.mkdir(exist_ok=True)
        return SimpleNamespace(
            root=tmp_path,
            reversed_dir=src,
            metadata_dir=tmp_path,
            module="GAME",
            source_ext=".c",
            target_binary=tmp_path / "game.dll",
            iat_thunks=set(),
            dll_exports={},
            library_modules=set(),
            ignored_symbols=[],
        )

    def test_appends_crlf_block_to_crlf_file(self, tmp_path: Path) -> None:
        from rebrew.skeleton import _run_append_mode

        cfg = self._cfg(tmp_path)
        target = cfg.reversed_dir / "already.c"
        target.write_bytes(b"int keep(void) { return 1; }\r\n")

        _run_append_mode(
            cfg,
            0x10001000,
            16,
            "fcn.10001000",
            "GAME",
            "already.c",
            None,
            True,
            False,
            "",
            False,
            "",
            False,
        )

        raw = target.read_bytes()
        assert b"\r\n" in raw
        assert raw.replace(b"\r\n", b"").count(b"\n") == 0

    def test_appends_lf_block_to_lf_file(self, tmp_path: Path) -> None:
        from rebrew.skeleton import _run_append_mode

        cfg = self._cfg(tmp_path)
        target = cfg.reversed_dir / "already.c"
        target.write_text("int keep(void) { return 1; }\n", encoding="utf-8")

        _run_append_mode(
            cfg,
            0x10001000,
            16,
            "fcn.10001000",
            "GAME",
            "already.c",
            None,
            True,
            False,
            "",
            False,
            "",
            False,
        )

        raw = target.read_bytes()
        assert b"\r" not in raw
        # Sole negative check passes if append wrote nothing (or truncated
        # the file): pin that the original line survives and a bare-LF
        # skeleton block was actually appended.
        assert raw.startswith(b"int keep(void) { return 1; }\n")
        assert b"fcn.10001000" in raw
        assert len(raw) > len(b"int keep(void) { return 1; }\n")


class TestSkeletonRetryHealsMetadata:
    """A retry after a crash between the source write and the metadata
    write must heal the missing row, not report success over it.

    The skeleton publish is two writes (``atomic_write_text`` then
    ``_write_skeleton_metadata``); a crash, kill, or full disk between
    them leaves the definition present with no metadata row. Every
    already-present / already-covered gate used to return (or refuse)
    without recording, so the retry converged on the source bytes while
    the VA stayed unrecorded forever short of ``--force``.
    """

    _cfg = staticmethod(_cfg_with_function_list)

    def test_single_va_retry_after_metadata_loss_heals_row(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        import rebrew.skeleton as sk
        from rebrew.metadata.functions import get_entry

        cfg = self._cfg(tmp_path)
        monkeypatch.setattr(sk, "require_config", lambda target=None, json_mode=False: cfg)
        runner = CliRunner()
        assert runner.invoke(sk.app, ["0x10001000"]).exit_code == 0
        created = cfg.reversed_dir / "fcn_10001000.c"
        assert created.is_file()
        before = created.read_bytes()
        # Crash between the file write and the metadata write: drop the row.
        store = cfg.metadata_dir / "rebrew-functions.toml"
        store.chmod(0o644)
        store.write_text("format = 3\n", encoding="utf-8")
        assert get_entry(cfg.metadata_dir, 0x10001000, "GAME") == {}
        # The retry hits the already-covered gate — and must heal the row.
        result = runner.invoke(sk.app, ["0x10001000"])
        assert result.exit_code == 0, result.output
        assert "Already covered by" in result.output
        assert created.read_bytes() == before
        entry = get_entry(cfg.metadata_dir, 0x10001000, "GAME")
        assert entry["kind"] == "FUNCTION"
        assert entry["name"] == "fcn_10001000"
        assert entry["symbol"] == "_fcn_10001000"
        assert entry["size"] == 42
        assert entry["file"] == "src/fcn_10001000.c"

    def test_single_va_byte_equal_file_heals_before_covered_gate(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No metadata row and no anchor scan hit: the byte-equal present
        path (file exists, VA not yet covered) heals the same way."""
        from typer.testing import CliRunner

        import rebrew.skeleton as sk
        from rebrew.metadata.functions import get_entry

        cfg = self._cfg(tmp_path)
        monkeypatch.setattr(sk, "require_config", lambda target=None, json_mode=False: cfg)
        runner = CliRunner()
        assert runner.invoke(sk.app, ["0x10001000"]).exit_code == 0
        created = cfg.reversed_dir / "fcn_10001000.c"
        # Keep the exact skeleton bytes (the byte-equal check needs them)
        # and drop only the row. Call the single-VA path directly: the
        # full CLI meets the already-covered gate first, which the
        # sibling test above covers.
        store = cfg.metadata_dir / "rebrew-functions.toml"
        store.chmod(0o644)
        store.write_text("format = 3\n", encoding="utf-8")
        before = created.read_bytes()
        sk._run_single_va_mode(
            cfg,
            0x10001000,
            42,
            "fcn.10001000",
            "GAME",
            None,
            str(created),
            False,
            "",
            False,
            "",
            False,
        )
        assert created.read_bytes() == before
        entry = get_entry(cfg.metadata_dir, 0x10001000, "GAME")
        assert entry["name"] == "fcn_10001000"
        assert entry["size"] == 42

    def test_append_retry_after_metadata_loss_heals_row(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import get_entry
        from rebrew.skeleton import _run_append_mode

        cfg = self._cfg(tmp_path)
        target = cfg.reversed_dir / "multi.c"
        target.write_text("int keep(void) { return 1; }\n", encoding="utf-8")
        args = (
            cfg,
            0x10001000,
            42,
            "fcn.10001000",
            "GAME",
            "multi.c",
            None,
            False,
            False,
            "",
            False,
            "",
            False,
        )
        _run_append_mode(*args)
        before = target.read_bytes()
        store = cfg.metadata_dir / "rebrew-functions.toml"
        store.chmod(0o644)
        store.write_text("format = 3\n", encoding="utf-8")
        assert get_entry(cfg.metadata_dir, 0x10001000, "GAME") == {}
        _run_append_mode(*args)
        assert target.read_bytes() == before
        entry = get_entry(cfg.metadata_dir, 0x10001000, "GAME")
        assert entry["name"] == "fcn_10001000"
        assert entry["file"] == "src/multi.c"
        assert entry["size"] == 42

    def test_dry_run_retry_heals_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A dry-run retry must not write the healed row either."""
        from typer.testing import CliRunner

        import rebrew.skeleton as sk
        from rebrew.metadata.functions import get_entry

        cfg = self._cfg(tmp_path)
        monkeypatch.setattr(sk, "require_config", lambda target=None, json_mode=False: cfg)
        runner = CliRunner()
        assert runner.invoke(sk.app, ["0x10001000"]).exit_code == 0
        store = cfg.metadata_dir / "rebrew-functions.toml"
        store.chmod(0o644)
        store.write_text("format = 3\n", encoding="utf-8")
        result = runner.invoke(sk.app, ["--dry-run", "0x10001000"])
        assert result.exit_code == 0, result.output
        assert get_entry(cfg.metadata_dir, 0x10001000, "GAME") == {}


class TestInertDecompilerFallback:
    @pytest.mark.parametrize(
        "body",
        [
            "#error rejected\nint orig(void) { return 0; }",
            'int orig(void) { __pragma(optimize("", off)); return 0; }',
            "int orig(void) { __asm nop }",
            "int orig(void) { return 0; }\nint injected(void) { return 7; }",
            "int my_func(int n);\nint orig(int n) { return my_func(n); }",
            "int orig(int n) { return my_func(n); }",
        ],
    )
    def test_rejected_body_is_inert(self, body: str) -> None:
        from rebrew.c_syntax.parser import find_c_function_definitions, parse_c_source
        from rebrew.skeleton import _render_skeleton

        with pytest.warns(UserWarning, match="failed the C gate:"):
            content = _render_skeleton(None, body, "kuna", "my_func", "orig", decomp_body=True)
        assert [name for name, _line in find_c_function_definitions(content)] == ["my_func"]
        tree, _ = parse_c_source(content)
        assert not tree.root_node.has_error
        assert {node.type for node in tree.root_node.children} <= {"comment", "function_definition"}

    def test_recursive_prototype_and_calls_rename_together(self) -> None:
        from rebrew.source.c_rename import rename_function_source

        source = "int orig(int n);\nint orig(int n) { return n ? orig(n-1) : 0; }"
        changed = rename_function_source(source, "target")
        assert changed == source.replace("orig", "target")
