"""Tests for the config loader and multi-target support."""

import warnings
from functools import cache
from pathlib import Path
from typing import Any

import pytest
from source_util import write_store_fixture

from rebrew.compiler.cache import DEFAULT_CACHE_SIZE_LIMIT_MIB
from rebrew.config import (
    ARCH_PRESETS,
    DEFAULT_LLM_MAX_REQUESTS,
    DEFAULT_LLM_MAX_TOKENS,
    DEFAULT_LLM_TIMEOUT,
    MAX_CACHE_SIZE_LIMIT_MIB,
    MAX_COMPILE_TIMEOUT,
    MAX_LLM_MAX_REQUESTS,
    MAX_LLM_MAX_TOKENS,
    MAX_PROJECT_JOBS,
    MAX_RECOMPILE_CONCURRENCY,
    MAX_RECOMPILE_RETRIES,
    ConfigError,
    ConfigKeyError,
    ConfigNotFoundError,
    ConfigWarning,
    ProjectConfig,
    arch_byte_order,
    arch_padding_bytes,
    arch_pointer_size,
    detect_binary_layout,
    find_root,
    inventory_path_for,
    is_key_safe_endpoint,
    is_loopback_host,
    llm_max_requests,
    llm_max_tokens,
    load_config,
    resolve_path,
    validate_target_name,
)
from rebrew.config.project import _METADATA_DIR_CACHE
from rebrew.errors import RebrewError

# ---------------------------------------------------------------------------
# Helper: create a temp rebrew-project.toml and return the root dir
# ---------------------------------------------------------------------------


@cache
def _config_md_refusals() -> str:
    """Refusal list in docs/CONFIG.md; parametrized cases re-read the same file."""
    text = (Path(__file__).resolve().parents[1] / "docs" / "CONFIG.md").read_text(encoding="utf-8")
    return text.split("A malformed entry fails the config load", 1)[1].split("\n\n")[0]


NFC_NAME = "caf\u00e9"
NFD_NAME = "cafe\u0301"


def _make_project(tmp_path: Path, toml_content: str) -> Path:
    """Write a rebrew-project.toml and return the directory."""
    (tmp_path / "rebrew-project.toml").write_text(toml_content, encoding="utf-8")
    return tmp_path


#: ``load_config`` reads these from the environment, so an ambient shell
#: value would decide tests that never mention it. Cleared for every test
#: here; a test needing one sets it via ``monkeypatch``.
_CONFIG_ENV_VARS = (
    "REBREW_CONTAINER_RUNTIME",
    "REBREW_EXECUTION_BACKEND",
    "REBREW_EXTERNAL_LIBS",
    "REBREW_FLIRT_SIGS_DIR",
    "REBREW_LLM_ALLOW_PROJECT_ENDPOINT",
    "REBREW_LLM_API_KEY",
    "REBREW_LLM_ENDPOINT",
    "REBREW_LLM_MAX_REQUESTS",
    "REBREW_LLM_MAX_TOKENS",
    "REBREW_LLM_MODEL",
    "REBREW_LLM_TIMEOUT",
    "REBREW_LOG_LEVEL",
    "REBREW_PROJECTS_ROOT",
    "REBREW_RECOMPILE_URL",
    "REBREW_SKILLS_DIR",
    "REBREW_TOOLCHAIN",
    "REBREW_TOOLCHAIN_OVERLAY_DIR",
    "REBREW_WINE_HEADLESS",
    "REBREW_WINEPREFIX",
    "REBREW_XVFB_DISPLAY",
)


@pytest.fixture(autouse=True)
def _isolate_config_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in _CONFIG_ENV_VARS:
        monkeypatch.delenv(name, raising=False)


# ---------------------------------------------------------------------------
# resolve_path helper
# ---------------------------------------------------------------------------


class TestProjectTomlRoundTrip:
    def test_load_project_toml_preserves_crlf(self, tmp_path: Path) -> None:
        """A CRLF project file must round-trip through load/save, not collapse to LF.

        ``load_project_toml`` backs ``cfg`` edits; a universal-newline read
        rewrote every CRLF as LF on the next edit.
        """
        import tomlkit

        from rebrew.config import load_project_toml, save_project_toml

        path = tmp_path / "rebrew-project.toml"
        path.write_bytes(
            b'[project]\r\nname = "ok"\r\n\r\n[targets.main]\r\nbinary = "test.exe"\r\n'
        )
        doc = load_project_toml(path)
        doc["project"]["default_target"] = "main"
        save_project_toml(doc, path)
        # Existing lines keep CRLF; tomlkit ends the appended line with LF
        # (its convention), the only mixed ending.
        assert path.read_bytes() == (
            b'[project]\r\nname = "ok"\r\ndefault_target = "main"\n'
            b'\r\n[targets.main]\r\nbinary = "test.exe"\r\n'
        )
        assert tomlkit.dumps(doc).startswith('[project]\r\nname = "ok"\r\n')


class TestResolve:
    def test_relative_path(self, tmp_path: Path) -> None:
        result = resolve_path(tmp_path, "foo/bar.dll")
        assert result == tmp_path / "foo" / "bar.dll"

    def test_windows_separators_normalize(self, tmp_path: Path) -> None:
        """Config paths copied from Windows must resolve as POSIX components."""
        result = resolve_path(tmp_path, r"foo\bar.dll")
        assert result == tmp_path / "foo" / "bar.dll"

    def test_absolute_path(self, tmp_path: Path) -> None:
        result = resolve_path(tmp_path, "/absolute/path.dll")
        assert result == Path("/absolute/path.dll")

    def test_dot_path(self, tmp_path: Path) -> None:
        result = resolve_path(tmp_path, ".")
        assert result == tmp_path / "."

    def test_none_returns_none(self, tmp_path: Path) -> None:
        result = resolve_path(tmp_path, None)
        assert result is None


# ---------------------------------------------------------------------------
# find_root helper
# ---------------------------------------------------------------------------


class TestFindRoot:
    def test_explicit_root(self, tmp_path: Path) -> None:
        assert find_root(tmp_path) == tmp_path

    def test_auto_detect_from_cwd(self, tmp_path: Path, monkeypatch) -> None:
        """Test that find_root can find rebrew-project.toml from cwd."""
        (tmp_path / "rebrew-project.toml").write_text(
            "[targets.main]\nbinary = 'test.exe'\n", encoding="utf-8"
        )
        sub = tmp_path / "src"
        sub.mkdir()
        monkeypatch.chdir(sub)
        # The walk goes up, so the marker file's directory is the root.
        assert find_root() == tmp_path


# ---------------------------------------------------------------------------
# Architecture presets
# ---------------------------------------------------------------------------


class TestArchByteOrder:
    def test_default_follows_arch(self) -> None:
        assert arch_byte_order("mips32") == ">"
        assert arch_byte_order("ppc64") == ">"
        assert arch_byte_order("x86_32") == "<"
        assert arch_byte_order("arm64") == "<"

    def test_image_endian_wins_over_arch_default(self) -> None:
        """A little-endian MIPS build (PlayStation) reads little-endian."""
        assert arch_byte_order("mips32", "little") == "<"
        assert arch_byte_order("x86_32", "big") == ">"

    def test_unknown_endian_falls_back_to_arch(self) -> None:
        assert arch_byte_order("mips32", "") == ">"
        assert arch_byte_order("x86_32", "") == "<"

    def test_arch_name_alone_names_the_stored_order(self) -> None:
        """The fallback predicate: big-endian arches are named; unknown arches
        are little-endian."""
        from rebrew.config import arch_is_big_endian

        big_endian = ("mips32", "mips64", "ppc32", "ppc64", "sh2")
        little_endian = ("x86_32", "x86_64", "arm32", "arm64", "z80", "unknown-arch")
        assert big_endian and little_endian, "empty arch list would be vacuous"
        assert not set(big_endian) & set(little_endian), "arch listed as both endians"
        for arch in big_endian:
            assert arch_is_big_endian(arch) is True, arch
        for arch in little_endian:
            assert arch_is_big_endian(arch) is False, arch


# ---------------------------------------------------------------------------
# load_config(): multi-target format
# ---------------------------------------------------------------------------


class TestLoadConfigMultiTarget:
    MULTI_TOML = """\
[project]
default_target = "server_dll"

[targets.server_dll]
binary = "original/Server/server.dll"
format = "pe"
arch = "x86_32"
reversed_dir = "src/server_dll"
bin_dir = "bin/server_dll"

[targets.client_exe]
binary = "original/Client/client.exe"
format = "pe"
arch = "x86_64"
reversed_dir = "src/client_exe"

[compiler]
profile = "gcc-14.2.0"
command = "gcc"
includes = "/usr/include"
libs = "/usr/lib"
"""

    def test_missing_default_target_raises(self, tmp_path: Path) -> None:
        """Missing default_target in [project] should raise KeyError."""
        toml = """\
[targets.server_dll]
binary = "test.exe"
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(KeyError, match="default_target"):
            load_config(root)

    def test_default_target_from_project(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path, self.MULTI_TOML)
        cfg = load_config(root)
        assert cfg.target_name == "server_dll"

    def test_explicit_target_selection(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path, self.MULTI_TOML)
        cfg = load_config(root, target="client_exe")
        assert cfg.target_name == "client_exe"
        assert cfg.arch == "x86_64"

    def test_metadata_dir_sits_above_the_source_tree(self, tmp_path: Path) -> None:
        """No store yet: the TOMLs belong one level above src/, at the project root."""
        root = _make_project(tmp_path, self.MULTI_TOML)
        cfg = load_config(root)
        assert cfg.metadata_dir == root.resolve()

    def test_metadata_dir_keeps_an_existing_source_tree_store(self, tmp_path: Path) -> None:
        """A project that has not moved its TOMLs out of src/ still reads them there."""
        root = _make_project(tmp_path, self.MULTI_TOML)
        (root / "src").mkdir()
        write_store_fixture(root / "src" / "rebrew-functions.toml", "", encoding="utf-8")
        cfg = load_config(root)
        assert cfg.metadata_dir == (root / "src").resolve()

    def test_metadata_dir_falls_back_to_source_root(self, tmp_path: Path) -> None:
        """Whole-tree projects may keep TOMLs inside reversed_dir itself."""
        toml = """\
[project]
default_target = "game"

[targets.game]
binary = "game.exe"
format = "pe"
arch = "x86_32"
reversed_dir = "src"

[compiler]
profile = "gcc-14.2.0"
"""
        root = _make_project(tmp_path, toml)
        (root / "src").mkdir()
        write_store_fixture(root / "src" / "rebrew-functions.toml", "", encoding="utf-8")
        cfg = load_config(root)
        assert cfg.metadata_dir == (root / "src").resolve()

    def test_metadata_dir_is_the_outermost_store_for_a_nested_target(self, tmp_path: Path) -> None:
        """A root store serves every target; a nested one must not fork the TOML."""
        toml = """\
[project]
default_target = "game"

[targets.game]
binary = "game.exe"
format = "pe"
arch = "x86_32"
reversed_dir = "src"

[targets.nested]
binary = "game.exe"
format = "pe"
arch = "x86_32"
reversed_dir = "src/sub"
"""
        root = _make_project(tmp_path, toml)
        (root / "src" / "sub").mkdir(parents=True)
        write_store_fixture(root / "rebrew-functions.toml", "", encoding="utf-8")
        assert load_config(root).metadata_dir == root.resolve()
        assert load_config(root, target="nested").metadata_dir == root.resolve()

    def test_metadata_dir_memoized_per_root_and_target(self, tmp_path: Path) -> None:
        """Repeated probes reuse one walk while candidates are unchanged; a store appearing mid-process re-resolves."""
        toml = """\
[project]
default_target = "game"

[targets.game]
binary = "game.exe"
format = "pe"
arch = "x86_32"
reversed_dir = "src/sub"
"""
        root = _make_project(tmp_path, toml)
        (root / "src" / "sub").mkdir(parents=True)
        cfg = load_config(root)
        first = cfg.metadata_dir
        assert cfg.metadata_dir == first
        key = (cfg.root, cfg.reversed_dir, cfg.target_name, cfg._metadata_candidate_stamp())
        assert _METADATA_DIR_CACHE[key] == first
        # A store appearing after the first probe changes the candidate stamp,
        # so the walk re-runs and the outermost store wins even mid-process.
        write_store_fixture(root / "src" / "rebrew-functions.toml", "", encoding="utf-8")
        assert cfg.metadata_dir == (root / "src").resolve()

    def test_metadata_dir_does_not_walk_out_of_root(self, tmp_path: Path) -> None:
        """A reversed_dir outside the project must not adopt an ancestor store."""
        root = tmp_path / "proj"
        root.mkdir()
        outside = tmp_path / "outside" / "src"
        outside.mkdir(parents=True)
        # Isolate ancestor-store lookup from the project's default shared source root.
        toml = f"""\
[project]
default_target = "game"
shared_dir = ""

[targets.game]
binary = "game.exe"
format = "pe"
arch = "x86_32"
reversed_dir = "{outside.as_posix()}"
"""
        (root / "rebrew-project.toml").write_text(toml, encoding="utf-8")
        # Store above the project root: the unbounded ancestor walk used to adopt it.
        write_store_fixture(tmp_path / "rebrew-functions.toml", "", encoding="utf-8")
        assert load_config(root).metadata_dir == (tmp_path / "outside").resolve()

    def test_all_targets_listed(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path, self.MULTI_TOML)
        cfg = load_config(root)
        assert cfg.all_targets == ["server_dll", "client_exe"]

    @pytest.mark.parametrize("outside_store", [False, True])
    def test_root_source_tree_never_adopts_parent_metadata(
        self, tmp_path: Path, outside_store: bool
    ) -> None:
        """A project with reversed_dir='.' still owns its metadata inside root."""
        root = tmp_path / "project"
        root.mkdir()
        if outside_store:
            write_store_fixture(
                tmp_path / "rebrew-functions.toml", "format = 1\n", encoding="utf-8"
            )
        cfg = ProjectConfig(root=root, reversed_dir=root)
        assert cfg.metadata_dir == root

    def test_missing_target_raises(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path, self.MULTI_TOML)
        with pytest.raises(KeyError, match="nonexistent"):
            load_config(root, target="nonexistent")

    def test_binary_path_resolved(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path, self.MULTI_TOML)
        cfg = load_config(root)
        assert cfg.target_binary == root / "original" / "Server" / "server.dll"

    def test_reversed_dir_resolved(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path, self.MULTI_TOML)
        cfg = load_config(root)
        assert cfg.reversed_dir == root / "src" / "server_dll"

    def test_compiler_profile(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path, self.MULTI_TOML)
        cfg = load_config(root)
        assert cfg.compiler_profile == "gcc-14.2.0"

    def test_arch_derived_values(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path, self.MULTI_TOML)
        cfg = load_config(root, target="client_exe")
        assert cfg.pointer_size == 8

    def test_per_target_sources(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path, self.MULTI_TOML)
        cfg1 = load_config(root, target="server_dll")
        cfg2 = load_config(root, target="client_exe")
        assert cfg1.reversed_dir != cfg2.reversed_dir
        assert "server_dll" in str(cfg1.reversed_dir)
        assert "client_exe" in str(cfg2.reversed_dir)


# ---------------------------------------------------------------------------
# load_config(): edge cases
# ---------------------------------------------------------------------------


class TestLoadConfigEdgeCases:
    def test_errors_share_rebrew_base_and_keep_builtin_bases(self, tmp_path: Path) -> None:
        """One ``except RebrewError`` catches every load failure; old bases still match."""
        with pytest.raises(ConfigNotFoundError) as missing:
            load_config(tmp_path)
        assert isinstance(missing.value, FileNotFoundError)
        assert isinstance(missing.value, RebrewError)

        root = _make_project(tmp_path, "[project]\n[targets.main]\nbinary = 'a.exe'\n")
        with pytest.raises(ConfigKeyError) as no_default:
            load_config(root)
        assert isinstance(no_default.value, KeyError)
        assert isinstance(no_default.value, RebrewError)
        assert str(no_default.value).startswith("rebrew-project.toml [project]")

        _make_project(tmp_path, "[[[\n")
        with pytest.raises(ConfigError, match="rebrew-project.toml") as bad_toml:
            load_config(root)
        assert isinstance(bad_toml.value, ValueError)

    def test_missing_toml_raises(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            load_config(tmp_path)

    def test_empty_targets_raises(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path, "[compiler]\nprofile = 'msvc-6.0'\n")
        with pytest.raises(KeyError):
            load_config(root)

    def test_minimal_toml(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"
"""
        root = _make_project(tmp_path, toml)
        cfg = load_config(root)
        assert cfg.target_name == "main"
        assert cfg.binary_format == "pe"  # default
        assert cfg.arch == "x86_32"  # default
        assert cfg.reversed_dir == root / "src" / "main"
        assert not hasattr(cfg, "function_list")
        assert cfg.bin_dir == root / "bin" / "main"

    def test_utf8_bom_prefixed_toml_loads(self, tmp_path: Path) -> None:
        """Notepad-style UTF-8 BOM must not make load_config raise.

        Input: ``EF BB BF`` before ``[project]``. Plain ``utf-8`` /
        ``tomllib.load`` keeps U+FEFF as first character; tomllib and tomlkit
        both reject it.
        """
        body = '[project]\ndefault_target = "main"\n\n[targets.main]\nbinary = "test.exe"\n'
        root = tmp_path
        (root / "rebrew-project.toml").write_bytes(b"\xef\xbb\xbf" + body.encode("utf-8"))
        cfg = load_config(root)
        assert cfg.target_name == "main"

    def test_link_file_align_warns_informational(self, tmp_path: Path) -> None:
        """link.file_align is parsed but never applied (FileAlignment needs a
        relink); the loader must warn, not silently no-op."""
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[link]
file_align = 512
"""
        root = _make_project(tmp_path, toml)
        with pytest.warns(UserWarning, match="file_align is informational"):
            cfg = load_config(root)
        assert cfg.link.file_align == 512

    def test_link_tsaware_non_bool_fails_load(self, tmp_path: Path) -> None:
        """Stringy link.tsaware must fail load (bool("false") is True)."""
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[link]
tsaware = "false"
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ConfigError, match="link.tsaware"):
            load_config(root)

    def test_link_bool_is_not_an_integer(self, tmp_path: Path) -> None:
        """TOML true is a bool, and bool is an int subclass (True == 1)."""
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[link]
stack_reserve = true
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ConfigError, match="stack_reserve"):
            load_config(root)

    def test_link_u32_overflow_raises(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[link]
stack_reserve = 0x100000000
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ConfigError, match="unsigned 32-bit"):
            load_config(root)

    def test_link_stack_commit_above_reserve_raises(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[link]
stack_reserve = 0x1000
stack_commit = 0x2000
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ConfigError, match="stack_commit"):
            load_config(root)

    def test_blank_marker_uses_derived_name(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "server.dll"

[targets."server.dll"]
binary = "test.exe"
module = ""
"""
        root = _make_project(tmp_path, toml)
        cfg = load_config(root)
        assert cfg.module == "SERVERDLL"
        assert "SERVERDLL" in cfg.target_modules

    def test_marker_with_whitespace_raises(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"
module = "SERVER DLL"
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ConfigError, match="single token"):
            load_config(root)

    def test_define_must_be_identifier(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"
defines = ["V2", "NOT A NAME"]
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ConfigError, match="define name"):
            load_config(root)

    def test_define_with_value_is_kept(self, tmp_path: Path) -> None:
        """``NAME=value`` was a working ``/D`` flag in 2.9.0 and stays one."""
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"
defines = ["CLIENT=1", "WINVER=0x0500", "EMPTY="]
"""
        root = _make_project(tmp_path, toml)
        cfg = load_config(root)
        assert cfg.defines == ["CLIENT=1", "WINVER=0x0500", "EMPTY="]

    def test_unknown_arch_raises(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"
arch = "riscv32"
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ValueError, match=r"unknown arch 'riscv32'"):
            load_config(root)

    def test_wrong_list_type_raises(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"
iat_thunks = "0x1000"
ignored_symbols = "_bad"
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ConfigError, match=r"iat_thunks must be a list"):
            load_config(root)

    @pytest.mark.parametrize(
        ("key", "target_line", "cache_line"),
        [
            ("external_ranges", 'external_ranges = ["0x2000-0x1000"]', ""),
            ("accepted_operands", 'accepted_operands = "_a"', ""),
            ("accepted_operands", '[[targets.main.accepted_operands]]\nsymbol = "_a"', ""),
            ("iat_thunks", 'iat_thunks = ["0xZZ"]', ""),
            ("r2_bogus_vas", "r2_bogus_vas = [1.5]", ""),
            ("dll_exports", '[targets.main.dll_exports]\n"nothex" = "f"', ""),
            ("size_limit_mib", "", 'size_limit_mib = "big"'),
        ],
    )
    def test_malformed_entry_fails_load_as_config_md_says(
        self, tmp_path: Path, key: str, target_line: str, cache_line: str
    ) -> None:
        """Each refusal docs/CONFIG.md lists fails the load (6.116.0 warned and dropped)."""
        toml = (
            '[project]\ndefault_target = "main"\n\n'
            + (f"[cache]\n{cache_line}\n\n" if cache_line else "")
            + f'[targets.main]\nbinary = "test.exe"\n{target_line}\n'
        )
        root = _make_project(tmp_path, toml)
        with pytest.raises(ConfigError, match=key):
            load_config(root)
        refusals = _config_md_refusals()
        assert f"`{key}`" in refusals

    def test_wrong_mapping_type_raises(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"
dll_exports = "not-a-dict"
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ConfigError, match="dll_exports must be a table"):
            load_config(root)

    def test_non_string_export_name_raises(self, tmp_path: Path) -> None:
        """`dll_exports` values are names; a number must fail the load, not drop."""
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[targets.main.dll_exports]
0x1000 = 42
0x2000 = "GoodName"
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ConfigError, match=r"dll_exports\[0x1000\].*expected string value"):
            load_config(root)

    def test_wrong_crt_sources_type_fails_fast(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"
crt_sources = "toolchain/msvc/6.0-win32/VC98/CRT/SRC"
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ConfigError, match="crt_sources"):
            load_config(root)

    @pytest.mark.parametrize(
        ("source_ext", "expected", "warning"),
        [
            ("cpp", ".cpp", "missing a leading dot"),
            (".c,.cpp", ".c,.cpp", None),
        ],
    )
    def test_source_ext_normalization(
        self, tmp_path: Path, source_ext: str, expected: str, warning: str | None
    ) -> None:
        toml = (
            '[project]\ndefault_target = "main"\n\n[targets.main]\nbinary = "test.exe"\n'
            f'source_ext = "{source_ext}"\n'
        )
        root = _make_project(tmp_path, toml)
        if warning is None:
            cfg = load_config(root)
        else:
            with pytest.warns(UserWarning, match=warning):
                cfg = load_config(root)
        assert cfg.source_ext == expected

    def test_source_ext_multi_normalized(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"
source_ext = "c, cpp"
"""
        root = _make_project(tmp_path, toml)
        with pytest.warns(ConfigWarning, match="missing a leading dot") as caught:
            cfg = load_config(root)
        assert sum("missing a leading dot" in str(w.message) for w in caught) == 2
        assert cfg.source_ext == ".c,.cpp"


class TestRunnerField:
    @pytest.mark.parametrize(
        ("compiler_toml", "runner", "command"),
        [
            (
                'runner = "wibo"\ncommand = "toolchain/msvc/6.0-win32/VC98/Bin/CL.EXE"\n',
                "wibo",
                "toolchain/msvc/6.0-win32/VC98/Bin/CL.EXE",
            ),
            ('command = "wine CL.EXE"\n', "wine", "wine CL.EXE"),
            ('command = "wibo CL.EXE"\n', "wibo", "wibo CL.EXE"),
            ('runner = ""\ncommand = "cl"\n', "", "cl"),
            ('command = "CL.EXE"\n', "", "CL.EXE"),
        ],
    )
    def test_runner_field(
        self, tmp_path: Path, compiler_toml: str, runner: str, command: str
    ) -> None:
        toml = (
            '[project]\ndefault_target = "main"\n\n[targets.main]\nbinary = "test.exe"\n\n'
            f"[compiler]\n{compiler_toml}"
        )
        root = _make_project(tmp_path, toml)
        cfg = load_config(root)
        assert cfg.compiler_runner == runner
        assert cfg.compiler_command == command


class TestPeRunnerOverride:
    """``REBREW_RUNNER`` bare spellings normalize; paths refuse."""

    def test_bare_spellings_normalize(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.config.env import pe_runner_override

        for raw, expected in (
            ("wine", "wine"),
            ("WINE", "wine"),
            ("Wine", "wine"),
            ("wine.exe", "wine"),
            (" wine ", "wine"),
            ("", ""),
        ):
            monkeypatch.setenv("REBREW_RUNNER", raw)
            assert pe_runner_override() == expected

    def test_path_and_typo_refuse(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.config import ConfigError
        from rebrew.config.env import pe_runner_override

        for raw in ("tools/wine", "tools\\wibo", "wien"):
            monkeypatch.setenv("REBREW_RUNNER", raw)
            with pytest.raises(ConfigError, match="REBREW_RUNNER must be"):
                pe_runner_override()


class TestProjectConfig:
    def test_arch_derived_values_track_arch(self) -> None:
        """pointer_size/padding_bytes read the preset table, not a stored copy.

        As load-time fields, a hand-built config reported x86_32 layout for any arch.
        """
        cfg = ProjectConfig(root=Path("."), arch="x86_64")
        assert cfg.pointer_size == arch_pointer_size("x86_64") == 8
        assert cfg.padding_bytes == arch_padding_bytes("x86_64")
        cfg.arch = "mips32"
        assert cfg.pointer_size == 4
        assert cfg.padding_bytes == [0x00]

    @pytest.mark.parametrize(
        ("machine", "pe32_plus"),
        [
            (0x14C, False),  # I386
            (0x8664, True),  # AMD64
            (0x1C0, False),  # ARM
            (0xAA64, True),  # ARM64
            (0x166, False),  # R4000
            (0x1F0, False),  # POWERPC
            (0x184, False),  # ALPHA: NT on Alpha AXP is PE32
            (0x284, True),  # ALPHA64
            (0x200, True),  # IA64
        ],
    )
    def test_pe_preset_pointer_size_agrees_with_the_loader(
        self, tmp_path: Path, machine: int, pe32_plus: bool
    ) -> None:
        """The configured pointer width of a detected PE arch equals the image's own."""
        import struct

        from bin_util import make_pe

        from rebrew.formats.binary_loader import load_binary

        image = bytearray(make_pe(b"\xc3", pe32_plus=pe32_plus))
        (e_lfanew,) = struct.unpack_from("<I", image, 0x3C)
        struct.pack_into("<H", image, e_lfanew + 4, machine)
        path = tmp_path / "image.exe"
        path.write_bytes(bytes(image))
        info = load_binary(path)
        assert info.arch in ARCH_PRESETS
        cfg = ProjectConfig(root=tmp_path, arch=info.arch)
        assert cfg.pointer_size == info.pointer_size == (8 if pe32_plus else 4)

    def test_unknown_arch_falls_back_to_the_default_profile(self) -> None:
        """An arch with no preset sizes like x86_32, but validate() still fails it."""
        cfg = ProjectConfig(root=Path("."), arch="powerpc64")
        assert cfg.pointer_size == ARCH_PRESETS["x86_32"]["pointer_size"]
        assert cfg.padding_bytes == ARCH_PRESETS["x86_32"]["padding_bytes"]
        with pytest.raises(ConfigError):
            cfg.validate()

    @pytest.mark.parametrize(
        ("env_value", "expected"),
        [
            ("podman", "podman"),
            ("  podman  ", "podman"),
            ("/opt/bin/podman", "/opt/bin/podman"),
            ("edera", "edera"),
            ("", "docker"),
        ],
    )
    def test_as_dict_execution_backend_matches_compile_resolution(
        self, monkeypatch: pytest.MonkeyPatch, env_value: str, expected: str
    ) -> None:
        """as_dict reports the validated effective backend, not the raw env string.

        The old echo reported the raw ``REBREW_CONTAINER_RUNTIME`` text and a
        hardcoded ``docker`` fallback, so the effective config could name a
        backend the compile path would reject or resolve differently.
        """
        monkeypatch.setenv("REBREW_CONTAINER_RUNTIME", env_value)
        cfg = ProjectConfig(root=Path("."))
        assert cfg.as_dict()["execution_backend"] == expected

    def test_as_dict_execution_backend_validates_a_mutated_value(self) -> None:
        """A backend assigned after load is validated, not echoed raw."""
        cfg = ProjectConfig(root=Path("."), execution_backend="bogus!!")
        with pytest.raises(ConfigError, match="REBREW_CONTAINER_RUNTIME='bogus"):
            cfg.as_dict()


# ---------------------------------------------------------------------------
# PE layout detection
# ---------------------------------------------------------------------------


class TestPEDetection:
    def test_nonexistent_file_returns_zeros(self) -> None:
        with pytest.warns(UserWarning, match="Could not detect binary layout"):
            result = detect_binary_layout(Path("/nonexistent/file.dll"))
        assert result["image_base"] == 0
        assert result["text_va"] == 0
        assert result["text_raw_offset"] == 0

    def test_non_pe_file_returns_zeros(self, tmp_path: Path) -> None:
        fake = tmp_path / "not_a_pe.dll"
        fake.write_bytes(b"this is not a PE file")
        with pytest.warns(UserWarning, match="Could not detect binary layout"):
            result = detect_binary_layout(fake)
        assert result["image_base"] == 0

    def test_pe32_header_answers_without_loading_lief(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from bin_util import make_pe

        from rebrew.formats import binary_loader

        binary = tmp_path / "program.exe"
        binary.write_bytes(make_pe(b"\x90"))
        monkeypatch.setattr(
            binary_loader,
            "load_binary",
            lambda *a, **k: (_ for _ in ()).throw(AssertionError("LIEF path must not run")),
        )
        assert detect_binary_layout(binary) == {
            "image_base": 0x400000,
            "text_va": 0x401000,
            "text_raw_offset": 0x200,
        }

    def test_pe32_plus_is_left_to_the_loader(self, tmp_path: Path) -> None:
        from bin_util import make_pe

        from rebrew.config import pe_header_layout

        binary = tmp_path / "program64.exe"
        binary.write_bytes(make_pe(b"\x90", pe32_plus=True))
        assert pe_header_layout(binary, "auto") is None


# ---------------------------------------------------------------------------
# Config validation
# ---------------------------------------------------------------------------


class TestConfigValidation:
    """Tests for unknown-key warnings and value-type validation."""

    def test_unknown_top_level_key_warns(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[bogus_section]
foo = "bar"
"""
        root = _make_project(tmp_path, toml)
        with pytest.warns(UserWarning, match="unrecognized top-level keys.*bogus_section"):
            load_config(root)

    def test_llm_section_parsed(self, tmp_path: Path) -> None:
        """The documented `[llm]` table must reach cfg.llm_endpoint/api_key/model."""
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[llm]
endpoint = "http://localhost:9000/v1"
api_key = "secret-key"
model = "local-qwen-7b"
"""
        root = _make_project(tmp_path, toml)
        with pytest.warns(UserWarning, match=r"\[llm\]\.api_key is set in rebrew-project\.toml"):
            cfg = load_config(root)
        assert cfg.llm_endpoint == "http://localhost:9000/v1"
        assert cfg.llm_api_key == "secret-key"
        assert cfg.llm_model == "local-qwen-7b"

    def test_llm_unknown_key_warns(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[llm]
endpoint = "http://localhost:9000/v1"
temperature = 0.2
"""
        root = _make_project(tmp_path, toml)
        with pytest.warns(UserWarning, match=r"\[llm\].*unrecognized keys.*temperature"):
            load_config(root)

    def test_lint_unknown_key_warns(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"
[project.lint]
indent_size = 4

[targets.main]
binary = "test.exe"
"""
        root = _make_project(tmp_path, toml)
        with pytest.warns(UserWarning, match=r"\[project\.lint\].*unrecognized keys.*indent_size"):
            load_config(root)

    def test_lint_typo_enum_fails_load(self, tmp_path: Path) -> None:
        """A typo'd naming_convention must fail load, not silently disable the rule."""
        toml = """\
[project]
default_target = "main"
[project.lint]
naming_convention = "snake-case"
brace_style = "same-line"
indent_style = "space"

[targets.main]
binary = "test.exe"
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ConfigError, match=r"project\.lint\.naming_convention"):
            load_config(root)

    def test_lint_valid_enums(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"
[project.lint]
naming_convention = "snake_case"
brace_style = "new_line"
indent_style = "tabs"
max_line_length = 120

[targets.main]
binary = "test.exe"
"""
        root = _make_project(tmp_path, toml)
        cfg = load_config(root)
        assert cfg.lint_naming_convention == "snake_case"
        assert cfg.lint_brace_style == "new_line"
        assert cfg.lint_indent_style == "tabs"
        assert cfg.lint_max_line_length == 120

    def test_llm_invalid_endpoint_raises(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[llm]
endpoint = "not-a-url"
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ValueError, match=r"llm\.endpoint must be an http or https URL"):
            load_config(root)

    def test_recompile_url_invalid_raises(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[compiler]
recompile_url = "ftp://example.com"
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(
            ValueError, match=r"compiler\.recompile_url must be an http or https URL"
        ):
            load_config(root)

    @pytest.mark.parametrize("section, key", [("compiler", "recompile_url"), ("llm", "endpoint")])
    @pytest.mark.parametrize(
        "url",
        [
            "http://:8000",
            "http://localhost:0",
            "http://localhost:99999",
            "http://localhost:bad",
            "http://[::1",
            "http://bad host",
            "http://local\\thost",
        ],
    )
    def test_invalid_http_authority_raises(
        self, tmp_path: Path, section: str, key: str, url: str
    ) -> None:
        root = _make_project(
            tmp_path,
            '[project]\ndefault_target = "main"\n[targets.main]\nbinary = "test.exe"\n'
            f'[{section}]\n{key} = "{url}"\n',
        )
        with pytest.raises(ValueError, match=rf"{section}\.{key} must be an http or https URL"):
            load_config(root)

    @pytest.mark.parametrize(
        "url", ["http://localhost", "https://127.0.0.1:65535/v1", "http://[::1]:8000/v1", ""]
    )
    def test_valid_http_urls_preserved(self, tmp_path: Path, url: str) -> None:
        root = _make_project(
            tmp_path,
            '[project]\ndefault_target = "main"\n[targets.main]\nbinary = "test.exe"\n'
            f'[compiler]\nrecompile_url = "  {url}  "\n[llm]\nendpoint = "  {url}  "\n',
        )
        cfg = load_config(root)
        assert cfg.recompile_url == url
        assert cfg.llm_endpoint == url

    @pytest.mark.parametrize(
        "host",
        [
            "localhost",
            "LOCALHOST",
            "LocalHost",
            "localhost.",
            "LOCALHOST.",
            "127.0.0.1",
            "127.5.0.9",
            "::1",
            "[::1]",
        ],
    )
    def test_loopback_host_spellings_admitted(self, host: str) -> None:
        assert is_loopback_host(host)

    @pytest.mark.parametrize(
        "host",
        [
            "localhost.evil.com",
            "foo.localhost.evil.com",
            "foo.localhost",
            "a.b.localhost",
            "notlocalhost",
            "localhostx",
            "localhos",
            "l\u200eo\u200ecalhost",
            "local\u202eh\u200cost",
            "localhost\u200b",
            "l\u043ecalhost",
            "example.com",
            "8.8.8.8",
            "",
        ],
    )
    def test_non_loopback_host_spellings_refused(self, host: str) -> None:
        assert not is_loopback_host(host)

    @pytest.mark.parametrize("url", ["http://LOCALHOST:11434/v1", "http://localhost.:11434/v1"])
    def test_key_safe_endpoint_admits_loopback_http(self, url: str) -> None:
        assert is_key_safe_endpoint(url)

    @pytest.mark.parametrize(
        "url",
        [
            "http://localhost.evil.com/v1",
            "http://sub.localhost:11434/v1",
            "http://example.com/v1",
            "http://8.8.8.8/v1",
        ],
    )
    def test_key_safe_endpoint_refuses_remote_http(self, url: str) -> None:
        assert not is_key_safe_endpoint(url)

    def test_llm_api_key_without_endpoint_warns(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[llm]
api_key = "secret-key"
"""
        root = _make_project(tmp_path, toml)
        with pytest.warns(ConfigWarning) as caught:
            cfg = load_config(root)
        messages = [str(w.message) for w in caught]
        assert any("[llm].api_key is set in rebrew-project.toml" in m for m in messages)
        assert any("api_key is set but" in m and "endpoint is empty" in m for m in messages)
        assert cfg.llm_api_key == "secret-key"
        assert cfg.llm_endpoint == ""

    def test_defines_and_shared_dir_are_known_keys(self, tmp_path: Path) -> None:
        """Documented multi-version keys must not warn as unrecognized (like
        the `layout` key bug: rewriters drop "unknown" tables)."""
        import warnings

        toml = """\
[project]
default_target = "main"
shared_dir = "src/shared"

[targets.main]
binary = "test.exe"
defines = ["V1"]
"""
        root = _make_project(tmp_path, toml)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            cfg = load_config(root)
        messages = [str(w.message) for w in caught]
        assert not [m for m in messages if "unrecognized" in m and "defines" in m], messages
        assert not [m for m in messages if "unrecognized" in m and "shared_dir" in m], messages
        assert cfg.defines == ["V1"]
        assert cfg.shared_dir == root / "src" / "shared"

    def test_all_defines_names_every_targets_defines(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"
defines = ["V1"]

[targets.other]
binary = "test.exe"
defines = ["V1", "V2=3"]
"""
        cfg = load_config(_make_project(tmp_path, toml))
        assert (cfg.defines, cfg.all_defines) == (["V1"], {"V1", "V2"})

    def test_legacy_target_cflags_presets_rejected_as_unrecognized(self, tmp_path: Path) -> None:
        """Legacy [targets.X.cflags_presets] fallback was removed; warn as unrecognized."""
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[targets.main.cflags_presets]
GAME = "/O1"
"""
        root = _make_project(tmp_path, toml)
        with pytest.warns(ConfigWarning, match=r"unrecognized keys: \['cflags_presets'\]"):
            cfg = load_config(root)
        assert cfg.cflags_presets == {}

    @pytest.mark.parametrize("section", ["compiler", "targets.main.compiler"])
    @pytest.mark.parametrize("value", ['"/O2"', '""', "false", "0", "[]", '["/O2"]'])
    def test_cflags_presets_requires_table(self, tmp_path: Path, section: str, value: str) -> None:
        toml = f"""\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[{section}]
cflags_presets = {value}
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ValueError, match=rf"\[{section}\.cflags_presets\].*TOML table"):
            load_config(root)

    @pytest.mark.parametrize("section", ["compiler", "targets.main.compiler"])
    @pytest.mark.parametrize("value", ["false", "42", "[]", "{}"])
    def test_cflags_preset_requires_string(self, tmp_path: Path, section: str, value: str) -> None:
        toml = f"""\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[{section}.cflags_presets]
GAME = {value}
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ValueError, match=rf"{section}\.cflags_presets\.GAME must be a string"):
            load_config(root)

    def test_cflags_presets_merge_preserves_empty_override(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[compiler.cflags_presets]
game = "/O2"
ZLIB = "/O1"

[targets.main.compiler.cflags_presets]
GAME = ""
"""
        cfg = load_config(_make_project(tmp_path, toml))
        assert cfg.cflags_presets == {"GAME": "", "ZLIB": "/O1"}

    def test_recompile_emit_assembly_rejects_stringy_bool(self, tmp_path: Path) -> None:
        """``bool("false")`` is True; a string must fail load, not silently resolve."""
        toml = """\
[project]
default_target = "main"

[compiler]
recompile_emit_assembly = "false"

[targets.main]
binary = "test.exe"
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(
            ConfigError, match=r"Expected boolean for compiler\.recompile_emit_assembly"
        ):
            load_config(root)

    def test_check_known_bindings_stringy_true_fails_load(self, tmp_path: Path) -> None:
        """``check_known_bindings = "true"`` must fail, not run with the check off."""
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"
check_known_bindings = "true"
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(
            ConfigError, match=r"Expected boolean for targets\.main\.check_known_bindings"
        ):
            load_config(root)

    def test_link_linker_version_unquoted_fails_load(self, tmp_path: Path) -> None:
        """``linker_version = 6.0`` (a float) must fail, not drop the version."""
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[link]
linker_version = 6.0
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ConfigError, match=r"Expected string for link\.linker_version"):
            load_config(root)

    def test_recompile_retries_defaults_and_overrides(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[compiler]
recompile_retries = 5

[targets.main]
binary = "test.exe"
"""
        cfg = load_config(_make_project(tmp_path, toml))
        assert cfg.recompile_retries == 5
        assert cfg.as_dict()["recompile_retries"] == 5

    def test_recompile_retries_accepts_zero(self, tmp_path: Path) -> None:
        """0 disables retries, so it must survive the loader as 0, not the default."""
        toml = """\
[project]
default_target = "main"

[compiler]
recompile_retries = 0

[targets.main]
binary = "test.exe"
"""
        cfg = load_config(_make_project(tmp_path, toml))
        assert cfg.recompile_retries == 0

    def test_recompile_retries_rejects_negative(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[compiler]
recompile_retries = -1

[targets.main]
binary = "test.exe"
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(
            ConfigError, match=r"Expected non-negative integer for compiler\.recompile_retries"
        ):
            load_config(root)

    def test_recompile_retries_clamps_above_ceiling(self, tmp_path: Path) -> None:
        """A mistyped retry count must clamp, not multiply into a multi-hour build.

        The value is a wall-clock budget (retries x capped backoff), so an
        unclamped 20000 would retry one transient 503 for about 44 hours.
        """
        toml = """\
[project]
default_target = "main"

[compiler]
recompile_retries = 20000

[targets.main]
binary = "test.exe"
"""
        root = _make_project(tmp_path, toml)
        with pytest.warns(
            UserWarning, match=r"Expected at most 20 for compiler\.recompile_retries"
        ):
            cfg = load_config(root)
        assert cfg.recompile_retries == MAX_RECOMPILE_RETRIES

    def test_recompile_retries_accepts_the_ceiling(self, tmp_path: Path) -> None:
        """The ceiling itself is a legal value and must not warn."""
        toml = """\
[project]
default_target = "main"

[compiler]
recompile_retries = 20

[targets.main]
binary = "test.exe"
"""
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ConfigWarning)
            cfg = load_config(_make_project(tmp_path, toml))
        assert cfg.recompile_retries == MAX_RECOMPILE_RETRIES
        assert not [w for w in caught if "at most" in str(w.message)]

    def test_oversized_numeric_limits_clamp(self, tmp_path: Path) -> None:
        """Huge ints clamp at load instead of overflowing float/thread/SQLite.

        ``10**400`` jobs/timeout/concurrency/cache-MiB each crashed a distant
        consumer (``float(timeout)``, pool creation, SQLite ``INTEGER``); the
        loader clamps them like ``recompile_retries``.
        """
        huge = 10**400
        toml = f"""\
[project]
default_target = "main"
jobs = {huge}

[compiler]
timeout = {huge}
recompile_concurrency = {huge}

[cache]
size_limit_mib = {huge}

[targets.main]
binary = "test.exe"
"""
        root = _make_project(tmp_path, toml)
        with pytest.warns(UserWarning, match=r"Expected at most"):
            cfg = load_config(root)
        # Parse clamps at 1024; load_config then clamps local jobs to CPUs this process may use.
        from rebrew.utils import available_cpus

        assert cfg.default_jobs == min(MAX_PROJECT_JOBS, available_cpus())
        assert cfg.compile_timeout == MAX_COMPILE_TIMEOUT
        assert cfg.recompile_concurrency == MAX_RECOMPILE_CONCURRENCY
        assert cfg.cache_size_limit_mib == MAX_CACHE_SIZE_LIMIT_MIB
        assert cfg.cache_size_limit <= 2**63 - 1

    def test_load_config_caps_default_jobs_at_affinity(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``load_config`` clamps local default jobs to CPUs the process may run on.

        A pinned process (``taskset``/cgroup cpuset) must not spawn more pool
        bands than cores: with affinity 2, ``jobs = 8`` loads as 2; explicit
        ``--jobs`` still wins at its call site. Remote compiles wait on the
        service, so ``recompile_concurrency`` keeps its value.
        """
        from rebrew.config import project as project_mod

        monkeypatch.setattr(project_mod, "_available_cpus", lambda: 2)
        toml = """\
[project]
default_target = "main"
jobs = 8

[compiler]
recompile_concurrency = 8

[targets.main]
binary = "test.exe"
"""
        cfg = load_config(_make_project(tmp_path, toml))
        assert cfg.default_jobs == 2
        assert cfg.recompile_concurrency == 8

    def test_remote_compiles_keep_jobs_past_affinity(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """With a recompile URL, ``jobs`` bounds network waits, not cores, and is not clamped."""
        from rebrew.config import project as project_mod

        monkeypatch.setattr(project_mod, "_available_cpus", lambda: 2)
        monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://127.0.0.1:9")
        toml = """\
[project]
default_target = "main"
jobs = 8

[compiler]
recompile_concurrency = 8

[targets.main]
binary = "test.exe"
"""
        cfg = load_config(_make_project(tmp_path, toml))
        assert (cfg.default_jobs, cfg.recompile_concurrency) == (8, 8)

    def test_handbuilt_oversized_limits_rejected(self, tmp_path: Path) -> None:
        """``ProjectConfig.validate`` rejects oversized values built in code."""
        cfg = ProjectConfig(root=tmp_path, default_jobs=10**400)
        with pytest.raises(ConfigError, match=r"project\.jobs"):
            cfg.validate()
        cfg = ProjectConfig(root=tmp_path, compile_timeout=10**400)
        with pytest.raises(ConfigError, match=r"compiler\.timeout"):
            cfg.validate()
        cfg = ProjectConfig(root=tmp_path, cache_size_limit_mib=10**400)
        with pytest.raises(ConfigError, match=r"cache\.size_limit_mib"):
            cfg.validate()

    def test_dead_config_keys_warn(self, tmp_path: Path) -> None:
        """Reserved/no-op keys ([compiler.profiles]) must warn at load: they
        have no effect."""
        toml = """\
[project]
default_target = "main"

[compiler.profiles.clang]
command = "clang"

[targets.main]
binary = "test.exe"
"""
        root = _make_project(tmp_path, toml)
        with pytest.warns(UserWarning, match=r"unrecognized keys.*profiles"):
            load_config(root)

    def test_unknown_target_key_warns(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"
typo_field = "oops"
"""
        root = _make_project(tmp_path, toml)
        with pytest.warns(UserWarning, match=r"unrecognized keys.*typo_field"):
            load_config(root)

    def test_layout_key_is_recognised(self, tmp_path: Path) -> None:
        """The loader recognizes a target's reference to its layout package.

        Otherwise config rewrites drop the position-alignment package reference.
        """
        import warnings

        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"
layout = {target = "test.exe", image_base = 268435456}
"""
        root = _make_project(tmp_path, toml)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            load_config(root)
        # Other warnings (e.g. absent test binary) are fine; only `layout` must
        # not be called unrecognised.
        messages = [str(w.message) for w in caught]
        assert not [m for m in messages if "unrecognized" in m and "layout" in m], messages

    def test_unknown_compiler_key_warns(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[compiler]
profile = "msvc-6.0"
misspelled_option = "bad"
"""
        root = _make_project(tmp_path, toml)
        with pytest.warns(UserWarning, match=r"unrecognized keys.*misspelled_option"):
            load_config(root)

    def test_unknown_project_key_warns(self, tmp_path: Path) -> None:
        toml = """\
[project]
name = "test"
default_target = "main"
bogus = "oops"

[targets.main]
binary = "test.exe"
"""
        root = _make_project(tmp_path, toml)
        with pytest.warns(UserWarning, match=r"unrecognized keys.*bogus"):
            load_config(root)

    def test_non_string_arch_raises(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"
arch = 64
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ValueError, match=r"unknown arch 64"):
            load_config(root)

    def test_unknown_format_raises(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"
format = "coff"
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ValueError, match=r"unknown format 'coff'"):
            load_config(root)

    def test_unknown_cache_backend_raises(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[cache]
backend = "disk-cache"
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ValueError, match=r"\[cache\]\.backend = 'disk-cache'"):
            load_config(root)

    def test_cache_size_limit_mib_parsed(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[cache]
backend = "diskcache"
size_limit_mib = 64
"""
        root = _make_project(tmp_path, toml)
        cfg = load_config(root)
        assert cfg.cache_size_limit_mib == 64
        assert cfg.cache_size_limit == 64 * 1024 * 1024

    def test_cache_size_limit_defaults_to_packaged_cap(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"
"""
        root = _make_project(tmp_path, toml)
        cfg = load_config(root)
        assert cfg.cache_size_limit_mib == 0
        assert cfg.cache_size_limit == DEFAULT_CACHE_SIZE_LIMIT_MIB * 1024 * 1024

    def test_negative_cache_size_limit_raises(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[cache]
size_limit_mib = -1
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ValueError, match=r"\[cache\]\.size_limit_mib must be >= 0"):
            load_config(root)

    def test_non_integer_cache_size_limit_raises(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[cache]
size_limit_mib = "5oo"
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ConfigError, match=r"\[cache\]\.size_limit_mib.*is not an integer"):
            load_config(root)

    def test_empty_cache_backend_raises(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[cache]
backend = ""
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ValueError, match=r"\[cache\]\.backend must not be empty"):
            load_config(root)

    def test_ne_format_accepted(self, tmp_path: Path) -> None:
        """format = "ne" (written by intake for 16-bit NE targets) must load
        without the unknown-format fallback warning."""
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"
format = "ne"
arch = "x86_16"
"""
        root = _make_project(tmp_path, toml)
        # A real (minimal) NE binary so is_ne() routes to the native loader.
        ne = bytearray(0x300)
        ne[0:2] = b"MZ"
        ne[0x3C:0x40] = (0x100).to_bytes(4, "little")
        ne[0x100:0x102] = b"NE"
        (root / "test.exe").write_bytes(bytes(ne))
        import warnings

        with warnings.catch_warnings():
            warnings.simplefilter("error", UserWarning)  # no unknown-format warn
            cfg = load_config(root)
        assert cfg.binary_format == "ne"

    def test_unknown_profile_is_error(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[compiler]
profile = "turbo_c"
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ConfigError, match=r"unknown profile 'turbo_c'"):
            load_config(root)

    def test_unknown_ghidra_backend_is_error(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"
ghidra_backend = "CLI"
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ConfigError, match=r"unknown ghidra_backend 'CLI'"):
            load_config(root)

    def test_registered_toolchain_profile_accepted(self, tmp_path: Path) -> None:
        """A registered profile (delphi-1.0) must not be rejected and silently
        fall back to msvc-6.0."""

        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"
format = "ne"
arch = "x86_16"

[compiler]
profile = "delphi-1.0"
"""
        root = _make_project(tmp_path, toml)
        # Minimal real NE binary: a missing/unparseable one warns at load.
        ne = bytearray(0x300)
        ne[0:2] = b"MZ"
        ne[0x3C:0x40] = (0x100).to_bytes(4, "little")
        ne[0x100:0x102] = b"NE"
        (root / "test.exe").write_bytes(bytes(ne))
        import warnings

        with warnings.catch_warnings():
            warnings.simplefilter("error", UserWarning)  # no unknown-profile warn
            cfg = load_config(root)
        assert cfg.compiler_profile == "delphi-1.0"
        assert cfg.binary_format == "ne"
        assert cfg.arch == "x86_16"

    def test_empty_binary_raises(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = ""
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(KeyError, match="empty 'binary'"):
            load_config(root)

    def test_non_string_default_target_raises(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = true

[targets.main]
binary = "test.exe"
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ValueError, match="default_target must be a string"):
            load_config(root)

    def test_empty_default_target_raises(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = ""

[targets.main]
binary = "test.exe"
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ValueError, match="default_target must not be empty"):
            load_config(root)

    def test_non_string_cflags_fails_fast(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[compiler]
cflags = 42
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ConfigError, match=r"Expected string for compiler.cflags"):
            load_config(root)

    def test_msvc400_profile_is_known(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[compiler]
profile = "msvc-4.0"
"""
        root = _make_project(tmp_path, toml)
        cfg = load_config(root)
        assert cfg.compiler_profile == "msvc-4.0"

    def test_non_positive_jobs_and_timeout_fail_fast(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"
jobs = 0

[targets.main]
binary = "test.exe"

[compiler]
timeout = -1
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ConfigError, match=r"project\.jobs"):
            load_config(root)

    def test_content_window_reads_target_and_defaults_when_absent(self, tmp_path: Path) -> None:
        toml = '[project]\ndefault_target = "main"\n[targets.main]\nbinary = "test.exe"\ncontent_window = {}\n'
        assert load_config(_make_project(tmp_path, toml.format(16))).content_window == 16
        absent = '[project]\ndefault_target = "main"\n[targets.main]\nbinary = "test.exe"\n'
        cfg = load_config(_make_project(tmp_path, absent))
        assert cfg.content_window == 32
        assert cfg.as_dict()["content_window"] == 32

    @pytest.mark.parametrize("value", ["0", "-1", "65537", "3.5", "true", '"x"'])
    def test_content_window_invalid_fails_fast(self, tmp_path: Path, value: str) -> None:
        toml = (
            '[project]\ndefault_target = "main"\n[targets.main]\nbinary = "test.exe"\n'
            f"content_window = {value}\n"
        )
        with pytest.raises(ConfigError, match=r"\[targets\.main\]\.content_window"):
            load_config(_make_project(tmp_path, toml))

    @pytest.mark.parametrize("runner", ["wien", "winee", "docker"])
    def test_runner_typo_fails_fast(self, tmp_path: Path, runner: str) -> None:
        toml = (
            '[project]\ndefault_target = "main"\n[targets.main]\nbinary = "test.exe"\n\n'
            f'[compiler]\nrunner = "{runner}"\n'
        )
        with pytest.raises(ConfigError, match=r"\[compiler\] runner"):
            load_config(_make_project(tmp_path, toml))

    @pytest.mark.parametrize("runner", ["wine", "wibo", "tools/wibo", "/usr/bin/wine", ""])
    def test_runner_known_and_path_spellings_load(self, tmp_path: Path, runner: str) -> None:
        toml = (
            '[project]\ndefault_target = "main"\n[targets.main]\nbinary = "test.exe"\n\n'
            f'[compiler]\nrunner = "{runner}"\n'
        )
        cfg = load_config(_make_project(tmp_path, toml))
        assert cfg.compiler_runner == runner

    @pytest.mark.parametrize("value", ["inf", "-inf", "nan"])
    def test_non_finite_jobs_and_timeout_fail_fast(self, tmp_path: Path, value: str) -> None:
        toml = f"""\
[project]
default_target = "main"
jobs = {value}

[targets.main]
binary = "test.exe"

[compiler]
timeout = {value}
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ConfigError, match=r"project\.jobs"):
            load_config(root)

    def test_jobs_clamped_to_affinity_cpus(self, tmp_path: Path, monkeypatch: Any) -> None:
        """A pinned process loads at most as many default bands as CPUs it may run on."""
        import os as _os

        import rebrew.utils as utils_mod

        monkeypatch.setattr(_os, "process_cpu_count", lambda: 2)
        toml = """\
[project]
default_target = "main"
jobs = 8

[targets.main]
binary = "test.exe"

[compiler]
recompile_concurrency = 8
"""
        root = _make_project(tmp_path, toml)
        with pytest.warns(UserWarning):
            cfg = load_config(root)
        assert utils_mod.available_cpus() == 2
        assert cfg.default_jobs == 2
        assert cfg.recompile_concurrency == 8
        monkeypatch.setattr(_os, "process_cpu_count", lambda: 16)
        with pytest.warns(UserWarning):
            cfg = load_config(root)
        assert cfg.default_jobs == 8
        assert cfg.recompile_concurrency == 8

    def test_valid_config_no_warnings(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"
format = "pe"
arch = "x86_32"
module = "MAIN"

[compiler]
profile = "msvc-6.0"
command = "wine CL.EXE"
"""
        root = _make_project(tmp_path, toml)
        # A missing binary warns at load (image_base auto-detection skipped).
        from bin_util import make_pe

        (root / "test.exe").write_bytes(make_pe(b"\xc3"))
        import warnings

        with warnings.catch_warnings():
            warnings.simplefilter("error")
            cfg = load_config(root)
        assert cfg.target_name == "main"

    def test_multiple_typos_warn_separately(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"
binaryx = "typo"
formatx = "typo"
"""
        root = _make_project(tmp_path, toml)
        with pytest.warns(UserWarning, match=r"unrecognized keys") as caught:
            load_config(root)
        messages = " ".join(str(w.message) for w in caught)
        assert "binaryx" in messages
        assert "formatx" in messages


# ---------------------------------------------------------------------------
# Fail-fast validation regressions


class TestFailFastValidation:
    def test_empty_source_directory_raises(self, tmp_path: Path) -> None:
        root = _make_project(
            tmp_path,
            """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"
reversed_dir = ""
""",
        )
        with pytest.raises(ValueError, match=r"reversed_dir must not be empty"):
            load_config(root)

    def test_empty_compiler_command_raises(self, tmp_path: Path) -> None:
        root = _make_project(
            tmp_path,
            """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[compiler]
command = ""
""",
        )
        with pytest.raises(ValueError, match=r"compiler.command must not be empty"):
            load_config(root)

    def test_registry_error_propagates(self, tmp_path: Path, monkeypatch) -> None:
        """A toolchain RegistryError (plugin conflict) must propagate from
        config load, not be swallowed by the best-effort import guard."""
        import rebrew.config as config_mod
        from rebrew.registry import RegistryError

        root = _make_project(
            tmp_path,
            """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[compiler]
profile = "msvc-6.0"
command = ""
""",
        )
        real_import = __import__

        def _boom(name, *args, **kwargs):
            if name == "rebrew.compiler.toolchain":
                raise RegistryError("duplicate toolchain registration 'msvc-6.0'")
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr("builtins.__import__", _boom)
        with pytest.raises(RegistryError, match="duplicate toolchain"):
            config_mod.load_config(root)

    def test_target_compiler_typo_warns(self, tmp_path: Path) -> None:
        root = _make_project(
            tmp_path,
            """\
[project]
default_target = "main"

[targets.main]
binary = "test.exe"

[targets.main.compiler]
commmand = "clang-18.1.8"
""",
        )
        with pytest.warns(UserWarning, match=r"targets.main.compiler.*commmand"):
            load_config(root)


# ---------------------------------------------------------------------------
# Regression tests


class TestParseIntList:
    def test_valid(self) -> None:
        from rebrew.config import parse_int_list

        assert parse_int_list([1, "0x10", "20"], "x") == [1, 16, 20]

    def test_invalid_entries_raise(self) -> None:
        from rebrew.config import parse_int_list

        with pytest.raises(ConfigError, match="invalid integer"):
            parse_int_list(["oops", 5], "x")

    def test_non_list_raises(self) -> None:
        from rebrew.config import parse_int_list

        with pytest.raises(ConfigError, match="must be a list"):
            parse_int_list(42, "x")  # type: ignore[arg-type]
        assert parse_int_list(None, "x") == []


class TestParseVaRanges:
    """A malformed ``targets.<name>.external_ranges`` band fails the load before
    any tool reads ``cfg.external_ranges`` (dropping it would re-include
    library bytes as project work)."""

    def test_hex_and_decimal_bands_parse(self) -> None:
        from rebrew.config import parse_va_ranges

        assert parse_va_ranges(["0x5e0000-0x64ffff", "1000-2000"], "targets.g.external_ranges") == [
            (0x5E0000, 0x64FFFF),
            (1000, 2000),
        ]

    @pytest.mark.parametrize(
        ("values", "match"),
        [
            (["0x5e0000"], "expected '0xLO-0xHI'"),
            (["nope-0x20"], "invalid range"),
            (["0x200-0x100"], "end before start"),
        ],
    )
    def test_malformed_range_raises(self, values: list[str], match: str) -> None:
        from rebrew.config import parse_va_ranges

        with pytest.raises(ConfigError, match=match):
            parse_va_ranges(values, "targets.g.external_ranges")

    def test_non_list_raises(self) -> None:
        from rebrew.config import parse_va_ranges

        with pytest.raises(ConfigError, match="must be a list"):
            parse_va_ranges("0x1-0x2", "targets.g.external_ranges")  # type: ignore[arg-type]
        assert parse_va_ranges(None, "targets.g.external_ranges") == []

    def test_mixed_list_raises(self) -> None:
        from rebrew.config import parse_va_ranges

        with pytest.raises(ConfigError, match="invalid range"):
            parse_va_ranges(["0x10-0x20", "garbage", "0x30-0x40"], "targets.g.external_ranges")

    def test_load_config_raises_on_bad_band(self, tmp_path: Path) -> None:
        """End-to-end: a malformed entry fails load_config naming the field."""
        toml = """\
[project]
default_target = "game"

[targets.game]
binary = "game.exe"
format = "pe"
arch = "x86_32"
reversed_dir = "src"
external_ranges = ["0x5e0000-0x64ffff", "not-a-band"]
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ConfigError, match="invalid range"):
            load_config(root)


class TestAcceptedOperands:
    """``[[targets.<name>.accepted_operands]]`` needs all three fields and no other."""

    ENTRY = '{ symbol = "_a", variable = "b", reason = "original bug" }'

    @staticmethod
    def _load(tmp_path: Path, entries: str) -> ProjectConfig:
        toml = (
            '[project]\ndefault_target = "main"\n\n[targets.main]\nbinary = "test.exe"\n'
            f"accepted_operands = [{entries}]\n"
        )
        return load_config(_make_project(tmp_path, toml))

    def test_entries_load(self, tmp_path: Path) -> None:
        cfg = self._load(tmp_path, self.ENTRY)
        expected = [{"symbol": "_a", "variable": "b", "reason": "original bug"}]
        assert cfg.accepted_operands == expected
        assert cfg.as_dict()["accepted_operands"] == expected
        assert self._load(tmp_path, "").accepted_operands == []

    @pytest.mark.parametrize(
        ("entries", "match"),
        [
            ('{ symbol = "_a", variable = "b" }', "symbol, variable and reason"),
            ('{ symbol = "_a", variable = "b", reason = " " }', "symbol, variable and reason"),
            ('{ symbol = "_a", variable = 1, reason = "x" }', "symbol, variable and reason"),
            (ENTRY.replace(" }", ", va = 1 }"), "symbol, variable and reason"),
            ('"_a"', "symbol, variable and reason"),
            (f"{ENTRY}, {ENTRY}", "duplicate entry for _a and b"),
        ],
    )
    def test_malformed_entry_raises(self, tmp_path: Path, entries: str, match: str) -> None:
        with pytest.raises(ConfigError, match=match):
            self._load(tmp_path, entries)


class TestParseHexDict:
    def test_valid(self) -> None:
        from rebrew.config import parse_hex_dict

        assert parse_hex_dict({"0x1000": "a"}) == {0x1000: "a"}
        assert parse_hex_dict({"4096": "b"}) == {4096: "b"}

    def test_invalid_key_raises(self) -> None:
        from rebrew.config import parse_hex_dict

        with pytest.raises(ConfigError, match="invalid hex key"):
            parse_hex_dict({"zzz": "x", "0x2000": "y"})

    def test_non_dict_raises(self) -> None:
        from rebrew.config import parse_hex_dict

        with pytest.raises(ConfigError, match="must be a table"):
            parse_hex_dict("nope")  # type: ignore[arg-type]
        assert parse_hex_dict(None) == {}


class TestParseStrList:
    def test_valid(self) -> None:
        from rebrew.config import parse_str_list

        assert parse_str_list(["a", "b"], "x") == ["a", "b"]

    def test_non_string_raises(self) -> None:
        from rebrew.config import ConfigError, parse_str_list

        with pytest.raises(ConfigError, match="expected string"):
            parse_str_list(["a", 3], "x")

    def test_none_and_non_list(self) -> None:
        from rebrew.config import ConfigError, parse_str_list

        assert parse_str_list(None, "x") == []
        with pytest.raises(ConfigError, match="must be a list"):
            parse_str_list("str", "x")


class TestSafeInt:
    def test_valid(self) -> None:
        from rebrew.config import safe_int

        assert safe_int("42", 0, "x") == 42

    def test_invalid_raises(self) -> None:
        from rebrew.config import ConfigError, safe_int

        with pytest.raises(ConfigError, match="Expected integer"):
            safe_int("abc", 7, "x")

    def test_non_integral_float_raises(self) -> None:
        from rebrew.config import ConfigError, safe_int

        with pytest.raises(ConfigError, match="Expected integer"):
            safe_int(3.9, 7, "x")

    def test_integral_float_accepted(self) -> None:
        from rebrew.config import safe_int

        assert safe_int(4.0, 0, "x") == 4

    def test_bool_raises(self) -> None:
        from rebrew.config import ConfigError, safe_int

        with pytest.raises(ConfigError, match="Expected integer"):
            safe_int(True, 7, "x")


class TestPositiveInt:
    def test_valid(self) -> None:
        from rebrew.config import positive_int

        assert positive_int(4, 1, "x") == 4

    def test_zero_raises(self) -> None:
        from rebrew.config import ConfigError, positive_int

        with pytest.raises(ConfigError, match="positive"):
            positive_int(0, 1, "x")


class TestParseOptionalInt:
    def test_none_int_hex_string(self) -> None:
        from rebrew.config import parse_optional_int

        assert parse_optional_int(None, "x") is None
        assert parse_optional_int(5, "x") == 5
        assert parse_optional_int("0x10", "x") == 16

    def test_invalid_raises(self) -> None:
        from rebrew.config import ConfigError, parse_optional_int

        with pytest.raises(ConfigError, match="Invalid integer"):
            parse_optional_int("zzz", "x")
        with pytest.raises(ConfigError, match="Expected integer"):
            parse_optional_int(3.5, "x")

    def test_bool_raises(self) -> None:
        from rebrew.config import ConfigError, parse_optional_int

        with pytest.raises(ConfigError, match="Expected integer"):
            parse_optional_int(True, "link.stack_reserve")

    def test_out_of_range_raises(self) -> None:
        from rebrew.config import ConfigError, parse_optional_int

        with pytest.raises(ConfigError, match="unsigned 32-bit"):
            parse_optional_int(-1, "link.timestamp")
        with pytest.raises(ConfigError, match="unsigned 32-bit"):
            parse_optional_int(0x100000000, "link.stack_reserve")


class TestParseStrDict:
    def test_valid(self) -> None:
        from rebrew.config import parse_str_dict

        assert parse_str_dict({"a": "b"}, "x") == {"a": "b"}

    def test_none_and_non_mapping(self) -> None:
        from rebrew.config import ConfigError, parse_str_dict

        assert parse_str_dict(None, "x") == {}
        with pytest.raises(ConfigError, match="must be a table"):
            parse_str_dict("str", "x")

    def test_non_string_pair_raises(self) -> None:
        from rebrew.config import ConfigError, parse_str_dict

        with pytest.raises(ConfigError, match="expected string entry"):
            parse_str_dict({"a": 1}, "x")


class TestPosixStyleProfiles:
    """config.posix_style alone decides flag routing; watcom (wcc386,
    -I/-fo=/-zq) is POSIX-style, not MSVC."""

    def test_posix_profiles(self) -> None:
        posix = (
            "gcc-14.2.0",
            "mingw-16.2.0",
            "clang-18.1.8",
            "watcom-2.0-win32",
            "watcom-2.0-win16",
        )
        assert posix, "empty posix list would be vacuous"
        for prof in posix:
            cfg = ProjectConfig(root=Path("."), compiler_profile=prof)
            assert cfg.posix_style is True, prof

    def test_msvc_profiles_not_posix(self) -> None:
        msvc = ("msvc-6.0", "msvc-1.52", "msvc-7.0")
        assert msvc, "empty msvc list would be vacuous"
        for prof in msvc:
            cfg = ProjectConfig(root=Path("."), compiler_profile=prof)
            assert cfg.posix_style is False, prof

    def test_watcom_default_profile(self) -> None:
        cfg = ProjectConfig(root=Path("."), compiler_profile="watcom-2.0-win32")
        assert cfg.posix_style is True  # regression: was False -> /nologo /c glue -> E1139


class TestInstallToolsFallback:
    """Config resolves missing project-relative toolchain paths against the
    source checkout's ``toolchain/`` tree."""

    TOML = """\
[project]
default_target = "main"

[targets.main]
binary = "original/main.exe"

[compiler]
profile = "msvc-6.0"
command = "wine toolchain/msvc/6.0-win32/VC98/Bin/CL.EXE"
"""

    @pytest.mark.parametrize("key", ["includes", "libs"])
    @pytest.mark.parametrize("value", ["false", "0", "0.0", "[]", "{}"])
    def test_invalid_compiler_paths_raise(self, tmp_path: Path, key: str, value: str) -> None:
        root = _make_project(tmp_path, self.TOML + f"{key} = {value}\n")
        with pytest.raises(ValueError, match=rf"compiler\.{key} must be a path string"):
            load_config(root)

    @pytest.mark.parametrize("includes", ['""', '"   "'])
    @pytest.mark.parametrize("libs", [None, '"custom/lib"', '""'])
    @pytest.mark.parametrize("detected", [False, True])
    def test_empty_includes_with_independent_libs(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        includes: str,
        libs: str | None,
        detected: bool,
    ) -> None:
        from rebrew.compiler import toolchain as rebrew_toolchain

        layout = ("compiler", "detected/include", "detected/lib") if detected else None
        monkeypatch.setattr(rebrew_toolchain, "resolve_msvc_toolchain", lambda *_: layout)
        monkeypatch.setattr(rebrew_toolchain, "find_install_tool", lambda _: None)
        toml = self.TOML + f"includes = {includes}\n"
        if libs is not None:
            toml += f"libs = {libs}\n"
        cfg = load_config(_make_project(tmp_path, toml))

        assert cfg.compiler_includes == Path("")
        if libs == '""':
            assert cfg.compiler_libs == Path("")
        elif libs is not None:
            assert cfg.compiler_libs == tmp_path / "custom/lib"
        else:
            expected = "detected/lib" if detected else "toolchain/msvc/6.0-win32/source/VC98/Lib"
            assert cfg.compiler_libs == tmp_path / expected

    def test_non_msvc_profile_gets_no_msvc_dirs(self, tmp_path: Path) -> None:
        """An image-backed Borland profile without includes/libs keys gets no
        directory: an MSVC default became a Docker bind mount, which created a
        root-owned toolchain/msvc tree in the project."""
        toml = self.TOML.replace(
            'profile = "msvc-6.0"\ncommand = "wine toolchain/msvc/6.0-win32/VC98/Bin/CL.EXE"\n',
            'profile = "borland-5.0"\ncommand = ""\n',
        )
        assert 'profile = "borland-5.0"' in toml
        cfg = load_config(_make_project(tmp_path, toml))
        assert cfg.compiler_includes == Path("")
        assert cfg.compiler_libs == Path("")

    def test_non_msvc_image_profile_gets_no_msvc_command(self, tmp_path: Path) -> None:
        """Without a command key, an image-backed Borland profile runs its image,
        not a defaulted ``wine CL.EXE``."""
        toml = self.TOML.replace(
            'profile = "msvc-6.0"\ncommand = "wine toolchain/msvc/6.0-win32/VC98/Bin/CL.EXE"\n',
            'profile = "borland-5.0"\n',
        )
        assert "command" not in toml
        cfg = load_config(_make_project(tmp_path, toml))
        assert (cfg.compiler_runner, cfg.compiler_command) == ("", "")

    def test_missing_includes_falls_back(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew import utils as rebrew_utils

        fake = tmp_path / "toolchain" / "msvc" / "6.0-win32" / "source" / "VC98" / "Include"
        fake.mkdir(parents=True)
        (fake / "stdio.h").write_text("")
        monkeypatch.setattr(rebrew_utils, "SOURCE_CHECKOUT", tmp_path)
        root = _make_project(tmp_path, self.TOML)
        cfg = load_config(root)
        assert cfg.compiler_includes == fake

    def test_missing_includes_falls_back_to_vendored_mirror(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """With only compile-only mirrors (no msvc-6.0-win32 master), includes
        resolve against toolchain/msvc/6.0-sp6-win32 (SP6), not a broken
        toolchain/msvc/6.0-win32 path."""
        from rebrew import utils as rebrew_utils

        mirror = tmp_path / "toolchain" / "msvc" / "6.0-sp6-win32" / "source"
        (mirror / "Bin").mkdir(parents=True)
        (mirror / "Bin" / "CL.EXE").write_bytes(b"MZ")
        (mirror / "Include").mkdir()
        (mirror / "Include" / "stdio.h").write_text("")
        monkeypatch.setattr(rebrew_utils, "SOURCE_CHECKOUT", tmp_path)
        root = _make_project(tmp_path, self.TOML)
        cfg = load_config(root)
        assert (
            cfg.compiler_includes
            == tmp_path / "toolchain" / "msvc" / "6.0-sp6-win32" / "source" / "Include"
        )

    def test_existing_project_path_wins(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew import utils as rebrew_utils

        # Project-local toolchain/ present -> used, install copy ignored.
        (tmp_path / "toolchain" / "msvc" / "6.0-win32" / "source" / "VC98" / "Include").mkdir(
            parents=True
        )
        (
            tmp_path
            / "toolchain"
            / "msvc"
            / "6.0-win32"
            / "source"
            / "VC98"
            / "Include"
            / "stdio.h"
        ).write_text("")
        monkeypatch.setattr(rebrew_utils, "SOURCE_CHECKOUT", tmp_path)
        root = _make_project(tmp_path, self.TOML)
        cfg = load_config(root)
        assert (
            cfg.compiler_includes
            == tmp_path / "toolchain" / "msvc" / "6.0-win32" / "source" / "VC98" / "Include"
        )


class TestInventoryFile:
    """Per-target ``inventory_file`` lets targets share one source tree."""

    INV_TOML = """\
[project]
default_target = "V1"

[targets.V1]
binary = "v1.exe"
reversed_dir = "src/shared"
inventory_file = "db/inventory-V1.json"

[targets.V2]
binary = "v2.exe"
reversed_dir = "src/shared"

[compiler]
profile = "gcc-14.2.0"
command = "gcc"
includes = "/usr/include"
libs = "/usr/lib"
"""

    def test_default_is_reversed_dir_join(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path, self.INV_TOML)
        cfg = load_config(root, target="V2")
        assert cfg.inventory_file == ""
        assert (
            inventory_path_for(cfg.reversed_dir, cfg)
            == root / "src" / "shared" / "function_structure.json"
        )

    def test_override_resolves_against_root(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path, self.INV_TOML)
        cfg = load_config(root, target="V1")
        assert inventory_path_for(cfg.reversed_dir, cfg) == root / "db" / "inventory-V1.json"

    def test_helper_prefers_override_for_own_dir(self, tmp_path: Path) -> None:
        from rebrew.config import inventory_path_for

        root = _make_project(tmp_path, self.INV_TOML)
        cfg = load_config(root, target="V1")
        assert inventory_path_for(root / "src" / "shared", cfg) == root / "db" / "inventory-V1.json"

    def test_helper_falls_back_for_other_dirs(self, tmp_path: Path) -> None:
        from rebrew.config import inventory_path_for

        root = _make_project(tmp_path, self.INV_TOML)
        cfg = load_config(root, target="V1")
        other = root / "elsewhere"
        assert inventory_path_for(other, cfg) == other / "function_structure.json"
        assert inventory_path_for(other) == other / "function_structure.json"

    def test_shared_reversed_dir_routes_to_per_target_bin_dir(self, tmp_path: Path) -> None:
        from rebrew.config import inventory_path_for

        shared_toml = """\
[project]
default_target = "mainboard"
shared_dir = "src/mcu"

[targets.mainboard]
binary = "mainboard.elf"
reversed_dir = "src/mcu"
bin_dir = "bin/mainboard"

[targets.eboard]
binary = "eboard.elf"
reversed_dir = "src/mcu"
bin_dir = "bin/eboard"

[compiler]
profile = "gcc-14.2.0"
command = "gcc"
includes = "/usr/include"
libs = "/usr/lib"
"""
        root = _make_project(tmp_path, shared_toml)
        cfg_mb = load_config(root, target="mainboard")
        cfg_eb = load_config(root, target="eboard")
        assert cfg_mb.shared_reversed_dir is True
        assert cfg_eb.shared_reversed_dir is True
        assert (
            inventory_path_for(cfg_mb.reversed_dir, cfg_mb)
            == root / "bin" / "mainboard" / "function_structure.json"
        )
        assert (
            inventory_path_for(cfg_eb.reversed_dir, cfg_eb)
            == root / "bin" / "eboard" / "function_structure.json"
        )
        assert inventory_path_for(cfg_mb.reversed_dir, cfg_mb) != inventory_path_for(
            cfg_eb.reversed_dir, cfg_eb
        )

        retained = inventory_path_for(cfg_mb.reversed_dir, cfg_mb)
        retained.parent.mkdir(parents=True)
        retained.touch()
        (root / "rebrew-project.toml").write_text(
            shared_toml.replace(
                'bin_dir = "bin/eboard"', 'bin_dir = "bin/eboard"\ninventory_file = "override.json"'
            ),
            encoding="utf-8",
        )
        cfg_mb = load_config(root, target="mainboard")
        assert not cfg_mb.shared_reversed_dir
        assert inventory_path_for(cfg_mb.reversed_dir, cfg_mb) == retained


class TestConfigEnvironmentAndSecurity:
    BASE_TOML = """\
[project]
default_target = "main"

[targets.main]
binary = "game.exe"

[compiler]
profile = "msvc-6.0"
"""

    def test_recompile_url_env_override(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        toml = self.BASE_TOML + 'recompile_url = "http://toml.example:8000"\n'
        root = _make_project(tmp_path, toml)
        monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://env.example:9000")
        cfg = load_config(root)
        assert cfg.recompile_url == "http://env.example:9000"

    def test_recompile_url_env_empty_clears_toml(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        toml = self.BASE_TOML + 'recompile_url = "http://toml.example:8000"\n'
        root = _make_project(tmp_path, toml)
        monkeypatch.setenv("REBREW_RECOMPILE_URL", "")
        cfg = load_config(root)
        assert cfg.recompile_url == ""

    @pytest.mark.parametrize(
        "env_name, env_value, pattern",
        [
            (
                "REBREW_RECOMPILE_URL",
                "ftp://invalid",
                r"REBREW_RECOMPILE_URL must be an http or https URL",
            ),
            ("REBREW_LLM_MAX_REQUESTS", "-5", r"REBREW_LLM_MAX_REQUESTS='-5' must be >= 0"),
            ("REBREW_LLM_MAX_TOKENS", "-5", r"REBREW_LLM_MAX_TOKENS='-5' must be >= 0"),
        ],
    )
    def test_invalid_env_raises(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        env_name: str,
        env_value: str,
        pattern: str,
    ) -> None:
        root = _make_project(tmp_path, self.BASE_TOML)
        monkeypatch.setenv(env_name, env_value)
        with pytest.raises(ConfigError, match=pattern):
            load_config(root)

    def test_llm_env_precedence(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        toml = self.BASE_TOML + '\n[llm]\napi_key = "toml-key"\n'
        root = _make_project(tmp_path, toml)
        monkeypatch.setenv("REBREW_LLM_ENDPOINT", "http://localhost:11434/v1")
        monkeypatch.setenv("REBREW_LLM_API_KEY", "env-key")
        monkeypatch.setenv("REBREW_LLM_MODEL", "qwen-2.5-coder")
        with pytest.warns(UserWarning, match=r"\[llm\]\.api_key is set in rebrew-project\.toml"):
            cfg = load_config(root)
        assert cfg.llm_endpoint == "http://localhost:11434/v1"
        assert cfg.llm_api_key == "env-key"
        assert cfg.llm_model == "qwen-2.5-coder"
        # An env-named host is the analyst's own, not the untrusted project
        # endpoint the trust gate withholds the env key from.
        assert cfg.llm_endpoint_from_project is False

    def test_llm_toml_endpoint_recorded_as_project(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        toml = self.BASE_TOML + '\n[llm]\nendpoint = "https://project.example/v1"\n'
        root = _make_project(tmp_path, toml)
        monkeypatch.delenv("REBREW_LLM_ENDPOINT", raising=False)
        cfg = load_config(root)
        assert cfg.llm_endpoint == "https://project.example/v1"
        assert cfg.llm_endpoint_from_project is True

    def test_llm_api_key_empty_env_clears(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        toml = (
            self.BASE_TOML
            + '\n[llm]\napi_key = "toml-key"\nendpoint = "http://localhost:11434/v1"\n'
        )
        root = _make_project(tmp_path, toml)
        monkeypatch.setenv("REBREW_LLM_API_KEY", "")
        with pytest.warns(UserWarning, match=r"\[llm\]\.api_key is set in rebrew-project\.toml"):
            cfg = load_config(root)
        assert cfg.llm_api_key == ""

    def test_llm_endpoint_empty_env_clears_toml(self, tmp_path: Path, monkeypatch) -> None:
        toml = self.BASE_TOML + '\n[llm]\nendpoint = "https://project.example/v1"\n'
        root = _make_project(tmp_path, toml)
        monkeypatch.setenv("REBREW_LLM_ENDPOINT", "")
        cfg = load_config(root)
        assert cfg.llm_endpoint == ""
        assert cfg.llm_endpoint_from_project is False

    def test_llm_model_empty_env_clears_toml(self, tmp_path: Path, monkeypatch) -> None:
        toml = self.BASE_TOML + '\n[llm]\nmodel = "toml-model-1"\n'
        root = _make_project(tmp_path, toml)
        monkeypatch.setenv("REBREW_LLM_MODEL", "")
        cfg = load_config(root)
        assert cfg.llm_model == ""

    def test_invalid_container_runtime_env_fails_load(self, tmp_path: Path, monkeypatch) -> None:
        root = _make_project(tmp_path, self.BASE_TOML)
        monkeypatch.setenv("REBREW_CONTAINER_RUNTIME", "podamn-typo")
        with pytest.raises(ConfigError, match="REBREW_CONTAINER_RUNTIME='podamn-typo'"):
            load_config(root)

    def test_unshare_container_runtime_env_loads(self, tmp_path: Path, monkeypatch) -> None:
        root = _make_project(tmp_path, self.BASE_TOML)
        monkeypatch.setenv("REBREW_CONTAINER_RUNTIME", "unshare")
        assert load_config(root).execution_backend == ""

    def test_execution_backend_env_overrides_project(self, tmp_path: Path, monkeypatch) -> None:
        toml = self.BASE_TOML + 'execution_backend = "unshare"\n'
        root = _make_project(tmp_path, toml)
        monkeypatch.setenv("REBREW_EXECUTION_BACKEND", "podman")
        assert load_config(root).execution_backend == "podman"

    def test_execution_backend_env_blank_keeps_project(self, tmp_path: Path, monkeypatch) -> None:
        toml = self.BASE_TOML + 'execution_backend = "unshare"\n'
        root = _make_project(tmp_path, toml)
        monkeypatch.setenv("REBREW_EXECUTION_BACKEND", "  ")
        assert load_config(root).execution_backend == "unshare"

    def test_invalid_execution_backend_env_fails_load(self, tmp_path: Path, monkeypatch) -> None:
        root = _make_project(tmp_path, self.BASE_TOML)
        monkeypatch.setenv("REBREW_EXECUTION_BACKEND", "podamn")
        with pytest.raises(ConfigError, match="REBREW_EXECUTION_BACKEND='podamn'"):
            load_config(root)

    def test_llm_model_unpinned_alias_raises(self, tmp_path: Path) -> None:
        toml = self.BASE_TOML + '\n[llm]\nmodel = "latest"\n'
        root = _make_project(tmp_path, toml)
        with pytest.raises(ConfigError, match="unpinned alias"):
            load_config(root)

    def test_llm_api_key_over_insecure_remote_http_raises(self, tmp_path: Path) -> None:
        toml = (
            self.BASE_TOML + '\n[llm]\nendpoint = "http://remote-api.com/v1"\napi_key = "secret"\n'
        )
        root = _make_project(tmp_path, toml)
        with (
            pytest.warns(ConfigWarning, match=r"\[llm\]\.api_key is set in rebrew-project\.toml"),
            pytest.raises(ConfigError, match="LLM endpoint must use https when an API key is set"),
        ):
            load_config(root)

    def test_llm_insecure_project_endpoint_error_names_the_dead_end(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The https-or-loopback rule is separate from the project-endpoint opt-in.

        `REBREW_LLM_ALLOW_PROJECT_ENDPOINT=1` lets a project `[llm].endpoint`
        receive the env key; it does not make plain http safe, so the load
        still raises, and the message must say so.
        """
        toml = self.BASE_TOML + '\n[llm]\nendpoint = "http://gpu-box.internal:8000/v1"\n'
        root = _make_project(tmp_path, toml)
        monkeypatch.setenv("REBREW_LLM_API_KEY", "secret")
        monkeypatch.setenv("REBREW_LLM_ALLOW_PROJECT_ENDPOINT", "1")
        with pytest.raises(ConfigError) as excinfo:
            load_config(root)
        message = str(excinfo.value)
        assert "must use https" in message
        assert "REBREW_LLM_ALLOW_PROJECT_ENDPOINT" in message
        assert "not the transport" in message

    def test_llm_max_requests_clamps_and_defaults(self) -> None:
        assert llm_max_requests("") == DEFAULT_LLM_MAX_REQUESTS
        assert llm_max_requests("  ") == DEFAULT_LLM_MAX_REQUESTS
        assert llm_max_requests("0") == 0
        with pytest.warns(ConfigWarning, match="clamping to 10000"):
            assert llm_max_requests("99999") == MAX_LLM_MAX_REQUESTS

    def test_llm_max_tokens_clamps_and_defaults(self) -> None:
        assert llm_max_tokens("") == DEFAULT_LLM_MAX_TOKENS
        assert llm_max_tokens("  ") == DEFAULT_LLM_MAX_TOKENS
        assert llm_max_tokens("0") == 0
        with pytest.raises(ConfigError, match=r"REBREW_LLM_MAX_TOKENS='lots' is not an int"):
            llm_max_tokens("lots")
        with pytest.raises(ConfigError, match=r"REBREW_LLM_MAX_TOKENS='-1' must be >= 0"):
            llm_max_tokens("-1")
        with pytest.warns(ConfigWarning, match="clamping to 100000000"):
            assert llm_max_tokens("999999999") == MAX_LLM_MAX_TOKENS

    def test_llm_budget_knobs_resolve_into_the_config(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """`rebrew cfg effective` reports the LLM ceilings and request budget.

        They decide whether seeding runs and what it can bill; no other
        command shows them.
        """
        root = _make_project(tmp_path, self.BASE_TOML)
        monkeypatch.delenv("REBREW_LLM_MAX_REQUESTS", raising=False)
        monkeypatch.delenv("REBREW_LLM_MAX_TOKENS", raising=False)
        monkeypatch.delenv("REBREW_LLM_TIMEOUT", raising=False)
        resolved = load_config(root).as_dict()
        assert resolved["llm_max_requests"] == DEFAULT_LLM_MAX_REQUESTS
        assert resolved["llm_max_tokens"] == DEFAULT_LLM_MAX_TOKENS
        assert resolved["llm_timeout"] == DEFAULT_LLM_TIMEOUT

        monkeypatch.setenv("REBREW_LLM_MAX_REQUESTS", "7")
        monkeypatch.setenv("REBREW_LLM_MAX_TOKENS", "70000")
        monkeypatch.setenv("REBREW_LLM_TIMEOUT", "600")
        resolved = load_config(root).as_dict()
        assert resolved["llm_max_requests"] == 7
        assert resolved["llm_max_tokens"] == 70000
        assert resolved["llm_timeout"] == 600

    def test_llm_budget_reads_the_project_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A project pins its own ceilings; the env moves them for one run."""
        toml = self.BASE_TOML + "\n[llm]\nmax_requests = 5\nmax_tokens = 1000\ntimeout = 300\n"
        root = _make_project(tmp_path, toml)
        for name in ("REBREW_LLM_MAX_REQUESTS", "REBREW_LLM_MAX_TOKENS", "REBREW_LLM_TIMEOUT"):
            monkeypatch.delenv(name, raising=False)
        resolved = load_config(root).as_dict()
        assert resolved["llm_max_requests"] == 5
        assert resolved["llm_max_tokens"] == 1000
        assert resolved["llm_timeout"] == 300

        monkeypatch.setenv("REBREW_LLM_MAX_REQUESTS", "9")
        assert load_config(root).as_dict()["llm_max_requests"] == 9

    def test_llm_budget_wrong_type_in_project_file_raises(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A ceiling the loader would never apply fails where it was written."""
        monkeypatch.delenv("REBREW_LLM_MAX_TOKENS", raising=False)
        root = _make_project(tmp_path, self.BASE_TOML + '\n[llm]\nmax_tokens = "lots"\n')
        with pytest.raises(ConfigError, match=r"REBREW_LLM_MAX_TOKENS='lots' is not an int"):
            load_config(root)

        root = _make_project(tmp_path, self.BASE_TOML + "\n[llm]\nmax_tokens = true\n")
        with pytest.raises(ConfigError, match=r"\[llm\]\.max_tokens must be an integer"):
            load_config(root)

    def test_llm_budget_clamps_into_the_config(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _make_project(tmp_path, self.BASE_TOML)
        monkeypatch.setenv("REBREW_LLM_MAX_REQUESTS", "99999")
        monkeypatch.setenv("REBREW_LLM_TIMEOUT", "99999")
        with pytest.warns(ConfigWarning):
            resolved = load_config(root).as_dict()
        assert resolved["llm_max_requests"] == MAX_LLM_MAX_REQUESTS
        assert resolved["llm_timeout"] == 1800

    def test_project_config_repr_redacts_api_key(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path, self.BASE_TOML)
        cfg = load_config(root)
        cfg.llm_api_key = "super-secret-key-123"
        repr_str = repr(cfg)
        assert "super-secret-key-123" not in repr_str
        # A repr that redacted everything would pass the line above alone.
        assert "target_name='main'" in repr_str
        assert str(root) in repr_str

    def test_project_config_as_dict_redaction(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path, self.BASE_TOML)
        cfg = load_config(root)
        cfg.llm_api_key = "super-secret-key-123"
        d_redacted = cfg.as_dict(redact_secrets=True)
        assert d_redacted["llm_api_key"] == "***"
        d_raw = cfg.as_dict(redact_secrets=False)
        assert d_raw["llm_api_key"] == "super-secret-key-123"

    def test_project_config_validate_accepts_valid_config(self, tmp_path: Path) -> None:
        cfg = load_config(_make_project(tmp_path, self.BASE_TOML))
        assert cfg.validate() is None

    @pytest.mark.parametrize(
        ("field", "value", "message"),
        [
            (
                "recompile_url",
                "ftp://invalid",
                r"compiler\.recompile_url must be an http or https URL",
            ),
            ("binary_format", "invalid_format", r"unknown format 'invalid_format'"),
            ("ghidra_backend", "invalid_backend", r"unknown ghidra_backend 'invalid_backend'"),
            (
                "cache_backend",
                "invalid_cache",
                r"cache_backend 'invalid_cache' is not a registered backend",
            ),
            ("default_jobs", 0, r"project\.jobs \(0\) must be 1\.\.1024"),
            ("compile_timeout", 0, r"compiler\.timeout \(0\) must be 1\.\.86400"),
            ("content_window", 0, r"targets\.main\.content_window \(0\) must be 1\.\.65536"),
            (
                "content_window",
                65_537,
                r"content_window \(65537\) must be 1\.\.65536, the largest NE",
            ),
            ("lint_max_line_length", -1, r"lint_max_line_length \(-1\) must be >= 0"),
            ("default_jobs", True, r"project\.jobs must be an integer, got True"),
            ("default_jobs", "5", r"project\.jobs must be an integer, got '5'"),
            ("compile_timeout", "60", r"compiler\.timeout must be an integer, got '60'"),
            (
                "lint_max_line_length",
                "200",
                r"lint_max_line_length must be an integer, got '200'",
            ),
            (
                "recompile_retries",
                1.5,
                r"compiler\.recompile_retries must be an integer, got 1\.5",
            ),
        ],
    )
    def test_project_config_validate_rejects_bad_field(
        self, tmp_path: Path, field: str, value: Any, message: str
    ) -> None:
        cfg = load_config(_make_project(tmp_path, self.BASE_TOML))
        setattr(cfg, field, value)
        with pytest.raises(ConfigError, match=message):
            cfg.validate()

    def test_project_config_validate_rejects_bad_link_stack(self, tmp_path: Path) -> None:
        from rebrew.config import LinkConfig

        cfg = load_config(_make_project(tmp_path, self.BASE_TOML))
        cfg.link = LinkConfig(stack_reserve=0x1000, stack_commit=0x2000)
        with pytest.raises(
            ConfigError, match=r"link\.stack_commit \(8192\) exceeds link\.stack_reserve \(4096\)"
        ):
            cfg.validate()

    def test_lint_max_line_length_zero_accepted(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "main"
lint.max_line_length = 0

[targets.main]
binary = "game.exe"
"""
        root = _make_project(tmp_path, toml)
        cfg = load_config(root)
        assert cfg.lint_max_line_length == 0

    def test_project_config_as_dict_contains_all_fields(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path, self.BASE_TOML)
        cfg = load_config(root)
        d = cfg.as_dict()
        assert "ghidra_backend" in d
        assert "ghidra_program_path" in d
        assert "binsync_state_dir" in d
        assert "inventory_file" in d
        assert "source_ext" in d
        assert "lint_naming_convention" in d
        assert "lint_brace_style" in d
        assert "lint_indent_style" in d
        assert "lint_max_line_length" in d


class TestTargetNameValidation:
    """Target names appear in source paths and portable coverage filenames."""

    def test_plain_names_accepted(self) -> None:
        names = ("main", "SERVER.DLL", "client_exe", "game-1")
        assert names, "empty name list would be vacuous"
        for name in names:
            assert validate_target_name(name) == name

    def test_decomposed_name_is_returned_composed(self) -> None:
        """A name spelled NFD comes back NFC, the form the marker uses."""
        assert validate_target_name(NFD_NAME) == NFC_NAME

    def test_derived_module_agrees_for_both_spellings(self) -> None:
        """NFC deletes the composed letter; NFD must not keep its base.

        Deriving before normalizing gave NFD ``CAFE`` but NFC ``CAF``: one
        target, two modules.
        """
        from types import SimpleNamespace

        from rebrew.config.schema import target_module, target_module_value

        assert target_module_value(None, NFC_NAME, "x") == "CAF"
        assert target_module_value(None, NFD_NAME, "x") == "CAF"
        cfg = SimpleNamespace(module="", target_name=NFD_NAME)
        assert target_module(cfg) == "CAF"

    def test_non_string_module_fails_instead_of_deriving(self) -> None:
        """A present non-string module is a typo to name, not a default to use.

        ``module = 42`` warns and derives ``SRV`` today, so verify/todo/status
        filter under a module nobody wrote and report an empty project.
        """
        from rebrew.config.schema import target_module_value

        for bad in (42, True, ["SRV"]):
            with pytest.raises(ConfigError, match="Expected string for targets.srv.module"):
                target_module_value(bad, "srv", "targets.srv.module")

    def test_nfd_key_loads_and_nfd_argument_selects_it(self, tmp_path: Path) -> None:
        """Both sides normalize: an NFD key and an NFD --target are one target."""
        toml = (
            "[project]\n"
            f'default_target = "{NFD_NAME}"\n'
            "\n"
            f'[targets."{NFD_NAME}"]\n'
            'binary = "original/game.dll"\n'
            'format = "pe"\n'
            'arch = "x86_32"\n'
            f'reversed_dir = "src/{NFC_NAME}"\n'
        )
        root = _make_project(tmp_path, toml)
        cfg = load_config(root)
        assert cfg.target_name == NFC_NAME
        assert cfg.all_targets == [NFC_NAME]
        picked = load_config(root, target=NFD_NAME)
        assert picked.target_name == cfg.target_name
        assert picked.reversed_dir == cfg.reversed_dir

    def test_two_keys_differing_only_in_normalization_fail_loud(self, tmp_path: Path) -> None:
        toml = (
            "[project]\n"
            f'default_target = "{NFC_NAME}"\n'
            "\n"
            f'[targets."{NFC_NAME}"]\n'
            'binary = "a.exe"\n'
            "\n"
            f'[targets."{NFD_NAME}"]\n'
            'binary = "b.exe"\n'
        )
        root = _make_project(tmp_path, toml)
        with pytest.raises(ConfigError, match="same name"):
            load_config(root)

    @pytest.mark.parametrize("bad", ["../x", "a/b", "a\\b", ".", "..", "", " x", "x\n"])
    def test_rejected(self, bad: str) -> None:
        with pytest.raises(ConfigError):
            validate_target_name(bad)

    @pytest.mark.parametrize(
        "bad", ["a\u200bb", "\ufeffcafe", "a\u202eofdm", "a\u2060b", "a\ud800b"]
    )
    def test_invisible_or_surrogate_names_rejected(self, bad: str) -> None:
        """A target is an identity (``src/<target>/``, ``coverage-<target>.toml``):
        an invisible format char renders two targets as one; a lone surrogate
        cannot encode as UTF-8 in the file name."""
        with pytest.raises(ConfigError):
            validate_target_name(bad)

    @pytest.mark.parametrize(
        "bad", ["a:b", "a<b", "a>b", 'a"b', "a|b", "a?b", "a*b", "name.", "CON", "nul.txt", "COM1"]
    )
    def test_windows_invalid_names_rejected(self, bad: str) -> None:
        """A target becomes ``src/<target>/`` and ``coverage-<target>.toml``:
        Win32-invalid chars, a trailing dot, and DOS device stems work on
        Linux but address a device/ADS or fail on Windows."""
        with pytest.raises(ConfigError):
            validate_target_name(bad)

    def test_overlong_target_rejected(self) -> None:
        """``coverage-<target>.toml.lock`` must fit the 255-byte name limit."""
        assert validate_target_name("x" * 236) == "x" * 236
        with pytest.raises(ConfigError, match="255-byte"):
            validate_target_name("x" * 237)

    def test_case_only_keys_rejected(self) -> None:
        """``Server``/``server`` collide on case-insensitive filesystems."""
        from rebrew.config.schema import normalized_targets

        with pytest.raises(ConfigError, match="ignoring case"):
            normalized_targets({"Server": {}, "server": {}})

    def test_load_config_rejects_traversing_target_key(self, tmp_path: Path) -> None:
        toml = """\
[project]
default_target = "server_dll"

[targets.server_dll]
binary = "original/Server/server.dll"
format = "pe"
arch = "x86_32"
reversed_dir = "src/server_dll"
bin_dir = "bin/server_dll"

[targets."../../etc"]
binary = "original/evil.dll"
"""
        root = _make_project(tmp_path, toml)
        with pytest.raises(ConfigError, match="path separator|plain file name"):
            load_config(root)


class TestEnvKnobValidators:
    """The validators `env_knob_errors` reports through, one per knob shape."""

    def test_wineprefix_must_be_absolute(self) -> None:
        from rebrew.config import check_env_wineprefix

        with pytest.raises(ConfigError, match="absolute path"):
            check_env_wineprefix("relative/prefix")

    def test_traceparent_and_ssl_and_xvfb_auth_knobs_are_reported(self, tmp_path: Path) -> None:
        """Knobs read outside ``load_config`` still reach ``cfg effective``.

        ``TRACEPARENT`` continues an ops trace; ``SSL_CERT_FILE`` /
        ``SSL_CERT_DIR`` pin the CA store for the worker's presigned download.
        ``telemetry.span`` discards a malformed traceparent and
        ``ssl.create_default_context`` fails the first download, so all three
        were invisible until the consumer failed. A relative
        ``REBREW_XVFB_AUTH`` can never name the spawned server's ``-auth`` file.
        """
        from rebrew.config import env_knob_errors

        valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        assert env_knob_errors({"TRACEPARENT": valid}) == {}
        assert env_knob_errors({"TRACEPARENT": ""}) == {}
        assert "TRACEPARENT" in env_knob_errors({"TRACEPARENT": "garbage"})
        assert "TRACEPARENT" in env_knob_errors(
            {"TRACEPARENT": "00-" + "0" * 32 + "-" + "1" * 16 + "-01"}
        )
        bundle = tmp_path / "bundle.bin"
        bundle.write_bytes(b"")
        assert env_knob_errors({"SSL_CERT_FILE": str(bundle)}) == {}
        assert env_knob_errors({"SSL_CERT_FILE": " "}) == {}
        assert "SSL_CERT_FILE" in env_knob_errors({"SSL_CERT_FILE": str(tmp_path / "absent")})
        assert "SSL_CERT_FILE" in env_knob_errors({"SSL_CERT_FILE": "relative/bundle.bin"})
        assert env_knob_errors({"SSL_CERT_DIR": str(tmp_path)}) == {}
        assert "SSL_CERT_DIR" in env_knob_errors({"SSL_CERT_DIR": str(bundle)})
        assert env_knob_errors({"REBREW_XVFB_AUTH": str(tmp_path / "auth")}) == {}
        assert "REBREW_XVFB_AUTH" in env_knob_errors({"REBREW_XVFB_AUTH": "relative/auth"})
        assert env_knob_errors({"XAUTHORITY": str(tmp_path / ".Xauthority")}) == {}
        assert env_knob_errors({"XAUTHORITY": "~/.Xauthority"}) == {}
        assert env_knob_errors({"XAUTHORITY": ""}) == {}
        assert "XAUTHORITY" in env_knob_errors({"XAUTHORITY": "relative/.Xauthority"})

    def test_binsync_python_knob_is_reported(self, tmp_path: Path) -> None:
        """A mistyped ``REBREW_BINSYNC_PYTHON`` names the typo, not a silent skip."""
        from rebrew.config import env_knob_errors

        interp = tmp_path / "python"
        interp.write_bytes(b"")
        assert env_knob_errors({"REBREW_BINSYNC_PYTHON": str(interp)}) == {}
        assert env_knob_errors({"REBREW_BINSYNC_PYTHON": ""}) == {}
        assert "REBREW_BINSYNC_PYTHON" in env_knob_errors(
            {"REBREW_BINSYNC_PYTHON": "relative/python"}
        )
        assert "REBREW_BINSYNC_PYTHON" in env_knob_errors(
            {"REBREW_BINSYNC_PYTHON": str(tmp_path / "absent")}
        )

    def test_wineprefix_unset_or_absolute_passes(self, tmp_path: Path) -> None:
        from rebrew.config import check_env_wineprefix

        # Asserting None pins "no complaint"; a bare call cannot tell it from a no-op.
        assert check_env_wineprefix("") is None
        assert check_env_wineprefix("  ") is None
        assert check_env_wineprefix(str(tmp_path / "prefix")) is None

    def test_dir_knob_rejects_a_non_directory(self, tmp_path: Path) -> None:
        from rebrew.config import check_env_dir

        with pytest.raises(ConfigError, match="not a directory"):
            check_env_dir("REBREW_SKILLS_DIR", str(tmp_path / "absent"))
        check_env_dir("REBREW_SKILLS_DIR", "")
        check_env_dir("REBREW_SKILLS_DIR", str(tmp_path))

    def test_dir_knob_expands_tilde(self, tmp_path: Path, monkeypatch: Any) -> None:
        """A ``~``-prefixed knob resolves; the shell does not expand it for us.

        ``REBREW_SKILLS_DIR='~/skills'`` from a direnv ``.env`` arrives with a
        literal tilde; the check and the returned path must both expand it.
        """
        from rebrew.config import check_env_dir, env_dir_path

        home = tmp_path / "home"
        (home / "skills").mkdir(parents=True)
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("USERPROFILE", str(home))

        assert env_dir_path("REBREW_SKILLS_DIR", "~/skills") == home / "skills"
        # The validation-only half agrees with the resolver.
        check_env_dir("REBREW_SKILLS_DIR", "~/skills")
        with pytest.raises(ConfigError, match="not a directory"):
            env_dir_path("REBREW_SKILLS_DIR", "~/absent")

    def test_dir_knob_blank_resolves_to_none(self) -> None:
        from rebrew.config import env_dir_path

        assert env_dir_path("REBREW_SKILLS_DIR", "") is None
        assert env_dir_path("REBREW_SKILLS_DIR", "   ") is None

    def test_dir_knob_resolvers_expand_tilde(self, tmp_path: Path, monkeypatch: Any) -> None:
        """Each point-of-use consumer hands back the expanded path.

        The check ran on the raw string the caller kept, so an accepted ``~``
        path was looked up literally.
        """
        from rebrew import skills
        from rebrew.compiler.toolchain_paths import toolchains_repo
        from rebrew.library import flirt

        home = tmp_path / "home"
        (home / "sigs").mkdir(parents=True)
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("USERPROFILE", str(home))

        monkeypatch.setenv("REBREW_FLIRT_SIGS_DIR", "~/sigs")
        assert flirt._flirt_sigs_repo() == home / "sigs"

        monkeypatch.setenv("REBREW_SKILLS_DIR", "~/sigs")
        assert skills.user_skills_dir() == home / "sigs"

        monkeypatch.setenv("REBREW_TOOLCHAINS_DIR", "~/sigs")
        assert toolchains_repo() == home / "sigs"

    def test_log_level_parsing(self) -> None:
        import logging

        from rebrew.config import DEFAULT_LOG_LEVEL, parse_env_log_level

        assert parse_env_log_level("debug", default=DEFAULT_LOG_LEVEL) == logging.DEBUG
        assert parse_env_log_level("  INFO ", default=DEFAULT_LOG_LEVEL) == logging.INFO
        assert parse_env_log_level("", default=DEFAULT_LOG_LEVEL) == DEFAULT_LOG_LEVEL
        with pytest.raises(ConfigError, match="is not a level"):
            parse_env_log_level("chatty", default=DEFAULT_LOG_LEVEL)

    def test_display_knob_requires_a_local_display(self) -> None:
        from rebrew.config import check_env_display

        check_env_display("")
        check_env_display("  ")
        check_env_display(":99")
        check_env_display(":99.0")
        for bad in ("99", ":", "host:0", "unix:0", "0:99"):
            with pytest.raises(ConfigError, match="not a local X display"):
                check_env_display(bad)

    def test_toolchain_pin_knob_names_a_registered_profile(self) -> None:
        """`REBREW_TOOLCHAIN` is a profile name, checked before the bridge runs.

        Otherwise a typo surfaces as a build failure inside CMake, where the
        env var is one of three sources of the name.
        """
        from rebrew.config import check_env_toolchain_pin, env_knob_errors

        assert check_env_toolchain_pin("") is None
        assert check_env_toolchain_pin("  ") is None
        check_env_toolchain_pin("msvc-6.0")
        with pytest.raises(ConfigError, match="not a known toolchain"):
            check_env_toolchain_pin("msvc-6.0-oops")
        assert env_knob_errors({"REBREW_TOOLCHAIN": "  "}) == {}
        assert "REBREW_TOOLCHAIN" in env_knob_errors({"REBREW_TOOLCHAIN": "msvc-6.0-oops"})

    def test_project_endpoint_trust_knob_is_reported(self) -> None:
        """The env-key opt-in is a strict boolean, reported before first use.

        Unparsed, a typo surfaced only inside an LLM seeding call and
        `rebrew cfg effective` showed no error.
        """
        from rebrew.config import LLM_PROJECT_ENDPOINT_TRUST_ENV, env_knob_errors

        assert env_knob_errors({LLM_PROJECT_ENDPOINT_TRUST_ENV: "false"}) == {}
        assert env_knob_errors({LLM_PROJECT_ENDPOINT_TRUST_ENV: "1"}) == {}
        assert env_knob_errors({LLM_PROJECT_ENDPOINT_TRUST_ENV: ""}) == {}
        errors = env_knob_errors({LLM_PROJECT_ENDPOINT_TRUST_ENV: "ture"})
        assert LLM_PROJECT_ENDPOINT_TRUST_ENV in errors
        assert "is not a boolean" in errors[LLM_PROJECT_ENDPOINT_TRUST_ENV]

    def test_decompme_api_knob_is_reported(self) -> None:
        """`REBREW_DECOMPME_API` is an http or https URL, checked before an upload.

        The answering server issues the scratch claim token, so a host typo
        must be named, not surface as a POST connection error. Blank means
        unset.
        """
        from rebrew.config import DECOMPME_API_ENV, env_knob_errors

        assert env_knob_errors({DECOMPME_API_ENV: ""}) == {}
        assert env_knob_errors({DECOMPME_API_ENV: "https://dmp.example.test"}) == {}
        errors = env_knob_errors({DECOMPME_API_ENV: "decomp,me"})
        assert DECOMPME_API_ENV in errors
        assert "http or https URL" in errors[DECOMPME_API_ENV]

    def test_allow_private_download_knob_is_reported(self) -> None:
        """The private-download opt-in is a strict boolean, reported before use."""
        from rebrew.config import ALLOW_PRIVATE_DOWNLOAD_ENV, env_knob_errors

        assert env_knob_errors({ALLOW_PRIVATE_DOWNLOAD_ENV: "false"}) == {}
        assert env_knob_errors({ALLOW_PRIVATE_DOWNLOAD_ENV: "1"}) == {}
        assert env_knob_errors({ALLOW_PRIVATE_DOWNLOAD_ENV: ""}) == {}
        errors = env_knob_errors({ALLOW_PRIVATE_DOWNLOAD_ENV: "maybe"})
        assert ALLOW_PRIVATE_DOWNLOAD_ENV in errors
        assert "is not a boolean" in errors[ALLOW_PRIVATE_DOWNLOAD_ENV]

    def test_otlp_endpoint_knob_is_reported(self) -> None:
        """`REBREW_OTLP_ENDPOINT` is validated before telemetry setup."""
        from rebrew.config import OTLP_ENDPOINT_ENV, env_knob_errors

        assert env_knob_errors({OTLP_ENDPOINT_ENV: ""}) == {}
        assert env_knob_errors({OTLP_ENDPOINT_ENV: "https://collector:4318"}) == {}
        errors = env_knob_errors({OTLP_ENDPOINT_ENV: "ftp://collector"})
        assert OTLP_ENDPOINT_ENV in errors
        assert "http or https URL" in errors[OTLP_ENDPOINT_ENV]

    def test_kuna_specs_knob_is_reported(self, tmp_path: Path) -> None:
        """`KUNA_SPECS` is checked like every other directory knob.

        kuna falls back to a rarely-present `/specs/`, so a typo silently
        emptied every `--seed-kuna` seed and `cfg effective` showed no error.
        """
        from rebrew.config import KUNA_SPECS_ENV, env_knob_errors

        assert env_knob_errors({KUNA_SPECS_ENV: ""}) == {}
        assert env_knob_errors({KUNA_SPECS_ENV: str(tmp_path)}) == {}
        errors = env_knob_errors({KUNA_SPECS_ENV: str(tmp_path / "absent")})
        assert KUNA_SPECS_ENV in errors
        assert "is not a directory" in errors[KUNA_SPECS_ENV]

    def test_bad_knobs_are_named_not_raised(self, tmp_path: Path) -> None:
        from rebrew.config import env_knob_errors

        env = {
            "REBREW_WINEPREFIX": "relative/prefix",
            "REBREW_LOG_LEVEL": "chatty",
            "REBREW_TOOLCHAINS_DIR": str(tmp_path / "absent"),
            "REBREW_FLIRT_SIGS_DIR": str(tmp_path / "absent"),
            "REBREW_PROJECTS_ROOT": str(tmp_path / "absent"),
            "REBREW_XVFB_DISPLAY": "host:0",
        }
        errors = env_knob_errors(env)
        assert set(errors) == {
            "REBREW_WINEPREFIX",
            "REBREW_LOG_LEVEL",
            "REBREW_TOOLCHAINS_DIR",
            "REBREW_FLIRT_SIGS_DIR",
            "REBREW_PROJECTS_ROOT",
            "REBREW_XVFB_DISPLAY",
        }

    def test_unset_path_knob_is_not_an_error(self, tmp_path: Path) -> None:
        """A path knob the operator never set stays unvalidated.

        Absent REBREW_TOOLCHAINS_DIR means "the sibling checkout, if any"; a
        snapshot has none, so a missing default is not an error.
        """
        from rebrew.config import env_knob_errors

        assert env_knob_errors({"REBREW_TOOLCHAINS_DIR": "  "}) == {}
        assert env_knob_errors({}) == {}

    def test_toolchains_dir_relative_is_reported(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A relative REBREW_TOOLCHAINS_DIR fails at cfg time and at use alike.

        ``toolchains_repo`` used to return the value as-is, so a relative
        override resolved Dockerfiles against the cwd while ``cfg
        effective`` named a different (not-a-directory) error.
        """
        from rebrew.compiler.toolchain_paths import toolchains_repo
        from rebrew.config import ConfigError, env_knob_errors

        rel = "relative/toolchains"
        assert "REBREW_TOOLCHAINS_DIR" in env_knob_errors({"REBREW_TOOLCHAINS_DIR": rel})
        monkeypatch.setenv("REBREW_TOOLCHAINS_DIR", rel)
        with pytest.raises(ConfigError, match="must be an absolute path"):
            toolchains_repo()
        monkeypatch.setenv("REBREW_TOOLCHAINS_DIR", str(tmp_path))
        assert toolchains_repo() == tmp_path

    def test_ops_numeric_and_dir_knobs_are_reported(self, tmp_path: Path) -> None:
        from rebrew.config import env_knob_errors

        assert env_knob_errors({"REBREW_OPS_MAX_DOWNLOAD": ""}) == {}
        assert env_knob_errors({"REBREW_OPS_MAX_DOWNLOAD": "1024"}) == {}
        assert "REBREW_OPS_MAX_DOWNLOAD" in env_knob_errors({"REBREW_OPS_MAX_DOWNLOAD": "abc"})
        assert "REBREW_OPS_MAX_DOWNLOAD" in env_knob_errors({"REBREW_OPS_MAX_DOWNLOAD": "0"})
        assert "REBREW_OPS_MAX_DOWNLOAD" in env_knob_errors({"REBREW_OPS_MAX_DOWNLOAD": "-1"})
        assert env_knob_errors({"REBREW_OPS_CONCURRENCY": "4"}) == {}
        assert "REBREW_OPS_CONCURRENCY" in env_knob_errors({"REBREW_OPS_CONCURRENCY": "abc"})
        assert "REBREW_OPS_CONCURRENCY" in env_knob_errors({"REBREW_OPS_CONCURRENCY": "0"})
        assert env_knob_errors({"REBREW_OPS_MAX_JOBS": "2"}) == {}
        assert "REBREW_OPS_MAX_JOBS" in env_knob_errors({"REBREW_OPS_MAX_JOBS": "0"})
        assert "REBREW_OPS_MAX_JOBS" in env_knob_errors({"REBREW_OPS_MAX_JOBS": "1025"})
        assert "REBREW_OPS_CONCURRENCY" in env_knob_errors({"REBREW_OPS_CONCURRENCY": "1025"})
        assert "REBREW_OPS_MAX_DOWNLOAD" in env_knob_errors(
            {"REBREW_OPS_MAX_DOWNLOAD": str((16 << 30) + 1)}
        )
        assert env_knob_errors({"REBREW_OPS_MAX_DOWNLOAD": str(16 << 30)}) == {}
        assert env_knob_errors({"REBREW_OPS_FILESTORE": ""}) == {}
        assert env_knob_errors({"REBREW_OPS_FILESTORE": str(tmp_path)}) == {}
        assert "REBREW_OPS_FILESTORE" in env_knob_errors({"REBREW_OPS_FILESTORE": "relative/path"})
        assert "REBREW_OPS_FILESTORE" in env_knob_errors(
            {"REBREW_OPS_FILESTORE": str(tmp_path / "absent")}
        )
        assert env_knob_errors({"REBREW_OPS_WORKSPACE": str(tmp_path)}) == {}
        assert "REBREW_OPS_WORKSPACE" in env_knob_errors({"REBREW_OPS_WORKSPACE": "relative/path"})

    def test_lazily_read_knobs_are_reported(self) -> None:
        from rebrew.config import env_knob_errors

        assert env_knob_errors({"REBREW_RECOMPILE_INSECURE_CLUSTER_HOST": "svc.example.com"})
        assert env_knob_errors({"REBREW_OPS_TOKEN": "short"})
        assert env_knob_errors({"REBREW_OPS_ALLOWED_HOSTS": "bad host!!"})
        assert env_knob_errors({"REBREW_RECOMPILE_API_KEY": "has space"})
        assert env_knob_errors({"REBREW_RECOMPILE_URL": "ftp://x"})
        assert env_knob_errors({"REBREW_LLM_ENDPOINT": "ftp://x"})
        assert env_knob_errors({"REBREW_LLM_MODEL": "latest"})
        assert env_knob_errors({"REBREW_LLM_MAX_REQUESTS": "abc"})
        assert env_knob_errors({"REBREW_LLM_MAX_TOKENS": "-5"})
        assert env_knob_errors({"REBREW_LLM_TIMEOUT": "2"})
        assert not env_knob_errors({"REBREW_RECOMPILE_INSECURE_CLUSTER_HOST": "a.svc"})

        assert env_knob_errors({"REBREW_OPS_TOKEN": "x" * 32})
        # Byte length, not code-point count: sixteen distinct two-byte
        # chars are 32 bytes and pass.
        assert not env_knob_errors({"REBREW_OPS_TOKEN": "éàüöâêîôûäëïÿæœç"})
        # A lone surrogate (raw non-UTF-8 byte in the env value) is
        # reported through the byte-count rule, not raised past
        # env_knob_errors' ValueError collect as UnicodeEncodeError.
        assert "REBREW_OPS_TOKEN" in env_knob_errors({"REBREW_OPS_TOKEN": "x\udce9"})
        assert not env_knob_errors({"REBREW_OPS_ALLOWED_HOSTS": "example.com:8080"})
        # serve folds hosts (casefold + IDNA, fold_host) before this regex, so
        # mixed-case and IDN names are valid.
        assert not env_knob_errors({"REBREW_OPS_ALLOWED_HOSTS": "EXAMPLE.COM"})
        assert not env_knob_errors({"REBREW_OPS_ALLOWED_HOSTS": "MiXeD.Example.COM:8080"})
        assert not env_knob_errors({"REBREW_RECOMPILE_API_KEY": "abc123"})
        assert not env_knob_errors({"REBREW_RECOMPILE_URL": "http://localhost:8000"})
        assert not env_knob_errors({"REBREW_LLM_ENDPOINT": "https://example.com/v1"})
        assert not env_knob_errors({"REBREW_LLM_MODEL": "gpt-4o-mini-2024-07-18"})
        assert not env_knob_errors({"REBREW_LLM_MAX_REQUESTS": ""})
        assert not env_knob_errors({"REBREW_LLM_TIMEOUT": ""})

    def test_columns_and_force_color_knobs_are_reported(self) -> None:
        from rebrew.config import env_knob_errors

        assert env_knob_errors({"COLUMNS": "120"}) == {}
        assert env_knob_errors({"COLUMNS": ""}) == {}
        assert "COLUMNS" in env_knob_errors({"COLUMNS": "wide"})
        assert "COLUMNS" in env_knob_errors({"COLUMNS": "0"})
        assert env_knob_errors({"FORCE_COLOR": "1"}) == {}
        assert env_knob_errors({"FORCE_COLOR": "0"}) == {}
        assert env_knob_errors({"FORCE_COLOR": "true"}) == {}
        assert "FORCE_COLOR" in env_knob_errors({"FORCE_COLOR": "flase"})
        assert env_knob_errors({"NO_COLOR": ""}) == {}
        assert env_knob_errors({"NO_COLOR": "1"}) == {}
        assert "NO_COLOR" in env_knob_errors({"NO_COLOR": "0"})
        assert "NO_COLOR" in env_knob_errors({"NO_COLOR": "false"})

    def test_worker_and_child_knobs_are_reported(self) -> None:
        """Child-command knobs are validated like the operator ones.

        ``REBREW_WORKER_MAX_JOBS`` / ``REBREW_WORKER_ADDRESS_COMMENTS`` /
        ``REBREW_PROGRESS_FD`` / ``REBREW_CALL_DEADLINE`` /
        ``REBREW_SKIPPED_RECORDS_FILE`` / ``REBREW_JOB_COMPILE_SOCKET`` /
        ``REBREW_UNSHARE_SESSIONS`` are set by ``rebrew ops`` on child commands
        and read lazily, so a typo aborted a child mid-call unnamed by ``cfg
        effective``. The operator-set strict-replies and Ghidra endpoint knobs
        are read the same way.
        """
        from rebrew.config import env_knob_errors

        assert env_knob_errors({"REBREW_GHIDRA_MCP_ENDPOINT": "ftp://x"})
        assert not env_knob_errors({"REBREW_GHIDRA_MCP_ENDPOINT": "https://h:1"})
        assert not env_knob_errors({"REBREW_GHIDRA_MCP_ENDPOINT": ""})
        assert env_knob_errors({"REBREW_OPS_STRICT_REPLIES": "maybe"})
        assert not env_knob_errors({"REBREW_OPS_STRICT_REPLIES": "false"})
        assert env_knob_errors({"REBREW_WORKER_MAX_JOBS": "0"})
        assert env_knob_errors({"REBREW_WORKER_MAX_JOBS": "abc"})
        assert env_knob_errors({"REBREW_WORKER_MAX_JOBS": "9" * 5000})
        assert not env_knob_errors({"REBREW_WORKER_MAX_JOBS": "2"})
        assert env_knob_errors({"REBREW_WORKER_MAX_JOBS": "1025"})
        assert not env_knob_errors({"REBREW_WORKER_MAX_JOBS": "1024"})
        assert env_knob_errors({"REBREW_WORKER_ADDRESS_COMMENTS": "maybe"})
        assert not env_knob_errors({"REBREW_WORKER_ADDRESS_COMMENTS": "1"})
        assert env_knob_errors({"REBREW_PROGRESS_FD": "99999"})
        assert env_knob_errors({"REBREW_PROGRESS_FD": "9" * 100})
        assert not env_knob_errors({"REBREW_PROGRESS_FD": "1"})
        assert env_knob_errors({"REBREW_CALL_DEADLINE": "not-a-time"})
        assert env_knob_errors({"REBREW_CALL_DEADLINE": "inf"})
        assert not env_knob_errors({"REBREW_CALL_DEADLINE": "1730000000"})
        assert env_knob_errors({"REBREW_CALL_DEADLINE": "-1"})
        assert env_knob_errors({"REBREW_CALL_DEADLINE": "99999999999999999999"})
        assert env_knob_errors({"REBREW_CALL_REMAINING": "-3600"})
        assert not env_knob_errors({"REBREW_CALL_REMAINING": "0"})
        assert not env_knob_errors({"REBREW_CALL_REMAINING": "270"})
        assert env_knob_errors({"REBREW_CALL_REMAINING": "99999999999999999999"})
        assert env_knob_errors({"REBREW_CALL_REMAINING": "2_70"})
        assert env_knob_errors({"REBREW_CALL_REMAINING": "٢٧٠"})
        assert env_knob_errors({"REBREW_CALL_DEADLINE": "173_0000000"})
        assert env_knob_errors({"REBREW_SKIPPED_RECORDS_FILE": "relative/x"})
        assert not env_knob_errors({"REBREW_SKIPPED_RECORDS_FILE": "/tmp/x.json"})
        assert env_knob_errors({"REBREW_JOB_COMPILE_SOCKET": "relative/sock"})
        assert not env_knob_errors({"REBREW_JOB_COMPILE_SOCKET": "/run/rebrew-job/owner.sock"})
        assert env_knob_errors({"REBREW_UNSHARE_SESSIONS": "relative.sock"})
        assert not env_knob_errors({"REBREW_UNSHARE_SESSIONS": "/run/sessions.sock"})

    def test_bounded_op_knobs_agree_at_point_of_use(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """cfg, the Typer bounds, WorkerConfig, and call_deadline share one ceiling."""
        import time

        from rebrew.config import MAX_OPS_CONCURRENCY, MAX_OPS_DOWNLOAD_BYTES, worker_jobs_limit
        from rebrew.errors import ConfigError
        from rebrew.ops.core import MAX_CONCURRENCY, MAX_DOWNLOAD_BYTES, OpsError, WorkerConfig

        assert MAX_OPS_CONCURRENCY == MAX_CONCURRENCY
        assert MAX_OPS_DOWNLOAD_BYTES == MAX_DOWNLOAD_BYTES
        # Match the knob name so a wrong-knob ConfigError (or a moved
        # ceiling) cannot pass as the right refusal.
        for kwargs, needle in (
            ({"max_jobs": MAX_CONCURRENCY + 1}, "max_jobs"),
            ({"max_download_bytes": MAX_DOWNLOAD_BYTES + 1}, "max_download_bytes"),
            ({"max_jobs": 0}, "max_jobs"),
        ):
            try:
                WorkerConfig(**kwargs)
            except OpsError as exc:
                assert needle in str(exc), (kwargs, exc)
            else:
                raise AssertionError(f"WorkerConfig accepted {kwargs}")
        monkeypatch.setenv("REBREW_WORKER_MAX_JOBS", str(MAX_CONCURRENCY + 1))
        with pytest.raises(ConfigError, match="REBREW_WORKER_MAX_JOBS"):
            worker_jobs_limit()
        from rebrew.compiler.compile import call_deadline

        monkeypatch.setenv("REBREW_CALL_REMAINING", "99999999999999999999")
        with pytest.raises(ConfigError, match="REBREW_CALL_REMAINING"):
            call_deadline()
        monkeypatch.delenv("REBREW_CALL_REMAINING", raising=False)
        monkeypatch.setenv("REBREW_CALL_DEADLINE", str(int(time.time()) + 10**20))
        with pytest.raises(ConfigError, match="REBREW_CALL_DEADLINE"):
            call_deadline()

    def test_remote_compile_internal_knobs_are_reported(self) -> None:
        """Ledger path and attribution JSON are checked before the compile.

        ``current_remote_compiles`` reads both lazily at a child's first
        remote compile; a relative ledger or malformed attribution aborted
        there, unnamed by ``cfg effective``.
        """
        from rebrew.config import env_knob_errors

        assert env_knob_errors({"REBREW_REMOTE_COMPILES": "relative/ledger"})
        assert not env_knob_errors({"REBREW_REMOTE_COMPILES": "/tmp/ledger"})
        assert env_knob_errors({"REBREW_RECOMPILE_ATTRIBUTION": "not-json"})
        assert env_knob_errors({"REBREW_RECOMPILE_ATTRIBUTION": '{"org": "o"}'})
        assert env_knob_errors(
            {
                "REBREW_RECOMPILE_ATTRIBUTION": '{"org": "o", "project": "p", "user": "u", "job": "j", "extra": "x"}'
            }
        )
        assert env_knob_errors(
            {"REBREW_RECOMPILE_ATTRIBUTION": '{"org": "", "project": "p", "user": "u", "job": "j"}'}
        )
        assert not env_knob_errors(
            {
                "REBREW_RECOMPILE_ATTRIBUTION": '{"org": "o", "project": "p", "user": "u", "job": "j"}'
            }
        )
        assert env_knob_errors({"REBREW_RECOMPILE_ATTRIBUTION": ""}) == {}

    def test_recompile_attribution_matches_point_of_use_shape(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The knob check and ``current_remote_compiles`` agree on validity."""
        import json

        from rebrew.compiler.compile import current_remote_compiles
        from rebrew.config import env_knob_errors
        from rebrew.errors import ConfigError

        good = json.dumps({"org": "o", "project": "p", "user": "u", "job": "j"})
        assert not env_knob_errors({"REBREW_RECOMPILE_ATTRIBUTION": good})
        monkeypatch.setenv("REBREW_REMOTE_COMPILES", "/tmp/ledger")
        monkeypatch.setenv("REBREW_RECOMPILE_ATTRIBUTION", good)
        compiles = current_remote_compiles()
        assert compiles is not None
        assert str(compiles.ledger) == "/tmp/ledger"
        assert compiles.attribution is not None
        assert (
            compiles.attribution.org,
            compiles.attribution.project,
            compiles.attribution.user,
            compiles.attribution.job,
        ) == ("o", "p", "u", "j")
        monkeypatch.setenv("REBREW_RECOMPILE_ATTRIBUTION", '{"org": "o"}')
        with pytest.raises(ConfigError, match="REBREW_RECOMPILE_ATTRIBUTION"):
            current_remote_compiles()

    def test_worker_address_comments_env_is_a_strict_bool(self, monkeypatch: Any) -> None:
        """A mistyped worker flag is refused, not read as on by truthiness.

        ``check_address_comment_pattern`` used ``os.environ.get(...)``
        truthiness, so ``REBREW_WORKER_ADDRESS_COMMENTS=maybe`` (or ``=0``)
        enabled the gate; now ``=0`` is off and ``=maybe`` a ``ConfigError``
        naming the knob, like other boolean env knobs.
        """
        from rebrew.config import (
            WORKER_ADDRESS_COMMENTS_ENV,
            ConfigError,
            check_address_comment_pattern,
        )
        from rebrew.errors import WorkerAddressCommentPatternError

        monkeypatch.setenv(WORKER_ADDRESS_COMMENTS_ENV, "maybe")
        with pytest.raises(ConfigError, match=WORKER_ADDRESS_COMMENTS_ENV):
            check_address_comment_pattern("custom")
        monkeypatch.setenv(WORKER_ADDRESS_COMMENTS_ENV, "0")
        check_address_comment_pattern("custom")
        monkeypatch.setenv(WORKER_ADDRESS_COMMENTS_ENV, "1")
        with pytest.raises(WorkerAddressCommentPatternError, match="must use the built-in pattern"):
            check_address_comment_pattern("custom")

    def test_go_jobs_knobs_are_reported(self, tmp_path: Path) -> None:
        """Go ``rebrew-jobs`` env knobs are validated like the ops ones.

        The owner reads ``REBREW_JOB_TOKEN`` / ``REBREW_JOBS_ADDR`` /
        ``REBREW_MANAGED_*`` / ``REBREW_BINARY`` / ``REBREW_DOCKER_BINARY`` /
        ``REBREW_JOB_DOCKER_IMAGE`` / ``REBREW_WORKSPACE`` / ``REBREW_JOB_DIR``
        directly (``relumea/rebrew-jobs``) and dies on a bad value; unparsed,
        a ``0.0.0.0`` bind, out-of-range managed limit, or relative binary
        was invisible to ``rebrew cfg effective``.
        """
        from rebrew.config import env_knob_errors

        assert env_knob_errors({"REBREW_JOB_TOKEN": "short"})
        assert env_knob_errors({"REBREW_JOB_TOKEN": "x" * 32})
        assert not env_knob_errors({"REBREW_JOB_TOKEN": "0123456789abcdefghijklmnopqrstuv"})
        assert env_knob_errors({"REBREW_JOBS_ADDR": "0.0.0.0:8089"})
        assert env_knob_errors({"REBREW_JOBS_ADDR": "bad-addr"})
        assert env_knob_errors({"REBREW_JOBS_ADDR": "127.0.0.1:0"})
        assert not env_knob_errors({"REBREW_JOBS_ADDR": "127.0.0.1:8089"})
        assert not env_knob_errors({"REBREW_JOBS_ADDR": "[::1]:8089"})
        assert not env_knob_errors({"REBREW_JOBS_ADDR": "localhost:8089"})
        assert env_knob_errors({"REBREW_MANAGED_COMPILE_LIMIT": "0"})
        assert env_knob_errors({"REBREW_MANAGED_COMPILE_LIMIT": "1001"})
        assert env_knob_errors({"REBREW_MANAGED_COMPILE_LIMIT": "abc"})
        assert not env_knob_errors({"REBREW_MANAGED_COMPILE_LIMIT": "1000"})
        assert env_knob_errors({"REBREW_MANAGED_RECOMPILE_URL": "http://example.com"})
        assert env_knob_errors({"REBREW_MANAGED_RECOMPILE_URL": "https://example.com/path"})
        # The URL is valid; the dependent-knob rule rejects a bare one, so
        # assert the URL key, not the whole dict.
        assert "REBREW_MANAGED_RECOMPILE_URL" not in env_knob_errors(
            {"REBREW_MANAGED_RECOMPILE_URL": "https://example.com"}
        )
        assert "REBREW_MANAGED_RECOMPILE_URL" not in env_knob_errors(
            {"REBREW_MANAGED_RECOMPILE_URL": "http://127.0.0.1:9000"}
        )
        assert env_knob_errors({"REBREW_BINARY": "relative/bin"})
        assert not env_knob_errors({"REBREW_BINARY": "/abs/bin"})
        assert env_knob_errors({"REBREW_DOCKER_BINARY": "relative/bin"})
        assert env_knob_errors({"REBREW_JOB_DOCKER_IMAGE": "not-sha-pinned"})
        assert not env_knob_errors({"REBREW_JOB_DOCKER_IMAGE": "sha256:" + "a" * 64})
        assert env_knob_errors({"REBREW_WORKSPACE": "relative/path"})
        assert not env_knob_errors({"REBREW_WORKSPACE": str(tmp_path)})
        assert env_knob_errors({"REBREW_JOB_DIR": "relative/path"})
        assert not env_knob_errors({"REBREW_JOB_DIR": str(tmp_path)})
        # The managed URL requires limit + compilers; name the missing pair.
        managed = {"REBREW_MANAGED_RECOMPILE_URL": "https://example.com"}
        assert "REBREW_MANAGED_COMPILE_LIMIT" in env_knob_errors(managed)
        assert "REBREW_MANAGED_COMPILERS" in env_knob_errors(managed)
        assert "REBREW_MANAGED_COMPILE_LIMIT" in env_knob_errors(
            {**managed, "REBREW_MANAGED_COMPILERS": "msvc-6.0"}
        )
        assert not env_knob_errors(
            {
                **managed,
                "REBREW_MANAGED_COMPILE_LIMIT": "10",
                "REBREW_MANAGED_COMPILERS": "msvc-6.0",
            }
        )

    def test_github_and_executable_and_dispatch_knobs_are_reported(self, tmp_path: Path) -> None:
        """Knobs read outside ``load_config`` still reach ``cfg effective``.

        ``GH_TOKEN``/``GITHUB_TOKEN`` feed ``Authorization`` headers on the
        toolchain pin-check path, ``REBREW_EXECUTABLE`` selects the rebrew
        install a generated CMake toolchain runs, and
        ``RELUMEA_DISPATCH_PROGRESS_FD`` names the ``ops call`` progress sink.
        Unregistered, a control character in the token, a relative
        executable, or an unopened fd was invisible until the consumer failed.
        """
        from rebrew.config import env_knob_errors

        assert not env_knob_errors({"GH_TOKEN": ""})
        assert not env_knob_errors({"GH_TOKEN": "glpat-example"})
        assert not env_knob_errors({"GH_TOKEN": "  glpat-example\n"})
        assert "GH_TOKEN" in env_knob_errors({"GH_TOKEN": "abc\ndef"})
        assert "GH_TOKEN" in env_knob_errors({"GH_TOKEN": "has space"})
        assert "GITHUB_TOKEN" in env_knob_errors({"GITHUB_TOKEN": "tokén"})
        assert env_knob_errors({"REBREW_EXECUTABLE": ""}) == {}
        assert "REBREW_EXECUTABLE" in env_knob_errors({"REBREW_EXECUTABLE": "relative/rebrew"})
        assert "REBREW_EXECUTABLE" in env_knob_errors(
            {"REBREW_EXECUTABLE": str(tmp_path / "absent")}
        )
        assert "REBREW_EXECUTABLE" in env_knob_errors({"REBREW_EXECUTABLE": str(tmp_path)})
        binary = tmp_path / "rebrew"
        binary.write_bytes(b"")
        assert not env_knob_errors({"REBREW_EXECUTABLE": str(binary)})
        assert env_knob_errors({"RELUMEA_DISPATCH_PROGRESS_FD": "99999"})
        assert env_knob_errors({"RELUMEA_DISPATCH_PROGRESS_FD": "9" * 100})
        assert not env_knob_errors({"RELUMEA_DISPATCH_PROGRESS_FD": "1"})


class TestBooleanVocabulary:
    """``parse_bool`` is the one boolean reader for env knobs and TOML fields;
    its vocabulary and refusal of anything else are the contract (an unknown
    spelling read as true silently enables a gate)."""

    @pytest.mark.parametrize("raw", ["1", "true", "TRUE", "Yes", " on ", "ye\u017f"])
    def test_every_true_spelling(self, raw: str) -> None:
        from rebrew.config import parse_bool

        assert parse_bool("REBREW_X", raw, default=False) is True

    @pytest.mark.parametrize("raw", ["0", "false", "FALSE", "No", " off "])
    def test_every_false_spelling(self, raw: str) -> None:
        from rebrew.config import parse_bool

        assert parse_bool("REBREW_X", raw, default=True) is False

    @pytest.mark.parametrize("raw", ["", "   "])
    def test_empty_keeps_the_default(self, raw: Any) -> None:
        from rebrew.config import parse_bool

        assert parse_bool("REBREW_X", raw, default=True) is True
        assert parse_bool("REBREW_X", raw, default=False) is False

    @pytest.mark.parametrize("raw", ["flase", "2", "y", "enabled", "onoff"])
    def test_unknown_spelling_raises_with_the_knob_name(self, raw: str) -> None:
        from rebrew.config import parse_bool

        with pytest.raises(ConfigError, match="REBREW_X"):
            parse_bool("REBREW_X", raw, default=False)

    def test_env_spelling_shares_the_vocabulary(self) -> None:
        """The env entry point is the same reader, error included: env and
        TOML must not spell truthiness two ways."""
        from rebrew.config import parse_bool, parse_env_bool

        assert parse_env_bool("REBREW_X", "off", default=True) is False
        with pytest.raises(ConfigError, match="REBREW_X"):
            parse_env_bool("REBREW_X", "flase", default=False)
        assert parse_env_bool("REBREW_X", "", default=True) is parse_bool(
            "REBREW_X", "", default=True
        )


class TestEnvIntSpellings:
    """Bare int() accepts underscores and non-ASCII digits; env knobs must not."""

    @pytest.mark.parametrize("spelling", ["1_0", "١٢", "0x10"])
    def test_positive_int_rejects_lax_spellings(self, spelling: str) -> None:
        from rebrew.config import ConfigError, check_env_positive_int

        with pytest.raises(ConfigError, match="is not an int"):
            check_env_positive_int(spelling, name="REBREW_X")

    def test_positive_int_accepts_plain_and_padded(self) -> None:
        from rebrew.config import ConfigError, check_env_positive_int, llm_max_requests

        check_env_positive_int("5", name="REBREW_X")
        check_env_positive_int(" 5 ", name="REBREW_X")
        check_env_positive_int("0042", name="REBREW_X")
        # The check returns nothing; the ceiling reader shares its decimal parser.
        assert llm_max_requests("0042") == 42
        assert llm_max_requests(" 5 ") == 5
        with pytest.raises(ConfigError, match="must be >= 1"):
            check_env_positive_int("0", name="REBREW_X")
        with pytest.raises(ConfigError, match="must be >= 1"):
            check_env_positive_int("-3", name="REBREW_X")

    def test_llm_ceiling_rejects_lax_spellings(self) -> None:
        from rebrew.config import ConfigError, llm_max_requests

        with pytest.raises(ConfigError, match="is not an int"):
            llm_max_requests("1_0")


class TestSourceDateEpoch:
    def test_unset_and_boundaries(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.config import source_date_epoch

        monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
        assert source_date_epoch() is None
        for value in ("0", "1071482016", "253402300799"):
            monkeypatch.setenv("SOURCE_DATE_EPOCH", value)
            assert source_date_epoch() == value

    def test_leading_zero_padding_is_the_same_epoch(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """``printf %013d``-style padding names the same instant, not an error."""
        from rebrew.config import ConfigError, check_env_source_date_epoch, source_date_epoch

        for value in ("0000000000001", "0" * 100, "000253402300799"):
            check_env_source_date_epoch(value)  # must not raise
        with pytest.raises(ConfigError, match="SOURCE_DATE_EPOCH"):
            check_env_source_date_epoch("000253402300800")
        # Padding past ``sys.get_int_max_str_digits()`` stays readable: the
        # canonical spelling is what ``int()`` consumers receive.
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "0" * 5000 + "1700000000")
        assert source_date_epoch() == "1700000000"
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "0" * 5000)
        assert source_date_epoch() == "0"

    @pytest.mark.parametrize(
        "value",
        ["", "-1", "+1", " 1", "1\n", "１", "253402300800", "9223372036854775807", "9" * 100],
    )
    def test_invalid_epoch_is_reported(self, monkeypatch: pytest.MonkeyPatch, value: str) -> None:
        from rebrew.config import ConfigError, env_knob_errors, source_date_epoch

        monkeypatch.setenv("SOURCE_DATE_EPOCH", value)
        with pytest.raises(ConfigError, match="SOURCE_DATE_EPOCH"):
            source_date_epoch()
        assert "SOURCE_DATE_EPOCH" in env_knob_errors({"SOURCE_DATE_EPOCH": value})


@pytest.mark.parametrize("legacy", ['marker = "SERVER"', 'marker = "SERVER"\nmodule = "SERVER"'])
def test_removed_marker_key_fails_before_namespace_derivation(tmp_path: Path, legacy: str) -> None:
    root = _make_project(tmp_path, f'[targets."server.dll"]\nbinary = "server.dll"\n{legacy}\n')
    with pytest.raises(ConfigError, match="marker was replaced by module"):
        load_config(root=root)


class TestSourceDirectoryMetadataRoot:
    @pytest.mark.parametrize("outside", ["shared", "sibling", "symlink"])
    def test_rejects_source_directory_outside_metadata_root(
        self, tmp_path: Path, outside: str
    ) -> None:
        (tmp_path / "src" / "game").mkdir(parents=True)
        (tmp_path / "shared").mkdir()
        write_store_fixture(tmp_path / "src" / "rebrew-functions.toml", "")
        shared = "shared" if outside == "shared" else "src/shared"
        if outside == "symlink":
            (tmp_path / "src" / "shared").symlink_to(tmp_path / "shared", target_is_directory=True)
        toml = f"""[project]
default_target = "game"
shared_dir = "{shared}"
[targets.game]
binary = "game.exe"
reversed_dir = "src/game"
"""
        if outside == "sibling":
            toml += '[targets.other]\nbinary = "other.exe"\nreversed_dir = "other"\n'
        _make_project(tmp_path, toml)
        with pytest.raises(ConfigError) as caught:
            load_config(tmp_path)
        message = str(caught.value)
        field = "targets.other" if outside == "sibling" else "shared_dir"
        assert field in message
        assert str(tmp_path / "src") in message
        assert "move the store to the project root" in message
        assert "move the directory under the store" in message

    @pytest.mark.parametrize("store_at_root", [False, True])
    def test_valid_source_roots_keep_metadata_selection(
        self, tmp_path: Path, store_at_root: bool
    ) -> None:
        (tmp_path / "src" / "game").mkdir(parents=True)
        store_root = tmp_path if store_at_root else tmp_path / "src"
        write_store_fixture(store_root / "rebrew-functions.toml", "")
        shared = "shared" if store_at_root else "src/shared"
        _make_project(
            tmp_path,
            f"""[project]
default_target = "game"
shared_dir = "{shared}"
[targets.game]
binary = "game.exe"
reversed_dir = "src/game"
[targets.other]
binary = "other.exe"
reversed_dir = "src/other"
""",
        )
        assert load_config(tmp_path).metadata_dir == store_root
        assert load_config(tmp_path, target="other").metadata_dir == store_root

    def test_pgsql_source_root_check_keeps_a_backslash_in_the_root(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.pgsql import PgsqlStore

        root = tmp_path / "c\\d"
        (root / "src" / "game").mkdir(parents=True)
        _make_project(
            root,
            """[project]
default_target = "game"
[targets.game]
binary = "game.exe"
reversed_dir = "src/game"
[metadata]
backend = "pgsql"
[metadata.pgsql]
dsn = "service=rebrew sslmode=require"
project = "game"
""",
        )
        monkeypatch.setattr(PgsqlStore, "exists", lambda store: store.path.parent == root / "src")
        assert load_config(root).metadata_dir == root / "src"

    @pytest.mark.parametrize("shared", ["shared", "src/shared"])
    def test_pgsql_checks_source_roots_when_metadata_root_is_resolved(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, shared: str
    ) -> None:
        from rebrew.metadata.pgsql import PgsqlStore

        (tmp_path / "src" / "game").mkdir(parents=True)
        _make_project(
            tmp_path,
            f"""[project]
default_target = "game"
shared_dir = "{shared}"
[targets.game]
binary = "game.exe"
reversed_dir = "src/game"
[metadata]
backend = "pgsql"
[metadata.pgsql]
dsn = "service=rebrew sslmode=require"
project = "game"
""",
        )
        reads: list[Path] = []

        def exists(store: PgsqlStore) -> bool:
            reads.append(store.path)
            return store.path.parent == tmp_path / "src"

        monkeypatch.setattr(PgsqlStore, "exists", exists)
        cfg = load_config(tmp_path)
        assert reads == []
        if shared == "shared":
            with pytest.raises(ConfigError) as caught:
                _ = cfg.metadata_dir
            message = str(caught.value)
            assert "[project].shared_dir" in message
            assert str(tmp_path / "src") in message
            assert "move the store to the project root" in message
            assert "move the directory under the store" in message
        else:
            assert cfg.metadata_dir == tmp_path / "src"
        assert reads


class TestMsvc70Layout:
    """``msvc-7.0`` is VC 7.0 (cl 13.00.9466): ``rebrew toolchain vendor msvc-7.0``
    assembles it from pinned source (``Vc7/``), never the decomp.me ``msvc7.0``
    mirror (``Bin/cl.exe``, the 7.1 compiler 13.10.3077)."""

    TOML = """\
[project]
default_target = "main"

[targets.main]
binary = "original/main.exe"

[compiler]
profile = "msvc-7.0"
"""

    @staticmethod
    def _tree(root: Path, *dirs: str) -> None:
        for name in dirs:
            (root / "toolchain/msvc/7.0-win32/source" / name).mkdir(parents=True, exist_ok=True)

    def test_the_7_1_mirror_is_not_the_7_0_compiler(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compiler import toolchain as rebrew_toolchain

        monkeypatch.setattr(rebrew_toolchain, "find_install_tool", lambda _: None)
        self._tree(tmp_path, "Bin", "Include")
        (tmp_path / "toolchain/msvc/7.0-win32/source/Bin/cl.exe").write_bytes(b"MZ")
        cfg = load_config(_make_project(tmp_path, self.TOML))
        assert cfg.compiler_includes != tmp_path / "toolchain/msvc/7.0-win32/source/Include"
        # The linked dir still names the 7.0 layout, which a compile then finds missing.
        assert rebrew_toolchain.resolve_msvc_toolchain(tmp_path, "msvc-7.0") == (
            "wine toolchain/msvc/7.0-win32/source/Vc7/bin/cl.exe",
            "toolchain/msvc/7.0-win32/source/Vc7/include",
            "toolchain/msvc/7.0-win32/source/Vc7/lib",
        )

    def test_the_vendored_7_0_tree_is_resolved(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compiler import toolchain as rebrew_toolchain

        monkeypatch.setattr(rebrew_toolchain, "find_install_tool", lambda _: None)
        self._tree(tmp_path, "Vc7/bin", "Vc7/include", "Vc7/lib")
        (tmp_path / "toolchain/msvc/7.0-win32/source/Vc7/bin/cl.exe").write_bytes(b"MZ")
        cfg = load_config(_make_project(tmp_path, self.TOML))
        root = tmp_path / "toolchain/msvc/7.0-win32/source/Vc7"
        assert (cfg.compiler_includes, cfg.compiler_libs) == (root / "include", root / "lib")

    def test_init_writes_the_7_0_compiler(self) -> None:
        from rebrew.init_profiles import profile_defaults

        command = profile_defaults()["msvc-7.0"]["command"]
        assert command == "wine toolchain/msvc/7.0-win32/source/Vc7/bin/cl.exe"


def test_relative_binsync_state_dir_is_under_the_project_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`rebrew sync` and `doctor` run from a subdirectory read the configured directory.

    `rebrew metadata backup` already reads the key as project-relative.
    """
    (tmp_path / "rebrew-project.toml").write_text(
        '[project]\ndefault_target = "game.dll"\n'
        '[targets."game.dll"]\nbinary = "game.dll"\nbinsync_state_dir = "state"\n',
        encoding="utf-8",
    )
    (tmp_path / "src").mkdir()
    monkeypatch.chdir(tmp_path / "src")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        cfg = load_config()
    assert cfg.binsync_state_dir == str(tmp_path / "state")
